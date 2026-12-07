//! Linux and macOS hook batches: targets are located in the mapped ELF or
//! Mach-O image through the target registry, whose table may carry a
//! validated online hotfix.

use std::ptr::addr_of_mut;

use tracing::{error, info, warn};
use vapor_forge_hook_engine::detour::PendingDetour;
#[cfg(not(target_os = "macos"))]
use vapor_forge_memory::{find_proc_self_maps_targets, ProcMapsEntry};
use vapor_forge_targets::names;
use vapor_forge_targets::registry::{Architecture, SteamBinaryFamily, TableTarget, TargetRegistry};
use vapor_forge_targets::unix::env_writer::EnvWriterAbi;

use super::client_hooks::{ClientHooks, PlatformDetours};
use super::finalize::{install, ready, whole_or_none};
#[cfg(not(target_os = "macos"))]
use super::MAX_TARGET_MAPPINGS;
use super::{config, disable_hook_batch_capabilities, HookBatch, CODE_RANGE};
use crate::client::{env, spawn_env};
use crate::hook_report::{log_drift_summary, log_hook_details, store_results, HookResult};
use crate::module_targets::unix::RegistryTargets;
use crate::module_targets::unix::{located_target, resolve_pattern_entry};
use crate::module_targets::CodeRegion;
use crate::module_targets::ModuleTargets;

/// Load a target-specific hotfix after validating it against the live module.
fn load_pattern_registry(module: &str, code: &CodeRegion) -> Option<TargetRegistry> {
    let Some(target) = current_pattern_target(module, code) else {
        error!(
            module,
            "patterns: Steam binary family is unknown; hook batch rejected"
        );
        return None;
    };
    Some(super::hotfix::active_registry(
        module,
        target,
        &|registry| check_hotfix(registry, module, code),
    ))
}

/// Every target of `module` the registry's hotfix changes must resolve in
/// the live module, by its pattern or its recipe in the registry's table,
/// and pass its check.
fn check_hotfix(registry: &TargetRegistry, module: &str, code: &CodeRegion) -> Result<(), String> {
    for name in registry.hotfix_names(module) {
        crate::client::network::check_hotfix_shape(registry, name)?;
        let address = match registry.get(name) {
            Some(entry) => resolve_pattern_entry(code, name, &entry)
                .ok_or_else(|| format!("hotfix pattern {name:?} did not resolve uniquely"))?,
            None => located_target(registry, module, code, name)
                .map_err(|error| format!("hotfix recipe {name:?}: {error}"))?,
        };
        let offset = address
            .checked_sub(code.base)
            .ok_or_else(|| format!("hotfix target {name:?} resolved outside the module"))?;
        vapor_forge_targets::unix::checks::check(
            module,
            crate::module_targets::unix::PLATFORM,
            name,
            code.bytes,
            offset,
        )
        .map_err(|error| format!("hotfix target {name:?}: {error}"))?;
    }
    Ok(())
}

/// macOS ships one build of each library; its patterns tag no family.
#[cfg(target_os = "macos")]
fn current_pattern_target(_module: &str, _code: &CodeRegion) -> Option<TableTarget> {
    Some(TableTarget {
        architecture: Architecture::current()?,
        binary_family: SteamBinaryFamily::Ordinary,
    })
}

#[cfg(not(target_os = "macos"))]
fn current_pattern_target(module: &str, code: &CodeRegion) -> Option<TableTarget> {
    let architecture = Architecture::current()?;
    let entries = find_proc_self_maps_targets(MAX_TARGET_MAPPINGS).ok()?;
    let binary_family = binary_family_for_code_region(&entries, module, code)?;
    Some(TableTarget {
        architecture,
        binary_family,
    })
}

/// The family of the module file whose executable mappings cover `code`. The
/// mappings are adjacent and of one file; patched pages split them.
#[cfg(not(target_os = "macos"))]
fn binary_family_for_code_region(
    entries: &[ProcMapsEntry],
    module: &str,
    code: &CodeRegion,
) -> Option<SteamBinaryFamily> {
    let file_name = format!("{module}.so");
    let suffix = format!("/{file_name}");
    let code_end = code.base.checked_add(code.bytes.len())?;
    let first = entries.iter().find(|entry| {
        entry.permissions.contains('x')
            && entry.range.base.0 <= code.base
            && entry.range.end.0 > code.base
            && (entry.path.ends_with(&suffix) || entry.path == file_name.as_str())
    })?;
    let mut covered = first.range.end.0;
    while covered < code_end {
        let next = entries.iter().find(|entry| {
            entry.permissions.contains('x')
                && entry.range.base.0 == covered
                && entry.range.end.0 > covered
                && entry.path == first.path
        })?;
        covered = next.range.end.0;
    }
    steam_binary_family_from_path(std::path::Path::new(&first.path))
}

#[cfg(not(target_os = "macos"))]
fn steam_binary_family_from_path(path: &std::path::Path) -> Option<SteamBinaryFamily> {
    let mut ordinary = false;
    for component in path
        .components()
        .filter_map(|part| part.as_os_str().to_str())
    {
        if matches!(component, "steamrt32" | "steamrt64" | "steamrtarm64") {
            return Some(SteamBinaryFamily::SteamRt);
        }
        if matches!(
            component,
            "ubuntu12_32" | "ubuntu12_64" | "linux32" | "linux64"
        ) {
            ordinary = true;
        }
    }
    ordinary.then_some(SteamBinaryFamily::Ordinary)
}

/// The hooks that load libraries into launched games through the spawn
/// environment.
struct LaunchHooks {
    build_spawn_env: Option<PendingDetour<spawn_env::BuildSpawnEnvBlockFn>>,
    spawn_process: Option<PendingDetour<env::SpawnProcessFn>>,
    set_env_string: Option<PendingDetour<spawn_env::SetEnvStringFn>>,
    set_env_string_sep: Option<PendingDetour<spawn_env::SetEnvStringSepFn>>,
}

impl LaunchHooks {
    fn locate(targets: &RegistryTargets<'_>) -> Self {
        // SetEnvString is called directly for library injection, and detoured
        // so LD_PRELOAD writes made by Steam merge with ours. The writer's
        // convention decides which replacement fits: a three-argument detour
        // in front of a five-parameter callee would forward a short argument
        // list.
        spawn_env::resolve_set_env_string(targets);
        let abi = spawn_env::set_env_string_abi();
        let mut hooks = Self {
            build_spawn_env: targets.detour(
                names::BUILD_SPAWN_ENV_BLOCK,
                spawn_env::hk_build_spawn_env_block as spawn_env::BuildSpawnEnvBlockFn,
            ),
            spawn_process: targets.detour(
                names::SPAWN_PROCESS,
                env::hk_spawn_process as env::SpawnProcessFn,
            ),
            set_env_string: (abi == Some(EnvWriterAbi::KeyValue))
                .then(|| {
                    targets.detour(
                        names::SET_ENV_STRING,
                        spawn_env::hk_set_env_string as spawn_env::SetEnvStringFn,
                    )
                })
                .flatten(),
            set_env_string_sep: (abi == Some(EnvWriterAbi::KeyValueSeparator))
                .then(|| {
                    targets.detour(
                        names::SET_ENV_STRING,
                        spawn_env::hk_set_env_string_sep as spawn_env::SetEnvStringSepFn,
                    )
                })
                .flatten(),
        };
        whole_or_none(
            spawn_env::set_env_string_ready(),
            &mut [&mut hooks.build_spawn_env, &mut hooks.spawn_process],
        );
        hooks
    }

    fn install(self) -> [HookResult; 3] {
        let (build_spawn_env, spawn_process, set_env_string, set_env_string_sep);
        // SAFETY: each process-lifetime detour slot is written once here.
        unsafe {
            build_spawn_env = install(
                names::BUILD_SPAWN_ENV_BLOCK,
                addr_of_mut!(spawn_env::BUILD_SPAWN_ENV_DETOUR),
                self.build_spawn_env,
            );
            spawn_process = install(
                names::SPAWN_PROCESS,
                addr_of_mut!(env::SPAWN_PROCESS_DETOUR),
                self.spawn_process,
            );
            // Without it native .so entries still reach the map, but Steam's
            // own LD_PRELOAD write replaces them (see hk_set_env_string).
            set_env_string = install(
                names::SET_ENV_STRING,
                addr_of_mut!(spawn_env::SET_ENV_STRING_DETOUR),
                self.set_env_string,
            );
            set_env_string_sep = install(
                names::SET_ENV_STRING,
                addr_of_mut!(spawn_env::SET_ENV_STRING_SEP_DETOUR),
                self.set_env_string_sep,
            );
        }
        // Exactly one of the two conventions can be pending, so they report
        // as one.
        let set_env_string = if set_env_string.addr != 0 {
            set_env_string
        } else {
            set_env_string_sep
        };
        crate::capability::set_from_requirements(
            crate::capability::Capability::LaunchEnvironment,
            &[
                ready(&build_spawn_env),
                ready(&spawn_process),
                (names::SET_ENV_STRING, spawn_env::set_env_string_ready()),
            ],
        );
        [build_spawn_env, spawn_process, set_env_string]
    }
}

/// Locate and install the steamclient hooks.
pub(super) fn install_steamclient() {
    let code = match get_steamclient_code() {
        Some(c) => c,
        None => {
            disable_hook_batch_capabilities(
                HookBatch::SteamClient,
                "steamclient executable mapping is unavailable",
            );
            return;
        }
    };
    let _ = CODE_RANGE.set((code.base, code.base + code.bytes.len()));

    let Some(registry) = load_pattern_registry("steamclient", &code) else {
        disable_hook_batch_capabilities(
            HookBatch::SteamClient,
            "steamclient target table is unavailable",
        );
        return;
    };
    info!(patterns = registry.len(), "patterns loaded");
    let targets = RegistryTargets {
        module: "steamclient",
        registry: &registry,
        code: &code,
    };

    crate::vtable_scan::warmup();

    // Resolve pkg0 injection function addresses. These are not hooks and are called directly.
    // SAFETY: registry entries are resolved and checked
    // against this live steamclient executable mapping.
    unsafe { crate::client::package::resolve_functions(&targets) };
    if crate::client::package::all_functions_resolved() {
        info!("hook-install: pkg0 functions resolved (4/4)");
    } else {
        warn!("hook-install: some pkg0 functions not resolved, injection may be limited");
    }

    crate::client::current_app::resolve(&code);
    crate::client::network::resolve_native_packet_functions(&targets);
    crate::client::cloud_http::resolve_layout(&code);

    let depot_key = targets
        .detour(
            names::LOAD_DEPOT_KEY,
            crate::client::depot::hk_load_depot_decryption_key
                as crate::client::depot::LoadDepotDecryptionKeyFn,
        )
        .filter(|pending| {
            crate::client::depot::resolve_key_buffer_calls(&code, pending.callee_addr)
        });
    let shared = ClientHooks::locate(
        &targets,
        PlatformDetours {
            // The config store reads the client ID back.
            callback_events: targets.address(names::CONFIG_STORE_GET_UINT64).is_some()
                && targets.address(names::CONFIG_STORE_SET_UINT64).is_some(),
            get_pkg_info: super::package_info::create_detour(),
            depot_key,
            http_start: targets.detour(
                names::HTTP_START,
                crate::client::cloud_http::hk_http_job_start
                    as crate::client::cloud_http::HttpJobStartFn,
            ),
        },
    );
    let launch = LaunchHooks::locate(&targets);

    let mut hook_results = shared.install(&[]);
    hook_results.extend(launch.install());

    log_drift_summary(vapor_forge_memory::STEAMCLIENT_MODULE, &hook_results);
    store_results(vapor_forge_memory::STEAMCLIENT_MODULE, &hook_results);

    if config().runtime.diagnostics {
        log_hook_details(vapor_forge_memory::STEAMCLIENT_MODULE, &hook_results);
    }

    // The target was resolved before any page was patched.
    if let Some(target) = registry.target() {
        super::hotfix::spawn_fetch(target);
    }
}

#[cfg(target_os = "macos")]
fn get_steamclient_code() -> Option<CodeRegion> {
    let code =
        crate::module_targets::unix::loaded_image_code(vapor_forge_memory::STEAMCLIENT_MODULE);
    if code.is_none() {
        error!("hook-install: steamclient.dylib is not loaded");
    }
    code
}

#[cfg(not(target_os = "macos"))]
fn get_steamclient_code() -> Option<CodeRegion> {
    let entries = match find_proc_self_maps_targets(16) {
        Ok(e) => e,
        Err(e) => {
            error!("hook-install: proc-maps failed: {}", e);
            return None;
        }
    };

    let exec_entry = match find_steamclient_exec_mapping(&entries) {
        Some(e) => e,
        None => {
            error!("hook-install: no executable steamclient.so mapping");
            return None;
        }
    };

    let base = exec_entry.range.base.0;
    let size = exec_entry.range.size;
    tracing::debug!(
        base = format_args!("0x{:x}", base),
        size = format_args!("0x{:x}", size),
        "hook-install: steamclient exec mapping"
    );

    // SAFETY: reading the executable mapping of steamclient.so.
    let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
    Some(CodeRegion { base, bytes })
}

#[cfg(not(target_os = "macos"))]
fn find_steamclient_exec_mapping(entries: &[ProcMapsEntry]) -> Option<&ProcMapsEntry> {
    entries.iter().find(|e| {
        e.permissions.contains('x')
            && (e.path.ends_with("/steamclient.so") || e.path == "steamclient.so")
    })
}

#[cfg(all(test, not(target_os = "macos")))]
mod pattern_target_tests {
    use super::*;
    use vapor_forge_core::Address;

    static CODE_BYTES: [u8; 0x100] = [0; 0x100];
    static INVALID_HOTFIX_CODE: [u8; 8] = [0xc3, 0xc2, 0xc1, 0xc0, 0, 0, 0, 0];

    fn mapping(base: usize, end: usize, path: &str) -> ProcMapsEntry {
        ProcMapsEntry {
            range: vapor_forge_memory::ModuleRange {
                base: Address(base),
                end: Address(end),
                size: end - base,
            },
            permissions: "r-xp".to_owned(),
            file_offset: 0,
            path: path.to_owned(),
        }
    }

    #[test]
    fn classifies_ordinary_and_steamrt_paths() {
        assert_eq!(
            steam_binary_family_from_path(std::path::Path::new(
                "/home/user/.steam/ubuntu12_32/steamclient.so"
            )),
            Some(SteamBinaryFamily::Ordinary)
        );
        assert_eq!(
            steam_binary_family_from_path(std::path::Path::new(
                "/home/user/.steam/linux64/steamclient.so"
            )),
            Some(SteamBinaryFamily::Ordinary)
        );
        assert_eq!(
            steam_binary_family_from_path(std::path::Path::new(
                "/home/user/.steam/steamrt64/steamclient.so"
            )),
            Some(SteamBinaryFamily::SteamRt)
        );
        assert_eq!(
            steam_binary_family_from_path(std::path::Path::new("/tmp/steamclient.so")),
            None
        );
    }

    #[test]
    fn target_family_uses_the_mapping_that_contains_the_code_region() {
        let entries = [
            mapping(0x1000, 0x2000, "/home/user/.steam/linux64/steamclient.so"),
            mapping(0x3000, 0x4000, "/home/user/.steam/steamrt64/steamclient.so"),
        ];
        let code = CodeRegion {
            base: 0x3000,
            bytes: &CODE_BYTES,
        };

        assert_eq!(
            binary_family_for_code_region(&entries, "steamclient", &code),
            Some(SteamBinaryFamily::SteamRt)
        );
    }

    #[test]
    fn target_family_follows_mappings_split_by_patched_pages() {
        let path = "/home/user/.steam/steamrt64/steamclient.so";
        let code = CodeRegion {
            base: 0x3000,
            bytes: &CODE_BYTES,
        };
        let split = [
            mapping(0x3000, 0x3040, path),
            mapping(0x3040, 0x3041, path),
            mapping(0x3041, 0x3100, path),
        ];
        assert_eq!(
            binary_family_for_code_region(&split, "steamclient", &code),
            Some(SteamBinaryFamily::SteamRt)
        );

        let gap = [mapping(0x3000, 0x3040, path), mapping(0x3041, 0x3100, path)];
        assert_eq!(
            binary_family_for_code_region(&gap, "steamclient", &code),
            None
        );
        let other_file = [
            mapping(0x3000, 0x3040, path),
            mapping(0x3040, 0x3100, "/home/user/.steam/linux64/steamclient.so"),
        ];
        assert_eq!(
            binary_family_for_code_region(&other_file, "steamclient", &code),
            None
        );
    }

    #[test]
    fn target_family_rejects_a_different_module_mapping() {
        let entries = [mapping(
            0x3000,
            0x4000,
            "/home/user/.steam/steamrt64/steamui.so",
        )];
        let code = CodeRegion {
            base: 0x3000,
            bytes: &CODE_BYTES,
        };

        assert_eq!(
            binary_family_for_code_region(&entries, "steamclient", &code),
            None
        );
    }

    #[test]
    fn candidate_content_passes_through_the_live_semantic_gate() {
        let architecture = Architecture::current().unwrap();
        let target = TableTarget {
            architecture,
            binary_family: SteamBinaryFamily::SteamRt,
        };
        let content = format!(
            r#"[hotfix]
format = 1
revision = 1
platform = "{}"
arch = "{}"
binary_family = "steamrt"

[steamclient."CUser::CheckAppOwnership"]
pattern = "C3 C2 C1 C0"
"#,
            architecture.platform(),
            architecture.arch()
        );
        let code = CodeRegion {
            base: INVALID_HOTFIX_CODE.as_ptr() as usize,
            bytes: &INVALID_HOTFIX_CODE,
        };

        let error =
            super::super::hotfix::check_candidate(content.as_bytes(), target, &|registry| {
                check_hotfix(registry, "steamclient", &code)
            })
            .unwrap_err();

        assert!(error.contains("check failed"));
    }
}

/// Locate and install the steamui hooks; whether they were installed.
pub(super) fn install_steamui() -> bool {
    let Some(ui_code) = crate::ui::install::unix::get_steamui_code() else {
        warn!("hook-install: steamui executable mapping unavailable, skipping steamui hooks");
        disable_hook_batch_capabilities(
            HookBatch::SteamUi,
            "steamui executable mapping is unavailable",
        );
        return false;
    };
    let Some(registry) = load_pattern_registry("steamui", &ui_code) else {
        warn!("hook-install: steamui target table rejected");
        disable_hook_batch_capabilities(HookBatch::SteamUi, "steamui target table is unavailable");
        return false;
    };
    crate::ui::install::unix::install(&ui_code, &registry)
}
