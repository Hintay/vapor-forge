//! steamclient64.dll hook batch, and the online hotfix table of both Windows
//! libraries. Targets come from
//! [`vapor_forge_targets::windows`], which reads the mapped module's RTTI,
//! IPC interface tables and profiling scope names instead of byte patterns.

use std::ptr::addr_of_mut;

use tracing::{debug, error, info, warn};
use vapor_forge_targets::msvc_vtable::PeImage;
use vapor_forge_targets::names;
use vapor_forge_targets::registry::{Architecture, SteamBinaryFamily, TableTarget, TargetRegistry};
use vapor_forge_targets::windows::{Analysis, WindowsTargets};

use super::client_hooks::{ClientHooks, PlatformDetours};
use super::finalize::{install, ready, whole_or_none};
use super::{CodeRegion, CODE_RANGE};
use crate::capability::Capability;
use crate::client::{
    cloud_http, current_app, depot, env, game_inject, network, package, user_frame,
};
use crate::hook_report::{log_hook_details, store_results};
use crate::module_targets::windows::PeTargets;
use crate::module_targets::ModuleTargets;

const MODULE: &str = "steamclient64.dll";

/// Windows ships one build of each library.
pub(crate) const TARGET: TableTarget = TableTarget {
    architecture: Architecture::Win64,
    binary_family: SteamBinaryFamily::Ordinary,
};

/// The table to resolve `module` ("steamclient" or "steamui") with.
pub(crate) fn registry(module: &str, analysis: &Analysis<'_>) -> TargetRegistry {
    super::hotfix::active_registry(module, TARGET, &|registry| {
        for (name, function) in analysis.check_hotfix(module, registry)? {
            match function {
                Some(rva) => debug!(
                    module,
                    target = name,
                    rva = format_args!("0x{rva:x}"),
                    "targets: hotfix locates target"
                ),
                None => debug!(module, target = name, "targets: hotfix decodes target"),
            }
        }
        Ok(())
    })
}

/// The whole mapped image of steamclient64.dll.
fn mapped_steamclient() -> Option<(usize, &'static [u8])> {
    let module = crate::platform::LoadedModule::open(c"steamclient64.dll")?;
    Some((module.base(), module.image()?))
}

/// Locate and install the SteamUI.dll hooks; whether they were installed.
pub(super) fn install_steamui() -> bool {
    match crate::ui::install::windows::install() {
        Ok(installed) => installed,
        Err(reason) => {
            warn!(reason, "hook-install: steamui hooks skipped");
            super::disable_hook_batch_capabilities(super::HookBatch::SteamUi, reason);
            false
        }
    }
}

/// Locate and install the steamclient64.dll hooks.
pub(super) fn install_steamclient() {
    let Some((base, bytes)) = mapped_steamclient() else {
        super::disable_hook_batch_capabilities(
            super::HookBatch::SteamClient,
            "steamclient64.dll is not loaded",
        );
        return;
    };
    let image = match PeImage::from_mapped(bytes, base as u64) {
        Ok(image) => image,
        Err(error) => {
            error!(%error, "hook-install: steamclient64.dll headers are unreadable");
            super::disable_hook_batch_capabilities(
                super::HookBatch::SteamClient,
                "steamclient64.dll headers are unreadable",
            );
            return;
        }
    };
    let Some(text) = image.section(".text").copied() else {
        super::disable_hook_batch_capabilities(
            super::HookBatch::SteamClient,
            "steamclient64.dll has no code section",
        );
        return;
    };
    let code = CodeRegion {
        base: base + text.rva as usize,
        bytes: match bytes.get(text.rva as usize..(text.rva + text.virtual_size) as usize) {
            Some(bytes) => bytes,
            None => {
                super::disable_hook_batch_capabilities(
                    super::HookBatch::SteamClient,
                    "steamclient64.dll code section is outside the image",
                );
                return;
            }
        },
    };
    let _ = CODE_RANGE.set((code.base, code.base + code.bytes.len()));

    let targets = match Analysis::new(&image) {
        Ok(analysis) => {
            let registry = registry("steamclient", &analysis);
            analysis.resolve(&registry)
        }
        Err(error) => {
            error!(%error, "hook-install: steamclient64.dll targets did not resolve");
            super::disable_hook_batch_capabilities(
                super::HookBatch::SteamClient,
                "hook targets did not resolve",
            );
            return;
        }
    };
    report_targets(&targets);
    let module = PeTargets {
        base,
        code,
        functions: &targets.functions,
    };

    match &targets.app_info {
        Ok(lookup) => {
            let mut lookup = *lookup;
            lookup.rebuild += base;
            lookup.get_app_info += base;
            lookup.engine_slot = lookup.engine_slot.map(|slot| base + slot);
            package::set_appinfo_lookup(lookup);
        }
        Err(error) => warn!(%error, "hook-install: app-info lookup not located"),
    }
    if let Ok((init, fields)) = &targets.cnet_packet_init {
        network::set_packet_layout(*fields);
        match &targets.native_delivery {
            Ok(delivery) => {
                let mut site = delivery.work_item_site.clone();
                site.pool_slot += base;
                site.timer_vtable += base;
                site.add_work_item += base;
                network::set_native_functions(
                    base + delivery.packet_alloc as usize,
                    base + *init as usize,
                    base + delivery.packet_release as usize,
                    site,
                );
            }
            Err(error) => warn!(%error, "hook-install: native packet delivery not located"),
        }
    }
    let depot_key = targets
        .load_depot_key
        .as_ref()
        .ok()
        .filter(|(_, calls)| {
            depot::set_key_buffer_calls(vapor_forge_targets::depot_key_loader::KeyBufferCalls {
                ensure_capacity: base + calls.ensure_capacity,
                seek_put: base + calls.seek_put,
            })
        })
        .and_then(|(rva, _)| {
            super::resolve_from_address(
                module.code(),
                names::LOAD_DEPOT_KEY,
                base + *rva as usize,
                depot::hk_load_depot_decryption_key as depot::LoadDepotDecryptionKeyFn,
            )
        });

    // Package injection calls these directly; GetPackageInfo is also hooked.
    let package_functions = match (
        module.address(names::MARK_LICENSE_AS_CHANGED),
        module.address(names::REMOVE_SITE_LICENSES),
        module.address(names::GROW_VECTOR_U32),
        module.address(names::GET_PACKAGE_INFO),
    ) {
        (Some(mark), Some(remove), Some(grow), Some(get)) => {
            // SAFETY: each address is the located function of this module, and
            // no hook using them is enabled yet.
            unsafe {
                package::set_windows_functions(package::WindowsPackageFunctions {
                    mark_license_as_changed: mark,
                    remove_site_licenses: remove,
                    grow_vector_u32: grow,
                    get_package_info: get,
                })
            };
            true
        }
        _ => false,
    };
    let mut get_pkg_info = package_functions
        .then(super::package_info::create_detour)
        .flatten();
    // Injected packages are applied from Steam's user frame.
    let mut d_run_frame = module.detour(
        names::USER_RUN_FRAME,
        user_frame::hk_user_run_frame as user_frame::UserRunFrameFn,
    );
    whole_or_none(true, &mut [&mut get_pkg_info, &mut d_run_frame]);

    if let Ok(site) = &targets.current_app {
        current_app::set(
            base + site.engine_slot as usize,
            base + site.helper as usize,
        );
    }
    if let Ok(vtables) = &targets.proxy_vtables {
        crate::vtable_scan::install_windows(
            &[
                ("IClientUser", base + vtables.user as usize),
                ("IClientUserStats", base + vtables.stats as usize),
                ("IClientConfigStore", base + vtables.config_store as usize),
            ],
            &targets.proxy_methods,
            targets.user_stats_game_id.as_ref().ok().copied(),
        );
        if let Err(error) = &targets.user_stats_game_id {
            warn!(%error, "hook-install: the IClientUserStats game argument is unknown");
        }
    }
    let http_start = match &targets.cloud_http {
        Ok(http) => {
            cloud_http::set_windows_layout(http, base);
            super::resolve_from_address(
                module.code(),
                names::HTTP_START,
                base + http.start as usize,
                cloud_http::hk_http_job_start as cloud_http::HttpJobStartFn,
            )
        }
        Err(error) => {
            warn!(%error, "hook-install: cloud HTTP job start not located");
            None
        }
    };

    let shared = ClientHooks::locate(
        &module,
        PlatformDetours {
            // The proxy tables find the user's owner object, and the config
            // store reads the client ID back.
            callback_events: targets.proxy_vtables.is_ok()
                && module.address(names::CONFIG_STORE_GET_UINT64).is_some()
                && module.address(names::CONFIG_STORE_SET_UINT64).is_some(),
            get_pkg_info,
            depot_key,
            http_start,
        },
    );
    let d_spawn_process = module.detour(
        names::SPAWN_PROCESS,
        env::hk_spawn_process as env::SpawnProcessFn,
    );
    let d_ipc_dispatch = module.detour(
        names::IPC_DISPATCH,
        game_inject::hk_ipc_dispatch as game_inject::IpcDispatchFn,
    );

    let (run_frame, spawn_process, ipc_dispatch);
    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        run_frame = install(
            names::USER_RUN_FRAME,
            addr_of_mut!(user_frame::USER_RUN_FRAME_DETOUR),
            d_run_frame,
        );
        spawn_process = install(
            names::SPAWN_PROCESS,
            addr_of_mut!(env::SPAWN_PROCESS_DETOUR),
            d_spawn_process,
        );
        ipc_dispatch = install(
            names::IPC_DISPATCH,
            addr_of_mut!(game_inject::IPC_DISPATCH_DETOUR),
            d_ipc_dispatch,
        );
    }
    if run_frame.installed {
        package::set_frame_hook_ready();
    }
    // Windows games load nothing through the spawn environment: SpawnProcess
    // evaluates the launch options, and libraries are injected when the game
    // handshakes with the IPC server.
    crate::capability::set_from_requirements(
        Capability::LaunchEnvironment,
        &[ready(&spawn_process), ready(&ipc_dispatch)],
    );

    let mut results = shared.install(&[ready(&run_frame)]);
    results.extend([run_frame, spawn_process, ipc_dispatch]);
    store_results(MODULE, &results);
    if super::config().runtime.diagnostics {
        log_hook_details(MODULE, &results);
    }
    super::hotfix::spawn_fetch(TARGET);
}

fn report_targets(targets: &WindowsTargets) {
    for (name, value) in targets.functions.iter() {
        match value {
            Ok(rva) => info!(
                target = name,
                rva = format_args!("0x{rva:x}"),
                "hook-install: located"
            ),
            Err(error) => warn!(target = name, %error, "hook-install: not located"),
        }
    }
    match &targets.current_app {
        Ok(site) => info!(
            engine_slot = format_args!("0x{:x}", site.engine_slot),
            helper = format_args!("0x{:x}", site.helper),
            "hook-install: current IPC AppID lookup located"
        ),
        Err(error) => warn!(%error, "hook-install: current IPC AppID lookup not located"),
    }
    match &targets.cnet_packet_init {
        Ok((rva, fields)) => info!(
            rva = format_args!("0x{rva:x}"),
            ?fields,
            "hook-install: CNetPacket::Init located"
        ),
        Err(error) => warn!(%error, "hook-install: CNetPacket::Init not located"),
    }
    match &targets.load_depot_key {
        Ok((rva, _)) => info!(
            rva = format_args!("0x{rva:x}"),
            "hook-install: LoadDepotDecryptionKey located"
        ),
        Err(error) => warn!(%error, "hook-install: LoadDepotDecryptionKey not located"),
    }
}
