//! Linux and macOS hook batches: targets are located in the mapped ELF or
//! Mach-O image through the pattern registry, whose table may carry a
//! validated online hotfix.

use std::ptr::addr_of_mut;

use tracing::{debug, error, info, warn};
use vapor_forge_hook_engine::detour::PendingDetour;
#[cfg(not(target_os = "macos"))]
use vapor_forge_memory::{find_proc_self_maps_targets, ProcMapsEntry};
use vapor_forge_patterns::registry::{
    PatternArchitecture, PatternRegistry, PatternTarget, SteamBinaryFamily,
};

use super::finalize::{install, ready, whole_or_none};
#[cfg(not(target_os = "macos"))]
use super::MAX_TARGET_MAPPINGS;
use super::{config, disable_hook_batch_capabilities, resolve_from_address, HookBatch, CODE_RANGE};
use crate::hook_report::{log_drift_summary, log_hook_details, store_results, HookResult};
use crate::module_targets::CodeRegion;
use crate::module_targets::{ModuleTargets, RegistryTargets};
use crate::pattern_resolver::{located_target, resolve_pattern_entry};

/// Load a target-specific hotfix after validating it against the live module.
fn load_pattern_registry(module: &str, code: &CodeRegion) -> Option<PatternRegistry> {
    let Some(target) = current_pattern_target(module, code) else {
        error!(
            module,
            "patterns: Steam binary family is unknown; hook batch rejected"
        );
        return None;
    };
    let targets_url = config().runtime.targets_url.clone();
    if !targets_url.is_empty() {
        validate_hotfix_candidate(&targets_url, target, module, code);
    }

    let registry = vapor_forge_features::online_patterns::pattern_cache_path(target, module)
        .filter(|path| path.is_file())
        .and_then(|path| match PatternRegistry::with_hotfix(&path, target) {
            Ok(registry) => match validate_live_hotfix(&registry, module, code) {
                Ok(()) => {
                    info!(
                        path = %path.display(),
                        architecture = target.architecture.as_str(),
                        binary_family = target.binary_family.as_str(),
                        "patterns: validated active hotfix"
                    );
                    Some(registry)
                }
                Err(error) => {
                    warn!(path = %path.display(), %error, "patterns: active hotfix rejected");
                    None
                }
            },
            Err(error) => {
                warn!(path = %path.display(), %error, "patterns: active hotfix rejected");
                None
            }
        })
        .unwrap_or_else(|| PatternRegistry::embedded_for_target(target));

    Some(registry)
}

fn validate_hotfix_candidate(
    targets_url: &str,
    target: PatternTarget,
    module: &str,
    code: &CodeRegion,
) {
    let result = vapor_forge_features::online_patterns::validate_and_promote_candidate(
        targets_url,
        target,
        module,
        |content| validate_hotfix_candidate_content(content, target, module, code),
    );
    let active_path = match result {
        Ok(vapor_forge_features::online_patterns::PromotionResult::NoCandidate) => return,
        Ok(vapor_forge_features::online_patterns::PromotionResult::AlreadyActive(path)) => {
            debug!(path = %path.display(), module, "patterns: candidate is already active");
            return;
        }
        Ok(vapor_forge_features::online_patterns::PromotionResult::Published(path)) => path,
        Err(error) => {
            warn!(%error, module, "patterns: candidate promotion rejected");
            return;
        }
    };
    info!(
        path = %active_path.display(),
        architecture = target.architecture.as_str(),
        binary_family = target.binary_family.as_str(),
        module,
        "patterns: candidate validated and published"
    );
}

fn validate_hotfix_candidate_content(
    content: &[u8],
    target: PatternTarget,
    module: &str,
    code: &CodeRegion,
) -> Result<(), String> {
    let text =
        std::str::from_utf8(content).map_err(|error| format!("candidate is not UTF-8: {error}"))?;
    let registry = PatternRegistry::from_hotfix_text(text, target)
        .map_err(|error| format!("candidate rejected: {error}"))?;
    validate_live_hotfix(&registry, module, code)
        .map_err(|error| format!("semantic validation failed: {error}"))
}

/// Every target of `module` the registry's hotfix changes must resolve in
/// the live module, by its pattern or its recipe in the registry's table,
/// and pass its semantic validator.
fn validate_live_hotfix(
    registry: &PatternRegistry,
    module: &str,
    code: &CodeRegion,
) -> Result<(), String> {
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
        vapor_forge_patterns::validators::validate_live_pattern(
            module,
            crate::pattern_resolver::PLATFORM,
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
fn current_pattern_target(_module: &str, _code: &CodeRegion) -> Option<PatternTarget> {
    Some(PatternTarget {
        architecture: PatternArchitecture::current()?,
        binary_family: SteamBinaryFamily::Ordinary,
    })
}

#[cfg(not(target_os = "macos"))]
fn current_pattern_target(module: &str, code: &CodeRegion) -> Option<PatternTarget> {
    let architecture = PatternArchitecture::current()?;
    let entries = find_proc_self_maps_targets(MAX_TARGET_MAPPINGS).ok()?;
    let binary_family = binary_family_for_code_region(&entries, module, code)?;
    Some(PatternTarget {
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

fn resolve_set_api_call_result(
    targets: &RegistryTargets<'_>,
) -> Option<PendingDetour<crate::client::callback_notify::SetApiCallResultFn>> {
    const NAME: &str = "CSteamEngine::SetAPICallResult";
    let code = targets.code;
    let addr = targets.address(NAME)?;
    // On arm64 the pattern's semantic validator already checked the
    // seven-argument shape the replacement uses.
    #[cfg(not(target_arch = "aarch64"))]
    if !set_api_call_result_abi_holds(code, addr) {
        return None;
    }
    resolve_from_address(
        code,
        NAME,
        addr,
        crate::client::callback_notify::hk_set_api_call_result
            as crate::client::callback_notify::SetApiCallResultFn,
    )
}

#[cfg(not(target_arch = "aarch64"))]
fn set_api_call_result_abi_holds(code: &CodeRegion, addr: usize) -> bool {
    const NAME: &str = "CSteamEngine::SetAPICallResult";
    let Some(offset) = addr.checked_sub(code.base) else {
        return false;
    };
    let Some(evidence) = vapor_forge_patterns::semantic::set_api_call_result_evidence(
        code.bytes,
        offset,
        std::mem::size_of::<usize>(),
    ) else {
        return false;
    };
    if !evidence.is_complete() {
        error!(
            hook = NAME,
            addr = format_args!("0x{addr:x}"),
            ?evidence,
            "hook semantic validation failed"
        );
        return false;
    }
    debug!(
        hook = NAME,
        addr = format_args!("0x{addr:x}"),
        "hook semantic validation passed"
    );
    true
}

/// A detour of `CUser`'s implementation of `IClientUser::public_method`, and
/// the offset from the `CUser` to the `this` it receives: the `IClientUser`
/// subobject's when the hook is on the vtable entry, 0 when it is on the
/// implementation behind a thunk.
fn resolve_cuser_adapter<F: vapor_forge_hook_engine::detour::HookFn>(
    code: &CodeRegion,
    name: &str,
    public_method: &str,
    check_ownership: Option<usize>,
    replacement: F,
) -> Option<(PendingDetour<F>, usize)> {
    let slots = crate::vtable_scan::slots_of("IClientUser", public_method);
    if slots.len() != 1 {
        error!(
            hook = name,
            public_method,
            found = slots.len(),
            "CUser adapter slot lookup failed"
        );
        return None;
    }
    let public_slot = slots[0];
    // Pick the CUser secondary vtable whose slot count matches the IClientUser
    // interface width, then take its entry at public_slot.
    let Some(iface_slot_count) = crate::vtable_scan::interface_slot_count("IClientUser") else {
        error!(
            hook = name,
            public_method, "IClientUser interface width unknown; cannot resolve CUser adapter"
        );
        return None;
    };
    let candidates = crate::vtable_scan::class_method_candidates("CUser")
        .into_iter()
        .filter(|candidate| candidate.offset_to_top < 0)
        .collect::<Vec<_>>();
    let mut by_slot = candidates
        .iter()
        .copied()
        .filter(|candidate| candidate.slot == public_slot)
        .filter(|candidate| vtable_slot_count(&candidates, candidate.vtable_va) == iface_slot_count)
        .filter_map(|candidate| {
            let implementation = crate::client::ticket_adapter::resolve_adapter_implementation(
                code,
                name,
                candidate.func_va,
                check_ownership,
                candidate.offset_to_top.unsigned_abs(),
            );
            let implementation =
                adapter_target_or_fallback(name, candidate.func_va, implementation)?;
            Some((candidate, implementation))
        })
        .collect::<Vec<_>>();
    by_slot.sort_by_key(|(_, implementation)| *implementation);
    by_slot.dedup_by_key(|(_, implementation)| *implementation);

    if by_slot.len() != 1 {
        error!(
            hook = name,
            public_method,
            public_slot,
            iface_slot_count,
            found = by_slot.len(),
            "CUser adapter slot resolution did not produce a unique target"
        );
        return None;
    }
    let (candidate, implementation) = by_slot[0];
    debug!(
        hook = name,
        public_method,
        public_slot,
        offset_to_top = candidate.offset_to_top,
        vtable = format_args!("0x{:x}", candidate.vtable_va),
        adapter = format_args!("0x{:x}", candidate.func_va),
        target = format_args!("0x{implementation:x}"),
        "CUser adapter resolved from vtable"
    );
    let receiver = if implementation == candidate.func_va {
        candidate.offset_to_top.unsigned_abs()
    } else {
        0
    };
    resolve_from_address(code, name, implementation, replacement).map(|detour| (detour, receiver))
}

fn adapter_target_or_fallback(
    name: &str,
    func_va: usize,
    implementation: Option<usize>,
) -> Option<usize> {
    // IsUserSubscribedAppInTicket's wrapper has a different ABI than the
    // implementation, and GetSteamID depends on its validated return
    // convention, so neither falls back to an unvalidated entry. On arm64 the
    // entry is a bare thunk that receives the IClientUser pointer, while the
    // ticket hooks pass their receiver to each other as `CUser`, so no hook
    // falls back there.
    if cfg!(target_arch = "aarch64") {
        return implementation;
    }
    match implementation {
        Some(implementation) => Some(implementation),
        None if matches!(
            name,
            crate::client::ticket::IS_SUBSCRIBED_IN_TICKET_NAME
                | crate::client::user::CUSER_GET_STEAM_ID_NAME
        ) =>
        {
            None
        }
        None => Some(func_va),
    }
}

fn vtable_slot_count(
    candidates: &[crate::vtable_scan::MethodCandidate],
    vtable_va: usize,
) -> usize {
    candidates
        .iter()
        .filter(|candidate| candidate.vtable_va == vtable_va)
        .map(|candidate| candidate.slot + 1)
        .max()
        .unwrap_or(0)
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
            "steamclient pattern target is unavailable",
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
    // SAFETY: registry entries are resolved and semantically validated
    // against this live steamclient executable mapping.
    unsafe { crate::client::package::resolve_functions(&targets) };
    if crate::client::package::all_functions_resolved() {
        info!("hook-install: pkg0 functions resolved (4/4)");
    } else {
        warn!("hook-install: some pkg0 functions not resolved, injection may be limited");
    }

    // Create every detour before finalizing their shared trampoline storage.
    let mut d_set_api_call_result = resolve_set_api_call_result(&targets);
    let mut d_register_internal_callback = targets.detour(
        "CSteamEngine::RegisterInternalCallback",
        crate::client::internal_callbacks::hk_register_internal_callback
            as crate::client::internal_callbacks::RegisterInternalCallbackFn,
    );
    let mut d_get_steam_id = targets.detour_as(
        "IClientUserMap::GetSteamID",
        crate::client::user::GET_STEAM_ID_NAME,
        crate::client::user::hk_get_steam_id as crate::client::user::GetSteamIdFn,
    );
    let config_store_get = targets.address("IClientConfigStoreMap::GetUint64");
    let config_store_set = targets.address("IClientConfigStoreMap::SetUint64");
    if let (Some(get), Some(set)) = (config_store_get, config_store_set) {
        crate::vtable_scan::set_config_store_uint64(get, set);
    }
    let mut d_set_client_id = config_store_set.and_then(|address| {
        resolve_from_address(
            &code,
            crate::client::client_id::SET_UINT64_NAME,
            address,
            crate::client::client_id::hk_set_uint64 as crate::client::client_id::SetUint64Fn,
        )
    });
    let mut d_user_interface_init = targets.detour(
        crate::client::steam_context::USER_INTERFACE_INIT_NAME,
        crate::client::steam_context::hk_user_interface_init
            as crate::client::steam_context::UserInterfaceInitFn,
    );
    let mut d_user_interface_destructor = targets.detour(
        crate::client::steam_context::USER_INTERFACE_DESTRUCTOR_NAME,
        crate::client::steam_context::hk_user_interface_destructor
            as crate::client::steam_context::UserInterfaceDestructorFn,
    );
    let mut d_ownership = targets.detour(
        "CUser::CheckAppOwnership",
        crate::client::ownership::hk_check_app_ownership
            as crate::client::ownership::CheckAppOwnershipFn,
    );
    let mut d_subscribed = targets.detour(
        "CUser::GetSubscribedApps",
        crate::client::ownership::hk_get_subscribed_apps
            as crate::client::ownership::GetSubscribedAppsFn,
    );
    let mut d_is_cloud_enabled = targets.detour_as(
        "IClientRemoteStorageMap::IsCloudEnabledForApp",
        crate::client::cloud::IS_CLOUD_ENABLED_NAME,
        crate::client::cloud::hk_is_cloud_enabled_for_app
            as crate::client::cloud::IsCloudEnabledForAppFn,
    );
    if let Some(address) = targets.address("IClientRemoteStorageMap::SetCloudEnabledForApp") {
        crate::client::cloud::set_set_cloud_function(address);
    }
    let d_is_cloud_enabled_for_account = targets.detour_as(
        "IClientRemoteStorageMap::IsCloudEnabledForAccount",
        crate::client::cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_NAME,
        crate::client::cloud::hk_is_cloud_enabled_for_account
            as crate::client::cloud::IsCloudEnabledForAccountFn,
    );
    let mut d_is_app_dlc_installed = targets.detour(
        crate::client::dlc::IS_APP_DLC_INSTALLED_NAME,
        crate::client::dlc::hk_is_app_dlc_installed as crate::client::dlc::IsAppDlcInstalledFn,
    );
    let mut d_b_is_dlc_enabled = targets.detour(
        crate::client::dlc::B_IS_DLC_ENABLED_NAME,
        crate::client::dlc::hk_b_is_dlc_enabled as crate::client::dlc::BIsDlcEnabledFn,
    );
    crate::client::current_app::resolve(&code);
    let d_get_pkg_info = super::package_info::create_detour();
    let check_ownership = d_ownership.as_ref().map(|detour| detour.callee_addr);
    let ticket_ext = resolve_cuser_adapter(
        &code,
        crate::client::ticket::TICKET_EXT_DATA_NAME,
        "GetAppOwnershipTicketExtendedData",
        check_ownership,
        crate::client::ticket::hk_ticket_ext_data as crate::client::ticket::TicketExtDataFn,
    );
    let update_ticket = resolve_cuser_adapter(
        &code,
        crate::client::ticket::UPDATE_TICKET_NAME,
        "BUpdateAppOwnershipTicket",
        check_ownership,
        crate::client::ticket::hk_update_ticket as crate::client::ticket::UpdateTicketFn,
    );
    if let (Some((_, ticket_ext)), Some((_, update_ticket))) = (&ticket_ext, &update_ticket) {
        crate::client::ticket::set_receivers(*ticket_ext, *update_ticket);
    }
    let mut d_ticket_ext = ticket_ext.map(|(detour, _)| detour);
    let mut d_update_ticket = update_ticket.map(|(detour, _)| detour);
    let mut d_is_sub_ticket = resolve_cuser_adapter(
        &code,
        crate::client::ticket::IS_SUBSCRIBED_IN_TICKET_NAME,
        "IsUserSubscribedAppInTicket",
        check_ownership,
        crate::client::ticket::hk_is_subscribed_in_ticket
            as crate::client::ticket::IsSubscribedInTicketFn,
    )
    .map(|(detour, _)| detour);
    let mut d_get_enc = resolve_cuser_adapter(
        &code,
        crate::client::eticket::GET_ENCRYPTED_NAME,
        "GetEncryptedAppTicket",
        check_ownership,
        crate::client::eticket::hk_get_encrypted_app_ticket
            as crate::client::eticket::GetEncryptedAppTicketFn,
    )
    .map(|(detour, _)| detour);
    let d_requires_legacy_cdkey = resolve_cuser_adapter(
        &code,
        crate::client::legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME,
        "RequiresLegacyCDKey",
        check_ownership,
        crate::client::legacy_cdkey::hk_requires_legacy_cdkey
            as crate::client::legacy_cdkey::RequiresLegacyCdKeyFn,
    )
    .map(|(detour, _)| detour);
    let mut d_cuser_get_steam_id = resolve_cuser_adapter(
        &code,
        crate::client::user::CUSER_GET_STEAM_ID_NAME,
        "GetSteamID",
        check_ownership,
        crate::client::user::hk_cuser_get_steam_id as crate::client::user::CUserGetSteamIdFn,
    )
    .map(|(detour, _)| detour)
    .filter(|pending| {
        let valid = crate::client::user::validate_cuser_get_steam_id(&code, pending.callee_addr);
        if !valid {
            error!(
                hook = crate::client::user::CUSER_GET_STEAM_ID_NAME,
                target = format_args!("0x{:x}", pending.callee_addr),
                "CUser adapter is not the expected member read"
            );
        }
        valid
    });
    let mut d_build_depot = targets.detour(
        "BuildDepotDependency",
        crate::client::depot::hk_build_depot_dependency
            as crate::client::depot::BuildDepotDependencyFn,
    );
    let mut d_depot_key = targets.detour(
        "LoadDepotDecryptionKey",
        crate::client::depot::hk_load_depot_decryption_key
            as crate::client::depot::LoadDepotDecryptionKeyFn,
    );
    if d_depot_key.as_ref().is_some_and(|pending| {
        !crate::client::depot::resolve_key_buffer_calls(&code, pending.callee_addr)
    }) {
        d_depot_key = None;
    }
    let d_shader_cache_depot = targets.detour(
        crate::client::shader::GET_SHADER_CACHE_DEPOT_NAME,
        crate::client::shader::hk_get_shader_cache_depot
            as crate::client::shader::GetShaderCacheDepotFn,
    );
    let d_get_locking_account = targets.detour(
        crate::client::family_lock::GET_LOCKING_ACCOUNT_NAME,
        crate::client::family_lock::hk_get_locking_account
            as crate::client::family_lock::GetLockingAccountFn,
    );
    let d_get_app_id = targets.detour(
        crate::client::app_id::GET_APP_ID_NAME,
        crate::client::app_id::hk_get_app_id as crate::client::app_id::GetAppIdFn,
    );
    let mut d_send_frame = targets.detour(
        "CWebSocketConnection::BBuildAndAsyncSendFrame",
        crate::client::network::hk_send_frame as crate::client::network::BBuildAndAsyncSendFrameFn,
    );
    let mut d_recv_pkt = targets.detour(
        "CCMConnection::RecvPkt",
        crate::client::network::hk_recv_pkt as crate::client::network::RecvPktFn,
    );
    crate::client::network::resolve_native_packet_functions(&targets);
    vapor_forge_features::inject_wake::set_injection_generation_provider(Box::new(|| {
        crate::client::network::injection_generation()
    }));
    // Route each response source's completion straight to its own injection
    // dispatch, so a fabricated response is delivered the moment it is ready
    // instead of waiting for the next inbound packet.
    vapor_forge_features::inject_wake::set_injection_router(Box::new(|source| {
        crate::netpacket::wake_source(source)
    }));
    #[cfg(not(windows))]
    crate::client::cloud_http::resolve_layout(&code);
    let d_http_job_start = targets.detour(
        crate::client::cloud_http::HTTP_JOB_START_NAME,
        crate::client::cloud_http::hk_http_job_start as crate::client::cloud_http::HttpJobStartFn,
    );
    let mut d_write_vdf = targets.detour(
        "CConfigStore::WriteVdfFile",
        crate::client::cloud::hk_write_vdf_file as crate::client::cloud::WriteVdfFileFn,
    );
    let mut d_build_spawn_env = targets.detour(
        "CUser::BuildSpawnEnvBlock",
        crate::client::spawn_env::hk_build_spawn_env_block
            as crate::client::spawn_env::BuildSpawnEnvBlockFn,
    );
    let mut d_spawn_process = targets.detour(
        "CUser::SpawnProcess",
        crate::client::env::hk_spawn_process as crate::client::env::SpawnProcessFn,
    );

    // Resolve SetEnvString as a raw fn pointer for library injection, and as a
    // detour so LD_PRELOAD writes made by Steam can be merged with ours.
    // The writer's convention decides which replacement can be installed: a
    // three-argument detour in front of a five-parameter callee would forward a
    // short argument list.
    crate::client::spawn_env::resolve_set_env_string(&targets);
    let env_writer_abi = crate::client::spawn_env::set_env_string_abi();
    let d_set_env_string = matches!(
        env_writer_abi,
        Some(vapor_forge_patterns::env_writer::EnvWriterAbi::KeyValue)
    )
    .then(|| {
        targets.detour(
            "SetEnvString",
            crate::client::spawn_env::hk_set_env_string as crate::client::spawn_env::SetEnvStringFn,
        )
    })
    .flatten();
    let d_set_env_string_sep = matches!(
        env_writer_abi,
        Some(vapor_forge_patterns::env_writer::EnvWriterAbi::KeyValueSeparator)
    )
    .then(|| {
        targets.detour(
            "SetEnvString",
            crate::client::spawn_env::hk_set_env_string_sep
                as crate::client::spawn_env::SetEnvStringSepFn,
        )
    })
    .flatten();

    whole_or_none(
        true,
        &mut [
            &mut d_set_api_call_result,
            &mut d_register_internal_callback,
            &mut d_get_steam_id,
            &mut d_set_client_id,
            &mut d_user_interface_init,
            &mut d_user_interface_destructor,
        ],
    );
    whole_or_none(true, &mut [&mut d_ownership, &mut d_subscribed]);
    whole_or_none(
        true,
        &mut [
            &mut d_ticket_ext,
            &mut d_update_ticket,
            &mut d_is_sub_ticket,
            &mut d_get_enc,
        ],
    );
    whole_or_none(true, &mut [&mut d_build_depot, &mut d_depot_key]);
    whole_or_none(
        true,
        &mut [&mut d_is_app_dlc_installed, &mut d_b_is_dlc_enabled],
    );
    whole_or_none(true, &mut [&mut d_send_frame, &mut d_recv_pkt]);
    whole_or_none(
        crate::client::cloud::set_cloud_function_ready(),
        &mut [&mut d_is_cloud_enabled, &mut d_write_vdf],
    );
    whole_or_none(
        crate::client::spawn_env::set_env_string_ready(),
        &mut [&mut d_build_spawn_env, &mut d_spawn_process],
    );
    if !crate::client::current_app::is_ready() {
        d_cuser_get_steam_id = None;
    }

    let (
        set_api_call_result,
        register_internal_callback,
        get_steam_id,
        set_client_id,
        user_interface_init,
        user_interface_destructor,
        check_ownership,
        subscribed,
        is_cloud_enabled,
        is_app_dlc_installed,
        b_is_dlc_enabled,
        mut get_pkg_info,
        ticket_ext,
        update_ticket,
        is_sub_ticket,
        get_enc,
        build_depot,
        depot_key,
        send_frame,
        recv_pkt,
        http_job_start,
        write_vdf,
        build_spawn_env,
        spawn_process,
        shader_cache_depot,
        requires_legacy_cdkey,
        is_cloud_enabled_for_account,
        set_env_string,
        set_env_string_sep,
        cuser_get_steam_id,
        get_locking_account,
        get_app_id,
    );
    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        set_api_call_result = install(
            "CSteamEngine::SetAPICallResult",
            addr_of_mut!(crate::client::callback_notify::SET_API_CALL_RESULT_DETOUR),
            d_set_api_call_result,
        );
        register_internal_callback = install(
            "CSteamEngine::RegisterInternalCallback",
            addr_of_mut!(crate::client::internal_callbacks::REGISTER_INTERNAL_CALLBACK_DETOUR),
            d_register_internal_callback,
        );
        get_steam_id = install(
            crate::client::user::GET_STEAM_ID_NAME,
            addr_of_mut!(crate::client::user::GET_STEAM_ID_DETOUR),
            d_get_steam_id,
        );
        set_client_id = install(
            crate::client::client_id::SET_UINT64_NAME,
            addr_of_mut!(crate::client::client_id::SET_UINT64_DETOUR),
            d_set_client_id,
        );
        user_interface_init = install(
            crate::client::steam_context::USER_INTERFACE_INIT_NAME,
            addr_of_mut!(crate::client::steam_context::USER_INTERFACE_INIT_DETOUR),
            d_user_interface_init,
        );
        user_interface_destructor = install(
            crate::client::steam_context::USER_INTERFACE_DESTRUCTOR_NAME,
            addr_of_mut!(crate::client::steam_context::USER_INTERFACE_DESTRUCTOR_DETOUR),
            d_user_interface_destructor,
        );
        check_ownership = install(
            "CUser::CheckAppOwnership",
            addr_of_mut!(crate::client::ownership::OWNERSHIP_DETOUR),
            d_ownership,
        );
        subscribed = install(
            "CUser::GetSubscribedApps",
            addr_of_mut!(crate::client::ownership::SUBSCRIBED_DETOUR),
            d_subscribed,
        );
        is_cloud_enabled = install(
            crate::client::cloud::IS_CLOUD_ENABLED_NAME,
            addr_of_mut!(crate::client::cloud::IS_CLOUD_ENABLED_DETOUR),
            d_is_cloud_enabled,
        );
        is_app_dlc_installed = install(
            crate::client::dlc::IS_APP_DLC_INSTALLED_NAME,
            addr_of_mut!(crate::client::dlc::IS_APP_DLC_INSTALLED_DETOUR),
            d_is_app_dlc_installed,
        );
        b_is_dlc_enabled = install(
            crate::client::dlc::B_IS_DLC_ENABLED_NAME,
            addr_of_mut!(crate::client::dlc::B_IS_DLC_ENABLED_DETOUR),
            d_b_is_dlc_enabled,
        );
        get_pkg_info = install(
            super::package_info::hook_name(),
            addr_of_mut!(super::package_info::GET_PKG_INFO_DETOUR),
            d_get_pkg_info,
        );
        ticket_ext = install(
            "IClientUser::GetAppOwnershipTicketExtendedData",
            addr_of_mut!(crate::client::ticket::TICKET_EXT_DATA_DETOUR),
            d_ticket_ext,
        );
        update_ticket = install(
            "IClientUser::BUpdateAppOwnershipTicket",
            addr_of_mut!(crate::client::ticket::UPDATE_TICKET_DETOUR),
            d_update_ticket,
        );
        is_sub_ticket = install(
            "IClientUser::IsUserSubscribedAppInTicket",
            addr_of_mut!(crate::client::ticket::IS_SUBSCRIBED_IN_TICKET_DETOUR),
            d_is_sub_ticket,
        );
        get_enc = install(
            "IClientUser::GetEncryptedAppTicket",
            addr_of_mut!(crate::client::eticket::GET_ENCRYPTED_DETOUR),
            d_get_enc,
        );
        build_depot = install(
            "BuildDepotDependency",
            addr_of_mut!(crate::client::depot::BUILD_DEPOT_DETOUR),
            d_build_depot,
        );
        depot_key = install(
            "LoadDepotDecryptionKey",
            addr_of_mut!(crate::client::depot::DEPOT_KEY_DETOUR),
            d_depot_key,
        );
        send_frame = install(
            "CWebSocketConnection::BBuildAndAsyncSendFrame",
            addr_of_mut!(crate::client::network::SEND_FRAME_DETOUR),
            d_send_frame,
        );
        recv_pkt = install(
            "CCMConnection::RecvPkt",
            addr_of_mut!(crate::client::network::RECV_PKT_DETOUR),
            d_recv_pkt,
        );
        http_job_start = install(
            crate::client::cloud_http::HTTP_JOB_START_NAME,
            addr_of_mut!(crate::client::cloud_http::HTTP_JOB_START_DETOUR),
            d_http_job_start,
        );
        write_vdf = install(
            "CConfigStore::WriteVdfFile",
            addr_of_mut!(crate::client::cloud::WRITE_VDF_DETOUR),
            d_write_vdf,
        );
        build_spawn_env = install(
            "CUser::BuildSpawnEnvBlock",
            addr_of_mut!(crate::client::spawn_env::BUILD_SPAWN_ENV_DETOUR),
            d_build_spawn_env,
        );
        spawn_process = install(
            "CUser::SpawnProcess",
            addr_of_mut!(crate::client::env::SPAWN_PROCESS_DETOUR),
            d_spawn_process,
        );
        shader_cache_depot = install(
            crate::client::shader::GET_SHADER_CACHE_DEPOT_NAME,
            addr_of_mut!(crate::client::shader::GET_SHADER_CACHE_DEPOT_DETOUR),
            d_shader_cache_depot,
        );
        requires_legacy_cdkey = install(
            crate::client::legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME,
            addr_of_mut!(crate::client::legacy_cdkey::REQUIRES_LEGACY_CDKEY_DETOUR),
            d_requires_legacy_cdkey,
        );
        // Capture-only: not a CloudControl requirement, the per-app gate still
        // sweeps on its own first call when this one is unavailable.
        is_cloud_enabled_for_account = install(
            crate::client::cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_NAME,
            addr_of_mut!(crate::client::cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_DETOUR),
            d_is_cloud_enabled_for_account,
        );
        // Without it native .so entries still reach the map, but Steam's own
        // LD_PRELOAD write replaces them (see hk_set_env_string).
        set_env_string = install(
            "SetEnvString",
            addr_of_mut!(crate::client::spawn_env::SET_ENV_STRING_DETOUR),
            d_set_env_string,
        );
        set_env_string_sep = install(
            "SetEnvString",
            addr_of_mut!(crate::client::spawn_env::SET_ENV_STRING_SEP_DETOUR),
            d_set_env_string_sep,
        );
        cuser_get_steam_id = install(
            crate::client::user::CUSER_GET_STEAM_ID_NAME,
            addr_of_mut!(crate::client::user::CUSER_GET_STEAM_ID_DETOUR),
            d_cuser_get_steam_id,
        );
        get_locking_account = install(
            crate::client::family_lock::GET_LOCKING_ACCOUNT_NAME,
            addr_of_mut!(crate::client::family_lock::GET_LOCKING_ACCOUNT_DETOUR),
            d_get_locking_account,
        );
        get_app_id = install(
            crate::client::app_id::GET_APP_ID_NAME,
            addr_of_mut!(crate::client::app_id::GET_APP_ID_DETOUR),
            d_get_app_id,
        );
    }
    // The resolved callable is reported even when its hook is not installed.
    get_pkg_info.addr = crate::client::package::get_package_info_addr().unwrap_or(0);
    // Exactly one of the two conventions can be pending, so they report as one.
    let set_env_string = HookResult {
        name: set_env_string.name,
        installed: set_env_string.installed || set_env_string_sep.installed,
        addr: if set_env_string.addr != 0 {
            set_env_string.addr
        } else {
            set_env_string_sep.addr
        },
    };

    crate::client::callback_notify::set_hooks_ready(&[
        ready(&set_api_call_result),
        ready(&register_internal_callback),
        ready(&get_steam_id),
        ready(&set_client_id),
        ready(&user_interface_init),
        ready(&user_interface_destructor),
    ]);
    let cm_ready = crate::capability::set_from_requirements(
        crate::capability::Capability::CmInterception,
        &[
            ready(&send_frame),
            ready(&recv_pkt),
            // RecvPkt reads and rewrites the packet through this layout.
            (
                "CNetPacket layout",
                crate::client::network::packet_layout().is_some(),
            ),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::NativeResponseDelivery,
        &[
            ("cm-interception", cm_ready),
            (
                "CNetPacket and work-item callables",
                crate::client::network::native_packet_functions_ready(),
            ),
        ],
    );
    let ownership_ready = crate::capability::set_from_requirements(
        crate::capability::Capability::Ownership,
        &[
            ("cm-interception", cm_ready),
            ready(&check_ownership),
            ready(&subscribed),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::PackageInjection,
        &[
            ("ownership", ownership_ready),
            ready(&get_pkg_info),
            (
                "package callables",
                crate::client::package::all_functions_resolved(),
            ),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::TicketOverrides,
        &[
            ("cm-interception", cm_ready),
            ready(&ticket_ext),
            ready(&update_ticket),
            ready(&is_sub_ticket),
            ready(&get_enc),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::DepotInjection,
        &[
            ("cm-interception", cm_ready),
            ready(&build_depot),
            ready(&depot_key),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::ShaderCacheControl,
        &[ready(&shader_cache_depot)],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::FamilyLockBypass,
        &[ready(&get_locking_account)],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::LegacyCdKeyControl,
        &[ready(&requires_legacy_cdkey)],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::SteamIdOverride,
        &[
            ready(&cuser_get_steam_id),
            ("current IPC AppID", crate::client::current_app::is_ready()),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::DlcOverrides,
        &[
            ("cm-interception", cm_ready),
            ready(&is_app_dlc_installed),
            ready(&b_is_dlc_enabled),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::CloudControl,
        &[
            ("cm-interception", cm_ready),
            ready(&is_cloud_enabled),
            (
                "SetCloudEnabledForApp",
                crate::client::cloud::set_cloud_function_ready(),
            ),
            ready(&write_vdf),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::CloudHttp,
        &[ready(&http_job_start)],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::LaunchEnvironment,
        &[
            ready(&build_spawn_env),
            ready(&spawn_process),
            (
                "SetEnvString",
                crate::client::spawn_env::set_env_string_ready(),
            ),
        ],
    );

    let hook_results = [
        set_api_call_result,
        register_internal_callback,
        get_steam_id,
        set_client_id,
        user_interface_init,
        user_interface_destructor,
        check_ownership,
        subscribed,
        is_cloud_enabled,
        is_app_dlc_installed,
        b_is_dlc_enabled,
        get_pkg_info,
        ticket_ext,
        update_ticket,
        is_sub_ticket,
        get_enc,
        build_depot,
        depot_key,
        send_frame,
        recv_pkt,
        http_job_start,
        write_vdf,
        build_spawn_env,
        spawn_process,
        shader_cache_depot,
        requires_legacy_cdkey,
        is_cloud_enabled_for_account,
        set_env_string,
        cuser_get_steam_id,
        get_locking_account,
        get_app_id,
    ];

    log_drift_summary(vapor_forge_memory::STEAMCLIENT_MODULE, &hook_results);
    store_results(vapor_forge_memory::STEAMCLIENT_MODULE, &hook_results);

    if config().runtime.diagnostics {
        log_hook_details(vapor_forge_memory::STEAMCLIENT_MODULE, &hook_results);
    }

    // Background fetch of online pattern updates
    let cfg = config();
    if !cfg.runtime.targets_url.is_empty() {
        // The target was resolved before any page was patched.
        if let Some(target) = registry.target() {
            vapor_forge_features::online_patterns::spawn_fetch(
                cfg.runtime.targets_url.clone(),
                target,
            );
        } else {
            warn!("online-patterns: Steam binary family is unknown; update skipped");
        }
    }
}

#[cfg(target_os = "macos")]
fn get_steamclient_code() -> Option<CodeRegion> {
    let code = crate::pattern_resolver::loaded_image_code(vapor_forge_memory::STEAMCLIENT_MODULE);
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
    debug!(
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
        let architecture = PatternArchitecture::current().unwrap();
        let target = PatternTarget {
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
            validate_hotfix_candidate_content(content.as_bytes(), target, "steamclient", &code)
                .unwrap_err();

        assert!(error.contains("semantic validation failed"));
    }

    #[test]
    fn adapter_target_rejects_unvalidated_get_steam_id_and_is_subscribed() {
        assert_eq!(
            adapter_target_or_fallback(crate::client::user::CUSER_GET_STEAM_ID_NAME, 0x1000, None),
            None
        );
        assert_eq!(
            adapter_target_or_fallback(
                crate::client::user::CUSER_GET_STEAM_ID_NAME,
                0x1000,
                Some(0x2000),
            ),
            Some(0x2000)
        );
        assert_eq!(
            adapter_target_or_fallback(
                crate::client::ticket::IS_SUBSCRIBED_IN_TICKET_NAME,
                0x1000,
                None,
            ),
            None
        );
        // arm64 entries are bare thunks, so no hook falls back there.
        assert_eq!(
            adapter_target_or_fallback(crate::client::ticket::TICKET_EXT_DATA_NAME, 0x1000, None),
            (!cfg!(target_arch = "aarch64")).then_some(0x1000)
        );
    }
}

/// Locate and install the steamui hooks; whether they were installed.
pub(super) fn install_steamui() -> bool {
    let Some(ui_code) = crate::ui::install::get_steamui_code() else {
        warn!("hook-install: steamui executable mapping unavailable, skipping steamui hooks");
        disable_hook_batch_capabilities(
            HookBatch::SteamUi,
            "steamui executable mapping is unavailable",
        );
        return false;
    };
    let Some(registry) = load_pattern_registry("steamui", &ui_code) else {
        warn!("hook-install: steamui pattern target rejected");
        disable_hook_batch_capabilities(
            HookBatch::SteamUi,
            "steamui pattern target is unavailable",
        );
        return false;
    };
    crate::ui::install::install(&ui_code, &registry)
}
