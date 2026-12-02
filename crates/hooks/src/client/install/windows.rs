//! steamclient64.dll hook batch. Targets come from
//! [`vapor_forge_patterns::win_targets`], which reads the mapped module's RTTI,
//! IPC interface tables and profiling scope names instead of byte patterns.

use std::ptr::addr_of_mut;

use tracing::{error, info, warn};
use vapor_forge_hook_engine::detour::{self, Detour, HookFn, PendingDetour};
use vapor_forge_patterns::msvc_vtable::PeImage;
use vapor_forge_patterns::win_targets::{names, Analysis, WindowsTargets};

use super::{CodeRegion, CODE_RANGE};
use crate::capability::Capability;
use crate::client::{
    callback_notify, client_id, current_app, depot, eticket, internal_callbacks, network,
    ownership, package, steam_context, ticket, user, user_frame,
};
use crate::hook_report::{log_hook_details, store_results, HookResult};

const MODULE: &str = "steamclient64.dll";

/// The whole mapped image of steamclient64.dll.
fn mapped_steamclient() -> Option<(usize, &'static [u8])> {
    let module = crate::platform::LoadedModule::open(c"steamclient64.dll")?;
    Some((module.base(), module.image()?))
}

pub(super) fn do_install() {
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
        bytes: &bytes[text.rva as usize..(text.rva + text.virtual_size) as usize],
    };
    let _ = CODE_RANGE.set((code.base, code.base + code.bytes.len()));

    let targets = match Analysis::new(&image) {
        Ok(analysis) => {
            let overrides = super::windows_hotfix::overrides("steamclient", &analysis);
            analysis.resolve(&overrides)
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
    let module = Module { base, code };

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
    vapor_forge_features::inject_wake::set_injection_generation_provider(Box::new(|| {
        network::injection_generation()
    }));
    vapor_forge_features::inject_wake::set_injection_router(Box::new(|source| {
        crate::netpacket::wake_source(source)
    }));
    let key_calls_ready = match &targets.load_depot_key {
        Ok((_, calls)) => {
            depot::set_key_buffer_calls(vapor_forge_patterns::depot_key_loader::KeyBufferCalls {
                ensure_capacity: base + calls.ensure_capacity,
                seek_put: base + calls.seek_put,
            })
        }
        Err(_) => false,
    };

    let mut d_ownership = module.detour(
        names::CHECK_APP_OWNERSHIP,
        &targets.check_app_ownership,
        ownership::hk_check_app_ownership as ownership::CheckAppOwnershipFn,
    );
    let mut d_subscribed = module.detour(
        names::GET_SUBSCRIBED_APPS,
        &targets.get_subscribed_apps,
        ownership::hk_get_subscribed_apps as ownership::GetSubscribedAppsFn,
    );
    let mut d_send_frame = module.detour(
        names::SEND_FRAME,
        &targets.send_frame,
        network::hk_send_frame as network::BBuildAndAsyncSendFrameFn,
    );
    let mut d_recv_pkt = module.detour(
        names::RECV_PKT,
        &targets.recv_pkt,
        network::hk_recv_pkt as network::RecvPktFn,
    );
    let mut d_build_depot = module.detour(
        names::BUILD_DEPOT_DEPENDENCY,
        &targets.build_depot_dependency,
        depot::hk_build_depot_dependency as depot::BuildDepotDependencyFn,
    );
    let mut d_depot_key = targets.load_depot_key.as_ref().ok().and_then(|(rva, _)| {
        super::resolve_from_address(
            &module.code,
            names::LOAD_DEPOT_KEY,
            base + *rva as usize,
            depot::hk_load_depot_decryption_key as depot::LoadDepotDecryptionKeyFn,
        )
    });

    // Package injection: the callables it makes and the two hooks it needs.
    let package_functions = match (
        &targets.mark_license_as_changed,
        &targets.remove_site_licenses,
        &targets.grow_vector_u32,
        &targets.get_package_info,
    ) {
        (Ok(mark), Ok(remove), Ok(grow), Ok(get)) => {
            // SAFETY: each address is the located function of this module, and
            // no hook using them is enabled yet.
            unsafe {
                package::set_windows_functions(package::WindowsPackageFunctions {
                    mark_license_as_changed: base + *mark as usize,
                    remove_site_licenses: base + *remove as usize,
                    grow_vector_u32: base + *grow as usize,
                    get_package_info: base + *get as usize,
                })
            };
            true
        }
        _ => false,
    };
    let mut d_get_pkg_info = if package_functions {
        super::package_info::create_detour()
    } else {
        None
    };
    let mut d_run_frame = module.detour(
        user_frame::USER_RUN_FRAME_NAME,
        &targets.user_run_frame,
        user_frame::hk_user_run_frame as user_frame::UserRunFrameFn,
    );
    // Ticket overrides: CUser's IClientUser implementations, plus the ticket
    // check behind IsUserSubscribedAppInTicket.
    let mut d_ticket_ext = module.detour(
        "IClientUser::GetAppOwnershipTicketExtendedData",
        &targets.ticket_ext_data,
        ticket::hk_ticket_ext_data as ticket::TicketExtDataFn,
    );
    let mut d_update_ticket = module.detour(
        "IClientUser::BUpdateAppOwnershipTicket",
        &targets.update_ticket,
        ticket::hk_update_ticket as ticket::UpdateTicketFn,
    );
    let mut d_is_sub_ticket = module.detour(
        "IClientUser::IsUserSubscribedAppInTicket",
        &targets.is_subscribed_in_ticket,
        ticket::hk_is_subscribed_in_ticket as ticket::IsSubscribedInTicketFn,
    );
    let mut d_get_enc = module.detour(
        "IClientUser::GetEncryptedAppTicket",
        &targets.get_encrypted_app_ticket,
        eticket::hk_get_encrypted_app_ticket as eticket::GetEncryptedAppTicketFn,
    );

    if let Ok(site) = &targets.current_app {
        current_app::set(
            base + site.engine_slot as usize,
            base + site.helper as usize,
        );
    }
    let d_cuser_get_steam_id = module.detour(
        user::CUSER_GET_STEAM_ID_NAME,
        &targets.cuser_get_steam_id,
        user::hk_cuser_get_steam_id as user::CUserGetSteamIdFn,
    );

    // Callback events: Steam's API-call results, internal callback
    // registration, the user's owner object and the identity sources.
    if let Ok(vtables) = &targets.proxy_vtables {
        crate::vtable_scan::install_windows(
            &[
                ("IClientUser", base + vtables.user as usize),
                ("IClientUserStats", base + vtables.stats as usize),
                ("IClientConfigStore", base + vtables.config_store as usize),
            ],
            &targets.proxy_methods,
        );
    }
    if let (Ok(get), Ok(set)) = (
        &targets.config_store_get_uint64,
        &targets.config_store_set_uint64,
    ) {
        crate::vtable_scan::set_windows_config_store_uint64(
            base + *get as usize,
            base + *set as usize,
        );
    }
    let mut d_set_api_call_result = module.detour(
        names::SET_API_CALL_RESULT,
        &targets.set_api_call_result,
        callback_notify::hk_set_api_call_result as callback_notify::SetApiCallResultFn,
    );
    let mut d_register_internal_callback = module.detour(
        names::REGISTER_INTERNAL_CALLBACK,
        &targets.register_internal_callback,
        internal_callbacks::hk_register_internal_callback
            as internal_callbacks::RegisterInternalCallbackFn,
    );
    let mut d_get_steam_id = module.detour(
        user::GET_STEAM_ID_NAME,
        &targets.proxy_get_steam_id,
        user::hk_get_steam_id as user::GetSteamIdFn,
    );
    let mut d_set_client_id = module.detour(
        client_id::SET_UINT64_NAME,
        &targets.config_store_set_uint64,
        client_id::hk_set_uint64 as client_id::SetUint64Fn,
    );
    let mut d_user_interface_init = module.detour(
        steam_context::USER_INTERFACE_INIT_NAME,
        &targets.user_interface_init,
        steam_context::hk_user_interface_init as steam_context::UserInterfaceInitFn,
    );
    let mut d_user_interface_destructor = module.detour(
        steam_context::USER_INTERFACE_DESTRUCTOR_NAME,
        &targets.user_interface_destructor,
        steam_context::hk_user_interface_destructor as steam_context::UserInterfaceDestructorFn,
    );

    // Groups are installed whole or not at all, as on Linux.
    whole_or_none(
        true,
        &mut [
            &mut d_ticket_ext,
            &mut d_update_ticket,
            &mut d_is_sub_ticket,
            &mut d_get_enc,
        ],
    );
    whole_or_none(
        targets.proxy_vtables.is_ok() && targets.config_store_get_uint64.is_ok(),
        &mut [
            &mut d_set_api_call_result,
            &mut d_register_internal_callback,
            &mut d_get_steam_id,
            &mut d_set_client_id,
            &mut d_user_interface_init,
            &mut d_user_interface_destructor,
        ],
    );
    whole_or_none(true, &mut [&mut d_get_pkg_info, &mut d_run_frame]);
    whole_or_none(true, &mut [&mut d_send_frame, &mut d_recv_pkt]);
    whole_or_none(true, &mut [&mut d_ownership, &mut d_subscribed]);
    whole_or_none(key_calls_ready, &mut [&mut d_build_depot, &mut d_depot_key]);

    let (
        send_frame,
        recv_pkt,
        check_ownership,
        subscribed,
        build_depot,
        depot_key,
        get_pkg_info,
        run_frame,
        ticket_ext,
        update_ticket,
        is_sub_ticket,
        get_enc,
        cuser_get_steam_id,
        set_api_call_result,
        register_internal_callback,
        get_steam_id,
        set_client_id,
        user_interface_init,
        user_interface_destructor,
    );
    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        send_frame = install(
            names::SEND_FRAME,
            addr_of_mut!(network::SEND_FRAME_DETOUR),
            d_send_frame,
        );
        recv_pkt = install(
            names::RECV_PKT,
            addr_of_mut!(network::RECV_PKT_DETOUR),
            d_recv_pkt,
        );
        check_ownership = install(
            names::CHECK_APP_OWNERSHIP,
            addr_of_mut!(ownership::OWNERSHIP_DETOUR),
            d_ownership,
        );
        subscribed = install(
            names::GET_SUBSCRIBED_APPS,
            addr_of_mut!(ownership::SUBSCRIBED_DETOUR),
            d_subscribed,
        );
        build_depot = install(
            names::BUILD_DEPOT_DEPENDENCY,
            addr_of_mut!(depot::BUILD_DEPOT_DETOUR),
            d_build_depot,
        );
        depot_key = install(
            names::LOAD_DEPOT_KEY,
            addr_of_mut!(depot::DEPOT_KEY_DETOUR),
            d_depot_key,
        );
        get_pkg_info = install(
            super::package_info::hook_name(),
            addr_of_mut!(super::package_info::GET_PKG_INFO_DETOUR),
            d_get_pkg_info,
        );
        run_frame = install(
            user_frame::USER_RUN_FRAME_NAME,
            addr_of_mut!(user_frame::USER_RUN_FRAME_DETOUR),
            d_run_frame,
        );
        ticket_ext = install(
            "IClientUser::GetAppOwnershipTicketExtendedData",
            addr_of_mut!(ticket::TICKET_EXT_DATA_DETOUR),
            d_ticket_ext,
        );
        update_ticket = install(
            "IClientUser::BUpdateAppOwnershipTicket",
            addr_of_mut!(ticket::UPDATE_TICKET_DETOUR),
            d_update_ticket,
        );
        is_sub_ticket = install(
            "IClientUser::IsUserSubscribedAppInTicket",
            addr_of_mut!(ticket::IS_SUBSCRIBED_IN_TICKET_DETOUR),
            d_is_sub_ticket,
        );
        get_enc = install(
            "IClientUser::GetEncryptedAppTicket",
            addr_of_mut!(eticket::GET_ENCRYPTED_DETOUR),
            d_get_enc,
        );
        cuser_get_steam_id = install(
            user::CUSER_GET_STEAM_ID_NAME,
            addr_of_mut!(user::CUSER_GET_STEAM_ID_DETOUR),
            d_cuser_get_steam_id,
        );
        set_api_call_result = install(
            names::SET_API_CALL_RESULT,
            addr_of_mut!(callback_notify::SET_API_CALL_RESULT_DETOUR),
            d_set_api_call_result,
        );
        register_internal_callback = install(
            names::REGISTER_INTERNAL_CALLBACK,
            addr_of_mut!(internal_callbacks::REGISTER_INTERNAL_CALLBACK_DETOUR),
            d_register_internal_callback,
        );
        get_steam_id = install(
            user::GET_STEAM_ID_NAME,
            addr_of_mut!(user::GET_STEAM_ID_DETOUR),
            d_get_steam_id,
        );
        set_client_id = install(
            client_id::SET_UINT64_NAME,
            addr_of_mut!(client_id::SET_UINT64_DETOUR),
            d_set_client_id,
        );
        user_interface_init = install(
            steam_context::USER_INTERFACE_INIT_NAME,
            addr_of_mut!(steam_context::USER_INTERFACE_INIT_DETOUR),
            d_user_interface_init,
        );
        user_interface_destructor = install(
            steam_context::USER_INTERFACE_DESTRUCTOR_NAME,
            addr_of_mut!(steam_context::USER_INTERFACE_DESTRUCTOR_DETOUR),
            d_user_interface_destructor,
        );
    }
    if run_frame.installed {
        package::set_frame_hook_ready();
    }

    callback_notify::set_hooks_ready(&[
        ready(&set_api_call_result),
        ready(&register_internal_callback),
        ready(&get_steam_id),
        ready(&set_client_id),
        ready(&user_interface_init),
        ready(&user_interface_destructor),
    ]);
    let cm_ready = crate::capability::set_from_requirements(
        Capability::CmInterception,
        &[
            ready(&send_frame),
            ready(&recv_pkt),
            ("CNetPacket layout", network::packet_layout().is_some()),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::NativeResponseDelivery,
        &[
            ("cm-interception", cm_ready),
            (
                "CNetPacket and work-item callables",
                network::native_packet_functions_ready(),
            ),
        ],
    );
    let ownership_ready = crate::capability::set_from_requirements(
        Capability::Ownership,
        &[
            ("cm-interception", cm_ready),
            ready(&check_ownership),
            ready(&subscribed),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::PackageInjection,
        &[
            ("ownership", ownership_ready),
            ready(&get_pkg_info),
            ready(&run_frame),
            ("package callables", package::all_functions_resolved()),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::SteamIdOverride,
        &[
            ready(&cuser_get_steam_id),
            ("current IPC AppID", current_app::is_ready()),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::TicketOverrides,
        &[
            ("cm-interception", cm_ready),
            ready(&ticket_ext),
            ready(&update_ticket),
            ready(&is_sub_ticket),
            ready(&get_enc),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::DepotInjection,
        &[
            ("cm-interception", cm_ready),
            ready(&build_depot),
            ready(&depot_key),
        ],
    );

    let mut results = vec![
        send_frame,
        recv_pkt,
        check_ownership,
        subscribed,
        build_depot,
        depot_key,
        get_pkg_info,
        run_frame,
        ticket_ext,
        update_ticket,
        is_sub_ticket,
        get_enc,
        cuser_get_steam_id,
        set_api_call_result,
        register_internal_callback,
        get_steam_id,
        set_client_id,
        user_interface_init,
        user_interface_destructor,
    ];
    results.extend(install_feature_hooks(&module, &targets, cm_ready));

    store_results(MODULE, &results);
    if super::config().runtime.diagnostics {
        log_hook_details(MODULE, &results);
    }
    super::windows_hotfix::spawn_fetch();
}

/// The mapped steamclient64.dll; target RVAs are relative to `base`.
struct Module {
    base: usize,
    code: CodeRegion,
}

impl Module {
    fn address(&self, rva: &Result<u32, String>) -> Option<usize> {
        rva.as_ref().ok().map(|rva| self.base + *rva as usize)
    }

    /// A detour of the located target `rva` to `hook`.
    fn detour<F: HookFn>(
        &self,
        name: &'static str,
        rva: &Result<u32, String>,
        hook: F,
    ) -> Option<PendingDetour<F>> {
        super::resolve_from_address(&self.code, name, self.address(rva)?, hook)
    }
}

/// A pending detour as a member of a group installed whole or not at all.
trait GroupMember {
    fn is_resolved(&self) -> bool;
    fn discard(&mut self);
}

impl<F: HookFn> GroupMember for Option<PendingDetour<F>> {
    fn is_resolved(&self) -> bool {
        self.is_some()
    }

    fn discard(&mut self) {
        *self = None;
    }
}

/// Keep the group only when `ready` holds and every member resolved.
fn whole_or_none(ready: bool, group: &mut [&mut dyn GroupMember]) {
    if !ready || group.iter().any(|member| !member.is_resolved()) {
        for member in group {
            member.discard();
        }
    }
}

/// Store `pending` in `slot` and enable it.
///
/// # Safety
/// `slot` is a process-lifetime detour slot for `F` that nothing else writes.
unsafe fn install<F: HookFn>(
    name: &'static str,
    slot: *mut Option<Detour<F>>,
    pending: Option<PendingDetour<F>>,
) -> HookResult {
    let addr = pending.as_ref().map_or(0, |pending| pending.callee_addr);
    // SAFETY: guaranteed by the caller.
    let installed = unsafe { detour::store_and_finalize(name, slot, pending) };
    HookResult {
        name,
        installed,
        addr,
    }
}

/// A hook as a capability requirement.
fn ready(result: &HookResult) -> (&'static str, bool) {
    (result.name, result.installed)
}

fn report_targets(targets: &WindowsTargets) {
    let located = [
        (names::CHECK_APP_OWNERSHIP, &targets.check_app_ownership),
        (names::GET_SUBSCRIBED_APPS, &targets.get_subscribed_apps),
        (names::RECV_PKT, &targets.recv_pkt),
        (names::SEND_FRAME, &targets.send_frame),
        (
            names::BUILD_DEPOT_DEPENDENCY,
            &targets.build_depot_dependency,
        ),
        (names::USER_RUN_FRAME, &targets.user_run_frame),
        (names::REMOVE_SITE_LICENSES, &targets.remove_site_licenses),
        (
            names::MARK_LICENSE_AS_CHANGED,
            &targets.mark_license_as_changed,
        ),
        (names::GET_PACKAGE_INFO, &targets.get_package_info),
        (names::GROW_VECTOR_U32, &targets.grow_vector_u32),
        (
            "GetAppOwnershipTicketExtendedData",
            &targets.ticket_ext_data,
        ),
        ("BUpdateAppOwnershipTicket", &targets.update_ticket),
        (
            "IsUserSubscribedAppInTicket",
            &targets.is_subscribed_in_ticket,
        ),
        ("GetEncryptedAppTicket", &targets.get_encrypted_app_ticket),
        (user::CUSER_GET_STEAM_ID_NAME, &targets.cuser_get_steam_id),
        (names::SET_API_CALL_RESULT, &targets.set_api_call_result),
        (
            names::REGISTER_INTERNAL_CALLBACK,
            &targets.register_internal_callback,
        ),
        ("IClientUser::GetSteamID proxy", &targets.proxy_get_steam_id),
        (
            "IClientConfigStore::GetUint64",
            &targets.config_store_get_uint64,
        ),
        (
            "IClientConfigStore::SetUint64",
            &targets.config_store_set_uint64,
        ),
        (names::USER_INTERFACE_INIT, &targets.user_interface_init),
        (
            names::USER_INTERFACE_DESTRUCTOR,
            &targets.user_interface_destructor,
        ),
    ];
    for (name, value) in located {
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

/// DLC, cloud, legacy CD key, shader cache and family lock hooks, with their
/// capabilities.
fn install_feature_hooks(
    module: &Module,
    targets: &WindowsTargets,
    cm_ready: bool,
) -> Vec<HookResult> {
    use crate::client::{
        cloud, cloud_http, dlc, env, family_lock, game_inject, legacy_cdkey, shader,
    };

    let mut d_dlc_installed = module.detour(
        dlc::IS_APP_DLC_INSTALLED_NAME,
        &targets.is_app_dlc_installed,
        dlc::hk_is_app_dlc_installed as dlc::IsAppDlcInstalledFn,
    );
    let mut d_dlc_enabled = module.detour(
        dlc::B_IS_DLC_ENABLED_NAME,
        &targets.b_is_dlc_enabled,
        dlc::hk_b_is_dlc_enabled as dlc::BIsDlcEnabledFn,
    );
    whole_or_none(true, &mut [&mut d_dlc_installed, &mut d_dlc_enabled]);

    if let Some(set_cloud) = module.address(&targets.set_cloud_enabled_for_app) {
        cloud::set_set_cloud_function(set_cloud);
    }
    let mut d_cloud_enabled = module.detour(
        cloud::IS_CLOUD_ENABLED_NAME,
        &targets.is_cloud_enabled_for_app,
        cloud::hk_is_cloud_enabled_for_app as cloud::IsCloudEnabledForAppFn,
    );
    let d_cloud_account = module.detour(
        cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_NAME,
        &targets.is_cloud_enabled_for_account,
        cloud::hk_is_cloud_enabled_for_account as cloud::IsCloudEnabledForAccountFn,
    );
    let mut d_file_write = module.detour(
        names::WRITE_VDF_FILE,
        &targets.remote_storage_file_write,
        cloud::hk_write_vdf_file as cloud::WriteVdfFileFn,
    );
    whole_or_none(
        cloud::set_cloud_function_ready(),
        &mut [&mut d_cloud_enabled, &mut d_file_write],
    );

    let d_legacy_cdkey = module.detour(
        legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME,
        &targets.requires_legacy_cdkey,
        legacy_cdkey::hk_requires_legacy_cdkey as legacy_cdkey::RequiresLegacyCdKeyFn,
    );
    let d_shader = module.detour(
        shader::GET_SHADER_CACHE_DEPOT_NAME,
        &targets.get_shader_cache_depot,
        shader::hk_get_shader_cache_depot as shader::GetShaderCacheDepotFn,
    );
    let d_family = module.detour(
        family_lock::GET_LOCKING_ACCOUNT_NAME,
        &targets.get_locking_account,
        family_lock::hk_get_locking_account as family_lock::GetLockingAccountFn,
    );

    let d_http_start = match &targets.cloud_http {
        Ok(http) => {
            cloud_http::set_windows_layout(http, module.base);
            super::resolve_from_address(
                &module.code,
                cloud_http::HTTP_JOB_START_NAME,
                module.base + http.start as usize,
                cloud_http::hk_http_job_start as cloud_http::HttpJobStartFn,
            )
        }
        Err(error) => {
            warn!(%error, "hook-install: cloud HTTP job start not located");
            None
        }
    };

    let d_spawn = module.detour(
        names::SPAWN_PROCESS,
        &targets.spawn_process,
        env::hk_spawn_process as env::SpawnProcessFn,
    );
    let d_ipc_dispatch = module.detour(
        game_inject::IPC_DISPATCH_NAME,
        &targets.ipc_dispatch,
        game_inject::hk_ipc_dispatch as game_inject::IpcDispatchFn,
    );

    let (
        dlc_installed,
        dlc_enabled,
        cloud_enabled,
        cloud_account,
        file_write,
        cdkey,
        shader_cache,
        family,
        http_start,
        spawn,
        ipc_dispatch,
    );
    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        dlc_installed = install(
            dlc::IS_APP_DLC_INSTALLED_NAME,
            addr_of_mut!(dlc::IS_APP_DLC_INSTALLED_DETOUR),
            d_dlc_installed,
        );
        dlc_enabled = install(
            dlc::B_IS_DLC_ENABLED_NAME,
            addr_of_mut!(dlc::B_IS_DLC_ENABLED_DETOUR),
            d_dlc_enabled,
        );
        cloud_enabled = install(
            cloud::IS_CLOUD_ENABLED_NAME,
            addr_of_mut!(cloud::IS_CLOUD_ENABLED_DETOUR),
            d_cloud_enabled,
        );
        cloud_account = install(
            cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_NAME,
            addr_of_mut!(cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_DETOUR),
            d_cloud_account,
        );
        file_write = install(
            names::WRITE_VDF_FILE,
            addr_of_mut!(cloud::WRITE_VDF_DETOUR),
            d_file_write,
        );
        cdkey = install(
            legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME,
            addr_of_mut!(legacy_cdkey::REQUIRES_LEGACY_CDKEY_DETOUR),
            d_legacy_cdkey,
        );
        shader_cache = install(
            shader::GET_SHADER_CACHE_DEPOT_NAME,
            addr_of_mut!(shader::GET_SHADER_CACHE_DEPOT_DETOUR),
            d_shader,
        );
        family = install(
            family_lock::GET_LOCKING_ACCOUNT_NAME,
            addr_of_mut!(family_lock::GET_LOCKING_ACCOUNT_DETOUR),
            d_family,
        );
        http_start = install(
            cloud_http::HTTP_JOB_START_NAME,
            addr_of_mut!(cloud_http::HTTP_JOB_START_DETOUR),
            d_http_start,
        );
        spawn = install(
            names::SPAWN_PROCESS,
            addr_of_mut!(env::SPAWN_PROCESS_DETOUR),
            d_spawn,
        );
        ipc_dispatch = install(
            game_inject::IPC_DISPATCH_NAME,
            addr_of_mut!(game_inject::IPC_DISPATCH_DETOUR),
            d_ipc_dispatch,
        );
    }

    crate::capability::set_from_requirements(
        Capability::DlcOverrides,
        &[
            ("cm-interception", cm_ready),
            ready(&dlc_installed),
            ready(&dlc_enabled),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::CloudControl,
        &[
            ("cm-interception", cm_ready),
            ready(&cloud_enabled),
            ("SetCloudEnabledForApp", cloud::set_cloud_function_ready()),
            ready(&file_write),
        ],
    );
    crate::capability::set_from_requirements(Capability::LegacyCdKeyControl, &[ready(&cdkey)]);
    crate::capability::set_from_requirements(
        Capability::ShaderCacheControl,
        &[ready(&shader_cache)],
    );
    crate::capability::set_from_requirements(Capability::FamilyLockBypass, &[ready(&family)]);
    crate::capability::set_from_requirements(Capability::CloudHttp, &[ready(&http_start)]);
    // Windows games load nothing through the spawn environment: SpawnProcess
    // evaluates the launch options, and libraries are injected when the game
    // handshakes with the IPC server.
    crate::capability::set_from_requirements(
        Capability::LaunchEnvironment,
        &[ready(&spawn), ready(&ipc_dispatch)],
    );

    vec![
        dlc_installed,
        dlc_enabled,
        cloud_enabled,
        cloud_account,
        file_write,
        cdkey,
        shader_cache,
        family,
        http_start,
        spawn,
        ipc_dispatch,
    ]
}
