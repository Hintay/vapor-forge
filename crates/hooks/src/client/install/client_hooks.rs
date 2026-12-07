//! The steamclient hooks every platform installs, with the groups they are
//! installed in and the capabilities they back. A platform supplies the
//! detours it locates its own way and installs the hooks only it has.

use std::ptr::addr_of_mut;

use vapor_forge_hook_engine::detour::PendingDetour;
use vapor_forge_targets::names;

use super::finalize::{install, ready, whole_or_none};
use super::package_info::{self, GetPackageInfoHookFn};
use crate::capability::{set_from_requirements, Capability};
use crate::client::{
    app_id, callback_notify, client_id, cloud, cloud_http, current_app, depot, dlc, eticket,
    family_lock, internal_callbacks, legacy_cdkey, network, ownership, package, shader,
    steam_context, ticket, user,
};
use crate::hook_report::HookResult;
use crate::module_targets::ModuleTargets;

/// The detours a platform locates its own way.
pub(super) struct PlatformDetours {
    /// Whatever else the callback-event hooks need is in place.
    pub(super) callback_events: bool,
    pub(super) get_pkg_info: Option<PendingDetour<GetPackageInfoHookFn>>,
    /// Present only once the key buffer callables it uses are resolved.
    pub(super) depot_key: Option<PendingDetour<depot::LoadDepotDecryptionKeyFn>>,
    pub(super) http_start: Option<PendingDetour<cloud_http::HttpJobStartFn>>,
}

/// The shared hooks, all located before any is installed: locating reads code
/// that installing patches.
pub(super) struct ClientHooks {
    set_api_call_result: Option<PendingDetour<callback_notify::SetApiCallResultFn>>,
    register_internal_callback:
        Option<PendingDetour<internal_callbacks::RegisterInternalCallbackFn>>,
    get_steam_id: Option<PendingDetour<user::GetSteamIdFn>>,
    set_client_id: Option<PendingDetour<client_id::SetUint64Fn>>,
    user_interface_init: Option<PendingDetour<steam_context::UserInterfaceInitFn>>,
    user_interface_destructor: Option<PendingDetour<steam_context::UserInterfaceDestructorFn>>,
    send_frame: Option<PendingDetour<network::BBuildAndAsyncSendFrameFn>>,
    recv_pkt: Option<PendingDetour<network::RecvPktFn>>,
    check_ownership: Option<PendingDetour<ownership::CheckAppOwnershipFn>>,
    subscribed: Option<PendingDetour<ownership::GetSubscribedAppsFn>>,
    get_pkg_info: Option<PendingDetour<GetPackageInfoHookFn>>,
    ticket_ext: Option<PendingDetour<ticket::TicketExtDataFn>>,
    update_ticket: Option<PendingDetour<ticket::UpdateTicketFn>>,
    is_sub_ticket: Option<PendingDetour<ticket::IsSubscribedInTicketFn>>,
    get_enc: Option<PendingDetour<eticket::GetEncryptedAppTicketFn>>,
    build_depot: Option<PendingDetour<depot::BuildDepotDependencyFn>>,
    depot_key: Option<PendingDetour<depot::LoadDepotDecryptionKeyFn>>,
    cuser_get_steam_id: Option<PendingDetour<user::CUserGetSteamIdFn>>,
    is_app_dlc_installed: Option<PendingDetour<dlc::IsAppDlcInstalledFn>>,
    b_is_dlc_enabled: Option<PendingDetour<dlc::BIsDlcEnabledFn>>,
    is_cloud_enabled: Option<PendingDetour<cloud::IsCloudEnabledForAppFn>>,
    is_cloud_enabled_for_account: Option<PendingDetour<cloud::IsCloudEnabledForAccountFn>>,
    write_vdf: Option<PendingDetour<cloud::WriteVdfFileFn>>,
    http_start: Option<PendingDetour<cloud_http::HttpJobStartFn>>,
    requires_legacy_cdkey: Option<PendingDetour<legacy_cdkey::RequiresLegacyCdKeyFn>>,
    shader_cache_depot: Option<PendingDetour<shader::GetShaderCacheDepotFn>>,
    get_locking_account: Option<PendingDetour<family_lock::GetLockingAccountFn>>,
    get_app_id: Option<PendingDetour<app_id::GetAppIdFn>>,
}

impl ClientHooks {
    /// Locate every shared hook and drop the groups that are incomplete.
    pub(super) fn locate(targets: &impl ModuleTargets, platform: PlatformDetours) -> Self {
        vapor_forge_features::inject_wake::set_injection_generation_provider(Box::new(
            network::injection_generation,
        ));
        // Route each response source's completion straight to its own
        // injection dispatch, so a fabricated response is delivered the moment
        // it is ready instead of waiting for the next inbound packet.
        vapor_forge_features::inject_wake::set_injection_router(Box::new(
            crate::netpacket::wake_source,
        ));
        if let (Some(get), Some(set)) = (
            targets.address(names::CONFIG_STORE_GET_UINT64),
            targets.address(names::CONFIG_STORE_SET_UINT64),
        ) {
            crate::vtable_scan::set_config_store_uint64(get, set);
        }
        if let Some(address) = targets.address(names::SET_CLOUD_ENABLED_FOR_APP) {
            cloud::set_set_cloud_function(address);
        }
        if let (Some(ticket_ext), Some(update_ticket)) = (
            targets.receiver(names::TICKET_EXT_DATA),
            targets.receiver(names::UPDATE_TICKET),
        ) {
            ticket::set_receivers(ticket_ext, update_ticket);
        }

        let mut hooks = Self {
            set_api_call_result: targets.detour(
                names::SET_API_CALL_RESULT,
                callback_notify::hk_set_api_call_result as callback_notify::SetApiCallResultFn,
            ),
            register_internal_callback: targets.detour(
                names::REGISTER_INTERNAL_CALLBACK,
                internal_callbacks::hk_register_internal_callback
                    as internal_callbacks::RegisterInternalCallbackFn,
            ),
            get_steam_id: targets.detour(
                names::PROXY_GET_STEAM_ID,
                user::hk_get_steam_id as user::GetSteamIdFn,
            ),
            set_client_id: targets.detour(
                names::CONFIG_STORE_SET_UINT64,
                client_id::hk_set_uint64 as client_id::SetUint64Fn,
            ),
            user_interface_init: targets.detour(
                names::USER_INTERFACE_INIT,
                steam_context::hk_user_interface_init as steam_context::UserInterfaceInitFn,
            ),
            user_interface_destructor: targets.detour(
                names::USER_INTERFACE_DESTRUCTOR,
                steam_context::hk_user_interface_destructor
                    as steam_context::UserInterfaceDestructorFn,
            ),
            send_frame: targets.detour(
                names::SEND_FRAME,
                network::hk_send_frame as network::BBuildAndAsyncSendFrameFn,
            ),
            recv_pkt: targets.detour(names::RECV_PKT, network::hk_recv_pkt as network::RecvPktFn),
            check_ownership: targets.detour(
                names::CHECK_APP_OWNERSHIP,
                ownership::hk_check_app_ownership as ownership::CheckAppOwnershipFn,
            ),
            subscribed: targets.detour(
                names::GET_SUBSCRIBED_APPS,
                ownership::hk_get_subscribed_apps as ownership::GetSubscribedAppsFn,
            ),
            get_pkg_info: platform.get_pkg_info,
            ticket_ext: targets.detour(
                names::TICKET_EXT_DATA,
                ticket::hk_ticket_ext_data as ticket::TicketExtDataFn,
            ),
            update_ticket: targets.detour(
                names::UPDATE_TICKET,
                ticket::hk_update_ticket as ticket::UpdateTicketFn,
            ),
            is_sub_ticket: targets.detour(
                names::IS_SUBSCRIBED_IN_TICKET,
                ticket::hk_is_subscribed_in_ticket as ticket::IsSubscribedInTicketFn,
            ),
            get_enc: targets.detour(
                names::GET_ENCRYPTED_APP_TICKET,
                eticket::hk_get_encrypted_app_ticket as eticket::GetEncryptedAppTicketFn,
            ),
            build_depot: targets.detour(
                names::BUILD_DEPOT_DEPENDENCY,
                depot::hk_build_depot_dependency as depot::BuildDepotDependencyFn,
            ),
            depot_key: platform.depot_key,
            cuser_get_steam_id: targets.detour(
                names::CUSER_GET_STEAM_ID,
                user::hk_cuser_get_steam_id as user::CUserGetSteamIdFn,
            ),
            is_app_dlc_installed: targets.detour(
                names::IS_APP_DLC_INSTALLED,
                dlc::hk_is_app_dlc_installed as dlc::IsAppDlcInstalledFn,
            ),
            b_is_dlc_enabled: targets.detour(
                names::B_IS_DLC_ENABLED,
                dlc::hk_b_is_dlc_enabled as dlc::BIsDlcEnabledFn,
            ),
            is_cloud_enabled: targets.detour(
                names::IS_CLOUD_ENABLED_FOR_APP,
                cloud::hk_is_cloud_enabled_for_app as cloud::IsCloudEnabledForAppFn,
            ),
            is_cloud_enabled_for_account: targets.detour(
                names::IS_CLOUD_ENABLED_FOR_ACCOUNT,
                cloud::hk_is_cloud_enabled_for_account as cloud::IsCloudEnabledForAccountFn,
            ),
            write_vdf: targets.detour(
                names::WRITE_VDF_FILE,
                cloud::hk_write_vdf_file as cloud::WriteVdfFileFn,
            ),
            http_start: platform.http_start,
            requires_legacy_cdkey: targets.detour(
                names::REQUIRES_LEGACY_CDKEY,
                legacy_cdkey::hk_requires_legacy_cdkey as legacy_cdkey::RequiresLegacyCdKeyFn,
            ),
            shader_cache_depot: targets.detour(
                names::GET_SHADER_CACHE_DEPOT,
                shader::hk_get_shader_cache_depot as shader::GetShaderCacheDepotFn,
            ),
            get_locking_account: targets.detour(
                names::GET_LOCKING_ACCOUNT,
                family_lock::hk_get_locking_account as family_lock::GetLockingAccountFn,
            ),
            get_app_id: targets.detour(
                names::GET_APP_ID,
                app_id::hk_get_app_id as app_id::GetAppIdFn,
            ),
        };

        whole_or_none(
            platform.callback_events,
            &mut [
                &mut hooks.set_api_call_result,
                &mut hooks.register_internal_callback,
                &mut hooks.get_steam_id,
                &mut hooks.set_client_id,
                &mut hooks.user_interface_init,
                &mut hooks.user_interface_destructor,
            ],
        );
        whole_or_none(true, &mut [&mut hooks.send_frame, &mut hooks.recv_pkt]);
        whole_or_none(
            true,
            &mut [&mut hooks.check_ownership, &mut hooks.subscribed],
        );
        whole_or_none(
            ticket::receivers_ready(),
            &mut [
                &mut hooks.ticket_ext,
                &mut hooks.update_ticket,
                &mut hooks.is_sub_ticket,
                &mut hooks.get_enc,
            ],
        );
        whole_or_none(true, &mut [&mut hooks.build_depot, &mut hooks.depot_key]);
        whole_or_none(
            true,
            &mut [&mut hooks.is_app_dlc_installed, &mut hooks.b_is_dlc_enabled],
        );
        whole_or_none(
            cloud::set_cloud_function_ready(),
            &mut [&mut hooks.is_cloud_enabled, &mut hooks.write_vdf],
        );
        // The override needs the AppID of the IPC request being served.
        whole_or_none(
            current_app::is_ready(),
            &mut [&mut hooks.cuser_get_steam_id],
        );
        hooks
    }

    /// Install the shared hooks and set the capabilities they back.
    /// `package` lists what else package injection needs on this platform.
    pub(super) fn install(self, package: &[(&'static str, bool)]) -> Vec<HookResult> {
        // SAFETY: each process-lifetime detour slot is written once here.
        let results = unsafe {
            Installed {
                set_api_call_result: install(
                    names::SET_API_CALL_RESULT,
                    addr_of_mut!(callback_notify::SET_API_CALL_RESULT_DETOUR),
                    self.set_api_call_result,
                ),
                register_internal_callback: install(
                    names::REGISTER_INTERNAL_CALLBACK,
                    addr_of_mut!(internal_callbacks::REGISTER_INTERNAL_CALLBACK_DETOUR),
                    self.register_internal_callback,
                ),
                get_steam_id: install(
                    names::PROXY_GET_STEAM_ID,
                    addr_of_mut!(user::GET_STEAM_ID_DETOUR),
                    self.get_steam_id,
                ),
                set_client_id: install(
                    names::CONFIG_STORE_SET_UINT64,
                    addr_of_mut!(client_id::SET_UINT64_DETOUR),
                    self.set_client_id,
                ),
                user_interface_init: install(
                    names::USER_INTERFACE_INIT,
                    addr_of_mut!(steam_context::USER_INTERFACE_INIT_DETOUR),
                    self.user_interface_init,
                ),
                user_interface_destructor: install(
                    names::USER_INTERFACE_DESTRUCTOR,
                    addr_of_mut!(steam_context::USER_INTERFACE_DESTRUCTOR_DETOUR),
                    self.user_interface_destructor,
                ),
                send_frame: install(
                    names::SEND_FRAME,
                    addr_of_mut!(network::SEND_FRAME_DETOUR),
                    self.send_frame,
                ),
                recv_pkt: install(
                    names::RECV_PKT,
                    addr_of_mut!(network::RECV_PKT_DETOUR),
                    self.recv_pkt,
                ),
                check_ownership: install(
                    names::CHECK_APP_OWNERSHIP,
                    addr_of_mut!(ownership::OWNERSHIP_DETOUR),
                    self.check_ownership,
                ),
                subscribed: install(
                    names::GET_SUBSCRIBED_APPS,
                    addr_of_mut!(ownership::SUBSCRIBED_DETOUR),
                    self.subscribed,
                ),
                get_pkg_info: install(
                    package_info::hook_name(),
                    addr_of_mut!(package_info::GET_PKG_INFO_DETOUR),
                    self.get_pkg_info,
                ),
                ticket_ext: install(
                    names::TICKET_EXT_DATA,
                    addr_of_mut!(ticket::TICKET_EXT_DATA_DETOUR),
                    self.ticket_ext,
                ),
                update_ticket: install(
                    names::UPDATE_TICKET,
                    addr_of_mut!(ticket::UPDATE_TICKET_DETOUR),
                    self.update_ticket,
                ),
                is_sub_ticket: install(
                    names::IS_SUBSCRIBED_IN_TICKET,
                    addr_of_mut!(ticket::IS_SUBSCRIBED_IN_TICKET_DETOUR),
                    self.is_sub_ticket,
                ),
                get_enc: install(
                    names::GET_ENCRYPTED_APP_TICKET,
                    addr_of_mut!(eticket::GET_ENCRYPTED_DETOUR),
                    self.get_enc,
                ),
                build_depot: install(
                    names::BUILD_DEPOT_DEPENDENCY,
                    addr_of_mut!(depot::BUILD_DEPOT_DETOUR),
                    self.build_depot,
                ),
                depot_key: install(
                    names::LOAD_DEPOT_KEY,
                    addr_of_mut!(depot::DEPOT_KEY_DETOUR),
                    self.depot_key,
                ),
                cuser_get_steam_id: install(
                    names::CUSER_GET_STEAM_ID,
                    addr_of_mut!(user::CUSER_GET_STEAM_ID_DETOUR),
                    self.cuser_get_steam_id,
                ),
                is_app_dlc_installed: install(
                    names::IS_APP_DLC_INSTALLED,
                    addr_of_mut!(dlc::IS_APP_DLC_INSTALLED_DETOUR),
                    self.is_app_dlc_installed,
                ),
                b_is_dlc_enabled: install(
                    names::B_IS_DLC_ENABLED,
                    addr_of_mut!(dlc::B_IS_DLC_ENABLED_DETOUR),
                    self.b_is_dlc_enabled,
                ),
                is_cloud_enabled: install(
                    names::IS_CLOUD_ENABLED_FOR_APP,
                    addr_of_mut!(cloud::IS_CLOUD_ENABLED_DETOUR),
                    self.is_cloud_enabled,
                ),
                // Capture-only: not a CloudControl requirement, the per-app
                // gate still sweeps on its own first call when this one is
                // unavailable.
                is_cloud_enabled_for_account: install(
                    names::IS_CLOUD_ENABLED_FOR_ACCOUNT,
                    addr_of_mut!(cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_DETOUR),
                    self.is_cloud_enabled_for_account,
                ),
                write_vdf: install(
                    names::WRITE_VDF_FILE,
                    addr_of_mut!(cloud::WRITE_VDF_DETOUR),
                    self.write_vdf,
                ),
                http_start: install(
                    names::HTTP_START,
                    addr_of_mut!(cloud_http::HTTP_JOB_START_DETOUR),
                    self.http_start,
                ),
                requires_legacy_cdkey: install(
                    names::REQUIRES_LEGACY_CDKEY,
                    addr_of_mut!(legacy_cdkey::REQUIRES_LEGACY_CDKEY_DETOUR),
                    self.requires_legacy_cdkey,
                ),
                shader_cache_depot: install(
                    names::GET_SHADER_CACHE_DEPOT,
                    addr_of_mut!(shader::GET_SHADER_CACHE_DEPOT_DETOUR),
                    self.shader_cache_depot,
                ),
                get_locking_account: install(
                    names::GET_LOCKING_ACCOUNT,
                    addr_of_mut!(family_lock::GET_LOCKING_ACCOUNT_DETOUR),
                    self.get_locking_account,
                ),
                get_app_id: install(
                    names::GET_APP_ID,
                    addr_of_mut!(app_id::GET_APP_ID_DETOUR),
                    self.get_app_id,
                ),
            }
        };
        results.set_capabilities(package);
        results.into_vec()
    }
}

struct Installed {
    set_api_call_result: HookResult,
    register_internal_callback: HookResult,
    get_steam_id: HookResult,
    set_client_id: HookResult,
    user_interface_init: HookResult,
    user_interface_destructor: HookResult,
    send_frame: HookResult,
    recv_pkt: HookResult,
    check_ownership: HookResult,
    subscribed: HookResult,
    get_pkg_info: HookResult,
    ticket_ext: HookResult,
    update_ticket: HookResult,
    is_sub_ticket: HookResult,
    get_enc: HookResult,
    build_depot: HookResult,
    depot_key: HookResult,
    cuser_get_steam_id: HookResult,
    is_app_dlc_installed: HookResult,
    b_is_dlc_enabled: HookResult,
    is_cloud_enabled: HookResult,
    is_cloud_enabled_for_account: HookResult,
    write_vdf: HookResult,
    http_start: HookResult,
    requires_legacy_cdkey: HookResult,
    shader_cache_depot: HookResult,
    get_locking_account: HookResult,
    get_app_id: HookResult,
}

impl Installed {
    fn set_capabilities(&self, package: &[(&'static str, bool)]) {
        callback_notify::set_hooks_ready(&[
            ready(&self.set_api_call_result),
            ready(&self.register_internal_callback),
            ready(&self.get_steam_id),
            ready(&self.set_client_id),
            ready(&self.user_interface_init),
            ready(&self.user_interface_destructor),
        ]);
        let cm_ready = set_from_requirements(
            Capability::CmInterception,
            &[
                ready(&self.send_frame),
                ready(&self.recv_pkt),
                // RecvPkt reads and rewrites the packet through this layout.
                ("CNetPacket layout", network::packet_layout().is_some()),
            ],
        );
        set_from_requirements(
            Capability::NativeResponseDelivery,
            &[
                ("cm-interception", cm_ready),
                (
                    "CNetPacket and work-item callables",
                    network::native_packet_functions_ready(),
                ),
            ],
        );
        let ownership_ready = set_from_requirements(
            Capability::Ownership,
            &[
                ("cm-interception", cm_ready),
                ready(&self.check_ownership),
                ready(&self.subscribed),
            ],
        );
        let mut package_requirements = vec![
            ("ownership", ownership_ready),
            ready(&self.get_pkg_info),
            ("package callables", package::all_functions_resolved()),
        ];
        package_requirements.extend_from_slice(package);
        set_from_requirements(Capability::PackageInjection, &package_requirements);
        set_from_requirements(
            Capability::TicketOverrides,
            &[
                ("cm-interception", cm_ready),
                ("ticket receivers", ticket::receivers_ready()),
                ready(&self.ticket_ext),
                ready(&self.update_ticket),
                ready(&self.is_sub_ticket),
                ready(&self.get_enc),
            ],
        );
        set_from_requirements(
            Capability::DepotInjection,
            &[
                ("cm-interception", cm_ready),
                ready(&self.build_depot),
                ready(&self.depot_key),
            ],
        );
        set_from_requirements(
            Capability::SteamIdOverride,
            &[
                ready(&self.cuser_get_steam_id),
                ("current IPC AppID", current_app::is_ready()),
            ],
        );
        set_from_requirements(
            Capability::DlcOverrides,
            &[
                ("cm-interception", cm_ready),
                ready(&self.is_app_dlc_installed),
                ready(&self.b_is_dlc_enabled),
            ],
        );
        set_from_requirements(
            Capability::CloudControl,
            &[
                ("cm-interception", cm_ready),
                ready(&self.is_cloud_enabled),
                ("SetCloudEnabledForApp", cloud::set_cloud_function_ready()),
                ready(&self.write_vdf),
            ],
        );
        set_from_requirements(Capability::CloudHttp, &[ready(&self.http_start)]);
        set_from_requirements(
            Capability::LegacyCdKeyControl,
            &[ready(&self.requires_legacy_cdkey)],
        );
        set_from_requirements(
            Capability::ShaderCacheControl,
            &[ready(&self.shader_cache_depot)],
        );
        set_from_requirements(
            Capability::FamilyLockBypass,
            &[ready(&self.get_locking_account)],
        );
    }

    fn into_vec(self) -> Vec<HookResult> {
        let mut get_pkg_info = self.get_pkg_info;
        // The resolved callable is reported even when its hook is not installed.
        get_pkg_info.addr = package::get_package_info_addr().unwrap_or(0);
        vec![
            self.set_api_call_result,
            self.register_internal_callback,
            self.get_steam_id,
            self.set_client_id,
            self.user_interface_init,
            self.user_interface_destructor,
            self.send_frame,
            self.recv_pkt,
            self.check_ownership,
            self.subscribed,
            get_pkg_info,
            self.ticket_ext,
            self.update_ticket,
            self.is_sub_ticket,
            self.get_enc,
            self.build_depot,
            self.depot_key,
            self.cuser_get_steam_id,
            self.is_app_dlc_installed,
            self.b_is_dlc_enabled,
            self.is_cloud_enabled,
            self.is_cloud_enabled_for_account,
            self.write_vdf,
            self.http_start,
            self.requires_legacy_cdkey,
            self.shader_cache_depot,
            self.get_locking_account,
            self.get_app_id,
        ]
    }
}
