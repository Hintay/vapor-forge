//! steamclient64.dll hook batch. Targets come from
//! [`vapor_forge_patterns::win_targets`], which reads the mapped module's RTTI,
//! IPC interface tables and profiling scope names instead of byte patterns.

use tracing::{error, info, warn};
use vapor_forge_hook_engine::detour::{self, PendingDetour};
use vapor_forge_patterns::msvc_vtable::PeImage;
use vapor_forge_patterns::win_targets::{self, WindowsTargets};

use super::{CodeRegion, CODE_RANGE, STEAMCLIENT_CAPABILITIES};
use crate::capability::Capability;
use crate::hook_report::{log_hook_details, store_results, HookResult};

const MODULE: &str = "steamclient64.dll";

/// Capabilities whose hooks are located on Windows.
const PORTED: &[Capability] = &[
    Capability::CmInterception,
    Capability::NativeResponseDelivery,
    Capability::Ownership,
    Capability::DepotInjection,
    Capability::PackageInjection,
    Capability::TicketOverrides,
    Capability::SteamIdOverride,
    Capability::CallbackEvents,
    Capability::DlcOverrides,
    Capability::CloudControl,
    Capability::LegacyCdKeyControl,
    Capability::ShaderCacheControl,
    Capability::FamilyLockBypass,
    Capability::CloudHttp,
    Capability::LaunchEnvironment,
];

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

    let overrides = super::windows_hotfix::overrides("steamclient", &image);
    let targets = match win_targets::resolve(&image, &overrides) {
        Ok(targets) => targets,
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

    let absolute = |rva: &Result<u32, String>| rva.as_ref().ok().map(|rva| base + *rva as usize);
    let hook = |name: &'static str, rva: &Result<u32, String>| {
        absolute(rva).map(|address| (name, address))
    };

    match &targets.app_info {
        Ok(lookup) => {
            let mut lookup = *lookup;
            lookup.rebuild += base;
            lookup.get_app_info += base;
            lookup.engine_slot = lookup.engine_slot.map(|slot| base + slot);
            super::super::package::set_appinfo_lookup(lookup);
        }
        Err(error) => warn!(%error, "hook-install: app-info lookup not located"),
    }
    if let Ok((init, fields)) = &targets.cnet_packet_init {
        super::super::network::set_packet_layout(*fields);
        match &targets.native_delivery {
            Ok(delivery) => {
                let mut site = delivery.work_item_site.clone();
                site.pool_slot += base;
                site.timer_vtable += base;
                site.add_work_item += base;
                super::super::network::set_native_functions(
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
        super::super::network::injection_generation()
    }));
    vapor_forge_features::inject_wake::set_injection_router(Box::new(|source| {
        crate::netpacket::wake_source(source)
    }));
    let key_calls_ready = match &targets.load_depot_key {
        Ok((_, calls)) => super::super::depot::set_key_buffer_calls(
            vapor_forge_patterns::depot_key_loader::KeyBufferCalls {
                ensure_capacity: base + calls.ensure_capacity,
                seek_put: base + calls.seek_put,
            },
        ),
        Err(_) => false,
    };

    let mut d_ownership = hook("CUser::CheckAppOwnership", &targets.check_app_ownership).and_then(
        |(name, address)| {
            super::resolve_from_address(
                &code,
                name,
                address,
                super::super::ownership::hk_check_app_ownership
                    as super::super::ownership::CheckAppOwnershipFn,
            )
        },
    );
    let mut d_subscribed = hook("CUser::GetSubscribedApps", &targets.get_subscribed_apps).and_then(
        |(name, address)| {
            super::resolve_from_address(
                &code,
                name,
                address,
                super::super::ownership::hk_get_subscribed_apps
                    as super::super::ownership::GetSubscribedAppsFn,
            )
        },
    );
    let mut d_send_frame = hook(
        "CWebSocketConnection::BBuildAndAsyncSendFrame",
        &targets.send_frame,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::network::hk_send_frame
                as super::super::network::BBuildAndAsyncSendFrameFn,
        )
    });
    let mut d_recv_pkt =
        hook("CCMConnection::RecvPkt", &targets.recv_pkt).and_then(|(name, address)| {
            super::resolve_from_address(
                &code,
                name,
                address,
                super::super::network::hk_recv_pkt as super::super::network::RecvPktFn,
            )
        });
    let mut d_build_depot = hook("BuildDepotDependency", &targets.build_depot_dependency).and_then(
        |(name, address)| {
            super::resolve_from_address(
                &code,
                name,
                address,
                super::super::depot::hk_build_depot_dependency
                    as super::super::depot::BuildDepotDependencyFn,
            )
        },
    );
    let load_depot_key = targets
        .load_depot_key
        .as_ref()
        .ok()
        .map(|(rva, _)| base + *rva as usize);
    let mut d_depot_key = load_depot_key.and_then(|address| {
        super::resolve_from_address(
            &code,
            "LoadDepotDecryptionKey",
            address,
            super::super::depot::hk_load_depot_decryption_key
                as super::super::depot::LoadDepotDecryptionKeyFn,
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
                super::super::package::set_windows_functions(
                    super::super::package::WindowsPackageFunctions {
                        mark_license_as_changed: base + *mark as usize,
                        remove_site_licenses: base + *remove as usize,
                        grow_vector_u32: base + *grow as usize,
                        get_package_info: base + *get as usize,
                    },
                )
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
    let mut d_run_frame = hook(
        super::super::user_frame::USER_RUN_FRAME_NAME,
        &targets.user_run_frame,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::user_frame::hk_user_run_frame as super::super::user_frame::UserRunFrameFn,
        )
    });
    // Ticket overrides: CUser's IClientUser implementations, plus the ticket
    // check behind IsUserSubscribedAppInTicket.
    let mut d_ticket_ext = hook(
        "IClientUser::GetAppOwnershipTicketExtendedData",
        &targets.ticket_ext_data,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::ticket::hk_ticket_ext_data as super::super::ticket::TicketExtDataFn,
        )
    });
    let mut d_update_ticket = hook(
        "IClientUser::BUpdateAppOwnershipTicket",
        &targets.update_ticket,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::ticket::hk_update_ticket as super::super::ticket::UpdateTicketFn,
        )
    });
    let mut d_is_sub_ticket = hook(
        "IClientUser::IsUserSubscribedAppInTicket",
        &targets.is_subscribed_in_ticket,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::ticket::hk_is_subscribed_in_ticket
                as super::super::ticket::IsSubscribedInTicketFn,
        )
    });
    let mut d_get_enc = hook(
        "IClientUser::GetEncryptedAppTicket",
        &targets.get_encrypted_app_ticket,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::eticket::hk_get_encrypted_app_ticket
                as super::super::eticket::GetEncryptedAppTicketFn,
        )
    });
    if d_ticket_ext.is_none()
        || d_update_ticket.is_none()
        || d_is_sub_ticket.is_none()
        || d_get_enc.is_none()
    {
        d_ticket_ext = None;
        d_update_ticket = None;
        d_is_sub_ticket = None;
        d_get_enc = None;
    }

    if let Ok(site) = &targets.current_app {
        super::super::current_app::set(
            base + site.engine_slot as usize,
            base + site.helper as usize,
        );
    }
    let d_cuser_get_steam_id = hook(
        super::super::user::CUSER_GET_STEAM_ID_NAME,
        &targets.cuser_get_steam_id,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::user::hk_cuser_get_steam_id as super::super::user::CUserGetSteamIdFn,
        )
    });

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
    let mut d_set_api_call_result = hook(
        "CSteamEngine::SetAPICallResult",
        &targets.set_api_call_result,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::callback_notify::hk_set_api_call_result
                as super::super::callback_notify::SetApiCallResultFn,
        )
    });
    let mut d_register_internal_callback = hook(
        "CSteamEngine::RegisterInternalCallback",
        &targets.register_internal_callback,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::internal_callbacks::hk_register_internal_callback
                as super::super::internal_callbacks::RegisterInternalCallbackFn,
        )
    });
    let mut d_get_steam_id = hook(
        super::super::user::GET_STEAM_ID_NAME,
        &targets.proxy_get_steam_id,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::user::hk_get_steam_id as super::super::user::GetSteamIdFn,
        )
    });
    let mut d_set_client_id = hook(
        super::super::client_id::SET_UINT64_NAME,
        &targets.config_store_set_uint64,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::client_id::hk_set_uint64 as super::super::client_id::SetUint64Fn,
        )
    });
    let mut d_user_interface_init = hook(
        super::super::steam_context::USER_INTERFACE_INIT_NAME,
        &targets.user_interface_init,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::steam_context::hk_user_interface_init
                as super::super::steam_context::UserInterfaceInitFn,
        )
    });
    let mut d_user_interface_destructor = hook(
        super::super::steam_context::USER_INTERFACE_DESTRUCTOR_NAME,
        &targets.user_interface_destructor,
    )
    .and_then(|(name, address)| {
        super::resolve_from_address(
            &code,
            name,
            address,
            super::super::steam_context::hk_user_interface_destructor
                as super::super::steam_context::UserInterfaceDestructorFn,
        )
    });
    let callback_group_resolved = d_set_api_call_result.is_some()
        && d_register_internal_callback.is_some()
        && d_get_steam_id.is_some()
        && d_set_client_id.is_some()
        && d_user_interface_init.is_some()
        && d_user_interface_destructor.is_some()
        && targets.proxy_vtables.is_ok()
        && targets.config_store_get_uint64.is_ok();
    if !callback_group_resolved {
        d_set_api_call_result = None;
        d_register_internal_callback = None;
        d_get_steam_id = None;
        d_set_client_id = None;
        d_user_interface_init = None;
        d_user_interface_destructor = None;
    }

    if d_get_pkg_info.is_none() || d_run_frame.is_none() {
        d_get_pkg_info = None;
        d_run_frame = None;
    }

    // Groups are installed whole or not at all, as on Linux.
    if d_send_frame.is_none() || d_recv_pkt.is_none() {
        d_send_frame = None;
        d_recv_pkt = None;
    }
    if d_ownership.is_none() || d_subscribed.is_none() {
        d_ownership = None;
        d_subscribed = None;
    }
    if d_build_depot.is_none() || d_depot_key.is_none() || !key_calls_ready {
        d_build_depot = None;
        d_depot_key = None;
    }

    let mut results = vec![
        result(
            "CWebSocketConnection::BBuildAndAsyncSendFrame",
            &d_send_frame,
        ),
        result("CCMConnection::RecvPkt", &d_recv_pkt),
        result("CUser::CheckAppOwnership", &d_ownership),
        result("CUser::GetSubscribedApps", &d_subscribed),
        result("BuildDepotDependency", &d_build_depot),
        result("LoadDepotDecryptionKey", &d_depot_key),
        result(super::package_info::hook_name(), &d_get_pkg_info),
        result(super::super::user_frame::USER_RUN_FRAME_NAME, &d_run_frame),
        result(
            "IClientUser::GetAppOwnershipTicketExtendedData",
            &d_ticket_ext,
        ),
        result("IClientUser::BUpdateAppOwnershipTicket", &d_update_ticket),
        result("IClientUser::IsUserSubscribedAppInTicket", &d_is_sub_ticket),
        result("IClientUser::GetEncryptedAppTicket", &d_get_enc),
        result(
            super::super::user::CUSER_GET_STEAM_ID_NAME,
            &d_cuser_get_steam_id,
        ),
        result("CSteamEngine::SetAPICallResult", &d_set_api_call_result),
        result(
            "CSteamEngine::RegisterInternalCallback",
            &d_register_internal_callback,
        ),
        result(super::super::user::GET_STEAM_ID_NAME, &d_get_steam_id),
        result(super::super::client_id::SET_UINT64_NAME, &d_set_client_id),
        result(
            super::super::steam_context::USER_INTERFACE_INIT_NAME,
            &d_user_interface_init,
        ),
        result(
            super::super::steam_context::USER_INTERFACE_DESTRUCTOR_NAME,
            &d_user_interface_destructor,
        ),
    ];

    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        results[0].installed = detour::store_and_finalize(
            results[0].name,
            std::ptr::addr_of_mut!(super::super::network::SEND_FRAME_DETOUR),
            d_send_frame,
        );
        results[1].installed = detour::store_and_finalize(
            results[1].name,
            std::ptr::addr_of_mut!(super::super::network::RECV_PKT_DETOUR),
            d_recv_pkt,
        );
        results[2].installed = detour::store_and_finalize(
            results[2].name,
            std::ptr::addr_of_mut!(super::super::ownership::OWNERSHIP_DETOUR),
            d_ownership,
        );
        results[3].installed = detour::store_and_finalize(
            results[3].name,
            std::ptr::addr_of_mut!(super::super::ownership::SUBSCRIBED_DETOUR),
            d_subscribed,
        );
        results[4].installed = detour::store_and_finalize(
            results[4].name,
            std::ptr::addr_of_mut!(super::super::depot::BUILD_DEPOT_DETOUR),
            d_build_depot,
        );
        results[5].installed = detour::store_and_finalize(
            results[5].name,
            std::ptr::addr_of_mut!(super::super::depot::DEPOT_KEY_DETOUR),
            d_depot_key,
        );
        results[6].installed = detour::store_and_finalize(
            results[6].name,
            std::ptr::addr_of_mut!(super::package_info::GET_PKG_INFO_DETOUR),
            d_get_pkg_info,
        );
        results[7].installed = detour::store_and_finalize(
            results[7].name,
            std::ptr::addr_of_mut!(super::super::user_frame::USER_RUN_FRAME_DETOUR),
            d_run_frame,
        );
    }
    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        results[8].installed = detour::store_and_finalize(
            results[8].name,
            std::ptr::addr_of_mut!(super::super::ticket::TICKET_EXT_DATA_DETOUR),
            d_ticket_ext,
        );
        results[9].installed = detour::store_and_finalize(
            results[9].name,
            std::ptr::addr_of_mut!(super::super::ticket::UPDATE_TICKET_DETOUR),
            d_update_ticket,
        );
        results[10].installed = detour::store_and_finalize(
            results[10].name,
            std::ptr::addr_of_mut!(super::super::ticket::IS_SUBSCRIBED_IN_TICKET_DETOUR),
            d_is_sub_ticket,
        );
        results[11].installed = detour::store_and_finalize(
            results[11].name,
            std::ptr::addr_of_mut!(super::super::eticket::GET_ENCRYPTED_DETOUR),
            d_get_enc,
        );
        results[12].installed = detour::store_and_finalize(
            results[12].name,
            std::ptr::addr_of_mut!(super::super::user::CUSER_GET_STEAM_ID_DETOUR),
            d_cuser_get_steam_id,
        );
        results[13].installed = detour::store_and_finalize(
            results[13].name,
            std::ptr::addr_of_mut!(super::super::callback_notify::SET_API_CALL_RESULT_DETOUR),
            d_set_api_call_result,
        );
        results[14].installed = detour::store_and_finalize(
            results[14].name,
            std::ptr::addr_of_mut!(
                super::super::internal_callbacks::REGISTER_INTERNAL_CALLBACK_DETOUR
            ),
            d_register_internal_callback,
        );
        results[15].installed = detour::store_and_finalize(
            results[15].name,
            std::ptr::addr_of_mut!(super::super::user::GET_STEAM_ID_DETOUR),
            d_get_steam_id,
        );
        results[16].installed = detour::store_and_finalize(
            results[16].name,
            std::ptr::addr_of_mut!(super::super::client_id::SET_UINT64_DETOUR),
            d_set_client_id,
        );
        results[17].installed = detour::store_and_finalize(
            results[17].name,
            std::ptr::addr_of_mut!(super::super::steam_context::USER_INTERFACE_INIT_DETOUR),
            d_user_interface_init,
        );
        results[18].installed = detour::store_and_finalize(
            results[18].name,
            std::ptr::addr_of_mut!(super::super::steam_context::USER_INTERFACE_DESTRUCTOR_DETOUR),
            d_user_interface_destructor,
        );
    }
    if results[7].installed {
        super::super::package::set_frame_hook_ready();
    }

    super::super::callback_notify::set_hooks_ready(&[
        (results[13].name, results[13].installed),
        (results[14].name, results[14].installed),
        (results[15].name, results[15].installed),
        (results[16].name, results[16].installed),
        (results[17].name, results[17].installed),
        (results[18].name, results[18].installed),
    ]);
    let cm_ready = crate::capability::set_from_requirements(
        Capability::CmInterception,
        &[
            (results[0].name, results[0].installed),
            (results[1].name, results[1].installed),
            (
                "CNetPacket layout",
                super::super::network::packet_layout().is_some(),
            ),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::NativeResponseDelivery,
        &[
            ("cm-interception", cm_ready),
            (
                "CNetPacket and work-item callables",
                super::super::network::native_packet_functions_ready(),
            ),
        ],
    );
    let ownership_ready = crate::capability::set_from_requirements(
        Capability::Ownership,
        &[
            ("cm-interception", cm_ready),
            (results[2].name, results[2].installed),
            (results[3].name, results[3].installed),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::PackageInjection,
        &[
            ("ownership", ownership_ready),
            (results[6].name, results[6].installed),
            (results[7].name, results[7].installed),
            (
                "package callables",
                super::super::package::all_functions_resolved(),
            ),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::SteamIdOverride,
        &[
            (results[12].name, results[12].installed),
            ("current IPC AppID", super::super::current_app::is_ready()),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::TicketOverrides,
        &[
            ("cm-interception", cm_ready),
            (results[8].name, results[8].installed),
            (results[9].name, results[9].installed),
            (results[10].name, results[10].installed),
            (results[11].name, results[11].installed),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::DepotInjection,
        &[
            ("cm-interception", cm_ready),
            (results[4].name, results[4].installed),
            (results[5].name, results[5].installed),
        ],
    );
    for &capability in STEAMCLIENT_CAPABILITIES {
        if !PORTED.contains(&capability) {
            crate::capability::set(capability, false, "not located on Windows yet");
        }
    }

    results.extend(install_feature_hooks(&code, base, &targets, cm_ready));

    store_results(MODULE, &results);
    if super::config().runtime.diagnostics {
        log_hook_details(MODULE, &results);
    }
    super::windows_hotfix::spawn_fetch();
}

fn result<F: vapor_forge_hook_engine::detour::HookFn>(
    name: &'static str,
    pending: &Option<PendingDetour<F>>,
) -> HookResult {
    HookResult {
        name,
        installed: pending.is_some(),
        addr: pending.as_ref().map_or(0, |pending| pending.callee_addr),
    }
}

fn report_targets(targets: &WindowsTargets) {
    let report = |name: &str, value: &Result<u32, String>| match value {
        Ok(rva) => info!(
            target = name,
            rva = format_args!("0x{rva:x}"),
            "hook-install: located"
        ),
        Err(error) => warn!(target = name, %error, "hook-install: not located"),
    };
    report("CUser::CheckAppOwnership", &targets.check_app_ownership);
    report("CUser::GetSubscribedApps", &targets.get_subscribed_apps);
    report("CCMConnection::RecvPkt", &targets.recv_pkt);
    report(
        "CWebSocketConnection::BBuildAndAsyncSendFrame",
        &targets.send_frame,
    );
    report("BuildDepotDependency", &targets.build_depot_dependency);
    report("CUser::RunFrame", &targets.user_run_frame);
    report("CUser::RemoveSiteLicenses", &targets.remove_site_licenses);
    report(
        "CUser::MarkLicenseAsChanged",
        &targets.mark_license_as_changed,
    );
    report("CPackageInfo::GetPackageInfo", &targets.get_package_info);
    report("CUtlVector<u32>::GrowVector", &targets.grow_vector_u32);
    report(
        "GetAppOwnershipTicketExtendedData",
        &targets.ticket_ext_data,
    );
    report("BUpdateAppOwnershipTicket", &targets.update_ticket);
    report(
        "IsUserSubscribedAppInTicket",
        &targets.is_subscribed_in_ticket,
    );
    report("GetEncryptedAppTicket", &targets.get_encrypted_app_ticket);
    report("CUser::GetSteamID", &targets.cuser_get_steam_id);
    report(
        "CSteamEngine::SetAPICallResult",
        &targets.set_api_call_result,
    );
    report(
        "CSteamEngine::RegisterInternalCallback",
        &targets.register_internal_callback,
    );
    report("IClientUser::GetSteamID proxy", &targets.proxy_get_steam_id);
    report(
        "IClientConfigStore::GetUint64",
        &targets.config_store_get_uint64,
    );
    report(
        "IClientConfigStore::SetUint64",
        &targets.config_store_set_uint64,
    );
    report("CUserInterface::Init", &targets.user_interface_init);
    report(
        "CUserInterface::~CUserInterface",
        &targets.user_interface_destructor,
    );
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
    code: &CodeRegion,
    base: usize,
    targets: &WindowsTargets,
    cm_ready: bool,
) -> Vec<HookResult> {
    let address = |rva: &Result<u32, String>| rva.as_ref().ok().map(|rva| base + *rva as usize);
    macro_rules! pending {
        ($name:expr, $target:expr, $hook:expr, $ty:ty) => {
            address($target)
                .and_then(|address| super::resolve_from_address(code, $name, address, $hook as $ty))
        };
    }
    use super::super::{
        cloud, cloud_http, dlc, env, family_lock, game_inject, legacy_cdkey, shader,
    };

    let mut d_dlc_installed = pending!(
        dlc::IS_APP_DLC_INSTALLED_NAME,
        &targets.is_app_dlc_installed,
        dlc::hk_is_app_dlc_installed,
        dlc::IsAppDlcInstalledFn
    );
    let mut d_dlc_enabled = pending!(
        dlc::B_IS_DLC_ENABLED_NAME,
        &targets.b_is_dlc_enabled,
        dlc::hk_b_is_dlc_enabled,
        dlc::BIsDlcEnabledFn
    );
    if d_dlc_installed.is_none() || d_dlc_enabled.is_none() {
        d_dlc_installed = None;
        d_dlc_enabled = None;
    }

    if let Some(set_cloud) = address(&targets.set_cloud_enabled_for_app) {
        cloud::set_set_cloud_function(set_cloud);
    }
    let mut d_cloud_enabled = pending!(
        cloud::IS_CLOUD_ENABLED_NAME,
        &targets.is_cloud_enabled_for_app,
        cloud::hk_is_cloud_enabled_for_app,
        cloud::IsCloudEnabledForAppFn
    );
    let d_cloud_account = pending!(
        cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_NAME,
        &targets.is_cloud_enabled_for_account,
        cloud::hk_is_cloud_enabled_for_account,
        cloud::IsCloudEnabledForAccountFn
    );
    let mut d_file_write = pending!(
        "CConfigStore::WriteVdfFile",
        &targets.remote_storage_file_write,
        cloud::hk_write_vdf_file,
        cloud::WriteVdfFileFn
    );
    if d_cloud_enabled.is_none() || d_file_write.is_none() || !cloud::set_cloud_function_ready() {
        d_cloud_enabled = None;
        d_file_write = None;
    }

    let d_legacy_cdkey = pending!(
        legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME,
        &targets.requires_legacy_cdkey,
        legacy_cdkey::hk_requires_legacy_cdkey,
        legacy_cdkey::RequiresLegacyCdKeyFn
    );
    let d_shader = pending!(
        shader::GET_SHADER_CACHE_DEPOT_NAME,
        &targets.get_shader_cache_depot,
        shader::hk_get_shader_cache_depot,
        shader::GetShaderCacheDepotFn
    );
    let d_family = pending!(
        family_lock::GET_LOCKING_ACCOUNT_NAME,
        &targets.get_locking_account,
        family_lock::hk_get_locking_account,
        family_lock::GetLockingAccountFn
    );

    let d_http_start = match &targets.cloud_http {
        Ok(http) => {
            cloud_http::set_windows_layout(http, base);
            let address = base + http.start as usize;
            super::resolve_from_address(
                code,
                cloud_http::HTTP_JOB_START_NAME,
                address,
                cloud_http::hk_http_job_start as cloud_http::HttpJobStartFn,
            )
        }
        Err(error) => {
            warn!(%error, "hook-install: cloud HTTP job start not located");
            None
        }
    };

    let d_spawn = pending!(
        "CUser::SpawnProcess",
        &targets.spawn_process,
        env::hk_spawn_process,
        env::SpawnProcessFn
    );

    let d_ipc_dispatch = pending!(
        game_inject::IPC_DISPATCH_NAME,
        &targets.ipc_dispatch,
        game_inject::hk_ipc_dispatch,
        game_inject::IpcDispatchFn
    );

    let mut results = vec![
        result(dlc::IS_APP_DLC_INSTALLED_NAME, &d_dlc_installed),
        result(dlc::B_IS_DLC_ENABLED_NAME, &d_dlc_enabled),
        result(cloud::IS_CLOUD_ENABLED_NAME, &d_cloud_enabled),
        result(cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_NAME, &d_cloud_account),
        result("CConfigStore::WriteVdfFile", &d_file_write),
        result(legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME, &d_legacy_cdkey),
        result(shader::GET_SHADER_CACHE_DEPOT_NAME, &d_shader),
        result(family_lock::GET_LOCKING_ACCOUNT_NAME, &d_family),
        result(cloud_http::HTTP_JOB_START_NAME, &d_http_start),
        result("CUser::SpawnProcess", &d_spawn),
        result(game_inject::IPC_DISPATCH_NAME, &d_ipc_dispatch),
    ];
    // SAFETY: each process-lifetime detour slot is written once here.
    unsafe {
        results[0].installed = detour::store_and_finalize(
            results[0].name,
            std::ptr::addr_of_mut!(dlc::IS_APP_DLC_INSTALLED_DETOUR),
            d_dlc_installed,
        );
        results[1].installed = detour::store_and_finalize(
            results[1].name,
            std::ptr::addr_of_mut!(dlc::B_IS_DLC_ENABLED_DETOUR),
            d_dlc_enabled,
        );
        results[2].installed = detour::store_and_finalize(
            results[2].name,
            std::ptr::addr_of_mut!(cloud::IS_CLOUD_ENABLED_DETOUR),
            d_cloud_enabled,
        );
        results[3].installed = detour::store_and_finalize(
            results[3].name,
            std::ptr::addr_of_mut!(cloud::IS_CLOUD_ENABLED_FOR_ACCOUNT_DETOUR),
            d_cloud_account,
        );
        results[4].installed = detour::store_and_finalize(
            results[4].name,
            std::ptr::addr_of_mut!(cloud::WRITE_VDF_DETOUR),
            d_file_write,
        );
        results[5].installed = detour::store_and_finalize(
            results[5].name,
            std::ptr::addr_of_mut!(legacy_cdkey::REQUIRES_LEGACY_CDKEY_DETOUR),
            d_legacy_cdkey,
        );
        results[6].installed = detour::store_and_finalize(
            results[6].name,
            std::ptr::addr_of_mut!(shader::GET_SHADER_CACHE_DEPOT_DETOUR),
            d_shader,
        );
        results[7].installed = detour::store_and_finalize(
            results[7].name,
            std::ptr::addr_of_mut!(family_lock::GET_LOCKING_ACCOUNT_DETOUR),
            d_family,
        );
        results[8].installed = detour::store_and_finalize(
            results[8].name,
            std::ptr::addr_of_mut!(cloud_http::HTTP_JOB_START_DETOUR),
            d_http_start,
        );
        results[9].installed = detour::store_and_finalize(
            results[9].name,
            std::ptr::addr_of_mut!(env::SPAWN_PROCESS_DETOUR),
            d_spawn,
        );
        results[10].installed = detour::store_and_finalize(
            results[10].name,
            std::ptr::addr_of_mut!(game_inject::IPC_DISPATCH_DETOUR),
            d_ipc_dispatch,
        );
    }

    crate::capability::set_from_requirements(
        Capability::DlcOverrides,
        &[
            ("cm-interception", cm_ready),
            (results[0].name, results[0].installed),
            (results[1].name, results[1].installed),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::CloudControl,
        &[
            ("cm-interception", cm_ready),
            (results[2].name, results[2].installed),
            ("SetCloudEnabledForApp", cloud::set_cloud_function_ready()),
            (results[4].name, results[4].installed),
        ],
    );
    crate::capability::set_from_requirements(
        Capability::LegacyCdKeyControl,
        &[(results[5].name, results[5].installed)],
    );
    crate::capability::set_from_requirements(
        Capability::ShaderCacheControl,
        &[(results[6].name, results[6].installed)],
    );
    crate::capability::set_from_requirements(
        Capability::FamilyLockBypass,
        &[(results[7].name, results[7].installed)],
    );
    crate::capability::set_from_requirements(
        Capability::CloudHttp,
        &[(results[8].name, results[8].installed)],
    );
    // Windows games load nothing through the spawn environment: SpawnProcess
    // evaluates the launch options, and libraries are injected when the game
    // handshakes with the IPC server.
    crate::capability::set_from_requirements(
        Capability::LaunchEnvironment,
        &[
            (results[9].name, results[9].installed),
            (results[10].name, results[10].installed),
        ],
    );
    results
}
