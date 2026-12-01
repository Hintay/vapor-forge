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
    Capability::Ownership,
    Capability::DepotInjection,
    Capability::PackageInjection,
    Capability::TicketOverrides,
    Capability::SteamIdOverride,
];

/// The whole mapped image of steamclient64.dll.
fn mapped_steamclient() -> Option<(usize, &'static [u8])> {
    let module = crate::platform::LoadedModule::open(c"steamclient64.dll")?;
    let base = module.base();
    // SAFETY: the module stays loaded for the life of the process; its
    // headers are mapped at its base.
    let size = unsafe { image_size(base) }?;
    // SAFETY: SizeOfImage covers the reserved, mapped image of a loaded module.
    let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
    Some((base, bytes))
}

/// `SizeOfImage` from the optional header of the module mapped at `base`.
///
/// # Safety
/// `base` must be the base address of a loaded PE module.
unsafe fn image_size(base: usize) -> Option<usize> {
    let read_u32 = |offset: usize| {
        // SAFETY: the headers of a loaded module are mapped and readable.
        unsafe { std::ptr::read_unaligned((base + offset) as *const u32) }
    };
    let pe = read_u32(0x3c) as usize;
    if read_u32(pe) != u32::from_le_bytes(*b"PE\0\0") {
        return None;
    }
    // SizeOfImage sits 56 bytes into the optional header.
    usize::try_from(read_u32(pe + 24 + 56)).ok()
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

    let targets = match win_targets::resolve(&image) {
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

    if let Ok((_, fields)) = &targets.cnet_packet_init {
        super::super::network::set_packet_layout(*fields);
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
        &targets.check_user_licenses,
        &targets.grow_vector_u32,
        &targets.get_package_info,
    ) {
        (Ok(mark), Ok(check), Ok(grow), Ok(get)) => {
            // SAFETY: each address is the located function of this module, and
            // no hook using them is enabled yet.
            unsafe {
                super::super::package::set_windows_functions(
                    super::super::package::WindowsPackageFunctions {
                        mark_license_as_changed: base + *mark as usize,
                        check_user_licenses: base + *check as usize,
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
    }
    if results[7].installed {
        super::super::package::set_frame_hook_ready();
    }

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

    store_results(MODULE, &results);
    if super::config().runtime.diagnostics {
        log_hook_details(MODULE, &results);
    }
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
    report(
        "CUser::BCheckUserLicensesUpdate",
        &targets.check_user_licenses,
    );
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
