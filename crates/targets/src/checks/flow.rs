//! Body checks for 64-bit builds, arm64 and x86_64 alike.
//!
//! Evidence is read from [`crate::flow`] facts: constants, field offsets and
//! which entry arguments reach which calls. Each check is written once and
//! instantiated for every [`Isa`]; the platform only chooses the
//! `RegisterInternalCallback` shape it hooks.

use super::ipc;
use super::{BodyCheck, Context, Evidence};
use crate::check_params::ParamSpec;
use crate::check_params::ParamSpec as P;
use crate::flow::{Access, Against, Body, Fact, Float, Isa, Op, Origin};

/// Operating system a 64-bit client is built for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Platform {
    Macos,
    Linux,
    Windows,
}

/// The parameters each check reads from its target's entry.
const GET_STEAM_ID: &[ParamSpec] = &[P::window("window")];
const TICKET_EXT_DATA: &[ParamSpec] = &[P::window("window")];
const UPDATE_TICKET: &[ParamSpec] = &[P::window("window")];
const GET_ENCRYPTED_TICKET: &[ParamSpec] = &[P::window("window")];
const TICKET_CHECK: &[ParamSpec] = &[P::window("window")];
const CHECK_APP_OWNERSHIP: &[ParamSpec] = &[
    P::window("window"),
    P::fields("license_fields", 3),
    P::fields("result_fields", 3),
    P::integer("owned_apps"),
];
const GET_SUBSCRIBED_APPS: &[ParamSpec] = &[
    P::window("window"),
    P::integer("package_state"),
    P::integer("license_entry"),
    P::range("package_lookup"),
];
const CCM_RECV_PKT: &[ParamSpec] = &[P::window("window"), P::integer("downstream_slot")];
const GET_SHADER_CACHE_DEPOT: &[ParamSpec] = &[
    P::window("window"),
    P::integer("app_id"),
    P::integer("ready"),
    P::integer("game_type_key"),
    P::integer("shader_depot_key"),
];
const BUILD_DEPOT_DEPENDENCY: &[ParamSpec] = &[
    P::window("window"),
    P::integer("app_manager"),
    P::range("app_state"),
];
const WRITE_VDF_FILE: &[ParamSpec] = &[P::window("window"), P::integer("size_cap")];
const SPAWN_PROCESS: &[ParamSpec] = &[
    P::window("window"),
    P::window("builder_window"),
    P::values("context_sizes"),
];
const BUILD_SPAWN_ENV_BLOCK: &[ParamSpec] = &[P::window("window"), P::values("launch_id_buffers")];
const CUTL_MEMORY_GROW: &[ParamSpec] = &[P::window("window"), P::values("reallocate_slots")];
const GET_PACKAGE_INFO: &[ParamSpec] = &[
    P::window("window"),
    P::integer("root"),
    P::integer("nodes"),
    P::integer("node_size"),
    P::integer("node_key"),
    P::integer("node_value"),
    P::integer("token"),
    P::integer("info_size"),
];
const REMOVE_SITE_LICENSES: &[ParamSpec] = &[P::window("window"), P::integer("license_entry")];
const LOAD_DEPOT_KEY: &[ParamSpec] = &[P::window("window"), P::integer("key_size")];
const SET_ENV_STRING: &[ParamSpec] = &[
    P::window("window"),
    P::integer("name_set"),
    P::integer("hash_flags"),
];
const SET_API_CALL_RESULT: &[ParamSpec] = &[
    P::window("window"),
    P::integer("callback"),
    P::integer("record"),
];
const REGISTER_INTERNAL_CALLBACK_METHOD: &[ParamSpec] = &[
    P::window("window"),
    P::integer("manager"),
    P::integer("callback_id"),
];
const REGISTER_INTERNAL_CALLBACK_WRAPPER: &[ParamSpec] = &[
    P::window("window"),
    P::integer("manager"),
    P::integer("callback_id"),
];
const USER_INTERFACE_INIT: &[ParamSpec] = &[
    P::window("window"),
    P::fields("handles", 2),
    P::integer("interfaces"),
];
const USER_INTERFACE_DESTRUCTOR: &[ParamSpec] = &[P::window("window"), P::integer("interfaces")];
const MARK_LICENSE_CHANGED: &[ParamSpec] = &[
    P::window("window"),
    P::range("changed_set"),
    P::integer("apps"),
    P::integer("node_size"),
    P::integer("node_value"),
];
const WEBSOCKET_SEND_FRAME: &[ParamSpec] = &[P::window("window"), P::fields("header", 2)];
const WEBSOCKET_DELAYED_CLOSE: &[ParamSpec] = &[P::window("window"), P::range("item_size")];
const ADD_WORK_ITEM: &[ParamSpec] = &[P::window("window")];
const GET_LOCKING_ACCOUNT: &[ParamSpec] = &[
    P::window("window"),
    P::range("account"),
    P::integer("root_min"),
    P::integer("node_size"),
    P::integer("node_key"),
    P::integer("lender"),
];
const HTTP_REQUEST_JOB_START: &[ParamSpec] = &[
    P::window("window"),
    P::integer("counter"),
    P::range("start_state"),
    P::integer("request_flags"),
];
const CNET_PACKET_ALLOC: &[ParamSpec] = &[
    P::window("window"),
    P::integer("allocate_slot"),
    P::range("packet_size"),
];
const CNET_PACKET_INIT: &[ParamSpec] = &[P::window("window"), P::range("fields")];
const CNET_PACKET_RELEASE: &[ParamSpec] = &[P::window("window")];
const STEAMUI_RUN_FRAME: &[ParamSpec] = &[P::window("window")];
const FILL_IN_APP_OVERVIEW: &[ParamSpec] = &[
    P::window("window"),
    P::integer("has_bits"),
    P::integer("getters"),
];
const IS_VISIBLE_IN_GAMES_LIST: &[ParamSpec] = &[
    P::window("window"),
    P::integer("app_type"),
    P::integer("predicates"),
];
const BUILD_COMPLETE_APP_OVERVIEW_CHANGE: &[ParamSpec] = &[
    P::window("window"),
    P::integer("overviews"),
    P::integer("full_update"),
    P::integer("has_bits"),
];
const GET_APP_BY_ID: &[ParamSpec] = &[P::window("window")];
const MARK_APP_CHANGE: &[ParamSpec] = &[P::window("window")];
const REPEATED_FIELD_ADD: &[ParamSpec] = &[P::window("window")];
const REPEATED_FIELD_RESERVE: &[ParamSpec] = &[P::window("window")];

const MSVC_BUILD_DEPOT_DEPENDENCY: &[ParamSpec] =
    &[P::window("window"), P::fields("entry_fields", 2)];
const IPC_DISPATCH: &[ParamSpec] = &[P::window("window")];
const GET_OR_ADD_APP_DATA: &[ParamSpec] = &[P::window("window")];
const MARK_UNKNOWN_ENTRIES: &[ParamSpec] = &[P::window("window"), P::integer("unknown_flag")];
const MSVC_GET_SUBSCRIBED_APPS: &[ParamSpec] = &[
    P::window("window"),
    P::integer("package_state"),
    P::integer("license_type"),
];
const MSVC_TICKET_CHECK: &[ParamSpec] = &[P::window("window"), P::integer("record_size")];
const MSVC_MARK_LICENSE_CHANGED: &[ParamSpec] = &[P::window("window"), P::integer("app_count")];
const USER_RUN_FRAME: &[ParamSpec] = &[P::window("window"), P::integer("logon_state")];
const MSVC_SPAWN_PROCESS: &[ParamSpec] = &[P::window("window")];
const GROW_VECTOR_U32: &[ParamSpec] = &[P::window("window"), P::integer("size")];
const MSVC_UPDATE_TICKET: &[ParamSpec] = &[P::window("window"), P::integer("ticket_size")];
const MSVC_TICKET_EXT_DATA: &[ParamSpec] = &[P::window("window"), P::integer("ticket_size")];
const MSVC_REQUIRES_LEGACY_CDKEY: &[ParamSpec] = &[P::window("window")];
const MSVC_GET_APP_BY_ID: &[ParamSpec] = &[P::window("window"), P::integer("entry_flags")];

/// The check tables of one architecture.
struct Tables<I>(std::marker::PhantomData<I>);

macro_rules! steamclient_checks {
    ($isa:ty, $register_internal_callback:expr) => {
        &[
            BodyCheck::new(
                "IClientUserMap::GetSteamID",
                |code, offset, _| ipc::proxy_wrapper::<$isa>(code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientConfigStoreMap::GetUint64",
                |code, offset, _| ipc::config_store::<$isa>(code, offset),
                "store/key/value arguments + uint64 serialization",
            ),
            BodyCheck::new(
                "IClientConfigStoreMap::SetUint64",
                |code, offset, _| ipc::config_store::<$isa>(code, offset),
                "store/key/value arguments + uint64 serialization",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForApp",
                |code, offset, _| ipc::proxy_wrapper::<$isa>(code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::SetCloudEnabledForApp",
                |code, offset, _| ipc::proxy_wrapper::<$isa>(code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForAccount",
                |code, offset, _| ipc::proxy_wrapper::<$isa>(code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientAppManager::IsAppDlcInstalled",
                |code, offset, _| ipc::dlc_installed::<$isa>(code, offset),
                "reads the app and DLC ids",
            ),
            BodyCheck::new(
                "IClientAppManager::BIsDlcEnabled",
                |code, offset, _| ipc::dlc_enabled::<$isa>(code, offset),
                "clears the out flag + compares the app and DLC ids",
            ),
            BodyCheck::new(
                "CSteamEngine::GetAppID",
                |code, offset, _| ipc::member_lookup::<$isa>(code, offset),
                "leaf pipe lookup through this, -1 for a free slot",
            ),
            BodyCheck::new(
                "IClientUser::RequiresLegacyCDKey",
                |code, offset, _| ipc::requires_legacy_cdkey::<$isa>(code, offset),
                "clears the has-key flag",
            ),
            BodyCheck::new(
                "CUser::GetSteamID",
                get_steam_id_evidence::<$isa>,
                "member copy + return",
            )
            .with(GET_STEAM_ID),
            BodyCheck::new(
                "IClientUser::GetAppOwnershipTicketExtendedData",
                ticket_ext_data_evidence::<$isa>,
                "keeps the buffer and out-parameters",
            )
            .with(TICKET_EXT_DATA),
            BodyCheck::new(
                "IClientUser::BUpdateAppOwnershipTicket",
                update_ticket_evidence::<$isa>,
                "keeps the app + tests the stale flag",
            )
            .with(UPDATE_TICKET),
            BodyCheck::new(
                "IClientUser::GetEncryptedAppTicket",
                get_encrypted_ticket_evidence::<$isa>,
                "null check + keeps the arguments",
            )
            .with(GET_ENCRYPTED_TICKET),
            BodyCheck::new(
                "CUser::IsUserSubscribedAppInTicket",
                ticket_check_evidence::<$isa>,
                "status filter + license results",
            )
            .with(TICKET_CHECK),
            BodyCheck::new(
                "CUser::CheckAppOwnership",
                check_app_ownership_evidence::<$isa>,
                "ownership result + license state",
            )
            .with(CHECK_APP_OWNERSHIP),
            BodyCheck::new(
                "CUser::GetSubscribedApps",
                get_subscribed_apps_evidence::<$isa>,
                "args=appid-list flags",
            )
            .with(GET_SUBSCRIBED_APPS),
            BodyCheck::new(
                "CCMConnection::RecvPkt",
                ccm_recv_pkt_evidence::<$isa>,
                "packet wrapper + downstream dispatch",
            )
            .with(CCM_RECV_PKT),
            BodyCheck::new(
                "CShaderCacheManager::GetShaderCacheDepot",
                get_shader_cache_depot_evidence::<$isa>,
                "local app-info shader depot accessor",
            )
            .with(GET_SHADER_CACHE_DEPOT)
            .labelled("CShaderCacheManager::GetShaderCacheDepot accessor"),
            BodyCheck::new(
                "BuildDepotDependency",
                build_depot_dependency_evidence::<$isa>,
                "args=depot dependency",
            )
            .with(BUILD_DEPOT_DEPENDENCY),
            BodyCheck::new(
                "CConfigStore::WriteVdfFile",
                write_vdf_file_evidence::<$isa>,
                "vdf write path",
            )
            .with(WRITE_VDF_FILE),
            BodyCheck::new(
                "CUser::SpawnProcess",
                spawn_process_evidence::<$isa>,
                "spawn process args",
            )
            .with(SPAWN_PROCESS),
            BodyCheck::new(
                "CUser::BuildSpawnEnvBlock",
                build_spawn_env_block_evidence::<$isa>,
                "spawn env builder",
            )
            .with(BUILD_SPAWN_ENV_BLOCK),
            BodyCheck::new(
                "CUtlMemory::Grow",
                cutl_memory_grow_evidence::<$isa>,
                "cutlmemory",
            )
            .with(CUTL_MEMORY_GROW),
            BodyCheck::new(
                "CPackageInfo::GetPackageInfo",
                get_package_info_evidence::<$isa>,
                "package map",
            )
            .with(GET_PACKAGE_INFO)
            .labelled("CPackageInfo::GetPackageInfo package map"),
            BodyCheck::new(
                "CUser::RemoveSiteLicenses",
                remove_site_licenses_evidence::<$isa>,
                "site-license",
            )
            .with(REMOVE_SITE_LICENSES),
            BodyCheck::new(
                "LoadDepotDecryptionKey",
                load_depot_key_evidence::<$isa>,
                "args=depot key buffer",
            )
            .with(LOAD_DEPOT_KEY),
            BodyCheck::derived(
                "SetEnvString",
                set_env_string_evidence::<$isa>,
                set_env_string_detail::<$isa>,
            )
            .with(SET_ENV_STRING),
            BodyCheck::new(
                "CSteamEngine::SetAPICallResult",
                set_api_call_result_evidence::<$isa>,
                "SysV",
            )
            .with(SET_API_CALL_RESULT),
            $register_internal_callback,
            BodyCheck::new(
                "CUserInterface::Init",
                user_interface_init_evidence::<$isa>,
                "owner setup",
            )
            .with(USER_INTERFACE_INIT)
            .labelled("CUserInterface::Init owner setup"),
            BodyCheck::new(
                "CUserInterface::~CUserInterface",
                user_interface_destructor_evidence::<$isa>,
                "owner cleanup",
            )
            .with(USER_INTERFACE_DESTRUCTOR)
            .labelled("CUserInterface destructor owner cleanup"),
            BodyCheck::new(
                "CUser::MarkLicenseAsChanged",
                mark_license_changed_evidence::<$isa>,
                "license",
            )
            .with(MARK_LICENSE_CHANGED),
            BodyCheck::new(
                "CWebSocketConnection::BBuildAndAsyncSendFrame",
                websocket_send_frame_evidence::<$isa>,
                "websocket",
            )
            .with(WEBSOCKET_SEND_FRAME),
            BodyCheck::new(
                "CWebSocketConnection::PostDelayedCloseWorkItem",
                websocket_delayed_close_evidence::<$isa>,
                "CNet",
            )
            .with(WEBSOCKET_DELAYED_CLOSE),
            BodyCheck::new(
                "CWorkThreadPool::AddWorkItem",
                add_work_item_evidence::<$isa>,
                "pool",
            )
            .with(ADD_WORK_ITEM),
            BodyCheck::new(
                "CFamilySharing::GetLockingAccount",
                get_locking_account_evidence::<$isa>,
                "family library lock lookup",
            )
            .with(GET_LOCKING_ACCOUNT),
            BodyCheck::new(
                "CHTTPRequestJob::Start",
                http_request_job_start_evidence::<$isa>,
                "start",
            )
            .with(HTTP_REQUEST_JOB_START),
            BodyCheck::new(
                "CNetPacket::Alloc",
                cnet_packet_alloc_evidence::<$isa>,
                "allocator",
            )
            .with(CNET_PACKET_ALLOC),
            BodyCheck::new(
                "CNetPacket::Init",
                cnet_packet_init_evidence::<$isa>,
                "argument stores into packet fields",
            )
            .with(CNET_PACKET_INIT),
            BodyCheck::new(
                "CNetPacket::Release",
                cnet_packet_release_evidence::<$isa>,
                "refcount decrement",
            )
            .with(CNET_PACKET_RELEASE),
        ]
    };
}

impl<I: Isa> Tables<I> {
    /// macOS hooks the engine method `(engine, handler)`: its callers inline
    /// the global wrapper.
    const MACOS_STEAMCLIENT: &'static [BodyCheck] = steamclient_checks!(
        I,
        BodyCheck::new(
            "CSteamEngine::RegisterInternalCallback",
            register_internal_callback_method_evidence::<I>,
            "two-argument",
        )
        .with(REGISTER_INTERNAL_CALLBACK_METHOD)
        .labelled("CSteamEngine::RegisterInternalCallback method")
    );

    /// Linux hooks the one-argument wrapper `(handler)`, which inlines the
    /// method and uses the global engine.
    const LINUX_STEAMCLIENT: &'static [BodyCheck] = steamclient_checks!(
        I,
        BodyCheck::new(
            "CSteamEngine::RegisterInternalCallback",
            register_internal_callback_wrapper_evidence::<I>,
            "one-argument",
        )
        .with(REGISTER_INTERNAL_CALLBACK_WRAPPER)
        .labelled("CSteamEngine::RegisterInternalCallback wrapper")
    );

    /// MSVC builds: the shared checks where the code agrees, and their own
    /// where it does not.
    const WINDOWS_STEAMCLIENT: &'static [BodyCheck] = &[
        BodyCheck::new(
            "IClientUserMap::GetSteamID",
            |code, offset, _| ipc::proxy_wrapper::<I>(code, offset),
            "this + method hash + serializing call",
        ),
        BodyCheck::new(
            "IClientConfigStoreMap::GetUint64",
            |code, offset, _| ipc::config_store::<I>(code, offset),
            "store/key/value arguments + uint64 serialization",
        ),
        BodyCheck::new(
            "IClientConfigStoreMap::SetUint64",
            |code, offset, _| ipc::config_store::<I>(code, offset),
            "store/key/value arguments + uint64 serialization",
        ),
        BodyCheck::new(
            "IClientRemoteStorageMap::IsCloudEnabledForApp",
            |code, offset, _| ipc::proxy_wrapper::<I>(code, offset),
            "this + method hash + serializing call",
        ),
        BodyCheck::new(
            "IClientRemoteStorageMap::SetCloudEnabledForApp",
            |code, offset, _| ipc::proxy_wrapper::<I>(code, offset),
            "this + method hash + serializing call",
        ),
        BodyCheck::new(
            "IClientRemoteStorageMap::IsCloudEnabledForAccount",
            |code, offset, _| ipc::proxy_wrapper::<I>(code, offset),
            "this + method hash + serializing call",
        ),
        BodyCheck::new(
            "IClientAppManager::IsAppDlcInstalled",
            |code, offset, _| ipc::dlc_installed::<I>(code, offset),
            "reads the app and DLC ids",
        ),
        BodyCheck::new(
            "IClientAppManager::BIsDlcEnabled",
            |code, offset, _| ipc::dlc_enabled::<I>(code, offset),
            "clears the out flag + compares the app and DLC ids",
        ),
        BodyCheck::new(
            "CSteamEngine::GetAppID",
            |code, offset, _| ipc::member_lookup::<I>(code, offset),
            "leaf pipe lookup through this, -1 for a free slot",
        ),
        BodyCheck::new(
            "IClientUser::RequiresLegacyCDKey",
            super::windows::requires_legacy_cdkey::<I>,
            "clears the has-key flag + reads the key",
        )
        .with(MSVC_REQUIRES_LEGACY_CDKEY),
        BodyCheck::new(
            "CUser::GetSteamID",
            get_steam_id_evidence::<I>,
            "member copy + return",
        )
        .with(GET_STEAM_ID),
        BodyCheck::new(
            "IClientUser::GetAppOwnershipTicketExtendedData",
            super::windows::ticket_ext_data::<I>,
            "ticket size checked + out-parameters",
        )
        .with(MSVC_TICKET_EXT_DATA),
        BodyCheck::new(
            "IClientUser::BUpdateAppOwnershipTicket",
            super::windows::update_ticket::<I>,
            "tests the stale flag + looks the ticket up",
        )
        .with(MSVC_UPDATE_TICKET),
        BodyCheck::new(
            "IClientUser::GetEncryptedAppTicket",
            get_encrypted_ticket_evidence::<I>,
            "null check + keeps the arguments",
        )
        .with(GET_ENCRYPTED_TICKET),
        BodyCheck::new(
            "CUser::IsUserSubscribedAppInTicket",
            super::windows::ticket_check::<I>,
            "status filter + ticket records",
        )
        .with(MSVC_TICKET_CHECK),
        BodyCheck::new(
            "CUser::CheckAppOwnership",
            check_app_ownership_evidence::<I>,
            "ownership result + license state",
        )
        .with(CHECK_APP_OWNERSHIP),
        BodyCheck::new(
            "CUser::GetSubscribedApps",
            super::windows::get_subscribed_apps::<I>,
            "license filters + package lookup",
        )
        .with(MSVC_GET_SUBSCRIBED_APPS),
        BodyCheck::new(
            "CCMConnection::RecvPkt",
            ccm_recv_pkt_evidence::<I>,
            "packet wrapper + downstream dispatch",
        )
        .with(CCM_RECV_PKT),
        BodyCheck::new(
            "CShaderCacheManager::GetShaderCacheDepot",
            get_shader_cache_depot_evidence::<I>,
            "local app-info shader depot accessor",
        )
        .with(GET_SHADER_CACHE_DEPOT)
        .labelled("CShaderCacheManager::GetShaderCacheDepot accessor"),
        BodyCheck::new(
            "BuildDepotDependency",
            super::windows::build_depot_dependency::<I>,
            "ownership checks + depot entries",
        )
        .with(MSVC_BUILD_DEPOT_DEPENDENCY),
        BodyCheck::new(
            "CConfigStore::WriteVdfFile",
            super::windows::write_vdf_file::<I>,
            "vdf write size cap",
        )
        .with(WRITE_VDF_FILE),
        BodyCheck::new(
            "CUser::SpawnProcess",
            super::windows::spawn_process::<I>,
            "special-cased apps + launch arguments",
        )
        .with(MSVC_SPAWN_PROCESS),
        BodyCheck::new(
            "CUtlVector<uint32>::GrowVector",
            super::windows::grow_vector_u32::<I>,
            "4-byte elements",
        )
        .with(GROW_VECTOR_U32),
        BodyCheck::new(
            "CPackageInfo::GetPackageInfo",
            get_package_info_evidence::<I>,
            "package map",
        )
        .with(GET_PACKAGE_INFO)
        .labelled("CPackageInfo::GetPackageInfo package map"),
        BodyCheck::new(
            "CUser::RemoveSiteLicenses",
            remove_site_licenses_evidence::<I>,
            "site-license",
        )
        .with(REMOVE_SITE_LICENSES),
        BodyCheck::new(
            "LoadDepotDecryptionKey",
            load_depot_key_evidence::<I>,
            "args=depot key buffer",
        )
        .with(LOAD_DEPOT_KEY),
        BodyCheck::new(
            "CSteamEngine::SetAPICallResult",
            set_api_call_result_evidence::<I>,
            "posts the completion",
        )
        .with(SET_API_CALL_RESULT),
        BodyCheck::new(
            "CSteamEngine::RegisterInternalCallback",
            register_internal_callback_accessor_evidence::<I>,
            "one-argument",
        )
        .with(REGISTER_INTERNAL_CALLBACK_WRAPPER)
        .labelled("CSteamEngine::RegisterInternalCallback wrapper"),
        BodyCheck::new(
            "CUserInterface::Init",
            user_interface_init_evidence::<I>,
            "owner setup",
        )
        .with(USER_INTERFACE_INIT)
        .labelled("CUserInterface::Init owner setup"),
        BodyCheck::new(
            "CUserInterface::~CUserInterface",
            user_interface_destructor_evidence::<I>,
            "owner cleanup",
        )
        .with(USER_INTERFACE_DESTRUCTOR)
        .labelled("CUserInterface destructor owner cleanup"),
        BodyCheck::new(
            "CUser::MarkLicenseAsChanged",
            super::windows::mark_license_changed::<I>,
            "license",
        )
        .with(MSVC_MARK_LICENSE_CHANGED),
        BodyCheck::new(
            "CWebSocketConnection::BBuildAndAsyncSendFrame",
            websocket_send_frame_evidence::<I>,
            "websocket",
        )
        .with(WEBSOCKET_SEND_FRAME),
        BodyCheck::new(
            "CFamilySharing::GetLockingAccount",
            get_locking_account_evidence::<I>,
            "family library lock lookup",
        )
        .with(GET_LOCKING_ACCOUNT),
        BodyCheck::new(
            "CHTTPRequestJob::Start",
            http_request_job_start_evidence::<I>,
            "start",
        )
        .with(HTTP_REQUEST_JOB_START),
        BodyCheck::new(
            "CNetPacket::Init",
            cnet_packet_init_evidence::<I>,
            "argument stores into packet fields",
        )
        .with(CNET_PACKET_INIT),
        BodyCheck::new(
            "CUser::RunFrame",
            super::windows::user_run_frame::<I>,
            "logged-on EMsg 5517",
        )
        .with(USER_RUN_FRAME),
        BodyCheck::new(
            "CIPCServer::ProcessMessage",
            super::windows::ipc_dispatch::<I>,
            "command switch",
        )
        .with(IPC_DISPATCH),
        BodyCheck::new(
            "CAppInfoCache::GetOrAddAppData",
            super::windows::get_or_add_app_data::<I>,
            "app and create arguments",
        )
        .with(GET_OR_ADD_APP_DATA),
        BodyCheck::new(
            "CPICSJobRequestProductInfoUpdate::MarkUnknownEntries",
            super::windows::mark_unknown_entries::<I>,
            "adds and marks unknown apps",
        )
        .with(MARK_UNKNOWN_ENTRIES),
    ];
    const WINDOWS_STEAMUI: &'static [BodyCheck] = &[
        BodyCheck::new(
            "CSteamUIAppController::RunFrame",
            super::windows::ui_run_frame::<I>,
            "app lookup",
        )
        .with(STEAMUI_RUN_FRAME),
        BodyCheck::new(
            "CSteamUIAppController::FillInAppOverview",
            fill_in_app_overview_evidence::<I>,
            "app overview builder",
        )
        .with(FILL_IN_APP_OVERVIEW),
        BodyCheck::new(
            "CSteamApp::IsVisibleInGamesList",
            is_visible_in_games_list_evidence::<I>,
            "visibility",
        )
        .with(IS_VISIBLE_IN_GAMES_LIST),
        BodyCheck::new(
            "CSteamUIAppController::BuildCompleteAppOverviewChange",
            build_complete_app_overview_change_evidence::<I>,
            "CAppOverviewChange layout",
        )
        .with(BUILD_COMPLETE_APP_OVERVIEW_CHANGE),
        BodyCheck::new(
            "CSteamUIAppController::GetAppByID",
            super::windows::get_app_by_id::<I>,
            "app lookup",
        )
        .with(MSVC_GET_APP_BY_ID),
        BodyCheck::new(
            "CUpdateManager::MarkAppChange",
            mark_app_change_evidence::<I>,
            "app change",
        )
        .with(MARK_APP_CHANGE),
        BodyCheck::new(
            "google::protobuf::RepeatedField<uint32>::Add",
            super::windows::repeated_field_add::<I>,
            "repeated field",
        )
        .with(REPEATED_FIELD_ADD),
    ];
    const STEAMUI: &'static [BodyCheck] = &[
        BodyCheck::new(
            "CSteamUIAppController::RunFrame",
            steamui_run_frame_evidence::<I>,
            "ui",
        )
        .with(STEAMUI_RUN_FRAME),
        BodyCheck::new(
            "CSteamUIAppController::FillInAppOverview",
            fill_in_app_overview_evidence::<I>,
            "app overview builder",
        )
        .with(FILL_IN_APP_OVERVIEW),
        BodyCheck::new(
            "CSteamApp::IsVisibleInGamesList",
            is_visible_in_games_list_evidence::<I>,
            "visibility",
        )
        .with(IS_VISIBLE_IN_GAMES_LIST),
        BodyCheck::new(
            "CSteamUIAppController::BuildCompleteAppOverviewChange",
            build_complete_app_overview_change_evidence::<I>,
            "CAppOverviewChange layout",
        )
        .with(BUILD_COMPLETE_APP_OVERVIEW_CHANGE),
        BodyCheck::new(
            "CSteamUIAppController::GetAppByID",
            get_app_by_id_evidence::<I>,
            "app lookup",
        )
        .with(GET_APP_BY_ID),
        BodyCheck::new(
            "CUpdateManager::MarkAppChange",
            mark_app_change_evidence::<I>,
            "app change",
        )
        .with(MARK_APP_CHANGE),
        BodyCheck::new(
            "google::protobuf::RepeatedField<uint32>::Add",
            repeated_field_add_evidence::<I>,
            "repeated field",
        )
        .with(REPEATED_FIELD_ADD),
        BodyCheck::new(
            "google::protobuf::RepeatedField<uint32>::Reserve",
            repeated_field_reserve_evidence::<I>,
            "repeated field",
        )
        .with(REPEATED_FIELD_RESERVE),
    ];
}

/// Checks registered for one library of one platform.
pub(super) fn table<I: Isa>(module: &str, platform: Platform) -> &'static [BodyCheck] {
    match (module, platform) {
        ("steamclient", Platform::Macos) => Tables::<I>::MACOS_STEAMCLIENT,
        ("steamclient", Platform::Linux) => Tables::<I>::LINUX_STEAMCLIENT,
        ("steamclient", Platform::Windows) => Tables::<I>::WINDOWS_STEAMCLIENT,
        ("steamui", Platform::Windows) => Tables::<I>::WINDOWS_STEAMUI,
        ("steamui", _) => Tables::<I>::STEAMUI,
        _ => &[],
    }
}

// ---------------------------------------------------------------------------
// steamclient
// ---------------------------------------------------------------------------

/// `CUser::CheckAppOwnership`: fills the ownership result block through one
/// pointer and walks the owned-app vector.
fn check_app_ownership_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0xA00)?;
    let license = p
        .fields("license_fields", [0x28, 0x30, 0x33])
        .map(|field| field as i64);
    let result = p.fields("result_fields", [0x24, 0x26, 0x35]);
    Some(Evidence::required([
        ("ownership result frame", body.any(Fact::stores_minus_one32)),
        (
            "license accumulator fields",
            body.byte_fields_on_one_base(&[(license[0], 1), (license[1], 1), (license[2], 2)], &[]),
        ),
        (
            "ownership result fields",
            body.byte_fields_on_one_base(&[(license[0], 1)], &result.map(|field| field as i64)),
        ),
        (
            "owned app vector iteration",
            body.has_load(p.offset("owned_apps", 0x10), 4)
                && body.any(|fact| {
                    fact.loads().any(|load| {
                        load.size == 4
                            && load
                                .index
                                .is_some_and(|index| matches!(index.scale, None | Some(4)))
                    })
                }),
        ),
    ]))
}

/// `CUser::GetSubscribedApps(this, apps, max, include_hidden)`: walks the
/// license entries (0x50 bytes, 0x48 in 32-bit builds) and asks the package
/// lookup for their state.
fn get_subscribed_apps_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x300)?;
    let package_state = body
        .positions(|fact| fact.is_load(p.offset("package_state", 0x18), 4))
        .any(|index| body.compared_with(index, 3));
    Some(Evidence::required([
        ("app list capacity kept", body.keeps(2)),
        ("include hidden subscriptions flag", body.keeps(3)),
        ("license vector count", body.vector_count().is_some()),
        (
            "known license entry layout",
            body.scales_by(p.int("license_entry", body.sized(0x50, 0x48)))
                && body.any(|fact| fact.compares_constant(u64::from(u32::MAX))),
        ),
        (
            "package lookup state",
            body.adds_field_offset(p.range("package_lookup", 0x800..0x4000)) && package_state,
        ),
    ]))
}

/// `CCMConnection::RecvPkt(this, packet)`: wraps the packet in receive mode
/// and hands the original packet to the downstream receiver's slot 3.
fn ccm_recv_pkt_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x280)?;
    let factory = body
        .positions(|fact| {
            fact.is_call()
                && fact.argument(0) == Some(Origin::Argument(1))
                && fact.constant_argument(1) == Some(1)
        })
        .next();
    Some(Evidence::required([
        ("CNetPacket argument retained", body.keeps(1)),
        ("wrapper factory call", factory.is_some()),
        (
            "wrapper null check",
            factory.is_some_and(|index| {
                let returned = Origin::Returned(body.facts[index].offset);
                body.follows(index, 3, |fact| {
                    fact.zero_test().is_some_and(|value| value.is(returned))
                })
            }),
        ),
        (
            "original packet downstream virtual dispatch",
            body.any(|fact| {
                fact.virtual_slot() == Some(body.vtable_slot(p.offset("downstream_slot", 3)))
                    && fact.passes_argument(1, 1)
            }),
        ),
    ]))
}

/// `CShaderCacheManager::GetShaderCacheDepot(app_info)`: reads the AppID
/// (+0xC, +8 in 32-bit builds) and looks up the game type, then the shader
/// depot, in the app-info store, once the shader manager is ready (+0x7C,
/// +0x44 in 32-bit builds).
fn get_shader_cache_depot_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x140)?;
    let app_id = Some(Origin::Field(0, p.int("app_id", body.sized(0x0C, 8))));
    let lookup = |key: u64| {
        body.any(|fact| {
            fact.is_direct_transfer()
                && fact.argument(1) == app_id
                && fact.constant_argument(2) == Some(key)
        })
    };
    Some(Evidence::required([
        (
            "shader manager readiness",
            body.positions(|fact| fact.is_load(p.offset("ready", body.sized(0x7C, 0x44)), 4))
                .any(|index| body.compared_with(index, 0)),
        ),
        (
            "game type lookup",
            lookup(p.int("game_type_key", 2)) && body.any(|fact| fact.compares_constant(1)),
        ),
        ("shader depot lookup", lookup(p.int("shader_depot_key", 7))),
    ]))
}

/// `BuildDepotDependency(user, depot, ...)`: opens its profiling scope,
/// checks ownership through the user's app manager (+0xF8, +0x80 in 32-bit
/// builds) and reads the app state.
fn build_depot_dependency_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    // The profiling scope entry or the stack arguments may sit far past the
    // entry.
    let body = p.body::<I>(code, offset, 0x1000)?;
    Some(Evidence::required([
        (
            "self-named profiling scope",
            body.any(|fact| fact.is_call() && fact.constant_argument(1) == Some(4)),
        ),
        (
            "ownership lookup through the app manager",
            body.any(|fact| {
                fact.is_direct_transfer()
                    && fact.argument(0)
                        == Some(Origin::Field(
                            0,
                            p.int("app_manager", body.sized(0xF8, 0x80)),
                        ))
            }),
        ),
        ("ownership result init", body.any(Fact::stores_minus_one32)),
        (
            "app state sub-object",
            body.adds_field_offset(p.range("app_state", body.sized(0xC00..0x3000, 0x800..0x2000))),
        ),
        // A three-argument sibling shares the scope, the ownership call and
        // the app state read; this one takes eight arguments.
        ("eight-argument entry", body.keeps(7)),
    ]))
}

/// `CConfigStore::WriteVdfFile`: rejects files over 100 MiB, then forwards
/// all six arguments to the writer with the write flag set.
fn write_vdf_file_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x140)?;
    let size_cap = writes_size_capped(&body, p);
    let forward = body
        .positions(|fact| {
            fact.is_direct_transfer()
                && (0..6).all(|position| {
                    fact.argument(position) == Some(Origin::Argument(position as u8))
                })
        })
        .next();
    // The seventh argument goes on the stack.
    let write_flag = |fact: &Fact| {
        fact.stores().any(|store| {
            store.stack.is_some_and(|displacement| displacement < 0x10)
                && store.value.is(Origin::Constant(1))
        })
    };
    Some(Evidence::required([
        ("write size cap", size_cap),
        ("known VDF writer layout", forward.is_some()),
        (
            "write flag argument",
            forward.is_some_and(|index| body.precedes(index, 12, write_flag)),
        ),
    ]))
}

/// Whether the size (argument 5) is compared with the 100 MiB cap, as
/// `size > cap` or `size >= cap + 1`.
pub(super) fn writes_size_capped(body: &Body, p: &Context) -> bool {
    let limit = p.int("size_cap", 0x0640_0000);
    let cap = |value: Option<u64>| value.is_some_and(|value| value == limit || value == limit + 1);
    body.any(|fact| match fact.compare {
        Some(compare) => match compare.right {
            Against::Constant(value) => compare.left.is(Origin::Argument(5)) && cap(Some(value)),
            Against::Value(right) => {
                (compare.left.is(Origin::Argument(5)) && cap(right.constant()))
                    || (right.is(Origin::Argument(5)) && cap(compare.left.constant()))
            }
            Against::Bits(_) => false,
        },
        None => false,
    })
}

/// `CUser::SpawnProcess`: allocates the launch context, checks the game id
/// type and calls the environment builder.
fn spawn_process_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x500)?;
    // The context's size differs between builds, but its "no value" sentinel
    // is always the last pointer-sized slot, so size and sentinel are
    // matched as a pair.
    let sizes = p.values("context_sizes", body.sized(&[0xC8, 0x68], &[0x94, 0x4C]));
    let context = sizes.iter().any(|&size| {
        body.positions(|fact| fact.is_call() && fact.constant_argument(0) == Some(size))
            .any(|index| {
                let allocated = Origin::Returned(body.facts[index].offset);
                let sentinel = size as i64 - i64::from(body.pointer);
                body.facts[index + 1..].iter().take(48).any(|fact| {
                    fact.stores_minus_one32()
                        && fact
                            .stores()
                            .any(|store| store.base.is(allocated) && store.displacement == sentinel)
                })
            })
    });
    // The type is the top byte of the 32-bit account half, masked, shifted
    // down or extracted as a bitfield.
    let type_bits = |fact: &Fact| {
        fact.arith(Op::Shr, 24)
            || fact.arith.is_some_and(|arith| {
                matches!(arith.op, Op::Extract(_)) && arith.immediate == Some(24)
            })
    };
    let discriminator = (body
        .any(|fact| fact.arith(Op::And, 0xFF00_0000) || fact.arith(Op::Shr, 24))
        && body.has_constant(0x0200_0000))
        || body
            .positions(type_bits)
            .any(|index| body.follows(index, 3, |fact| fact.compares_constant(2)));
    let mut evidence = Evidence::required([
        ("known spawn argument layout", body.keeps(0)),
        ("game id discriminator", discriminator),
        ("launch context allocation", context),
    ]);
    // The builder is known by its own check, which is costly to run on
    // every callee, so only a body that matches otherwise is searched. Some
    // builds construct more launch data first, so the call sits further in.
    if evidence.is_complete() {
        let whole = p.body_within::<I>(code, offset, p.window_of("builder_window", 0x800))?;
        let mut callees: Vec<usize> = whole.facts.iter().filter_map(Fact::target).collect();
        callees.sort_unstable();
        callees.dedup();
        evidence.require(
            "environment block builder call",
            callees
                .into_iter()
                .any(|callee| p.accepts("CUser::BuildSpawnEnvBlock", code, callee)),
        );
    }
    Some(evidence)
}

/// `CUser::BuildSpawnEnvBlock`: keeps its trailing flag pointers, formats the
/// Steam launch id into a fixed buffer and appends entries to the
/// environment vector.
fn build_spawn_env_block_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x1600)?;
    // The flag pointers arrive in the last two argument registers.
    let last = I::ARGUMENTS.len() as u8 - 1;
    let flags = body.keeps(last - 1) && body.keeps(last);
    let buffers = p.values("launch_id_buffers", &[0x400, 0x1000]);
    Some(Evidence::required([
        ("known spawn environment layout", flags),
        (
            "Steam launch id formatting",
            body.any(|fact| {
                fact.is_direct_transfer()
                    && (1..4).any(|position| {
                        fact.constant_argument(position)
                            .is_some_and(|size| buffers.contains(&size))
                    })
            }),
        ),
        (
            "env vector append",
            body.any(|fact| {
                fact.is_direct_transfer()
                    && (2..4).any(|position| {
                        fact.constant_argument(position)
                            .is_some_and(|value| value as u32 == u32::MAX)
                    })
            }),
        ),
    ]))
}

/// `CUtlMemory<uint32>::Grow(memory, count)`: grows the allocation count
/// through the 4-byte growth policy and reallocates through the global
/// allocator. The memory is `{ pointer, allocation count, grow size }`.
fn cutl_memory_grow_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x180)?;
    let count = i64::from(body.pointer);
    let reallocate: Vec<_> = p
        .values("reallocate_slots", &[5, 6])
        .into_iter()
        .map(|slot| body.vtable_slot(slot as i64))
        .collect();
    Some(Evidence::required([
        ("CUtlMemory receiver save", body.keeps(0)),
        (
            "allocation count/capacity loads",
            body.any(|fact| fact.loads_from_argument(0, count + 4, 4))
                && body.any(|fact| fact.loads_from_argument(0, count, 4)),
        ),
        (
            "u32 element size",
            body.any(|fact| fact.is_call() && fact.constant_argument(3) == Some(4)),
        ),
        (
            "allocation count store",
            body.any(|fact| fact.stores_to_argument(0, count, 4)),
        ),
        (
            "allocator reallocation",
            body.any(|fact| {
                fact.virtual_slot()
                    .is_some_and(|slot| reallocate.contains(&slot))
            }),
        ),
        (
            "allocation pointer store",
            body.any(|fact| fact.stores_to_argument(0, 0, body.pointer)),
        ),
    ]))
}

/// `CPackageInfo::GetPackageInfo(map, package_id, access_token)`: a lookup in
/// the package map's red-black tree that creates a missing info and
/// refreshes its 64-bit access token at +8. In 64-bit builds the root is at
/// +0x20 and 32-byte nodes at +0x38 hold the info at +0x18, for a 0xA0-byte
/// info; 32-bit builds put the root at +0x18 and 24-byte nodes at +0x2C
/// holding it at +0x14, for a 0x78-byte info. Nodes are keyed at +0x10.
fn get_package_info_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x240)?;
    let root_field = p.offset("root", body.sized(0x20, 0x18));
    let nodes = p.offset("nodes", body.sized(0x38, 0x2C));
    let node_size = p.int("node_size", body.sized(0x20, 0x18));
    let node_key = p.offset("node_key", 0x10);
    let node_value = p.offset("node_value", body.sized(0x18, 0x14));
    let token_field = p.offset("token", 8);
    let root = body
        .positions(|fact| fact.argument_field_load(0, 4) == Some(root_field))
        .any(|index| body.compared_with(index, u64::from(u32::MAX)));
    // A 32-bit build moves the token's two halves through a vector register.
    let token = |access: &Access| {
        access.displacement == token_field
            && access.size == 8
            && (access.float || access.value.is(Origin::Argument(2)))
    };
    // Read whole, or as two halves.
    let reads_token = body.any(|fact| fact.compares_argument(2))
        || body.any(|fact| {
            fact.loads()
                .any(|load| load.displacement == token_field && load.size == 8)
        })
        || (body.has_load(token_field, 4) && body.has_load(token_field + 4, 4));
    let access_token = body.keeps(2)
        && reads_token
        && body.any(|fact| fact.stores().any(token) || fact.passes_argument(1, 2));
    let key_compare = body
        .positions(|fact| fact.is_load(node_key, 4))
        .any(|index| body.compares_load_with_argument(index, 3, 1));
    let info_size = p.int("info_size", body.sized(0xA0, 0x78));
    Some(Evidence::required([
        ("tree root sentinel", root),
        (
            "tree nodes",
            body.any(|fact| fact.loads_from_argument(0, nodes, body.pointer))
                && body.scales_by(node_size),
        ),
        ("package id key", key_compare),
        (
            "package info value",
            body.has_load(node_value, body.pointer),
        ),
        (
            "package info allocation",
            body.any(|fact| fact.is_call() && fact.constant_argument(0) == Some(info_size)),
        ),
        ("access token check and update", access_token),
    ]))
}

/// `CUser::RemoveSiteLicenses(user)`: drops site licenses from the license
/// vector one entry at a time, then rebuilds the license cache and sends the
/// change.
fn remove_site_licenses_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x180)?;
    let count = body.vector_count();
    let calls_on_this: Vec<usize> = body
        .facts
        .iter()
        .filter(|fact| fact.is_direct_transfer() && fact.argument(0) == Some(Origin::Argument(0)))
        .filter_map(Fact::target)
        .collect();
    let rebuild_and_notify = calls_on_this.windows(2).any(|pair| pair[0] != pair[1]);
    Some(Evidence::required([
        ("license vector walk", count.is_some()),
        (
            "license entries",
            body.scales_by(p.int("license_entry", body.sized(0x50, 0x48))),
        ),
        (
            "license count decrement",
            count.is_some_and(|field| {
                body.any(|fact| fact.argument_field_store(0, 4) == Some(field))
            }),
        ),
        ("cache rebuild and change notification", rebuild_and_notify),
    ]))
}

/// `LoadDepotDecryptionKey(depot, ..., key)`: reserves a 0x80-byte key
/// buffer, reads the key through the config store and sets the buffer's put
/// position to what was read.
fn load_depot_key_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x140)?;
    let key_size = p.int("key_size", 0x80);
    Some(Evidence::required([
        (
            "key buffer reservation",
            body.any(|fact| {
                fact.passes_argument(0, 2) && fact.constant_argument(1) == Some(key_size)
            }),
        ),
        (
            "config-store read",
            body.any(|fact| {
                fact.is_indirect_call()
                    && fact.constant_argument(1) == Some(1)
                    && fact.constant_argument(4) == Some(key_size)
            }),
        ),
        (
            "put position",
            body.any(|fact| fact.passes_argument(0, 2) && fact.constant_argument(1) == Some(0)),
        ),
    ]))
}

/// `SetEnvString`: copies name and value into strings and inserts them into
/// the env map. The writer took `(env, name, value)` and later grew a mode and
/// a separator, `(env, name, value, mode, separator)`; the older one instead
/// first drops the name from the set at `env + 0x60`.
fn set_env_string_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    if hashes_name_in_place(&body, p) {
        // `(env_map, name, value)`: walks the map here instead of building
        // the entry in a string object.
        return Some(Evidence::required([
            (
                "name and value checked and kept",
                (1..=2).all(|argument| body.tests_argument(argument) && body.keeps(argument)),
            ),
            (
                "env map entry count",
                body.positions(|fact| fact.argument_field_load(0, 4).is_some())
                    .any(|index| body.compared_with(index, 0)),
            ),
        ]));
    }
    let drops_existing_name = body.any(|fact| {
        fact.is_call()
            && fact.argument(0) == Some(Origin::ArgumentPlus(0, p.int("name_set", 0x60)))
            && matches!(fact.argument(1), Some(Origin::Stack(slot))
                if fact.slot(slot) == Some(Origin::Argument(1)))
    });
    // A copy into a string object in this frame.
    let copied = |argument: u8| {
        body.any(|fact| {
            fact.passes_argument(1, argument) && matches!(fact.argument(0), Some(Origin::Stack(_)))
        })
    };
    Some(Evidence::required([
        ("name and value copies", copied(1) && copied(2)),
        (
            "known writer ABI",
            takes_mode_and_separator(&body) || drops_existing_name,
        ),
        (
            "insertion into the env map",
            body.any(|fact| {
                fact.is_direct_transfer()
                    && matches!(
                        fact.argument(0),
                        Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
                    )
            }),
        ),
    ]))
}

fn set_env_string_detail<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<&'static str> {
    let body = p.body::<I>(code, offset, 0x200)?;
    Some(if takes_mode_and_separator(&body) {
        "env map insertion, mode and separator"
    } else if hashes_name_in_place(&body, p) {
        "env map insertion, name hashed in place"
    } else {
        "env map insertion, name and value"
    })
}

/// The name hashed in place for the map lookup: `(name, length, 0x417, 1)`.
fn hashes_name_in_place(body: &Body, p: &Context) -> bool {
    let flags = p.int("hash_flags", 0x417);
    body.any(|fact| {
        fact.is_direct_transfer()
            && fact.argument(0) == Some(Origin::Argument(1))
            && fact.constant_argument(2) == Some(flags)
            && fact.constant_argument(3) == Some(1)
    })
}

fn takes_mode_and_separator(body: &Body) -> bool {
    body.keeps(3) && body.keeps(4)
}

/// `CSteamEngine::SetAPICallResult(engine, context, api_call, pipe, payload,
/// size, callback)`: records a result in the call-result map (0x38-byte
/// records, 0x30 in 32-bit builds) keyed by the API call and queues the
/// completion callback 703.
fn set_api_call_result_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let window = p.limit(offset, p.window(0x800));
    let callback = p.int("callback", 703);
    // Every caller of the result map is a candidate; few of them queue the
    // callback, so it is looked for before tracing.
    if !I::mentions_constant(code, offset, window, callback) {
        return Some(Evidence::required([("completion callback", false)]));
    }
    let body = Body::new::<I>(code, offset, window)?;
    Some(Evidence::required([
        ("API call key kept", body.keeps(2)),
        (
            "result records",
            body.scales_by(p.int("record", body.sized(0x38, 0x30))),
        ),
        ("completion callback", body.has_constant(callback)),
        (
            "payload, size and callback arguments",
            body.keeps(4) && body.keeps(5) && body.keeps(6),
        ),
    ]))
}

/// `CSteamEngine::RegisterInternalCallback(engine, handler)`: rejects a
/// handler with a manager already set or a negative callback ID, appends it to
/// the pending list under the engine lock and stores the engine in it.
fn register_internal_callback_method_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    register_internal_callback::<I>(code, offset, p, 1, true, |origin| {
        matches!(
            origin,
            Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
        )
    })
}

/// The global `RegisterInternalCallback(handler)` wrapper with the method
/// inlined: the same checks against the global engine.
fn register_internal_callback_wrapper_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    register_internal_callback::<I>(code, offset, p, 0, true, |origin| {
        matches!(origin, Some(Origin::Address(_)))
    })
}

/// The MSVC `RegisterInternalCallback(handler)` takes the engine from its
/// accessor, the first call, and locks it through an imported function.
fn register_internal_callback_accessor_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x240)?;
    let accessor = body.facts.iter().find(|fact| fact.is_call())?.offset;
    register_internal_callback::<I>(code, offset, p, 0, false, move |origin| {
        origin == Some(Origin::Returned(accessor))
    })
}

/// The handler's manager is at +0x10 and its callback ID at +0x18, +8 and
/// +0xC in 32-bit builds.
fn register_internal_callback<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
    handler: u8,
    direct_lock: bool,
    is_engine: impl Fn(Option<Origin>) -> bool,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x240)?;
    let manager = p.offset("manager", body.sized(0x10, 8));
    let callback = p.offset("callback_id", body.sized(0x18, 0xC));
    Some(Evidence::required([
        ("null handler check", body.tests_argument(handler)),
        (
            "null manager field check",
            body.positions(|fact| fact.loads_from_argument(handler, manager, body.pointer))
                .any(|index| body.compared_with(index, 0)),
        ),
        (
            "nonnegative callback ID check",
            body.positions(|fact| fact.loads_from_argument(handler, callback, 4))
                .any(|index| body.compared_with(index, 0) || body.gated(index, 2)),
        ),
        (
            "engine lock",
            body.any(|fact| {
                (fact.is_direct_transfer() || (!direct_lock && fact.is_call()))
                    && is_engine(fact.argument(0))
            }),
        ),
        (
            "pending handler insertion",
            body.any(|fact| {
                fact.stores().any(|store| {
                    store.index.is_some()
                        && store.size == body.pointer
                        && store.value.is(Origin::Argument(handler))
                })
            }),
        ),
        (
            "engine written to handler",
            body.any(|fact| {
                fact.stores().any(|store| {
                    store.size == body.pointer
                        && store.argument_field(handler) == Some(manager)
                        && is_engine(store.value.origin)
                })
            }),
        ),
    ]))
}

/// `CUserInterface::Init(owner, user, pipe)`: stores the handles and builds
/// every client interface into the owner.
fn user_interface_init_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0xC00)?;
    let [user, pipe] = p.fields("handles", [4, 8]).map(|field| field as i64);
    let interfaces = p.count("interfaces", 8);
    let handle = |field: i64, argument: u8| {
        body.any(|fact| fact.stores_into_argument(0, field, 4, Origin::Argument(argument)))
    };
    // GCC packs both handles into one vector store at the first.
    let packed = body.any(|fact| {
        fact.stores()
            .any(|store| store.size == 8 && store.argument_field(0) == Some(user))
    }) && body.keeps(1)
        && body.keeps(2);
    let calls = body.count(|fact| fact.is_call() && fact.target().is_some());
    Some(Evidence::required([
        ("owner preserved", body.keeps(0)),
        (
            "user and pipe stored in owner",
            (handle(user, 1) && handle(pipe, 2)) || packed,
        ),
        ("multiple interface constructors", calls >= interfaces),
        (
            "constructor results stored in owner",
            body.owner_pointer_stores(false) >= interfaces,
        ),
    ]))
}

/// `CUserInterface::~CUserInterface(owner)`: once the owner's refcount is
/// zero, releases every interface and clears its slot.
fn user_interface_destructor_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0xC00)?;
    let interfaces = p.count("interfaces", 8);
    Some(Evidence::required([
        ("owner preserved", body.keeps(0)),
        (
            "owner refcount gate",
            body.positions(|fact| fact.loads_from_argument(0, 0, 4))
                .any(|index| body.compared_with(index, 0)),
        ),
        (
            "multiple owner interface loads",
            body.pointer_fields_read(0) >= interfaces,
        ),
        (
            "multiple interface releases",
            body.count(Fact::is_call) >= interfaces,
        ),
        (
            "released owner members cleared",
            body.owner_pointer_stores(true) >= interfaces,
        ),
    ]))
}

/// `CUser::MarkLicenseAsChanged(user, package_id, added)`: records the
/// package in the user's changed-license set, promoting an existing entry to
/// added, then marks every app of the package as changed through the package
/// map. The package's app vector is at +0x40, +0x38 in 32-bit builds.
fn mark_license_changed_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x300)?;
    let spilled = |argument: u8, size: u8| {
        body.facts.iter().flat_map(Fact::stores).find_map(|store| {
            (store.size == size && store.value.is(Origin::Argument(argument)))
                .then(|| store.address())
                .flatten()
                .and_then(|address| match address {
                    Origin::Stack(slot) => Some(slot),
                    _ => None,
                })
        })
    };
    // Spilled, or passed on the stack in its own slot.
    let package_slot = spilled(1, 4).or_else(|| {
        body.facts
            .first()?
            .slots
            .iter()
            .find_map(|&(slot, origin)| (slot > 0 && origin == Origin::Argument(1)).then_some(slot))
    });
    // set.Find/Insert(&user->changed_licenses, &package_id, ...); a 32-bit
    // build may pass a result pointer first.
    let changed = p.range("changed_set", 0x1000..0x4000);
    let set_call = package_slot.is_some_and(|slot| {
        body.any(|fact| {
            fact.is_direct_transfer()
                && (0..2).any(|first| {
                    matches!(
                        fact.argument(first),
                        Some(Origin::ArgumentPlus(0, field)) if changed.contains(&field)
                    ) && fact.argument(first + 1) == Some(Origin::Stack(slot))
                })
        })
    });
    let apps = p.offset("apps", body.sized(0x40, 0x38));
    Some(Evidence::required([
        (
            "package ID and added-state spills",
            package_slot.is_some() && (spilled(2, 1).is_some() || body.keeps(2)),
        ),
        ("changed-license set update", set_call),
        (
            "added-state promotion",
            body.any(|fact| {
                fact.stores().any(|store| {
                    store.size == 1
                        && (store.stack.is_some()
                            || matches!(store.address(), Some(Origin::Stack(_))))
                        && store.value.is(Origin::Constant(1))
                })
            }),
        ),
        (
            // Inline in some builds, a call with the package ID in others.
            "package map lookup",
            body.any(|fact| fact.is_direct_transfer() && fact.passes_argument(1, 1))
                || (body.scales_by(p.int("node_size", body.sized(0x20, 0x18)))
                    && body.has_load(p.offset("node_value", body.sized(0x18, 0x14)), body.pointer)),
        ),
        (
            "package app iteration",
            body.has_load(apps, body.pointer)
                && body.has_load(apps + i64::from(body.pointer) + 8, 4),
        ),
    ]))
}

/// `CWebSocketConnection::BBuildAndAsyncSendFrame(conn, opcode, data, len)`:
/// builds the 14-byte frame header (FIN | opcode, then a 7-bit, 16-bit or
/// 64-bit length) and masks the payload with a big-endian key.
fn websocket_send_frame_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x300)?;
    let [header, capacity] = p.fields("header", [0x0E, 0x40]);
    Some(Evidence::required([
        (
            "websocket open-state check",
            body.field_compared_on_argument(0, 2),
        ),
        (
            "opcode, data and length kept",
            body.keeps(1) && body.keeps(2) && body.keeps(3),
        ),
        (
            "websocket frame header buffer",
            body.any(|fact| {
                fact.is_call()
                    && fact.constant_argument(2) == Some(header)
                    && fact.constant_argument(3) == Some(capacity)
            }),
        ),
        (
            // FIN set on the opcode byte, as a byte or sign-extended mask.
            "websocket opcode encoding",
            body.any(|fact| {
                fact.arith.is_some_and(|arith| {
                    arith.op == Op::Or && arith.immediate.is_some_and(|value| value as u8 == 0x80)
                })
            }),
        ),
        (
            "16-bit length limit",
            body.has_constant(0x1_0000) || body.has_constant(0xFFFF) || body.has_constant(0xFFFE),
        ),
        ("masking key byte order", body.any(|fact| fact.byte_swap)),
    ]))
}

/// `CWebSocketConnection::PostDelayedCloseWorkItem(conn)`: checks the
/// connection state, allocates a delayed close work item and posts it to the
/// global pool.
fn websocket_delayed_close_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    // The freshly allocated item is what reaches the pool, after the
    // connection's ID has been read for it.
    let item = p.range("item_size", 0x40..0x1001);
    let posted = body
        .positions(|fact| {
            fact.is_call()
                && fact
                    .constant_argument(0)
                    .is_some_and(|size| item.contains(&size))
        })
        .any(|allocation| {
            let allocated = Some(Origin::Returned(body.facts[allocation].offset));
            let tail = allocation + 1;
            body.facts[tail..].iter().enumerate().any(|(index, fact)| {
                fact.is_direct_transfer()
                    && fact.argument(1) == allocated
                    && fact.argument(0) != allocated
                    && body.facts[tail..tail + index]
                        .iter()
                        .any(|load| load.argument_field_load(0, 4).is_some())
            })
        });
    Some(Evidence::required([
        (
            "connection state gates",
            body.field_compared_on_argument(0, 2) && body.byte_gate_on_argument(0),
        ),
        ("close item built for the connection and posted", posted),
        (
            "pool global load",
            body.any(|fact| {
                fact.loads().any(|load| {
                    load.size == body.pointer
                        && matches!(load.base.origin, Some(Origin::Address(_)))
                })
            }),
        ),
    ]))
}

/// `CWorkThreadPool::AddWorkItem(pool, item)`: gates on the pool's state and
/// capacity and the item's state, then enqueues under the pool lock.
fn add_work_item_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    let pool_fields = {
        let mut fields = body
            .facts
            .iter()
            .flat_map(|fact| fact.accesses.iter())
            .filter_map(|access| access.argument_field(0))
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields.dedup();
        fields
    };
    Some(Evidence::required([
        ("pool and item arguments", body.keeps(0) && body.keeps(1)),
        ("pool state gates", body.byte_gates_on_argument(0) >= 2),
        (
            // Queued items against the pool's limit, then a count against 3.
            "pool capacity fields",
            body.compares_argument_fields(0, 4) && body.field_compared_on_argument(0, 3),
        ),
        ("item state checks", body.byte_gate_on_argument(1)),
        (
            "enqueue synchronization",
            pool_fields.len() >= 2
                && body.any(|fact| {
                    fact.is_direct_transfer()
                        && matches!(fact.argument(0), Some(Origin::ArgumentPlus(0, _)))
                }),
        ),
        (
            "pool virtual call",
            body.any(|fact| {
                fact.is_indirect_call() && fact.argument(0) == Some(Origin::Argument(0))
            }),
        ),
    ]))
}

/// `CFamilySharing::GetLockingAccount(sharing, app)`: looks the app up in
/// the lock tree (nodes of 0x38 bytes, 0x2C in 32-bit builds, keyed at
/// +0x10) and returns the account holding the lock, or 0 when a lender is
/// free (+0x1C, +0x18 in 32-bit builds) or the holder is this account.
fn get_locking_account_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x180)?;
    // The account at `this + 0x100..0x1000`, read directly (GCC may use an
    // unaligned 8-byte load) or through a pointer to the field, compared
    // with the holder.
    let account = p.offsets("account", 0x100..0x1000);
    let root = p.offset("root_min", 0x1000);
    // MSVC addresses the lender count from the node's value at +0x18.
    let lender = if p.windows() {
        4
    } else {
        body.sized(0x1C, 0x18)
    };
    let account_field = |fact: &Fact| {
        [4, 8].into_iter().any(|size| {
            fact.argument_field_load(0, size)
                .is_some_and(|field| account.contains(&field))
        })
    };
    let self_account = body.positions(account_field).any(|index| {
        body.facts[index].compares_values().is_some()
            || body.follows(index, 3, |fact| fact.compares_values().is_some())
    });
    Some(Evidence::required([
        (
            "lock tree root",
            body.positions(|fact| {
                fact.argument_field_load(0, 4)
                    .is_some_and(|field| field >= root)
            })
            .any(|index| body.compared_with(index, u64::from(u32::MAX))),
        ),
        (
            "lock nodes",
            body.scales_by(p.int("node_size", body.sized(0x38, 0x2C))),
        ),
        (
            "app key",
            body.positions(|fact| fact.is_load(p.offset("node_key", 0x10), 4))
                .any(|index| body.compares_load_with_argument(index, 3, 1)),
        ),
        (
            "available lender check",
            body.positions(|fact| fact.is_load(p.offset("lender", lender), 4))
                .any(|index| body.compared_with(index, 0)),
        ),
        ("self account comparison", self_account),
    ]))
}

/// `CHTTPRequestJob::Start(manager, job, request)`: counts the manager's
/// outstanding jobs in a 64-bit counter (+0x40, +0x38 in 32-bit builds),
/// reads the job's start state and sets its request flags (+0x52, +0x46).
fn http_request_job_start_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x280)?;
    let counter = p.offset("counter", body.sized(0x40, 0x38));
    let accessed = |kind: fn(&Access) -> bool, at: i64, size: u8, float: bool| {
        body.any(|fact| {
            fact.accesses.iter().any(|access| {
                kind(access)
                    && access.size == size
                    && access.float == float
                    && access.argument_field(0) == Some(at)
            })
        })
    };
    let updated = |at: i64, size: u8, float: bool| {
        accessed(Access::is_load, at, size, float) && accessed(Access::is_store, at, size, float)
    };
    // Whole in a register or a vector register, or as two words with a
    // carry.
    let increment = (updated(counter, 8, false) && body.any(|fact| fact.arith(Op::Add, 1)))
        || updated(counter, 8, true)
        || (updated(counter, 4, false)
            && updated(counter + 4, 4, false)
            && body.any(|fact| fact.arith(Op::Add, 1)));
    // 0x88 or 0x90 depending on the build, 0x60 in 32-bit builds.
    let start = p.offsets("start_state", body.sized(0x80..0xA1, 0x58..0x69));
    Some(Evidence::required([
        ("manager and job arguments", body.keeps(0) && body.keeps(1)),
        ("request argument preservation", body.keeps(2)),
        ("manager outstanding increment", increment),
        (
            "job start field",
            body.any(|fact| {
                fact.argument_field_load(1, body.pointer)
                    .is_some_and(|field| start.contains(&field))
            }),
        ),
        (
            "job request flags",
            body.any(|fact| {
                fact.stores_to_argument(1, p.offset("request_flags", body.sized(0x52, 0x46)), 1)
            }),
        ),
    ]))
}

/// `CNetPacket::Alloc`: allocates the packet through the global allocator
/// interface and constructs it in place.
fn cnet_packet_alloc_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x80)?;
    let slot = body.vtable_slot(p.offset("allocate_slot", 5));
    let packet = p.range("packet_size", 0x20..0x200);
    let allocation = body
        .positions(|fact| {
            fact.virtual_slot() == Some(slot)
                && fact
                    .constant_argument(1)
                    .is_some_and(|size| packet.contains(&size))
        })
        .next();
    Some(Evidence::required([
        (
            "allocator interface call with the packet size",
            allocation.is_some(),
        ),
        (
            "constructor on the new packet",
            allocation.is_some_and(|index| {
                let allocated = Some(Origin::Returned(body.facts[index].offset));
                body.facts[index + 1..]
                    .iter()
                    .any(|fact| fact.is_direct_transfer() && fact.argument(0) == allocated)
            }),
        ),
    ]))
}

/// `CNetPacket::Init(packet, conn_id, data, size, owned_data, add_ref)`:
/// stores its arguments straight into the packet.
fn cnet_packet_init_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    let fields = p.offsets("fields", 0..0x100);
    let stored = |argument: u8, size: u8| {
        body.any(|fact| {
            fact.stores().any(|store| {
                store.size == size
                    && store
                        .argument_field(0)
                        .is_some_and(|field| fields.contains(&field))
                    && store.value.is(Origin::Argument(argument))
            })
        })
    };
    Some(Evidence::required([
        ("connection ID field", stored(1, 4)),
        ("data pointer field", stored(2, body.pointer)),
        ("data size field", stored(3, 4)),
        ("owned data field", stored(4, body.pointer)),
    ]))
}

/// `CNetPacket::Release(packet)`: decrements the refcount first thing and
/// frees the packet when it reaches zero.
fn cnet_packet_release_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x40)?;
    let head: Vec<&Fact> = body.without_frame().take(6).collect();
    let tested = |fact: &Fact| fact.conditional || fact.compare.is_some();
    // A decrement in memory and a branch on the result, or a load,
    // decrement and store of the same field.
    let decrement = head.windows(2).any(|pair| {
        let [update, branch] = pair else { return false };
        update.decrements() && update.argument_field_store(0, 4).is_some() && tested(branch)
    }) || head.windows(4).any(|window| {
        let [load, sub, store, branch] = window else {
            return false;
        };
        let Some(field) = load.argument_field_load(0, 4) else {
            return false;
        };
        sub.decrements()
            && store.argument_field_store(0, 4) == Some(field)
            && (tested(branch) || tested(store))
    });
    Some(Evidence::required([(
        "refcount decrement and zero test",
        decrement,
    )]))
}

// ---------------------------------------------------------------------------
// CUser's IClientUser implementations
// ---------------------------------------------------------------------------

/// `CUser::GetSteamID` returns one 64-bit member read through `this`, which
/// a secondary-base entry adjusts within the displacement.
fn get_steam_id_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x40)?;
    let facts: Vec<&Fact> = body.without_frame().collect();
    if I::RESULT_AFTER_THIS {
        return Some(Evidence::required([(
            "member copy and return",
            copies_member_through_result::<I>(&facts),
        )]));
    }
    if I::CLASS_IN_MEMORY {
        return Some(Evidence::required([(
            "member copy and return",
            copies_member_to_result(&facts, body.pointer),
        )]));
    }
    let into_this = |origin: Option<Origin>| {
        matches!(
            origin,
            Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
        )
    };
    // One 64-bit member read through `this` into the return register; the
    // secondary-base adjustment may come first, built in a scratch register
    // (`mov` of a constant, then an add to `this` or an indexed load).
    let shape = match facts.split_last() {
        Some((ret, [setup @ .., read])) if ret.ret && setup.len() <= 2 => {
            let member = read.arith.is_none()
                && matches!(read.accesses.as_slice(), [load]
                    if !load.is_store()
                        && load.size == 8
                        && !load.float
                        && into_this(load.base.origin)
                        && load.value.register == Some(I::RETURN));
            let adjustment = setup.iter().all(|fact| {
                fact.accesses.is_empty() && fact.call.is_none() && fact.arith.is_some()
            });
            member && adjustment
        }
        _ => false,
    };
    Some(Evidence::required([("member copy and return", shape)]))
}

/// The member read through `this` (argument 0) and stored whole into the
/// result the caller passed (argument 1), whose pointer is returned.
fn copies_member_through_result<I: Isa>(facts: &[&Fact]) -> bool {
    let into_this = |origin: Option<Origin>| {
        matches!(
            origin,
            Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
        )
    };
    match facts {
        [load, store, result, ret] => {
            matches!(load.accesses.as_slice(), [read]
                if read.is_load() && read.size == 8 && !read.float && into_this(read.base.origin))
                && matches!(store.accesses.as_slice(), [write]
                    if write.is_store()
                        && write.size == 8
                        && write.argument_field(1) == Some(0)
                        && matches!(write.value.origin, Some(Origin::Field(0, _))))
                && result.arith.is_some_and(|arith| {
                    arith.op == Op::Move
                        && arith.destination == Some(I::RETURN)
                        && arith.source.is(Origin::Argument(1))
                })
                && ret.ret
        }
        _ => false,
    }
}

/// The member copied from `this` (argument 1) into the result the caller
/// passed (argument 0), as two words or one 8-byte vector move: loads and
/// stores only, then a return that pops the result pointer.
fn copies_member_to_result(facts: &[&Fact], pointer: u8) -> bool {
    let Some((ret, body)) = facts.split_last() else {
        return false;
    };
    let stores: Vec<_> = body.iter().flat_map(|fact| fact.stores()).collect();
    let word = |at: i64| {
        stores.iter().find_map(|store| {
            (store.size == 4 && store.argument_field(0) == Some(at))
                .then_some(store.value.origin)
                .flatten()
        })
    };
    let words = stores.len() == 2
        && matches!((word(0), word(4)), (Some(Origin::Field(1, low)), Some(Origin::Field(1, high)))
            if high == low.wrapping_add(4));
    let vector = matches!(stores.as_slice(), [store]
            if store.size == 8 && store.argument_field(0) == Some(0))
        && body.iter().any(|fact| {
            fact.loads()
                .any(|load| load.size == 8 && load.argument_field(1).is_some())
        });
    ret.ret
        && ret.constant == Some(u64::from(pointer))
        && (words || vector)
        && body.iter().all(|fact| {
            fact.call.is_none()
                && fact.compare.is_none()
                && fact.arith.is_none()
                && fact.accesses.len() == 1
        })
}

/// `CUser::GetAppOwnershipTicketExtendedData(this, app, ticket, size,
/// app_offset, steam_id_offset, signature_offset, signature_size)` keeps the
/// buffer, its size and all four out-parameters.
fn ticket_ext_data_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x100)?;
    Some(Evidence::required([(
        "ticket lookup + size check",
        (2..=7).all(|argument| body.keeps(argument)),
    )]))
}

/// `CUser::BUpdateAppOwnershipTicket(this, app, only_if_stale)` keeps the
/// app and tests the stale flag.
fn update_ticket_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    Some(Evidence::required([
        ("app kept", body.keeps(1)),
        ("stale flag tested", body.tests_argument(2)),
    ]))
}

/// `CUser::GetEncryptedAppTicket(this, ticket, max, used)` rejects a null
/// `used` pointer first and keeps all three arguments.
fn get_encrypted_ticket_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x100)?;
    let null_check = body
        .without_frame()
        .filter(|fact| fact.compare.is_some() || fact.call.is_some() || fact.conditional)
        .take(1)
        .any(|fact| fact.tests_argument(3));
    Some(Evidence::required([
        ("used pointer null check", null_check),
        (
            "arguments kept",
            (1..=3).all(|argument| body.keeps(argument)),
        ),
    ]))
}

/// The ticket check behind `IClientUser::IsUserSubscribedAppInTicket`
/// accepts a ticket status of 1 or 3, `or r, 2; cmp r, 3` or
/// `and r, ~2; cmp r, 1`, and returns the license result 1 or 2.
fn ticket_check_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    let status_filter = body.any(|fact| {
        let Some(arith) = fact.arith else {
            return false;
        };
        let accepted = match (arith.op, arith.immediate) {
            (Op::Or, Some(2)) => 3,
            (Op::And, Some(mask)) if mask as u32 == !2 => 1,
            _ => return false,
        };
        body.any(|compare| {
            compare.compares_constant(accepted)
                && compare.compare.is_some_and(|c| {
                    c.left.register.is_some() && c.left.register == arith.destination
                })
        })
    });
    // Set in a register, or in a local the return reads.
    let moves = |value: u64| {
        body.any(|fact| {
            fact.arith(Op::Move, value)
                || fact.stores().any(|store| {
                    (store.stack.is_some() || matches!(store.address(), Some(Origin::Stack(_))))
                        && store.value.is(Origin::Constant(value))
                })
        })
    };
    Some(Evidence::required([
        ("ticket status filter", status_filter),
        ("license results", moves(1) && moves(2)),
    ]))
}

// ---------------------------------------------------------------------------
// steamui
// ---------------------------------------------------------------------------

/// `CSteamUIAppController::RunFrame(controller)`: narrows the frame time to
/// float and compares it with throttled task timestamps on the controller.
fn steamui_run_frame_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    // GCC moves the timestamp refreshes past the main loop.
    let body = p.body::<I>(code, offset, 0xA00)?;
    // Timestamps read as floats from the controller.
    let mut timestamps = body
        .facts
        .iter()
        .flat_map(|fact| fact.loads())
        .filter(|load| load.float && load.size == 4)
        .filter_map(|load| load.argument_field(0))
        .collect::<Vec<_>>();
    timestamps.sort_unstable();
    timestamps.dedup();
    // Written back as 4-byte values; GCC may move the float through an
    // integer register first.
    let refreshed = timestamps
        .iter()
        .filter(|&&field| {
            body.any(|fact| {
                fact.stores()
                    .any(|store| store.size == 4 && store.argument_field(0) == Some(field))
            })
        })
        .count();
    Some(Evidence::required([
        ("controller receiver", body.keeps(0)),
        (
            "frame time narrowed to float",
            body.any(|fact| fact.float == Some(Float::Narrow))
                && body.any(|fact| fact.float == Some(Float::Widen)),
        ),
        (
            "throttled task timestamps",
            timestamps.len() >= 2 && body.any(|fact| fact.float == Some(Float::Compare)),
        ),
        ("timestamps refreshed", refreshed >= 2),
    ]))
}

/// `CSteamUIAppController::FillInAppOverview(controller, overview, app)`:
/// fills the overview message (has-bits at +0x10, +8 in 32-bit builds) from
/// the app's virtual getters.
fn fill_in_app_overview_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x1800)?;
    let getters =
        body.count(|fact| fact.is_indirect_call() && fact.argument(0) == Some(Origin::Argument(2)));
    let mut evidence = Evidence::required([
        ("app getters", getters >= p.count("getters", 8)),
        (
            "overview has-bits",
            body.any(|fact| {
                fact.stores_to_argument(1, p.offset("has_bits", body.sized(0x10, 8)), 4)
            }),
        ),
    ]);
    // GCC emits an equal copy nothing calls; the hook needs the called one.
    // Searching the whole code for a caller is the costly part, so only a
    // body that matches otherwise is searched.
    if evidence.is_complete() {
        evidence.require("direct caller", I::has_direct_caller(code, offset));
    }
    Some(evidence)
}

/// `CSteamApp::IsVisibleInGamesList(app)`: filters on the app type (0x20 and
/// 0x40 at +0x3C, +0x38 in 32-bit builds), then asks the app's own virtual
/// predicates.
fn is_visible_in_games_list_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x600)?;
    let app_type = p.offset("app_type", body.sized(0x3C, 0x38));
    let type_loads = || body.positions(|fact| fact.loads_from_argument(0, app_type, 4));
    let type_check = |value: u64| {
        type_loads().any(|index| {
            body.facts[index].compares_constant(value)
                || body.follows(index, 4, |fact| fact.compares_constant(value))
        })
    };
    // `(type - 0x20) & ~0x20 == 0` holds for exactly 0x20 and 0x40.
    let folded = type_loads().any(|index| {
        body.follows(index, 4, |fact| {
            fact.arith.is_some_and(|arith| {
                arith.immediate.is_some_and(|value| match arith.op {
                    Op::Sub => value as u32 == 0x20,
                    Op::Add => value as u32 == 0u32.wrapping_sub(0x20),
                    _ => false,
                })
            })
        }) && body.follows(index, 6, |fact| {
            fact.arith(Op::And, 0xFFFF_FFDF)
                || fact.arith.is_some_and(|arith| {
                    arith.op == Op::And && arith.immediate.is_some_and(|value| value as u32 == 0xFFFF_FFDF)
                })
                || matches!(fact.compare.map(|c| c.right), Some(Against::Bits(Some(mask))) if mask as u32 == 0xFFFF_FFDF)
        })
    });
    let predicates =
        body.count(|fact| fact.is_indirect_call() && fact.argument(0) == Some(Origin::Argument(0)));
    Some(Evidence::required([
        ("CSteamApp argument", body.keeps(0)),
        (
            "app type filter",
            (type_check(0x20) && type_check(0x40)) || folded,
        ),
        (
            "app visibility predicates",
            predicates >= p.count("predicates", 4),
        ),
    ]))
}

/// `CSteamUIAppController::BuildCompleteAppOverviewChange(controller, change,
/// ...)`: marks the change message as a full update and fills its app
/// overviews, with removed app IDs following them. In 64-bit builds the
/// has-bits are at +0x10, the overviews at +0x18 and the flag at +0x40; in
/// 32-bit builds at +8, +0x10 and +0x2C.
fn build_complete_app_overview_change_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x800)?;
    let overviews = p.offset("overviews", body.sized(0x18, 0x10));
    Some(Evidence::required([
        (
            "app overview repeated field",
            body.any(|fact| {
                fact.is_direct_transfer()
                    && fact.argument(0) == Some(Origin::ArgumentPlus(1, overviews as u64))
            }),
        ),
        (
            "full-update flag",
            body.any(|fact| {
                fact.stores_into_argument(
                    1,
                    p.offset("full_update", body.sized(0x40, 0x2C)),
                    1,
                    Origin::Constant(1),
                )
            }),
        ),
        (
            "has-bits",
            body.any(|fact| {
                fact.stores_to_argument(1, p.offset("has_bits", body.sized(0x10, 8)), 4)
            }),
        ),
    ]))
}

/// `CSteamUIAppController::GetAppByID(controller, app_id, mode)`: hashes the
/// app ID into the controller's app map.
fn get_app_by_id_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    Some(Evidence::required([
        ("app ID kept", body.keeps(1)),
        ("lookup mode kept", body.keeps(2)),
        ("app ID hash", body.has_constant(0x85EB_CA6B)),
    ]))
}

/// `CUpdateManager::MarkAppChange(manager, app_id, change)`: ignores empty
/// requests, counts the change and looks the app up by ID.
fn mark_app_change_evidence<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    Some(Evidence::required([
        (
            "app ID and change checks",
            body.tests_argument(1) && body.tests_argument(2),
        ),
        (
            "change kind filter",
            body.any(|fact| fact.compares_with(Origin::Argument(1), 7)),
        ),
        (
            "app lookup by ID",
            body.any(|fact| {
                fact.is_direct_transfer()
                    && fact.passes_argument(1, 1)
                    && fact.constant_argument(2) == Some(0)
            }),
        ),
    ]))
}

/// `RepeatedField<uint32>::Add(field, value)`: appends into reserved
/// capacity. A protobuf reflection setter with more arguments shares the
/// field accesses.
fn repeated_field_add_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x160)?;
    Some(Evidence::required([
        (
            "field size/capacity check",
            body.compares_argument_fields(0, 4),
        ),
        (
            "field size increment",
            body.any(|fact| fact.stores_to_argument(0, 0, 4)),
        ),
        (
            // An integer element: `RepeatedField<float>::Add` is the same
            // code with a float store.
            "append slot write",
            body.any(|fact| {
                fact.stores()
                    .any(|store| store.size == 4 && !store.float && store.index.is_some())
            }) && !body.any(|fact| fact.stores().any(|store| store.float)),
        ),
        (
            "two-argument ABI",
            !(2..=4).any(|argument| body.keeps(argument)),
        ),
        // The hooks call it with the default convention.
        ("default calling convention", !I::regparm(code, offset)),
    ]))
}

/// `RepeatedField<uint32>::Reserve(field, new_size)`: reallocates a 4-byte
/// element array behind an 8-byte header when capacity falls short.
fn repeated_field_reserve_evidence<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    // The block header is one pointer: the arena.
    let header = u64::from(body.pointer);
    let scaled_header = body.any(|fact| {
        fact.arith.is_some_and(|arith| {
            matches!(arith.op, Op::ScaledIndex { scale: 4, .. }) && arith.immediate == Some(header)
        })
    });
    Some(Evidence::required([
        (
            // The capacity just loaded, compared with the requested size.
            "capacity check",
            body.positions(|fact| fact.loads_from_argument(0, 4, 4))
                .any(|index| body.compares_load_with_argument(index, 4, 1)),
        ),
        (
            // `count * 4 + header`, or `(count + header / 4) << 2`.
            "four-byte elements behind a pointer-sized header",
            scaled_header
                || body
                    .positions(|fact| fact.arith(Op::Shl, 2))
                    .any(|index| body.follows(index, 12, |fact| fact.arith(Op::Add, header)))
                || body
                    .positions(|fact| fact.arith(Op::Add, header / 4))
                    .any(|index| body.follows(index, 2, |fact| fact.arith(Op::Shl, 2))),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_params::{BuiltIn, CheckParams, CheckSource, NO_PARAMS};
    use crate::flow::{Arm64, X86, X86_64};
    use crate::registry::{embedded_patterns, embedded_recipes, Architecture};
    use iced_x86::code_asm::*;

    fn validate(
        architecture: Architecture,
        name: &str,
        code: &[u8],
        offset: usize,
    ) -> Option<&'static str> {
        super::super::accept(
            super::super::Site::new("steamclient", architecture, &BuiltIn),
            name,
            code,
            offset,
        )
    }

    /// The context of target `name`'s check with its built-in values.
    fn built_in(architecture: Architecture, name: &str) -> Context<'static> {
        let check = ["steamclient", "steamui"]
            .into_iter()
            .find_map(|module| super::super::find(module, architecture, name))
            .expect("check is registered");
        Context::new(
            check,
            super::super::Site::new("steamclient", architecture, &BuiltIn),
        )
    }

    fn steam_id(architecture: Architecture) -> Context<'static> {
        built_in(architecture, "CUser::GetSteamID")
    }

    fn complete(evidence: Option<Evidence>) -> bool {
        evidence.is_some_and(|evidence| evidence.is_complete())
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        assemble_bits(64, build)
    }

    fn assemble32(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        assemble_bits(32, build)
    }

    fn assemble_bits(
        bits: u32,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(bits).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(0).unwrap()
    }

    /// `RecvPkt(this, packet)`: wrap the packet, null-check the wrapper, and
    /// pass `downstream_argument` to the receiver's slot 3.
    fn recv_pkt(downstream_argument: u32) -> Vec<u8> {
        words(&[
            0xAA01_03F4,         // mov x20, x1
            0xAA00_03F3,         // mov x19, x0
            0xAA01_03E0,         // mov x0, x1
            0x5280_0021,         // mov w1, #1
            0x9400_0040,         // bl wrapper factory
            0xB400_0100,         // cbz x0, out
            0xF940_0008,         // ldr x8, [x0]
            0xF940_0D08,         // ldr x8, [x8, #0x18]
            downstream_argument, // mov x1, x20 | x19
            0xD63F_0100,         // blr x8
            0xD65F_03C0,         // ret
        ])
    }

    #[test]
    fn reserve_compares_the_loaded_capacity_with_the_size() {
        let check = |code: &[u32]| {
            complete(repeated_field_reserve_evidence::<Arm64>(
                &words(code),
                0,
                &built_in(
                    Architecture::MacosArm64,
                    "google::protobuf::RepeatedField<uint32>::Reserve",
                ),
            ))
        };
        // lsl w9, w1, #2 ; add w0, w9, #8 ; ret
        let tail = [0x531E_7429, 0x1100_2120, 0xD65F_03C0];
        // ldr w8, [x0, #4] ; cmp w8, w1 ; b.ge +0x20
        let reserve = [[0xB940_0408, 0x6B01_011F, 0x5400_010A].as_slice(), &tail].concat();
        assert!(check(&reserve));
        // A bit string resize: the capacity goes to x22, but the size is
        // compared with the bit count at offset 0.
        // mov x19, x1 ; ldrsw x22, [x0, #4] ; cmp w21, w22 ; ldr w8, [x0] ;
        // cmp w19, w8
        let bit_string = [
            [
                0xAA01_03F3,
                0xB980_0416,
                0x6B16_02BF,
                0xB940_0008,
                0x6B08_027F,
            ]
            .as_slice(),
            &tail,
        ]
        .concat();
        assert!(!check(&bit_string));
        // ldr w8, [x0, #4] ; mov w8, w1 ; cmp w8, w1
        let overwritten = [[0xB940_0408, 0x2A01_03E8, 0x6B01_011F].as_slice(), &tail].concat();
        assert!(!check(&overwritten));
    }

    #[test]
    fn recv_pkt_forwards_the_original_packet() {
        let name = "CCMConnection::RecvPkt";
        assert!(validate(Architecture::MacosArm64, name, &recv_pkt(0xAA14_03E1), 0).is_some());
        let evidence = ccm_recv_pkt_evidence::<Arm64>(
            &recv_pkt(0xAA13_03E1),
            0,
            &built_in(Architecture::MacosArm64, name),
        )
        .unwrap();
        assert_eq!(
            evidence.describe(),
            "missing original packet downstream virtual dispatch"
        );
    }

    #[test]
    fn shader_depot_lookup_needs_the_app_id_from_the_argument() {
        let body = |app_info: u32| {
            words(&[
                0xB940_7D08, // ldr w8, [x8, #0x7c]
                0x3400_0168, // cbz w8, out
                0xAA00_03F3, // mov x19, x0
                app_info,    // ldr w1, [x19 | x20, #0xc]
                0x5280_0042, // mov w2, #2
                0x9400_0040, // bl lookup
                0x7100_041F, // cmp w0, #1
                0x5400_0081, // b.ne out
                app_info,    // ldr w1, [x19 | x20, #0xc]
                0x5280_00E2, // mov w2, #7
                0x1400_0040, // b lookup
                0xD65F_03C0, // ret
            ])
        };
        let accepts = |app_info: u32| {
            let name = "CShaderCacheManager::GetShaderCacheDepot";
            validate(Architecture::MacosArm64, name, &body(app_info), 0).is_some()
        };
        assert!(accepts(0xB940_0E61));
        assert!(!accepts(0xB940_0E81));
    }

    /// Parameters for one target; every other keeps its built-in values.
    struct Only(&'static str, CheckParams);

    impl CheckSource for Only {
        fn check_params(&self, _module: &str, name: &str) -> &CheckParams {
            if name == self.0 {
                &self.1
            } else {
                &NO_PARAMS
            }
        }
    }

    #[test]
    fn parameters_replace_the_built_in_values() {
        let name = "CCMConnection::RecvPkt";
        let code = recv_pkt(0xAA14_03E1);
        let accepts = |check: &str| {
            let source = Only(name, CheckParams::parse(check).unwrap());
            let architecture = Architecture::MacosArm64;
            super::super::accept(
                super::super::Site::new("steamclient", architecture, &source),
                name,
                &code,
                0,
            )
            .is_some()
        };
        assert!(accepts("{}"));
        assert!(accepts("{ downstream_slot = 3 }"));
        assert!(!accepts("{ downstream_slot = 4 }"));
        // Four instructions stop short of the dispatch.
        assert!(!accepts("{ window = 0x10 }"));
    }

    #[test]
    fn checks_reject_misaligned_or_out_of_range_entries() {
        let name = "CCMConnection::RecvPkt";
        let body = recv_pkt(0xAA14_03E1);
        assert!(validate(Architecture::MacosArm64, name, &body, 2).is_none());
        assert!(validate(Architecture::MacosArm64, name, &body, body.len()).is_none());
    }

    #[test]
    fn get_steam_id_reads_one_member_through_this() {
        let arm64 = |code: &[u32]| {
            complete(get_steam_id_evidence::<Arm64>(
                &words(code),
                0,
                &steam_id(Architecture::MacosArm64),
            ))
        };
        // ldr x0, [x0, #0x10]; ret
        assert!(arm64(&[0xF940_0800, 0xD65F_03C0]));
        // mov x8, #-0x1d6e; ldr x0, [x0, x8]; ret
        assert!(arm64(&[0x9283_ADA8, 0xF868_6800, 0xD65F_03C0]));
        // mov x1, #-0x1d48; add x0, x0, x1; ldur x0, [x0, #-0xe]; ret
        assert!(arm64(&[0x9283_A8E1, 0x8B01_0000, 0xF85F_2000, 0xD65F_03C0]));
        // ldr x0, [x0, #0x10]; add x0, x0, #1; ret
        assert!(!arm64(&[0xF940_0800, 0x9100_0400, 0xD65F_03C0]));

        let x86_64 = |frame: bool, extra: bool| {
            let code = assemble(|a| {
                if frame {
                    a.push(rbp)?;
                    a.mov(rbp, rsp)?;
                }
                a.mov(rax, qword_ptr(rdi - 0x1d4e))?;
                if extra {
                    a.add(rax, 1)?;
                }
                if frame {
                    a.pop(rbp)?;
                }
                a.ret()
            });
            complete(get_steam_id_evidence::<X86_64>(
                &code,
                0,
                &steam_id(Architecture::X86_64),
            ))
        };
        assert!(x86_64(false, false));
        assert!(x86_64(true, false));
        assert!(!x86_64(false, true));
    }

    /// i686 `GetSteamID(result, this)`: the two halves copied into the
    /// hidden result, which `ret 4` pops.
    fn steam_id_result_copy32(pop: u32, high: i32) -> Vec<u8> {
        assemble32(|a| {
            a.push(ebx)?;
            a.mov(edx, dword_ptr(esp + 0x0c))?;
            a.mov(eax, dword_ptr(esp + 0x08))?;
            a.mov(ebx, dword_ptr(edx + high))?;
            a.mov(ecx, dword_ptr(edx - 0x1752))?;
            a.mov(dword_ptr(eax + 4), ebx)?;
            a.mov(dword_ptr(eax), ecx)?;
            a.pop(ebx)?;
            if pop == 0 {
                a.ret()
            } else {
                a.ret_1(pop)
            }
        })
    }

    #[test]
    fn get_steam_id_copies_the_member_into_the_result_on_i686() {
        let x86 = |code: &[u8]| {
            complete(get_steam_id_evidence::<X86>(
                code,
                0,
                &steam_id(Architecture::X86),
            ))
        };
        assert!(x86(&steam_id_result_copy32(4, -0x174e)));
        // A plain `ret` leaves the result pointer on the caller's stack.
        assert!(!x86(&steam_id_result_copy32(0, -0x174e)));
        // The halves come from adjacent words.
        assert!(!x86(&steam_id_result_copy32(4, -0x1740)));

        for (clobber, local) in [(false, false), (true, false), (false, true)] {
            let code = assemble32(|a| {
                a.mov(edx, dword_ptr(esp + 8))?;
                a.mov(eax, dword_ptr(esp + 4))?;
                a.movq(xmm0, qword_ptr(edx - 0x1756))?;
                if clobber {
                    a.pxor(xmm0, xmm0)?;
                }
                if local {
                    a.movq(qword_ptr(esp), xmm0)?;
                } else {
                    a.movq(qword_ptr(eax), xmm0)?;
                }
                a.ret_1(4)
            });
            assert_eq!(x86(&code), !clobber && !local, "{clobber} {local}");
        }
    }

    /// An i686 `CNetPacket::Alloc` body: lock the pool, fetch the allocator
    /// through a call or from a GOT-relative global, allocate and construct.
    fn packet_allocator32(allocator_from_global: bool, size: i32) -> Vec<u8> {
        assemble32(|a| {
            let mut pc_thunk = a.create_label();
            let mut lock = a.create_label();
            let mut allocator = a.create_label();
            let mut construct = a.create_label();
            a.push(esi)?;
            a.push(ebx)?;
            a.call(pc_thunk)?;
            a.add(ebx, 0x10_0000)?;
            a.sub(esp, 0x10)?;
            a.lea(eax, ptr(ebx + 0x2000))?;
            a.push(eax)?;
            a.call(lock)?;
            if allocator_from_global {
                a.mov(eax, dword_ptr(ebx + 0x800))?;
                a.pop(edx)?;
                a.pop(ecx)?;
                a.mov(eax, dword_ptr(eax))?;
                a.lea(ecx, ptr(ebx - 0x3000))?;
            } else {
                a.add(esp, 0x10)?;
                a.call(allocator)?;
                a.lea(ecx, ptr(ebx - 0x3000))?;
                a.sub(esp, 8)?;
            }
            a.mov(edx, dword_ptr(eax))?;
            a.push(1)?;
            a.push(0)?;
            a.push(0x400)?;
            a.push(ecx)?;
            a.push(size)?;
            a.push(eax)?;
            a.call(dword_ptr(edx + 0x14))?;
            a.add(esp, 0x14)?;
            a.push(eax)?;
            a.mov(esi, eax)?;
            a.call(construct)?;
            a.add(esp, 0x14)?;
            a.mov(eax, esi)?;
            a.pop(ebx)?;
            a.pop(esi)?;
            a.ret()?;
            a.set_label(&mut pc_thunk)?;
            a.mov(ebx, dword_ptr(esp))?;
            a.ret()?;
            for label in [&mut lock, &mut allocator, &mut construct] {
                a.set_label(label)?;
                a.ret()?;
            }
            Ok(())
        })
    }

    #[test]
    fn cnet_packet_alloc_takes_either_allocator_lookup_on_i686() {
        for (from_global, size) in [(false, 0x20), (true, 0x3c)] {
            let code = packet_allocator32(from_global, size);
            assert!(
                validate(Architecture::X86, "CNetPacket::Alloc", &code, 0).is_some(),
                "allocator from global: {from_global}"
            );
        }
    }

    #[test]
    fn mark_license_as_changed_rejects_a_cd_key_body() {
        let code = assemble(|a| {
            a.mov(ebp, esi)?;
            a.lea(r12, qword_ptr(rax + 0xF20))?;
            a.mov(ecx, 7)?;
            a.mov(dword_ptr(rsp), -1)?;
            a.mov(rdi, r13)?;
            a.test(al, al)?;
            a.ret()
        });
        let name = "CUser::MarkLicenseAsChanged";
        assert!(validate(Architecture::X86_64, name, &code, 0).is_none());
    }

    /// `SetEnvString(env, name, value, mode, separator)`: copy the name and
    /// value into string objects in the frame, then insert into the map.
    /// With `heap_copy` the name is copied into a returned object instead.
    fn set_env_string(heap_copy: bool) -> Vec<u8> {
        assemble(|a| {
            let mut copy = a.create_label();
            let mut insert = a.create_label();
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.push(r15)?;
            a.push(r14)?;
            a.push(r13)?;
            a.push(r12)?;
            a.push(rbx)?;
            a.sub(rsp, 0x28)?;
            a.mov(r14d, r8d)?;
            a.mov(r15d, ecx)?;
            a.mov(r12, rdx)?;
            a.mov(r13, rsi)?;
            a.mov(qword_ptr(rbp - 0x38), rdi)?;
            if heap_copy {
                a.mov(edi, 0x20)?;
                a.call(0x1000u64)?;
                a.mov(rdi, rax)?;
            } else {
                a.lea(rdi, ptr(rbp - 0x30))?;
            }
            a.mov(rsi, r13)?;
            a.call(copy)?;
            a.lea(rdi, ptr(rbp - 0x48))?;
            a.mov(rsi, r12)?;
            a.call(copy)?;
            a.lea(rdx, ptr(rbp - 0x48))?;
            a.mov(dword_ptr(rdx + 8), r15d)?;
            a.mov(byte_ptr(rdx + 0xc), r14b)?;
            a.lea(rsi, ptr(rbp - 0x30))?;
            a.mov(rdi, qword_ptr(rbp - 0x38))?;
            a.call(insert)?;
            a.add(rsp, 0x28)?;
            a.pop(rbx)?;
            a.pop(r12)?;
            a.pop(r13)?;
            a.pop(r14)?;
            a.pop(r15)?;
            a.pop(rbp)?;
            a.ret()?;
            a.set_label(&mut copy)?;
            a.ret()?;
            a.set_label(&mut insert)?;
            a.ret()
        })
    }

    #[test]
    fn set_env_string_copies_into_frame_strings() {
        let name = "SetEnvString";
        let validate = |code: &[u8]| validate(Architecture::MacosX86_64, name, code, 0);
        assert_eq!(
            validate(&set_env_string(false)),
            Some("env map insertion, mode and separator")
        );
        assert_eq!(validate(&set_env_string(true)), None);
    }

    /// `SetEnvString(env, name, value)` that hashes the name for its own map
    /// walk; without `checked` it does not test the value first.
    fn set_env_string_hashing(checked: bool) -> Vec<u8> {
        assemble(|a| {
            let mut out = a.create_label();
            a.push(r15)?;
            a.mov(r15, rdi)?;
            a.push(r13)?;
            a.push(rbx)?;
            a.mov(rbx, rsi)?;
            a.mov(r13, rdx)?;
            a.test(rsi, rsi)?;
            a.je(out)?;
            if checked {
                a.test(r13, r13)?;
                a.je(out)?;
            }
            a.mov(eax, dword_ptr(r15 + 0xa4))?;
            a.test(eax, eax)?;
            a.je(out)?;
            a.mov(rdi, rbx)?;
            a.call(0x1000u64)?;
            a.mov(ecx, 1)?;
            a.mov(rdi, rbx)?;
            a.mov(edx, 0x417)?;
            a.mov(rsi, rax)?;
            a.call(0x2000u64)?;
            a.set_label(&mut out)?;
            a.pop(rbx)?;
            a.pop(r13)?;
            a.pop(r15)?;
            a.ret()
        })
    }

    #[test]
    fn set_env_string_may_hash_the_name_in_place() {
        let name = "SetEnvString";
        let validate = |code: &[u8]| validate(Architecture::X86_64, name, code, 0);
        assert_eq!(
            validate(&set_env_string_hashing(true)),
            Some("env map insertion, name hashed in place")
        );
        assert_eq!(validate(&set_env_string_hashing(false)), None);
    }

    /// `Release(packet)`: the refcount decrement and its zero test come
    /// before the frame, which only the release path opens.
    fn cnet_packet_release(decrement: bool) -> Vec<u8> {
        assemble(|a| {
            let mut free = a.create_label();
            if decrement {
                a.dec(dword_ptr(rdi + 0x1c))?;
            } else {
                a.inc(dword_ptr(rdi + 0x1c))?;
            }
            a.je(free)?;
            a.ret()?;
            a.set_label(&mut free)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.call(0x1000u64)?;
            a.pop(rbp)?;
            a.ret()
        })
    }

    #[test]
    fn cnet_packet_release_decrements_before_the_frame() {
        let name = "CNetPacket::Release";
        let validate = |code: &[u8]| validate(Architecture::MacosX86_64, name, code, 0);
        assert!(validate(&cnet_packet_release(true)).is_some());
        assert_eq!(validate(&cnet_packet_release(false)), None);
    }

    fn registered(architecture: Architecture, module: &str) -> &'static [BodyCheck] {
        match architecture {
            Architecture::MacosArm64 => table::<Arm64>(module, Platform::Macos),
            Architecture::LinuxArm64 => table::<Arm64>(module, Platform::Linux),
            Architecture::MacosX86_64 => table::<X86_64>(module, Platform::Macos),
            Architecture::X86_64 => table::<X86_64>(module, Platform::Linux),
            Architecture::X86 => table::<X86>(module, Platform::Linux),
            _ => unreachable!(),
        }
    }

    #[test]
    fn every_unix_target_has_a_check() {
        for architecture in [
            Architecture::MacosArm64,
            Architecture::LinuxArm64,
            Architecture::MacosX86_64,
            Architecture::X86_64,
            Architecture::X86,
        ] {
            let patterns = embedded_patterns(architecture)
                .iter()
                .map(|entry| (entry.module, entry.name));
            let recipes = embedded_recipes(architecture)
                .iter()
                .map(|entry| (entry.module, entry.name));
            for (module, name) in patterns.chain(recipes) {
                assert!(
                    registered(architecture, module)
                        .iter()
                        .any(|check| check.name == name),
                    "missing {architecture:?} check for {name}"
                );
            }
        }
    }

    #[test]
    fn each_platform_registers_the_internal_callback_shape_it_hooks() {
        let detail = |architecture| {
            let check = registered(architecture, "steamclient")
                .iter()
                .find(|check| check.name == "CSteamEngine::RegisterInternalCallback")
                .expect("check is registered");
            match check.detail {
                super::super::Detail::Fixed(detail) => detail,
                super::super::Detail::Derived(_) => panic!("shape is fixed per platform"),
            }
        };
        assert_eq!(detail(Architecture::MacosArm64), "two-argument");
        assert_eq!(detail(Architecture::MacosX86_64), "two-argument");
        assert_eq!(detail(Architecture::LinuxArm64), "one-argument");
        assert_eq!(detail(Architecture::X86_64), "one-argument");
        assert_eq!(detail(Architecture::X86), "one-argument");
    }
}
