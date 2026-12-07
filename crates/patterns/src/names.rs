//! Hook target names, as the target files and hotfixes declare them on every
//! platform. A hook is installed and reported under its target's name.

pub const CHECK_APP_OWNERSHIP: &str = "CUser::CheckAppOwnership";
pub const GET_SUBSCRIBED_APPS: &str = "CUser::GetSubscribedApps";
pub const RECV_PKT: &str = "CCMConnection::RecvPkt";
pub const SEND_FRAME: &str = "CWebSocketConnection::BBuildAndAsyncSendFrame";
pub const CNET_PACKET_INIT: &str = "CNetPacket::Init";
pub const BUILD_DEPOT_DEPENDENCY: &str = "BuildDepotDependency";
pub const LOAD_DEPOT_KEY: &str = "LoadDepotDecryptionKey";
pub const CNET_PACKET_ALLOC: &str = "CNetPacket::Alloc";
pub const CNET_PACKET_RELEASE: &str = "CNetPacket::Release";
pub const ADD_WORK_ITEM: &str = "CWorkThreadPool::AddWorkItem";
pub const WORK_ITEM_SITE: &str = "CWebSocketConnection::PostDelayedCloseWorkItem";
pub const USER_RUN_FRAME: &str = "CUser::RunFrame";
pub const REMOVE_SITE_LICENSES: &str = "CUser::RemoveSiteLicenses";
pub const MARK_LICENSE_AS_CHANGED: &str = "CUser::MarkLicenseAsChanged";
pub const GET_PACKAGE_INFO: &str = "CPackageInfo::GetPackageInfo";
pub const GROW_VECTOR_U32: &str = "CUtlVector<uint32>::GrowVector";
pub const UTL_MEMORY_GROW: &str = "CUtlMemory::Grow";
pub const REGISTER_INTERNAL_CALLBACK: &str = "CSteamEngine::RegisterInternalCallback";
pub const USER_INTERFACE_INIT: &str = "CUserInterface::Init";
pub const USER_INTERFACE_DESTRUCTOR: &str = "CUserInterface::~CUserInterface";
pub const SET_API_CALL_RESULT: &str = "CSteamEngine::SetAPICallResult";
pub const WRITE_VDF_FILE: &str = "CConfigStore::WriteVdfFile";
pub const GET_SHADER_CACHE_DEPOT: &str = "CShaderCacheManager::GetShaderCacheDepot";
pub const GET_LOCKING_ACCOUNT: &str = "CFamilySharing::GetLockingAccount";
pub const HTTP_START: &str = "CHTTPRequestJob::Start";
pub const SPAWN_PROCESS: &str = "CUser::SpawnProcess";
pub const BUILD_SPAWN_ENV_BLOCK: &str = "CUser::BuildSpawnEnvBlock";
pub const SET_ENV_STRING: &str = "SetEnvString";
pub const IPC_DISPATCH: &str = "CIPCServer::ProcessMessage";

pub const UI_RUN_FRAME: &str = "CSteamUIAppController::RunFrame";
pub const FILL_IN_APP_OVERVIEW: &str = "CSteamUIAppController::FillInAppOverview";
pub const BUILD_COMPLETE: &str = "CSteamUIAppController::BuildCompleteAppOverviewChange";
pub const GET_APP_BY_ID: &str = "CSteamUIAppController::GetAppByID";
pub const MARK_APP_CHANGE: &str = "CUpdateManager::MarkAppChange";
pub const IS_VISIBLE_IN_GAMES_LIST: &str = "CSteamApp::IsVisibleInGamesList";
pub const REPEATED_FIELD_ADD: &str = "google::protobuf::RepeatedField<uint32>::Add";
pub const REPEATED_FIELD_RESERVE: &str = "google::protobuf::RepeatedField<uint32>::Reserve";

pub const TICKET_EXT_DATA: &str = "IClientUser::GetAppOwnershipTicketExtendedData";
pub const UPDATE_TICKET: &str = "IClientUser::BUpdateAppOwnershipTicket";
pub const GET_ENCRYPTED_APP_TICKET: &str = "IClientUser::GetEncryptedAppTicket";
pub const REQUIRES_LEGACY_CDKEY: &str = "IClientUser::RequiresLegacyCDKey";
pub const IS_SUBSCRIBED_IN_TICKET: &str = "CUser::IsUserSubscribedAppInTicket";
/// CUser implementation behind the IClientUser vtable, called by the IPC
/// dispatcher for every pipe, including game processes.
pub const CUSER_GET_STEAM_ID: &str = "CUser::GetSteamID";
/// IPC client proxy for IClientUser::GetSteamID. Only callers inside the
/// Steam process reach it; games are served by `CUSER_GET_STEAM_ID`.
pub const PROXY_GET_STEAM_ID: &str = "IClientUserMap::GetSteamID";
pub const CONFIG_STORE_GET_UINT64: &str = "IClientConfigStoreMap::GetUint64";
pub const CONFIG_STORE_SET_UINT64: &str = "IClientConfigStoreMap::SetUint64";
pub const IS_APP_DLC_INSTALLED: &str = "IClientAppManager::IsAppDlcInstalled";
pub const B_IS_DLC_ENABLED: &str = "IClientAppManager::BIsDlcEnabled";
pub const IS_CLOUD_ENABLED_FOR_APP: &str = "IClientRemoteStorageMap::IsCloudEnabledForApp";
pub const SET_CLOUD_ENABLED_FOR_APP: &str = "IClientRemoteStorageMap::SetCloudEnabledForApp";
pub const GET_APP_ID: &str = "CSteamEngine::GetAppID";
pub const IS_CLOUD_ENABLED_FOR_ACCOUNT: &str = "IClientRemoteStorageMap::IsCloudEnabledForAccount";

/// Functions the app-info decoder reads.
pub const GET_OR_ADD_APP_DATA: &str = "CAppInfoCache::GetOrAddAppData";
pub const MARK_UNKNOWN_ENTRIES: &str = "CPICSJobRequestProductInfoUpdate::MarkUnknownEntries";

/// Targets decoders locate.
pub const NATIVE_DELIVERY: &str = "NativeDelivery";
pub const CLOUD_HTTP: &str = "CloudHttp";
pub const APP_INFO: &str = "AppInfoLookup";
pub const CURRENT_APP: &str = "CurrentApp";
pub const PROXY_VTABLES: &str = "ProxyVtables";
pub const HTML_WINDOW: &str = "CHTMLWindow";
