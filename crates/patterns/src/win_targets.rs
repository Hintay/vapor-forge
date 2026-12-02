//! Hook targets in Windows `steamclient64.dll` and `SteamUI.dll`, located by
//! anchors that do not depend on code generation: RTTI and IPC interface
//! slots, the profiling scope names Steam's functions load at entry, and calls
//! between targets. `res/targets/windows-x86_64.toml` declares each target's
//! recipe or decoder; this module supplies the predicates, relations and
//! decoders the recipes name, and checks every located function against the
//! facts the hooks rely on.

use std::collections::BTreeMap;
use std::rc::Rc;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::appinfo_cache::{self, AppInfoLookup};
use crate::arg_flow::{self, Abi, Value};
use crate::cnet_packet::{self, PacketApi, PacketFields};
use crate::depot_key_loader::KeyBufferCalls;
use crate::image::{Image, Interface};
use crate::msvc_vtable::{PeImage, RttiVtable};
use crate::recipe::{self, Locate, Pick, Table, Vocabulary};
use crate::registry::{PatternArchitecture, PatternRegistry};
use crate::scan::{self, PatternRef};
use crate::work_item_site::{self, WorkItemSite};
use crate::x86::{has_immediate, near_call_target, written_registers};

mod checks;

/// Target names, as the target file and hotfixes name them. The targets up
/// to `REPEATED_FIELD_ADD` have a check.
pub mod names {
    pub const CHECK_APP_OWNERSHIP: &str = "CUser::CheckAppOwnership";
    pub const GET_SUBSCRIBED_APPS: &str = "CUser::GetSubscribedApps";
    pub const RECV_PKT: &str = "CCMConnection::RecvPkt";
    pub const SEND_FRAME: &str = "CWebSocketConnection::BBuildAndAsyncSendFrame";
    pub const CNET_PACKET_INIT: &str = "CNetPacket::Init";
    pub const BUILD_DEPOT_DEPENDENCY: &str = "BuildDepotDependency";
    pub const LOAD_DEPOT_KEY: &str = "LoadDepotDecryptionKey";
    pub const USER_RUN_FRAME: &str = "CUser::RunFrame";
    pub const REMOVE_SITE_LICENSES: &str = "CUser::RemoveSiteLicenses";
    pub const MARK_LICENSE_AS_CHANGED: &str = "CUser::MarkLicenseAsChanged";
    pub const GET_PACKAGE_INFO: &str = "CPackageInfo::GetPackageInfo";
    pub const GROW_VECTOR_U32: &str = "CUtlVector<uint32>::GrowVector";
    pub const REGISTER_INTERNAL_CALLBACK: &str = "CSteamEngine::RegisterInternalCallback";
    pub const USER_INTERFACE_INIT: &str = "CUserInterface::Init";
    pub const USER_INTERFACE_DESTRUCTOR: &str = "CUserInterface::~CUserInterface";
    pub const SET_API_CALL_RESULT: &str = "CSteamEngine::SetAPICallResult";
    pub const WRITE_VDF_FILE: &str = "CConfigStore::WriteVdfFile";
    pub const GET_SHADER_CACHE_DEPOT: &str = "CShaderCacheManager::GetShaderCacheDepot";
    pub const GET_LOCKING_ACCOUNT: &str = "CFamilySharing::GetLockingAccount";
    pub const HTTP_START: &str = "CHTTPRequestJob::Start";
    pub const SPAWN_PROCESS: &str = "CUser::SpawnProcess";
    pub const IPC_DISPATCH: &str = "CIPCServer::ProcessMessage";

    pub const UI_RUN_FRAME: &str = "CSteamUIAppController::RunFrame";
    pub const FILL_IN_APP_OVERVIEW: &str = "CSteamUIAppController::FillInAppOverview";
    pub const BUILD_COMPLETE: &str = "CSteamUIAppController::BuildCompleteAppOverviewChange";
    pub const GET_APP_BY_ID: &str = "CSteamUIAppController::GetAppByID";
    pub const MARK_APP_CHANGE: &str = "CUpdateManager::MarkAppChange";
    pub const IS_VISIBLE_IN_GAMES_LIST: &str = "CSteamApp::IsVisibleInGamesList";
    pub const REPEATED_FIELD_ADD: &str = "google::protobuf::RepeatedField<uint32>::Add";

    pub const TICKET_EXT_DATA: &str = "IClientUser::GetAppOwnershipTicketExtendedData";
    pub const UPDATE_TICKET: &str = "IClientUser::BUpdateAppOwnershipTicket";
    pub const GET_ENCRYPTED_APP_TICKET: &str = "IClientUser::GetEncryptedAppTicket";
    pub const REQUIRES_LEGACY_CDKEY: &str = "IClientUser::RequiresLegacyCDKey";
    pub const IS_SUBSCRIBED_IN_TICKET: &str = "CUser::IsUserSubscribedAppInTicket";
    pub const CUSER_GET_STEAM_ID: &str = "CUser::GetSteamID";
    pub const PROXY_GET_STEAM_ID: &str = "IClientUserMap::GetSteamID";
    pub const CONFIG_STORE_GET_UINT64: &str = "IClientConfigStoreMap::GetUint64";
    pub const CONFIG_STORE_SET_UINT64: &str = "IClientConfigStoreMap::SetUint64";
    pub const IS_APP_DLC_INSTALLED: &str = "IClientAppManagerMap::IsAppDlcInstalled";
    pub const B_IS_DLC_ENABLED: &str = "IClientAppManagerMap::BIsDlcEnabled";
    pub const IS_CLOUD_ENABLED_FOR_APP: &str = "IClientRemoteStorageMap::IsCloudEnabledForApp";
    pub const SET_CLOUD_ENABLED_FOR_APP: &str = "IClientRemoteStorageMap::SetCloudEnabledForApp";
    pub const IS_CLOUD_ENABLED_FOR_ACCOUNT: &str =
        "IClientRemoteStorageMap::IsCloudEnabledForAccount";

    /// Targets decoders locate.
    pub const NATIVE_DELIVERY: &str = "NativeDelivery";
    pub const CLOUD_HTTP: &str = "CloudHttp";
    pub const APP_INFO: &str = "AppInfoLookup";
    pub const CURRENT_APP: &str = "CurrentApp";
    pub const PROXY_VTABLES: &str = "ProxyVtables";
    pub const HTML_WINDOW: &str = "CHTMLWindow";
}

/// The predicates, relations and decoders Windows recipes may name.
pub const VOCABULARY: Vocabulary = Vocabulary {
    predicates: &[
        "depot_key_calls",
        "grow_vector_u32",
        "locking_account_lookup",
        "member_copy",
        "package_lookup",
        "packet_init_fields",
        "repeated_field_add",
        "site_license_rebuild",
    ],
    relations: &[
        "api_call_result_poster",
        "callee_given_this",
        "ticket_check_forward",
    ],
    decoders: &[
        ("app_info", 2),
        ("cloud_http", 1),
        ("current_app", 0),
        ("html_window", 0),
        ("native_delivery", 1),
        ("proxy_vtables", 0),
    ],
};

const TRACE_WINDOW: usize = 0x400;
const BODY_WINDOW: usize = 0x800;

/// `GetPackageInfo` allocates a missing package entry of this size.
const PACKAGE_INFO_ALLOCATION: u64 = 0xa0;

/// `.text` of the image as the analyzers see it: offsets are RVAs minus
/// `base`.
struct Text<'a> {
    base: u32,
    bytes: &'a [u8],
}

impl Text<'_> {
    fn offset(&self, rva: u32) -> Option<usize> {
        let offset = rva.checked_sub(self.base)? as usize;
        (offset < self.bytes.len()).then_some(offset)
    }

    fn rva(&self, offset: usize) -> u32 {
        self.base + offset as u32
    }

    fn trace(&self, rva: u32) -> Option<arg_flow::Trace> {
        Some(arg_flow::trace_with(
            Abi::Win64,
            self.bytes,
            self.offset(rva)?,
            TRACE_WINDOW,
        ))
    }

    fn decode(&self, rva: u32, window: usize) -> Vec<Instruction> {
        let Some(offset) = self.offset(rva) else {
            return Vec::new();
        };
        let code = &self.bytes[offset..self.bytes.len().min(offset + window)];
        Decoder::with_ip(64, code, u64::from(rva), DecoderOptions::NONE)
            .into_iter()
            .take_while(|instruction| !instruction.is_invalid())
            .collect()
    }
}

/// Hook targets as RVAs, each with the reason it could not be resolved.
#[derive(Debug)]
pub struct WindowsTargets {
    pub check_app_ownership: Result<u32, String>,
    pub get_subscribed_apps: Result<u32, String>,
    pub recv_pkt: Result<u32, String>,
    pub send_frame: Result<u32, String>,
    pub cnet_packet_init: Result<(u32, PacketFields), String>,
    pub build_depot_dependency: Result<u32, String>,
    /// The loader and its buffer helpers, all as RVAs.
    pub load_depot_key: Result<(u32, KeyBufferCalls), String>,
    /// `CUser::RunFrame`, run once per frame on Steam's engine thread.
    pub user_run_frame: Result<u32, String>,
    /// `CUser::RemoveSiteLicenses`: drops site licenses, then rebuilds the
    /// license cache and sends the license notices once any license was marked
    /// as changed.
    pub remove_site_licenses: Result<u32, String>,
    pub mark_license_as_changed: Result<u32, String>,
    pub get_package_info: Result<u32, String>,
    /// `CUtlVector<uint32>::GrowVector`: grows the memory and the element count.
    pub grow_vector_u32: Result<u32, String>,
    /// `CUser`'s `IClientUser` implementations of the ticket methods; each
    /// receives the `IClientUser` subobject as `this`.
    pub ticket_ext_data: Result<u32, String>,
    pub update_ticket: Result<u32, String>,
    pub get_encrypted_app_ticket: Result<u32, String>,
    /// The ticket check behind `IClientUser::IsUserSubscribedAppInTicket`,
    /// which takes the GameID the adapter builds for the calling pipe.
    pub is_subscribed_in_ticket: Result<u32, String>,
    /// `CUser`'s `IClientUser::GetSteamID`: copies the account SteamID into the
    /// hidden return slot.
    pub cuser_get_steam_id: Result<u32, String>,
    /// The engine global and the helper returning the AppID of the pipe whose
    /// IPC call is being served.
    pub current_app: Result<CurrentApp, String>,
    pub register_internal_callback: Result<u32, String>,
    pub user_interface_init: Result<u32, String>,
    pub user_interface_destructor: Result<u32, String>,
    pub set_api_call_result: Result<u32, String>,
    /// IPC proxy wrappers: `IClientUser::GetSteamID` and the config store's
    /// `GetUint64`/`SetUint64`.
    pub proxy_get_steam_id: Result<u32, String>,
    pub config_store_get_uint64: Result<u32, String>,
    pub config_store_set_uint64: Result<u32, String>,
    /// Proxy vtables of `IClientUser`, `IClientUserStats` and
    /// `IClientConfigStore`, the members `CUserInterface` owns.
    pub proxy_vtables: Result<ProxyVtables, String>,
    /// `(name, slot)` of every named method of those three interfaces.
    pub proxy_methods: Vec<(&'static str, Vec<(String, usize)>)>,
    /// IPC proxy wrappers VF hooks the way it does on Linux.
    pub is_app_dlc_installed: Result<u32, String>,
    pub b_is_dlc_enabled: Result<u32, String>,
    pub is_cloud_enabled_for_app: Result<u32, String>,
    pub set_cloud_enabled_for_app: Result<u32, String>,
    pub is_cloud_enabled_for_account: Result<u32, String>,
    /// `CUser`'s implementation of `IClientUser::RequiresLegacyCDKey`.
    pub requires_legacy_cdkey: Result<u32, String>,
    /// `CUserRemoteStorage::FileWrite(app, root, file, data, size)`, which VF
    /// names `CConfigStore::WriteVdfFile` on Linux.
    pub remote_storage_file_write: Result<u32, String>,
    /// `CShaderCacheManager::GetShaderCacheDepot(app_info)`.
    pub get_shader_cache_depot: Result<u32, String>,
    /// `CFamilySharing::GetLockingAccount(this, app)`; a `CUser` method here.
    pub get_locking_account: Result<u32, String>,
    pub native_delivery: Result<NativeDelivery, String>,
    pub cloud_http: Result<CloudHttp, String>,
    /// The app-info cache: `rebuild` and `get_app_info` are RVAs of
    /// `MarkUnknownEntries` and `GetOrAddAppData`, and `engine_slot` is the
    /// RVA of the engine pointer.
    pub app_info: Result<AppInfoLookup, String>,
    /// `CUser::SpawnProcess(this, exe, command_line, directory, game_id, ...)`.
    pub spawn_process: Result<u32, String>,
    /// `CIPCServer`'s message dispatch `(this, pipe, read, write)`, which runs
    /// every IPC command, the handshake included.
    pub ipc_dispatch: Result<u32, String>,
}

impl WindowsTargets {
    /// The resolved RVA of the target a hotfix calls `name`.
    pub fn rva_of(&self, name: &str) -> Option<u32> {
        let rva = |target: &Result<u32, String>| target.as_ref().ok().copied();
        match name {
            names::CHECK_APP_OWNERSHIP => rva(&self.check_app_ownership),
            names::GET_SUBSCRIBED_APPS => rva(&self.get_subscribed_apps),
            names::RECV_PKT => rva(&self.recv_pkt),
            names::SEND_FRAME => rva(&self.send_frame),
            names::CNET_PACKET_INIT => self.cnet_packet_init.as_ref().ok().map(|&(init, _)| init),
            names::BUILD_DEPOT_DEPENDENCY => rva(&self.build_depot_dependency),
            names::LOAD_DEPOT_KEY => self.load_depot_key.as_ref().ok().map(|&(loader, _)| loader),
            names::USER_RUN_FRAME => rva(&self.user_run_frame),
            names::REMOVE_SITE_LICENSES => rva(&self.remove_site_licenses),
            names::MARK_LICENSE_AS_CHANGED => rva(&self.mark_license_as_changed),
            names::GET_PACKAGE_INFO => rva(&self.get_package_info),
            names::GROW_VECTOR_U32 => rva(&self.grow_vector_u32),
            names::REGISTER_INTERNAL_CALLBACK => rva(&self.register_internal_callback),
            names::USER_INTERFACE_INIT => rva(&self.user_interface_init),
            names::USER_INTERFACE_DESTRUCTOR => rva(&self.user_interface_destructor),
            names::SET_API_CALL_RESULT => rva(&self.set_api_call_result),
            names::WRITE_VDF_FILE => rva(&self.remote_storage_file_write),
            names::GET_SHADER_CACHE_DEPOT => rva(&self.get_shader_cache_depot),
            names::GET_LOCKING_ACCOUNT => rva(&self.get_locking_account),
            names::HTTP_START => self.cloud_http.as_ref().ok().map(|http| http.start),
            names::SPAWN_PROCESS => rva(&self.spawn_process),
            names::IPC_DISPATCH => rva(&self.ipc_dispatch),
            _ => None,
        }
    }
}

/// `CHTTPRequestJob::Start(client, handle, request, flag)` and the request,
/// handle and response fields the local transfer path reads and writes.
#[derive(Clone, Copy, Debug)]
pub struct CloudHttp {
    pub start: u32,
    pub host: usize,
    pub path: usize,
    /// The request body `CUtlBuffer`'s data pointer and put position.
    pub body_data: usize,
    pub body_size: usize,
    /// The streaming response handler, and the vtable offset of its
    /// `(handler, handle, CUtlBuffer &)` body callback.
    pub download_handler: usize,
    pub download_body_slot: usize,
    /// `CUtlBuffer(this, memory, size, flags)` over caller-owned memory, the
    /// buffer Steam hands the body callback.
    pub buffer_init: u32,
    pub job_request: usize,
    pub job_response: usize,
    pub response_status: usize,
}

const IPC_SERVER_TYPE: &str = ".?AVCIPCServer@@";
/// `GetOrAddAppData` searches the tree before it creates a missing record.
const APP_DATA_LOOKUP_WINDOW: usize = 0x200;

const HTTP_REQUEST_TYPE: &str = ".?AVCHTTPRequest@@";
const HTTP_CLIENT_REQUEST_TYPE: &str = ".?AVCHTTPClientRequest@@";
const HTTP_REQUEST_HANDLE_TYPE: &str = ".?AVCHTTPRequestHandle@@";
const HTTP_CLIENT_RESPONSE_TYPE: &str = ".?AVCHTTPClientResponse@@";
/// `CUtlBuffer` over external memory asserts a non-zero size.
const UTL_BUFFER_SIZE_ASSERT: &str = "nSize != 0";
/// `CUtlBuffer`: `CUtlMemory` (pointer, allocation count, grow size), then
/// get and put positions.
const UTL_BUFFER_PUT: usize = 0x14;
/// The response constructor's initial status.
const HTTP_STATUS_UNSET: u64 = 500;

/// What native packet injection calls and builds, with addresses as RVAs.
#[derive(Clone, Debug)]
pub struct NativeDelivery {
    pub packet_alloc: u32,
    pub packet_release: u32,
    pub packet: PacketApi,
    /// Steam's own `CWorkItem` post, decoded with `.text` RVAs as addresses:
    /// `pool_slot`, `timer_vtable` and `add_work_item` are RVAs.
    pub work_item_site: WorkItemSite,
}

const WORK_ITEM_TYPE: &str = ".?AVCWorkItem@@";
/// The `CWorkItem` subclass `CWebSocketConnection` posts to close a
/// connection later: the shortest `new`, fill in and `AddWorkItem` sequence.
const DELAYED_CLOSE_WORK_ITEM_TYPE: &str =
    ".?AVCWebSocketConnectionDelayedCloseConnectionWorkItem@@";
const CUMULATIVE_TIMER_TYPE: &str = ".?AVCFastTimerCumulativeTimer@@";
const ADD_WORK_ITEM_ASSERT: &str = "Failed to create first worker thread in AddWorkItem()";
/// MSVC `CWorkItem` vtable: scalar deleting destructor, then the slots that
/// follow Itanium's two destructors. Name, thread-process name and
/// `ThreadProcess` are pure.
const WORK_ITEM_SLOTS: usize = 8;
const WORK_ITEM_PURE_SLOTS: [usize; 3] = [2, 3, 4];

/// `CUserRemoteStorage::FileWrite` refuses data larger than this.
const FILE_WRITE_LIMIT: u64 = 0x0640_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProxyVtables {
    pub user: u32,
    pub stats: u32,
    pub config_store: u32,
}

/// `SteamAPICallCompleted_t`, posted when an API call's result is set.
const API_CALL_COMPLETED: u64 = 703;

/// `helper(*engine_slot)` returns the calling pipe's AppID in its low 24 bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentApp {
    pub engine_slot: u32,
    pub helper: u32,
}

/// Addresses of named targets that validated hotfix patterns located, as
/// RVAs. Each still has to pass the target's check before it is used.
pub type Overrides = BTreeMap<String, u32>;

/// What the locators read from one image, through the shared image layer:
/// `.text`, the `.pdata` function table, RTTI vtables, code references and
/// interface layouts, each built on first use and freed with the analysis.
pub struct Analysis<'a> {
    pe: &'a PeImage<'a>,
    image: Image<'a>,
    text: Text<'a>,
}

impl<'a> Analysis<'a> {
    pub fn new(pe: &'a PeImage<'a>) -> Result<Self, String> {
        let image = Image::pe(pe.clone())?;
        let code = image.code();
        let text = Text {
            base: code.address as u32,
            bytes: code.bytes,
        };
        Ok(Self { pe, image, text })
    }

    /// The image layer the analysis reads through.
    pub fn image(&self) -> &Image<'a> {
        &self.image
    }

    pub fn vtables(&self) -> &[RttiVtable] {
        self.image.msvc_vtables()
    }

    /// Check that each named RVA is the target it names, by the same
    /// semantic checks the resolver applies.
    pub fn check_targets(&self, located: &Overrides) -> Result<(), String> {
        for (name, &rva) in located {
            self.check(name, rva)
                .map_err(|error| format!("{name}: {error}"))?;
        }
        Ok(())
    }

    /// Locate the targets a hotfix names for `module` ("steamclient" or
    /// "steamui") with their patterns. A pattern matching more than once is
    /// settled by the target's check, and every located address must pass it.
    pub fn locate_patterns(
        &self,
        module: &str,
        registry: &PatternRegistry,
    ) -> Result<Overrides, String> {
        let code = scan::CodeView::raw(self.text.bytes, scan::CodeArch::X86_64);
        let mut located = Overrides::new();
        for name in registry.override_names_for_module(module) {
            let lookup = registry
                .get(name)
                .ok_or_else(|| format!("hotfix entry {name:?} disappeared"))?;
            // Every variant's matches lead to functions; exactly one of them may
            // pass the target's check.
            let mut accepted = Vec::new();
            for variant in lookup.variants() {
                let entry = PatternRef::from_variant(name, variant);
                let targets = scan::candidate_targets(&code, &entry)
                    .map_err(|error| format!("hotfix pattern {name:?}: {error}"))?;
                accepted.extend(
                    targets
                        .into_iter()
                        .map(|offset| self.text.rva(offset))
                        .filter(|&rva| self.check(name, rva).is_ok()),
                );
            }
            accepted.sort_unstable();
            accepted.dedup();
            let rva = single(accepted, "candidates passing its check")
                .map_err(|error| format!("hotfix pattern {name:?}: {error}"))?;
            located.insert(name.to_owned(), rva);
        }
        Ok(located)
    }

    /// Functions the check of target `name` accepts. A tool measure of how
    /// specific a check is: each should accept exactly one function.
    pub fn accepted_functions(&self, name: &str) -> Result<Vec<u32>, String> {
        let mut accepted = Vec::new();
        for function in self.image.function_entries() {
            let function = function as u32;
            if self.function_containing(function) != Some(function) {
                continue;
            }
            match self.check(name, function) {
                Ok(()) => accepted.push(function),
                Err(error) if error.ends_with("has no check") => return Err(error),
                Err(_) => {}
            }
        }
        Ok(accepted)
    }

    /// Every steamclient64.dll target, located automatically or from `overrides`.
    pub fn resolve(&self, overrides: &Overrides) -> WindowsTargets {
        let located = self.locate_module("steamclient", overrides);
        let function = |name: &str| located.function(name);
        let cnet_packet_init = function(names::CNET_PACKET_INIT).and_then(|init| {
            self.packet_init_fields(init)
                .map(|fields| (init, fields))
                .ok_or_else(|| format!("0x{init:x} is not {}", names::CNET_PACKET_INIT))
        });
        let load_depot_key = function(names::LOAD_DEPOT_KEY).and_then(|loader| {
            self.depot_key_calls(loader)
                .map(|calls| (loader, calls))
                .ok_or_else(|| format!("0x{loader:x} is not {}", names::LOAD_DEPOT_KEY))
        });
        WindowsTargets {
            check_app_ownership: function(names::CHECK_APP_OWNERSHIP),
            get_subscribed_apps: function(names::GET_SUBSCRIBED_APPS),
            recv_pkt: function(names::RECV_PKT),
            send_frame: function(names::SEND_FRAME),
            cnet_packet_init,
            build_depot_dependency: function(names::BUILD_DEPOT_DEPENDENCY),
            load_depot_key,
            user_run_frame: function(names::USER_RUN_FRAME),
            remove_site_licenses: function(names::REMOVE_SITE_LICENSES),
            mark_license_as_changed: function(names::MARK_LICENSE_AS_CHANGED),
            get_package_info: function(names::GET_PACKAGE_INFO),
            grow_vector_u32: function(names::GROW_VECTOR_U32),
            ticket_ext_data: function(names::TICKET_EXT_DATA),
            update_ticket: function(names::UPDATE_TICKET),
            get_encrypted_app_ticket: function(names::GET_ENCRYPTED_APP_TICKET),
            is_subscribed_in_ticket: function(names::IS_SUBSCRIBED_IN_TICKET),
            cuser_get_steam_id: function(names::CUSER_GET_STEAM_ID),
            current_app: located
                .decoder(names::CURRENT_APP, "current_app")
                .and_then(|_| self.current_app()),
            register_internal_callback: function(names::REGISTER_INTERNAL_CALLBACK),
            user_interface_init: function(names::USER_INTERFACE_INIT),
            user_interface_destructor: function(names::USER_INTERFACE_DESTRUCTOR),
            set_api_call_result: function(names::SET_API_CALL_RESULT),
            proxy_get_steam_id: function(names::PROXY_GET_STEAM_ID),
            config_store_get_uint64: function(names::CONFIG_STORE_GET_UINT64),
            config_store_set_uint64: function(names::CONFIG_STORE_SET_UINT64),
            proxy_vtables: located
                .decoder(names::PROXY_VTABLES, "proxy_vtables")
                .and_then(|_| self.proxy_vtables()),
            proxy_methods: self.proxy_methods(),
            is_app_dlc_installed: function(names::IS_APP_DLC_INSTALLED),
            b_is_dlc_enabled: function(names::B_IS_DLC_ENABLED),
            is_cloud_enabled_for_app: function(names::IS_CLOUD_ENABLED_FOR_APP),
            set_cloud_enabled_for_app: function(names::SET_CLOUD_ENABLED_FOR_APP),
            is_cloud_enabled_for_account: function(names::IS_CLOUD_ENABLED_FOR_ACCOUNT),
            requires_legacy_cdkey: function(names::REQUIRES_LEGACY_CDKEY),
            remote_storage_file_write: function(names::WRITE_VDF_FILE),
            get_shader_cache_depot: function(names::GET_SHADER_CACHE_DEPOT),
            get_locking_account: function(names::GET_LOCKING_ACCOUNT),
            native_delivery: located
                .decoder(names::NATIVE_DELIVERY, "native_delivery")
                .and_then(|inputs| self.native_delivery(inputs[0])),
            cloud_http: located
                .decoder(names::CLOUD_HTTP, "cloud_http")
                .and_then(|inputs| self.cloud_http(inputs[0])),
            app_info: located
                .decoder(names::APP_INFO, "app_info")
                .and_then(|inputs| self.app_info(inputs[0], inputs[1])),
            spawn_process: function(names::SPAWN_PROCESS),
            ipc_dispatch: function(names::IPC_DISPATCH),
        }
    }

    /// Every SteamUI.dll target, located automatically or from `overrides`.
    pub fn resolve_steamui(&self, overrides: &Overrides) -> SteamUiTargets {
        let located = self.locate_module("steamui", overrides);
        let function = |name: &str| located.function(name);
        let repeated_field = function(names::REPEATED_FIELD_ADD).and_then(|add| {
            self.repeated_field_add_shape(add)
                .ok_or_else(|| "RepeatedField<uint32>::Add does not call Reserve".to_owned())
        });
        SteamUiTargets {
            run_frame: function(names::UI_RUN_FRAME),
            fill_in_app_overview: function(names::FILL_IN_APP_OVERVIEW),
            build_complete: function(names::BUILD_COMPLETE),
            get_app_by_id: function(names::GET_APP_BY_ID),
            mark_app_change: function(names::MARK_APP_CHANGE),
            is_visible_in_games_list: function(names::IS_VISIBLE_IN_GAMES_LIST),
            repeated_field,
            html_window: located
                .decoder(names::HTML_WINDOW, "html_window")
                .and_then(|_| self.html_window()),
        }
    }

    /// Locate every function target of `module` in dependency order: the
    /// hotfix address when `overrides` has one, otherwise what the target's
    /// recipe locates. A target with a check must pass it either way.
    fn locate_module(&self, module: &str, overrides: &Overrides) -> Located {
        let table = match Table::embedded(PatternArchitecture::Win64, &VOCABULARY) {
            Ok(table) => table,
            Err(error) => {
                return Located {
                    module: module.to_owned(),
                    table: Err(format!("target table: {error}")),
                    functions: BTreeMap::new(),
                }
            }
        };
        let mut functions: BTreeMap<String, Result<u32, String>> = BTreeMap::new();
        for entry in table
            .entries()
            .iter()
            .filter(|entry| entry.module == module)
        {
            let Locate::Recipe(recipe) = &entry.locate else {
                continue;
            };
            let located = match overrides.get(&entry.name) {
                Some(&function) => Ok(function),
                None => {
                    let resolved = |name: &str| resolved(&functions, name).map(u64::from);
                    recipe::evaluate(self, recipe, &resolved).and_then(|function| {
                        u32::try_from(function).map_err(|_| format!("0x{function:x} is not an RVA"))
                    })
                }
            };
            let result = located.and_then(|function| {
                if let Some(checked) = self.checked(&entry.name, function) {
                    checked?;
                }
                self.requirement(&entry.name)?;
                Ok(function)
            });
            functions.insert(entry.name.clone(), result);
        }
        Located {
            module: module.to_owned(),
            table: Ok(table),
            functions,
        }
    }

    /// For each target of `module` whose recipe picks the lowest of
    /// interchangeable copies: the number of copies, each code-equivalent to
    /// the located one, or the first that is not. An offline check; the
    /// runtime takes the lowest copy as it is.
    pub fn check_copies(&self, module: &str) -> Vec<(String, Result<usize, String>)> {
        let picks_lowest = |table: Table| {
            table.entries().iter().any(|entry| {
                entry.module == module
                    && matches!(&entry.locate, Locate::Recipe(recipe) if recipe.pick == Pick::Lowest)
            })
        };
        if !Table::embedded(PatternArchitecture::Win64, &VOCABULARY).is_ok_and(picks_lowest) {
            return Vec::new();
        }
        let located = self.locate_module(module, &Overrides::new());
        let Ok(table) = &located.table else {
            return Vec::new();
        };
        let resolved = |name: &str| resolved(&located.functions, name).map(u64::from);
        table
            .entries()
            .iter()
            .filter(|entry| entry.module == module)
            .filter_map(|entry| match &entry.locate {
                Locate::Recipe(recipe) if recipe.pick == Pick::Lowest => {
                    let chosen = resolved(&entry.name).ok()?;
                    Some((
                        entry.name.clone(),
                        recipe::check_copies(self, recipe, chosen, &resolved),
                    ))
                }
                _ => None,
            })
            .collect()
    }

    /// What a located function must satisfy beyond its own check.
    fn requirement(&self, name: &str) -> Result<(), String> {
        match name {
            // The hooks read and write `CSteamApp` fields these functions see.
            names::FILL_IN_APP_OVERVIEW | names::IS_VISIBLE_IN_GAMES_LIST => {
                self.steam_app_layout()
            }
            _ => Ok(()),
        }
    }
}

/// The address of target `name` among `functions`, or why it has none.
fn resolved(functions: &BTreeMap<String, Result<u32, String>>, name: &str) -> Result<u32, String> {
    match functions.get(name) {
        Some(Ok(function)) => Ok(*function),
        Some(Err(_)) => Err(format!("{name} is unresolved")),
        None => Err(format!("{name} is not declared")),
    }
}

/// The targets of one module, located.
struct Located {
    module: String,
    table: Result<Table, String>,
    functions: BTreeMap<String, Result<u32, String>>,
}

impl Located {
    fn function(&self, name: &str) -> Result<u32, String> {
        if let Err(error) = &self.table {
            return Err(error.clone());
        }
        match self.functions.get(name) {
            Some(result) => result.clone(),
            None => Err(format!("{name} is not declared as a located function")),
        }
    }

    /// The functions decoder target `name` reads, once it is declared with
    /// `decoder` and they are all resolved.
    fn decoder(&self, name: &str, decoder: &str) -> Result<Vec<u32>, String> {
        let table = self.table.as_ref().map_err(Clone::clone)?;
        let entry = table
            .get(&self.module, name)
            .ok_or_else(|| format!("{name} is not declared"))?;
        match &entry.locate {
            Locate::Decoder {
                name: declared,
                inputs,
            } if declared == decoder => inputs
                .iter()
                .map(|input| resolved(&self.functions, input))
                .collect(),
            _ => Err(format!("{name} is not located by decoder {decoder:?}")),
        }
    }
}

impl<'a> recipe::Host<'a> for Analysis<'a> {
    fn image(&self) -> &Image<'a> {
        &self.image
    }

    fn reads_args(&self, function: u64, arguments: &[u8]) -> bool {
        self.reads_arguments(function as u32, arguments)
    }

    fn adjusts_this(&self, function: u64, subobject: u64) -> bool {
        Analysis::adjusts_this(self, function as u32, subobject as u32)
    }

    fn predicate(&self, name: &str, function: u64) -> bool {
        let function = function as u32;
        match name {
            "depot_key_calls" => self.depot_key_calls(function).is_some(),
            "grow_vector_u32" => self.is_grow_vector_u32(function),
            "locking_account_lookup" => self.is_get_locking_account(function),
            "member_copy" => self.is_member_copy(function),
            "package_lookup" => self.is_package_lookup(function),
            "packet_init_fields" => self.packet_init_fields(function).is_some(),
            "repeated_field_add" => self.repeated_field_add_shape(function).is_some(),
            "site_license_rebuild" => self.is_remove_site_licenses(function),
            _ => false,
        }
    }

    fn relation(
        &self,
        name: &str,
        function: u64,
        subobject: Option<u64>,
    ) -> Result<Vec<u64>, String> {
        let function = function as u32;
        match name {
            "api_call_result_poster" => self.api_call_result_posters(function, subobject),
            "callee_given_this" => self.callees_given_this(function),
            "ticket_check_forward" => self.ticket_check_forward(function),
            _ => Err(format!("unknown relation {name:?}")),
        }
    }
}

/// The one item of `items`; otherwise how many `what` there are.
fn single<T>(items: impl IntoIterator<Item = T>, what: &str) -> Result<T, String> {
    let mut items = items.into_iter();
    match (items.next(), items.next()) {
        (Some(item), None) => Ok(item),
        (None, _) => Err(format!("0 {what}")),
        (Some(_), Some(_)) => Err(format!("{} {what}", 2 + items.count())),
    }
}

impl Analysis<'_> {
    /// Direct call sites of `target` in `.text`.
    fn call_sites(&self, target: u32) -> impl ExactSizeIterator<Item = u32> + '_ {
        self.image
            .call_sites(u64::from(target))
            .map(|site| site as u32)
    }

    /// RIP-relative `lea` sites in `.text` loading a string reading `text`.
    fn load_sites(&self, text: &str) -> Vec<u32> {
        self.image
            .load_sites(&self.image.strings(text))
            .into_iter()
            .map(|site| site as u32)
            .collect()
    }

    /// Functions whose code loads one of `targets` with a RIP-relative `lea`.
    fn functions_referencing(&self, targets: &[u32]) -> Vec<u32> {
        let targets: Vec<u64> = targets.iter().map(|&target| u64::from(target)).collect();
        self.image
            .functions_referencing(&targets)
            .into_iter()
            .map(|function| function as u32)
            .collect()
    }

    /// Entry of the function whose `.pdata` covers `rva`.
    fn function_containing(&self, rva: u32) -> Option<u32> {
        self.image
            .function_containing(u64::from(rva))
            .map(|function| function as u32)
    }

    /// The function a vtable slot runs, through a leading `jmp`.
    fn through_thunk(&self, rva: u32) -> u32 {
        self.image.thunk_target(u64::from(rva)) as u32
    }

    /// The slot layout of `interface`, named from its IPC proxy.
    fn layout(&self, interface: &str) -> Result<Rc<Interface>, String> {
        self.image.interface(interface)
    }
}

pub const APP_CONTROLLER_TYPE: &str = ".?AVCSteamUIAppController@@";
const STEAM_APP_TYPE: &str = ".?AVCSteamApp@@";
/// `CSteamApp` fields the hooks read and write.
const STEAM_APP_APP_ID: u64 = 0x10;
const STEAM_APP_OWNERSHIP_FLAGS: u64 = 0x1c;
const STEAM_APP_PURCHASED_TIME: u64 = 0x2c;
/// `CAppOverview_Change` members: has-bits, the `overview` repeated message
/// field and the `full_update` flag. `removed_appid` lies between the last two.
const CHANGE_HAS_BITS: u64 = 0x10;
const CHANGE_OVERVIEW: u64 = 0x18;
const CHANGE_FULL_UPDATE: u64 = 0x40;
const HTML_WINDOW_TYPE: &str = ".?AVCHTMLWindow@@";
const EXECUTE_JAVASCRIPT_MESSAGE_TYPE: &str = ".?AVCMsgExecuteJavaScript@@";
/// A method SteamUI registers with one `const char *` argument (kind 1).
const STRING_JS_METHOD: &str = "URL.ExecuteSteamURL";
/// One-string JS method handlers: `CJSMethodCallHandler<T, const char *>`.
const STRING_JS_HANDLER_PREFIX: &str = ".?AV?$CJSMethodCallHandler@";
const STRING_JS_HANDLER_SUFFIX: &str = "@PEBD@@";
/// `{vtable, context, member function}`: an MSVC pointer to a member of a
/// single-inheritance class is the code address alone.
const JS_METHOD_BINDING_SIZE: u64 = 0x18;
/// `RepeatedField<uint32>::Add` fits in this many bytes.
const REPEATED_FIELD_ADD_WINDOW: usize = 0x70;

/// Hook targets in Windows `SteamUI.dll` as RVAs, each with the reason it
/// could not be resolved.
#[derive(Debug)]
pub struct SteamUiTargets {
    /// `CSteamUIAppController::RunFrame`, run once per frame on the UI thread.
    pub run_frame: Result<u32, String>,
    pub fill_in_app_overview: Result<u32, String>,
    pub build_complete: Result<u32, String>,
    pub get_app_by_id: Result<u32, String>,
    pub mark_app_change: Result<u32, String>,
    pub is_visible_in_games_list: Result<u32, String>,
    pub repeated_field: Result<RepeatedFieldU32, String>,
    pub html_window: Result<HtmlWindow, String>,
}

impl SteamUiTargets {
    /// The resolved RVA of the target a hotfix calls `name`.
    pub fn rva_of(&self, name: &str) -> Option<u32> {
        let rva = |target: &Result<u32, String>| target.as_ref().ok().copied();
        match name {
            names::UI_RUN_FRAME => rva(&self.run_frame),
            names::FILL_IN_APP_OVERVIEW => rva(&self.fill_in_app_overview),
            names::BUILD_COMPLETE => rva(&self.build_complete),
            names::GET_APP_BY_ID => rva(&self.get_app_by_id),
            names::MARK_APP_CHANGE => rva(&self.mark_app_change),
            names::IS_VISIBLE_IN_GAMES_LIST => rva(&self.is_visible_in_games_list),
            names::REPEATED_FIELD_ADD => self.repeated_field.as_ref().ok().map(|field| field.add),
            _ => None,
        }
    }
}

/// `CHTMLWindow` methods and the allocator its JS method bindings come
/// from, as RVAs.
#[derive(Clone, Copy, Debug)]
pub struct HtmlWindow {
    /// `ExecuteJavaScript(this, const char *script)`.
    pub execute_javascript: u32,
    /// `RegisterJSMethod(this, const char *name, handler *binding, int kind)`.
    pub register_js_method: u32,
    /// The complete-object destructor the scalar deleting destructor calls.
    pub destructor: u32,
    /// The `operator new`/`operator delete` that create and free bindings;
    /// the window deletes the bindings registered with it.
    pub operator_new: u32,
    pub operator_delete: u32,
}

/// `google::protobuf::RepeatedField<uint32>` members as RVAs.
#[derive(Clone, Copy, Debug)]
pub struct RepeatedFieldU32 {
    pub add: u32,
    pub reserve: u32,
}

impl Analysis<'_> {
    /// `class`'s implementation of `interface::method`, and the offset of the
    /// interface subobject its `this` points at.
    fn implementation(
        &self,
        class: &str,
        interface: &str,
        method: &str,
    ) -> Result<(u32, u32), String> {
        let (function, subobject) = self.image.implementation(class, interface, method)?;
        Ok((function as u32, subobject as u32))
    }

    /// Functions whose code loads `literal`.
    fn functions_loading(&self, literal: &str) -> Vec<u32> {
        self.functions_referencing(
            &self
                .image
                .strings(literal)
                .into_iter()
                .map(|address| address as u32)
                .collect::<Vec<_>>(),
        )
    }

    /// Instructions of the function at `rva` up to the padding after it.
    fn body(&self, rva: u32, window: usize) -> Vec<Instruction> {
        let mut out = Vec::new();
        let mut padding = 0;
        for instruction in self.text.decode(rva, window) {
            if instruction.mnemonic() == Mnemonic::Int3 {
                padding += 1;
                if padding >= 2 {
                    break;
                }
            } else {
                padding = 0;
            }
            out.push(instruction);
        }
        out
    }

    /// Functions `function` calls with its own `this` as `this`.
    fn callees_given_this(&self, function: u32) -> Result<Vec<u64>, String> {
        let body = self.body(function, 0x1800);
        let saved_this = body.iter().take(16).find_map(|instruction| {
            (instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == Register::RCX
                && instruction.op0_register().size() == 8)
                .then(|| instruction.op0_register())
        });
        let saved_this = saved_this.ok_or("the function does not keep this")?;
        let mut targets: Vec<u64> = Vec::new();
        for (index, instruction) in body.iter().enumerate() {
            let Some(target) = near_call_target(instruction) else {
                continue;
            };
            let rcx_source = body[index.saturating_sub(6)..index]
                .iter()
                .rev()
                .find(|previous| {
                    previous.op_count() > 0
                        && previous.op0_kind() == OpKind::Register
                        && previous.op0_register().full_register() == Register::RCX
                });
            let passes_this = rcx_source.is_some_and(|previous| {
                previous.mnemonic() == Mnemonic::Mov
                    && previous.op1_kind() == OpKind::Register
                    && previous.op1_register() == saved_this
            });
            if passes_this && !targets.contains(&target) {
                targets.push(target);
            }
        }
        Ok(targets)
    }

    /// `mov rcx, this; call A; mov rcx, this; call B; mov al, 1` with A != B.
    fn rebuilds_and_notifies(body: &[Instruction]) -> bool {
        let receiver = |instruction: &Instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::RCX
                && instruction.op1_kind() == OpKind::Register
        };
        let direct_call = |instruction: &Instruction| near_call_target(instruction).is_some();
        body.windows(5).any(|window| {
            receiver(&window[0])
                && direct_call(&window[1])
                && receiver(&window[2])
                && window[2].op1_register() == window[0].op1_register()
                && direct_call(&window[3])
                && window[1].near_branch_target() != window[3].near_branch_target()
                && window[4].mnemonic() == Mnemonic::Mov
                && window[4].op0_register() == Register::AL
                && has_immediate(&window[4], 1)
        })
    }

    /// `this` moved back from the `IClientUser` subobject to `CUser`, by
    /// `add rcx, -offset` or `lea rcx, [reg - offset]`.
    fn adjusts_this(&self, function: u32, subobject: u32) -> bool {
        let negated = -i64::from(subobject);
        self.text.decode(function, 0x100).iter().any(|instruction| {
            let add = instruction.mnemonic() == Mnemonic::Add
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::RCX
                && matches!(
                    instruction.op1_kind(),
                    OpKind::Immediate32to64 | OpKind::Immediate8to64
                )
                && instruction.immediate(1) as i64 == negated;
            let lea = instruction.mnemonic() == Mnemonic::Lea
                && instruction.op0_register() == Register::RCX
                && instruction.memory_displacement64() as i64 == negated;
            add || lea
        })
    }

    /// The adapter adds the GameID of the calling pipe and passes the SteamID
    /// and AppID on to the ticket check, with `this` moved back to `CUser`.
    fn ticket_check_forward(&self, adapter: u32) -> Result<Vec<u64>, String> {
        // The prologue keeps the SteamID and AppID in callee-saved registers;
        // the forwarding call restores them into rdx and r9.
        let body = self.body(adapter, 0x200);
        let kept = |source: Register| {
            body.iter().take(16).find_map(|instruction| {
                (instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Register
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == source)
                    .then(|| instruction.op0_register().full_register())
            })
        };
        let (Some(steam_id), Some(app_id)) = (kept(Register::RDX), kept(Register::R8D)) else {
            return Err("the adapter does not keep its arguments".to_owned());
        };
        let restores = |window: &[Instruction], destination: Register, source: Register| {
            window.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Register
                    && instruction.op0_register().full_register() == destination
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register().full_register() == source
            })
        };
        Ok(body
            .iter()
            .enumerate()
            .filter(|(_, instruction)| near_call_target(instruction).is_some())
            .filter(|(index, _)| {
                let window = &body[index.saturating_sub(8)..*index];
                restores(window, Register::RDX, steam_id) && restores(window, Register::R9, app_id)
            })
            .map(|(_, instruction)| instruction.near_branch_target())
            .collect())
    }

    /// `mov rax, [rcx + member]; mov [rdx], rax; mov rax, rdx; ret`.
    fn is_member_copy(&self, function: u32) -> bool {
        let body = self.text.decode(function, 0x20);
        match body.get(..4) {
            Some([load, store, result, ret]) => {
                load.mnemonic() == Mnemonic::Mov
                    && load.op0_register() == Register::RAX
                    && load.op1_kind() == OpKind::Memory
                    && load.memory_base() == Register::RCX
                    && store.mnemonic() == Mnemonic::Mov
                    && store.op0_kind() == OpKind::Memory
                    && store.memory_base() == Register::RDX
                    && store.memory_displacement64() == 0
                    && store.op1_register() == Register::RAX
                    && result.mnemonic() == Mnemonic::Mov
                    && result.op0_register() == Register::RAX
                    && result.op1_register() == Register::RDX
                    && ret.mnemonic() == Mnemonic::Ret
            }
            _ => false,
        }
    }

    /// `mov rcx, [rip + engine]; call helper; and eax, 0xFFFFFF`: the IPC
    /// methods of `CUser` and `CUserStats` that serve the calling app look it
    /// up this way. Every such site must name the same engine and helper.
    fn current_app(&self) -> Result<CurrentApp, String> {
        let mut functions = Vec::new();
        for (class, interface) in [("CUser", "IClientUser"), ("CUserStats", "IClientUserStats")] {
            let layout = self.layout(interface)?;
            let vtable = self
                .image
                .subobject_vtable(class, interface)
                .ok_or_else(|| format!("{class} vtable for {interface} not found"))?;
            functions.extend(
                layout
                    .methods
                    .iter()
                    .filter_map(|method| vtable.slots.get(method.slot))
                    .map(|&entry| self.through_thunk(entry as u32)),
            );
        }
        let site = |function: u32| {
            let body = self.body(function, 0x400);
            (1..body.len().saturating_sub(1)).find_map(|index| {
                let call = &body[index];
                // The AppID is the low 24 bits of the result, masked right away
                // or on a copy a few instructions later.
                let masked_call = near_call_target(call).is_some()
                    && body[index + 1..body.len().min(index + 7)]
                        .iter()
                        .any(|mask| {
                            mask.mnemonic() == Mnemonic::And
                                && mask.op0_kind() == OpKind::Register
                                && mask.op1_kind() == OpKind::Immediate32
                                && mask.immediate(1) == 0x00ff_ffff
                        });
                if !masked_call {
                    return None;
                }
                // The engine pointer is loaded into rcx shortly before the call.
                let load = body[index.saturating_sub(4)..index]
                    .iter()
                    .rev()
                    .find(|previous| {
                        previous.op_count() > 0
                            && previous.op0_kind() == OpKind::Register
                            && previous.op0_register().full_register() == Register::RCX
                    })?;
                (load.mnemonic() == Mnemonic::Mov && load.is_ip_rel_memory_operand()).then(|| {
                    CurrentApp {
                        engine_slot: load.ip_rel_memory_address() as u32,
                        helper: call.near_branch_target() as u32,
                    }
                })
            })
        };
        let sites: Vec<CurrentApp> = functions.into_iter().filter_map(site).collect();
        match sites.first() {
            Some(first) if sites.len() >= 2 && sites.iter().all(|site| site == first) => Ok(*first),
            Some(_) if sites.len() >= 2 => Err("the AppID lookups disagree".to_owned()),
            _ => Err("no repeated current-pipe AppID lookup".to_owned()),
        }
    }

    fn proxy_vtable(&self, interface: &str) -> Result<u32, String> {
        self.layout(interface)
            .map(|layout| layout.proxy_vtable as u32)
    }

    fn proxy_methods(&self) -> Vec<(&'static str, Vec<(String, usize)>)> {
        ["IClientUser", "IClientUserStats", "IClientConfigStore"]
            .into_iter()
            .filter_map(|interface| {
                let layout = self.layout(interface).ok()?;
                let methods = layout
                    .methods
                    .iter()
                    .map(|method| (method.name.clone(), method.slot))
                    .collect();
                Some((interface, methods))
            })
            .collect()
    }

    fn proxy_vtables(&self) -> Result<ProxyVtables, String> {
        Ok(ProxyVtables {
            user: self.proxy_vtable("IClientUser")?,
            stats: self.proxy_vtable("IClientUserStats")?,
            config_store: self.proxy_vtable("IClientConfigStore")?,
        })
    }

    /// From `IClientUtils::SetAPICallResultWithoutPostingCallback` with its
    /// interface subobject: the functions that look the call up through the
    /// same helper, on the same engine member, and post
    /// `SteamAPICallCompleted_t`, as `CSteamEngine::SetAPICallResult` does.
    fn api_call_result_posters(
        &self,
        without_posting: u32,
        subobject: Option<u64>,
    ) -> Result<Vec<u64>, String> {
        let subobject = subobject.ok_or("the function is not an interface implementation")?;
        let body = self.body(without_posting, 0x100);
        let (lookup, member) = body
            .iter()
            .enumerate()
            .find_map(|(index, call)| {
                let target = near_call_target(call)? as u32;
                let member = body[..index].iter().rev().take(8).find_map(|previous| {
                    (previous.mnemonic() == Mnemonic::Add
                        && previous.op0_kind() == OpKind::Register
                        && previous.op0_register() == Register::RCX
                        && matches!(
                            previous.op1_kind(),
                            OpKind::Immediate32to64 | OpKind::Immediate8to64
                        ))
                    .then(|| previous.immediate(1))
                })?;
                Some((target, member))
            })
            .ok_or("the function does not look the call up")?;
        let engine_member = member.wrapping_add(subobject);
        Ok(self
            .call_sites(lookup)
            .filter_map(|site| self.function_containing(site))
            .filter(|&function| function != without_posting)
            .filter(|&function| {
                let body = self.body(function, 0x800);
                let same_member = body.iter().any(|instruction| {
                    instruction.mnemonic() == Mnemonic::Add
                        && instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == Register::RCX
                        && matches!(
                            instruction.op1_kind(),
                            OpKind::Immediate32to64 | OpKind::Immediate8to64
                        )
                        && instruction.immediate(1) == engine_member
                });
                let posts_completion = body.iter().any(|instruction| {
                    (0..instruction.op_count()).any(|operand| {
                        matches!(
                            instruction.op_kind(operand),
                            OpKind::Immediate32 | OpKind::Immediate8to32 | OpKind::Immediate32to64
                        ) && instruction.immediate(operand) == API_CALL_COMPLETED
                    })
                });
                same_member && posts_completion
            })
            .map(u64::from)
            .collect())
    }
}

impl Analysis<'_> {
    /// `CSteamApp`'s first virtual returns the AppID, and it has getters for
    /// the ownership flags and the purchase time at the offsets the hooks use.
    fn steam_app_layout(&self) -> Result<(), String> {
        let vtable = self
            .vtables()
            .iter()
            .find(|vtable| vtable.type_name == STEAM_APP_TYPE && vtable.subobject_offset == 0)
            .ok_or("CSteamApp vtable not found")?;
        let getter_of = |function: u32| -> Option<u64> {
            match self.text.decode(function, 0x10)[..] {
                [load, ret, ..]
                    if load.mnemonic() == Mnemonic::Mov
                        && load.op0_register() == Register::EAX
                        && load.op1_kind() == OpKind::Memory
                        && load.memory_base() == Register::RCX
                        && load.memory_index() == Register::None
                        && ret.mnemonic() == Mnemonic::Ret =>
                {
                    Some(load.memory_displacement64())
                }
                _ => None,
            }
        };
        if vtable.slots.first().and_then(|&slot| getter_of(slot)) != Some(STEAM_APP_APP_ID) {
            return Err("CSteamApp does not keep the AppID where VF reads it".to_owned());
        }
        let getters: Vec<u64> = vtable
            .slots
            .iter()
            .filter_map(|&slot| getter_of(slot))
            .collect();
        for (field, name) in [
            (STEAM_APP_OWNERSHIP_FLAGS, "ownership flags"),
            (STEAM_APP_PURCHASED_TIME, "purchase time"),
        ] {
            if !getters.contains(&field) {
                return Err(format!("CSteamApp has no {name} getter at {field:#x}"));
            }
        }
        Ok(())
    }

    fn repeated_field_add_shape(&self, function: u32) -> Option<RepeatedFieldU32> {
        let body = self.body(function, REPEATED_FIELD_ADD_WINDOW);
        let returns = body
            .iter()
            .any(|instruction| instruction.mnemonic() == Mnemonic::Ret);
        if !returns {
            return None;
        }
        let reads_value = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_base() == Register::RDX
                && instruction.memory_displacement64() == 0
                && instruction.op0_register().size() == 4
        });
        let reads_capacity = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_base() == Register::RCX
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == 4
        });
        let scales_by_four = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Lea
                && instruction.memory_base() == Register::None
                && instruction.memory_index_scale() == 4
        });
        let stores_dword = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index() != Register::None
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register().size() == 4
        });
        let stores_size = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == 0
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register().size() == 4
        });
        if !(reads_value && reads_capacity && scales_by_four && stores_dword && stores_size) {
            return None;
        }
        // `Reserve` receives the capacity plus one.
        let mut grows_by_one = false;
        let mut reserve = None;
        for instruction in &body {
            if instruction.mnemonic() == Mnemonic::Lea
                && instruction.op0_register() == Register::EDX
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == 1
            {
                grows_by_one = true;
            } else if instruction.flow_control() == FlowControl::Call {
                if !grows_by_one || instruction.op0_kind() != OpKind::NearBranch64 {
                    return None;
                }
                if reserve
                    .replace(instruction.near_branch_target() as u32)
                    .is_some()
                {
                    return None;
                }
            }
        }
        Some(RepeatedFieldU32 {
            add: function,
            reserve: reserve?,
        })
    }
}

impl Analysis<'_> {
    fn primary_vtable(&self, type_name: &str) -> Result<&RttiVtable, String> {
        self.vtables()
            .iter()
            .find(|vtable| vtable.type_name == type_name && vtable.subobject_offset == 0)
            .ok_or_else(|| format!("{type_name} vtable not found"))
    }

    fn loads_vtable_of(&self, function: u32, type_name: &str) -> bool {
        self.body(function, BODY_WINDOW).iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Lea
                && instruction.is_ip_rel_memory_operand()
                && self.vtables().iter().any(|vtable| {
                    vtable.type_name == type_name
                        && u64::from(vtable.vtable_rva) == instruction.ip_rel_memory_address()
                })
        })
    }

    /// SteamUI registers `URL.ExecuteSteamURL` by allocating a 0x18-byte
    /// one-string handler, then calling the window's `RegisterJSMethod`
    /// slot with kind 1. The window's slots are named from there and from
    /// the `CMsgExecuteJavaScript` that `ExecuteJavaScript` sends.
    fn html_window(&self) -> Result<HtmlWindow, String> {
        let window = self.primary_vtable(HTML_WINDOW_TYPE)?;
        let reference = single(
            self.load_sites(STRING_JS_METHOD),
            &format!("{STRING_JS_METHOD} registrations"),
        )?;
        let site = self
            .function_containing(reference)
            .ok_or("the registration is outside a function")?;
        let body = self.body(site, 0x400);
        let at = body
            .iter()
            .position(|instruction| instruction.ip() == u64::from(reference))
            .ok_or("the registration is not decoded")?;

        // Before the name: the allocation and the handler vtable store.
        let mut operator_new = None;
        let mut handler = None;
        for (index, instruction) in body[..at].iter().enumerate() {
            if let Some(target) = near_call_target(instruction) {
                let sized = index.checked_sub(1).is_some_and(|previous| {
                    let previous = &body[previous];
                    previous.mnemonic() == Mnemonic::Mov
                        && previous.op0_register() == Register::ECX
                        && has_immediate(previous, JS_METHOD_BINDING_SIZE)
                });
                operator_new = sized.then_some(target as u32);
                handler = None;
            } else if instruction.mnemonic() == Mnemonic::Lea
                && instruction.is_ip_rel_memory_operand()
            {
                let target = instruction.ip_rel_memory_address();
                if let Some(vtable) = self
                    .vtables()
                    .iter()
                    .find(|vtable| u64::from(vtable.vtable_rva) == target)
                {
                    handler = Some(vtable);
                }
            }
        }
        let operator_new = operator_new.ok_or("the handler is not allocated with its size")?;
        let handler = handler.ok_or("the handler vtable is not stored")?;
        if !(handler.type_name.starts_with(STRING_JS_HANDLER_PREFIX)
            && handler.type_name.ends_with(STRING_JS_HANDLER_SUFFIX)
            && handler.slots.len() == 2)
        {
            return Err(format!("{} is not a one-string handler", handler.type_name));
        }
        let operator_delete = self
            .sized_delete(handler.slots[0], JS_METHOD_BINDING_SIZE)
            .ok_or("the handler destructor does not free 0x18 bytes")?;

        // After the name: kind 1 and the indirect call through the window.
        let mut kind_one = false;
        let mut slot = None;
        for instruction in &body[at + 1..] {
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::R9D
            {
                kind_one = has_immediate(instruction, 1);
            } else if matches!(
                instruction.flow_control(),
                FlowControl::IndirectCall | FlowControl::IndirectBranch
            ) && instruction.op0_kind() == OpKind::Memory
            {
                slot = Some(instruction.memory_displacement64() / 8);
                break;
            }
        }
        if !kind_one {
            return Err("the registration does not pass kind 1".to_owned());
        }
        let slot = slot.ok_or("the registration makes no virtual call")? as usize;
        let register_js_method = window
            .slots
            .get(slot)
            .map(|&entry| self.through_thunk(entry))
            .ok_or_else(|| format!("CHTMLWindow has no slot {slot}"))?;

        let execute = window
            .slots
            .iter()
            .map(|&entry| self.through_thunk(entry))
            .filter(|&function| self.loads_vtable_of(function, EXECUTE_JAVASCRIPT_MESSAGE_TYPE));
        let execute_javascript = single(execute, "CHTMLWindow::ExecuteJavaScript candidates")?;

        let destructors = window
            .slots
            .iter()
            .filter_map(|&entry| self.scalar_deleting_destructor(entry, operator_delete));
        let destructor = single(destructors, "CHTMLWindow destructor candidates")?;
        Ok(HtmlWindow {
            execute_javascript,
            register_js_method,
            destructor,
            operator_new,
            operator_delete,
        })
    }

    /// The direct call `function` makes with `size` as its second argument.
    fn sized_delete(&self, function: u32, size: u64) -> Option<u32> {
        let body = self.body(function, 0x80);
        body.windows(2).find_map(|pair| {
            (pair[0].mnemonic() == Mnemonic::Mov
                && pair[0].op0_register() == Register::EDX
                && has_immediate(&pair[0], size)
                && near_call_target(&pair[1]).is_some())
            .then(|| pair[1].near_branch_target() as u32)
        })
    }

    /// `function` is `D(this, flags)`: it runs the complete-object destructor,
    /// then frees `this` through `operator_delete` when bit 0 of the flags is
    /// set. Returns the complete-object destructor.
    fn scalar_deleting_destructor(&self, function: u32, operator_delete: u32) -> Option<u32> {
        let body = self.body(function, 0x60);
        let first_call = body
            .iter()
            .position(|instruction| near_call_target(instruction).is_some())?;
        let tests_flag = body[first_call + 1..]
            .first()
            .is_some_and(|test| test.mnemonic() == Mnemonic::Test && has_immediate(test, 1));
        let frees = body[first_call + 1..]
            .iter()
            .any(|instruction| near_call_target(instruction) == Some(u64::from(operator_delete)));
        (tests_flag && frees).then(|| body[first_call].near_branch_target() as u32)
    }
}

impl Analysis<'_> {
    /// `Alloc` hands each caller of `CNetPacket::Init` the packet it fills,
    /// and `Release` drops the reference afterwards; the pair that agrees
    /// with `Init` about one object is taken.
    fn native_delivery(&self, init: u32) -> Result<NativeDelivery, String> {
        let init_offset = self.text.offset(init).ok_or("Init is outside .text")?;
        let mut allocs: Vec<usize> = Vec::new();
        let mut releases: Vec<usize> = Vec::new();
        for site in self.call_sites(init) {
            let Some(function) = self.function_containing(site) else {
                continue;
            };
            let (Some(start), Some(at)) = (self.text.offset(function), self.text.offset(site))
            else {
                continue;
            };
            let trace =
                arg_flow::trace_with(Abi::Win64, self.text.bytes, start, at - start + 0x100);
            let Some(call) = trace.calls.iter().find(|call| call.ip == at) else {
                continue;
            };
            let Some(Value::Returned(allocated_at)) = call.args[0] else {
                continue;
            };
            if let Some(alloc) = trace
                .calls
                .iter()
                .find(|call| call.ip == allocated_at)
                .and_then(|call| call.target)
            {
                allocs.push(alloc);
            }
            releases.extend(
                trace
                    .calls
                    .iter()
                    .filter(|later| {
                        later.ip > at && later.args[0] == Some(Value::Returned(allocated_at))
                    })
                    .filter_map(|later| later.target),
            );
        }
        allocs.sort_unstable();
        allocs.dedup();
        releases.sort_unstable();
        releases.dedup();
        let pairs = allocs.iter().flat_map(|&alloc| {
            releases.iter().filter_map(move |&release| {
                cnet_packet::decode_api_with(
                    Abi::Win64,
                    self.text.bytes,
                    alloc,
                    init_offset,
                    release,
                )
                .ok()
                .map(|api| (alloc, release, api))
            })
        });
        let (alloc, release, packet) =
            single(pairs, "CNetPacket Alloc/Release pairs that agree with Init")?;
        Ok(NativeDelivery {
            packet_alloc: self.text.rva(alloc),
            packet_release: self.text.rva(release),
            packet,
            work_item_site: self.work_item_site()?,
        })
    }

    /// Decode the delayed-close post and check it against `CWorkItem`'s
    /// vtable shape, the pool's `AddWorkItem` and the timer class.
    fn work_item_site(&self) -> Result<WorkItemSite, String> {
        let base = self.primary_vtable(WORK_ITEM_TYPE)?;
        if base.slots.len() != WORK_ITEM_SLOTS
            || WORK_ITEM_PURE_SLOTS
                .iter()
                .any(|&slot| base.slots[slot] != base.slots[WORK_ITEM_PURE_SLOTS[0]])
        {
            return Err("CWorkItem vtable shape differs".to_owned());
        }
        let delayed_close = self.primary_vtable(DELAYED_CLOSE_WORK_ITEM_TYPE)?;
        let site = single(
            self.functions_referencing(&[delayed_close.vtable_rva]),
            "delayed-close posts",
        )?;
        let decoded =
            work_item_site::decode_msvc(self.text.base as usize, self.text.bytes, site as usize)
                .map_err(|error| format!("work item post: {error}"))?;
        let add_work_item = u32::try_from(decoded.add_work_item).map_err(|_| "AddWorkItem RVA")?;
        if !self
            .functions_loading(ADD_WORK_ITEM_ASSERT)
            .contains(&add_work_item)
        {
            return Err("the post does not enqueue through AddWorkItem".to_owned());
        }
        let in_data = self.pe.section(".data").is_some_and(|data| {
            (data.rva as usize..(data.rva + data.virtual_size) as usize)
                .contains(&decoded.pool_slot)
        });
        if !in_data || decoded.pool_slot % 8 != 0 {
            return Err("the work pool is not a pointer in .data".to_owned());
        }
        let timer = self.primary_vtable(CUMULATIVE_TIMER_TYPE)?;
        if decoded.timer_vtable != timer.vtable_rva as usize {
            return Err("the embedded timers are not CFastTimerCumulativeTimer".to_owned());
        }
        Ok(decoded)
    }
}

/// Where a register's value came from, for [`Analysis::member_calls`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Held {
    This,
    ThisPlus(u64),
    Arg(u8),
}

/// A direct call made with `this` or `this + offset` as its first argument.
struct MemberCall {
    target: u32,
    first: Option<Held>,
    second: Option<Held>,
}

/// Values the streaming body callback site is built from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SiteValue {
    /// `[handle + 0x68]`, with the register that held the handle.
    Request(Register),
    Handler(u64, Register),
    Vtable(u64, Register),
    Stack(u64),
}

const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

impl Analysis<'_> {
    fn cloud_http(&self, start: u32) -> Result<CloudHttp, String> {
        let (host, path, base) = self.http_request_strings()?;
        let body_data = self.http_request_body(base, path)?;
        let (job_request, job_response, response_status) = self.http_handle()?;
        let (download_handler, download_body_slot, buffer_init) =
            self.http_body_consumer(job_request as u64)?;
        Ok(CloudHttp {
            start,
            host,
            path,
            body_data,
            body_size: body_data + UTL_BUFFER_PUT,
            download_handler,
            download_body_slot,
            buffer_init,
            job_request,
            job_response,
            response_status,
        })
    }

    /// Direct calls in `function` and what their first two arguments hold.
    fn member_calls(&self, function: u32, window: usize) -> Vec<MemberCall> {
        let mut factory = iced_x86::InstructionInfoFactory::new();
        let mut held: std::collections::HashMap<Register, Held> = [
            (Register::RCX, Held::This),
            (Register::RDX, Held::Arg(1)),
            (Register::R8, Held::Arg(2)),
            (Register::R9, Held::Arg(3)),
        ]
        .into();
        let mut calls = Vec::new();
        for instruction in self.body(function, window) {
            if let Some(target) = near_call_target(&instruction) {
                calls.push(MemberCall {
                    target: target as u32,
                    first: held.get(&Register::RCX).copied(),
                    second: held.get(&Register::RDX).copied(),
                });
            }
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                for register in VOLATILE {
                    held.remove(&register);
                }
                continue;
            }
            let value = match instruction.mnemonic() {
                Mnemonic::Mov
                    if instruction.op0_kind() == OpKind::Register
                        && instruction.op1_kind() == OpKind::Register
                        && instruction.op0_register().size() == 8 =>
                {
                    held.get(&instruction.op1_register()).copied()
                }
                Mnemonic::Lea
                    if instruction.memory_index() == Register::None
                        && held.get(&instruction.memory_base()) == Some(&Held::This) =>
                {
                    Some(Held::ThisPlus(instruction.memory_displacement64()))
                }
                _ => None,
            };
            for register in written_registers(&mut factory, &instruction) {
                held.remove(&register);
            }
            if let Some(value) = value {
                held.insert(instruction.op0_register(), value);
            }
        }
        calls
    }

    /// `CHTTPClientRequest(this, method, host, path)` assigns the host and
    /// path strings into the request after constructing its `CHTTPRequest`
    /// base. Returns the two offsets and the base constructor.
    fn http_request_strings(&self) -> Result<(usize, usize, u32), String> {
        let mut found = Vec::new();
        let candidates = self.functions_loading_vtable(HTTP_CLIENT_REQUEST_TYPE)?;
        for function in candidates {
            let calls = self.member_calls(function, 0x200);
            let assigned = |argument: u8| {
                calls
                    .iter()
                    .find_map(|call| match (call.first, call.second) {
                        (Some(Held::ThisPlus(offset)), Some(Held::Arg(held)))
                            if held == argument =>
                        {
                            Some((call.target, offset))
                        }
                        _ => None,
                    })
            };
            let base = calls
                .iter()
                .find(|call| call.first == Some(Held::This))
                .map(|call| call.target);
            if let (Some((host_assign, host)), Some((path_assign, path)), Some(base)) =
                (assigned(2), assigned(3), base)
            {
                if host_assign == path_assign && self.loads_vtable_of(base, HTTP_REQUEST_TYPE) {
                    found.push((host as usize, path as usize, base));
                }
            }
        }
        found.dedup();
        single(found, "HTTP request constructors")
    }

    fn functions_loading_vtable(&self, type_name: &str) -> Result<Vec<u32>, String> {
        let vtable = self.primary_vtable(type_name)?;
        Ok(self.functions_referencing(&[vtable.vtable_rva]))
    }

    /// The base constructor builds the body `CUtlBuffer` in place after the
    /// strings: the member constructor that clears four words and returns.
    fn http_request_body(&self, base: u32, path: usize) -> Result<usize, String> {
        let mut bodies: Vec<usize> = self
            .member_calls(base, 0x200)
            .into_iter()
            .filter_map(|call| match call.first {
                Some(Held::ThisPlus(offset))
                    if offset as usize > path && self.clears_utl_buffer(call.target) =>
                {
                    Some(offset as usize)
                }
                _ => None,
            })
            .collect();
        bodies.dedup();
        single(bodies, "request body buffers")
    }

    fn clears_utl_buffer(&self, function: u32) -> bool {
        let body = self.body(function, 0x40);
        let clears = |offset: u64| {
            body.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Memory
                    && instruction.memory_base() == Register::RCX
                    && instruction.memory_index() == Register::None
                    && instruction.memory_displacement64() == offset
                    && instruction.memory_size().size() == 8
            })
        };
        body.len() < 16
            && body
                .iter()
                .any(|instruction| instruction.mnemonic() == Mnemonic::Ret)
            && [0, 8, 0x10, 0x18].into_iter().all(clears)
    }

    /// Steam hands a received body to the streaming handler through a stack
    /// `CUtlBuffer` over the received bytes: `handler = [[handle + request] +
    /// offset]`, then `handler->vtable[slot](handler, handle, &buffer)`.
    fn http_body_consumer(&self, request: u64) -> Result<(usize, usize, u32), String> {
        let constructors = self.functions_loading(UTL_BUFFER_SIZE_ASSERT);
        // Thin wrappers that forward to the constructor are called too.
        let mut builders = constructors.clone();
        for &constructor in &constructors {
            for site in self.call_sites(constructor) {
                if let Some(wrapper) = self.function_containing(site) {
                    if self.body(wrapper, 0x20).len() < 12 {
                        builders.push(wrapper);
                    }
                }
            }
        }
        builders.sort_unstable();
        builders.dedup();
        let mut sites: Vec<u32> = builders
            .iter()
            .flat_map(|&builder| self.call_sites(builder))
            .filter_map(|site| self.function_containing(site))
            .collect();
        sites.sort_unstable();
        sites.dedup();
        let mut found: Vec<(usize, usize, u32)> = sites
            .into_iter()
            .flat_map(|function| self.body_consumer_calls(function, &builders, request))
            .collect();
        found.sort_unstable();
        found.dedup();
        single(found, "streaming body consumers")
    }

    fn body_consumer_calls(
        &self,
        function: u32,
        builders: &[u32],
        request: u64,
    ) -> Vec<(usize, usize, u32)> {
        use SiteValue::*;
        let mut factory = iced_x86::InstructionInfoFactory::new();
        let mut held: std::collections::HashMap<Register, SiteValue> =
            std::collections::HashMap::new();
        let mut built: Vec<(u64, u32)> = Vec::new();
        let mut found = Vec::new();
        for instruction in self.body(function, 0x1000) {
            if let Some(target) = near_call_target(&instruction).map(|target| target as u32) {
                if let (true, Some(Stack(offset))) =
                    (builders.contains(&target), held.get(&Register::RCX))
                {
                    built.push((*offset, target));
                }
            }
            if instruction.flow_control() == FlowControl::IndirectCall
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
            {
                if let (
                    Some(&Vtable(vtable_handler, vtable_handle)),
                    Some(&Handler(handler, handle)),
                    Some(&Stack(buffer)),
                ) = (
                    held.get(&instruction.memory_base()),
                    held.get(&Register::RCX),
                    held.get(&Register::R8),
                ) {
                    let builder = built.iter().find(|(offset, _)| *offset == buffer);
                    if let Some(&(_, builder)) = builder.filter(|_| {
                        vtable_handler == handler
                            && vtable_handle == handle
                            && handle == Register::RDX
                    }) {
                        found.push((
                            handler as usize,
                            instruction.memory_displacement64() as usize,
                            builder,
                        ));
                    }
                }
            }
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                for register in VOLATILE {
                    held.remove(&register);
                }
                held.retain(|_, value| {
                    !matches!(value, Request(r) | Handler(_, r) | Vtable(_, r) if VOLATILE.contains(r))
                });
                continue;
            }
            let value = if instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
            {
                let base = instruction.memory_base();
                let offset = instruction.memory_displacement64();
                match (instruction.mnemonic(), held.get(&base)) {
                    (Mnemonic::Lea, _) if base == Register::RSP => Some(Stack(offset)),
                    (Mnemonic::Mov, None) if offset == request => Some(Request(base)),
                    (Mnemonic::Mov, Some(&Request(handle))) if (0x80..0x200).contains(&offset) => {
                        Some(Handler(offset, handle))
                    }
                    (Mnemonic::Mov, Some(&Handler(handler, handle))) if offset == 0 => {
                        Some(Vtable(handler, handle))
                    }
                    _ => None,
                }
            } else {
                None
            };
            let written = written_registers(&mut factory, &instruction);
            for register in &written {
                held.remove(register);
            }
            held.retain(|_, value| {
                !matches!(value, Request(r) | Handler(_, r) | Vtable(_, r) if written.contains(r))
            });
            if let Some(value) = value {
                held.insert(instruction.op0_register(), value);
            }
        }
        found
    }

    /// `CHTTPRequestHandle(this, request, client, response)` keeps the
    /// request and creates a `CHTTPClientResponse` when none is shared, whose
    /// constructor starts the status at 500.
    fn http_handle(&self) -> Result<(usize, usize, usize), String> {
        let constructors: Vec<u32> = self
            .functions_loading_vtable(HTTP_REQUEST_HANDLE_TYPE)?
            .into_iter()
            .filter(|&function| self.loads_vtable_of(function, HTTP_CLIENT_RESPONSE_TYPE))
            .collect();
        let function = single(constructors, "HTTP handle constructors")?;
        let offset = self
            .text
            .offset(function)
            .ok_or("handle is outside .text")?;
        let trace = arg_flow::trace_through_jumps(Abi::Win64, self.text.bytes, offset, 0x600);
        let request = trace
            .stores
            .iter()
            .find(|store| {
                store.object == Value::Arg(0)
                    && store.value == Some(Value::Arg(1))
                    && store.width == 8
            })
            .and_then(|store| usize::try_from(store.offset).ok())
            .ok_or("the handle does not keep its request")?;
        let allocation = |at: usize| {
            trace
                .calls
                .iter()
                .any(|call| call.ip == at && matches!(call.args[0], Some(Value::Imm(_))))
        };
        let (response, allocated_at) = trace
            .stores
            .iter()
            .find_map(|store| match store.value {
                Some(Value::Returned(at))
                    if store.object == Value::Arg(0) && store.width == 8 && allocation(at) =>
                {
                    Some((usize::try_from(store.offset).ok()?, at))
                }
                _ => None,
            })
            .ok_or("the handle does not keep a new response")?;
        let response_constructor = trace
            .calls
            .iter()
            .find(|call| {
                call.args[0] == Some(Value::Returned(allocated_at)) && call.target.is_some()
            })
            .and_then(|call| call.target)
            .ok_or("the new response is not constructed")?;
        let response_trace =
            arg_flow::trace_with(Abi::Win64, self.text.bytes, response_constructor, 0x100);
        let statuses = response_trace.stores.iter().filter(|store| {
            store.object == Value::Arg(0)
                && store.width == 4
                && store.value == Some(Value::Imm(HTTP_STATUS_UNSET as i64))
        });
        let status = single(statuses, "response status stores of 500")?;
        let status = usize::try_from(status.offset).map_err(|_| "status offset")?;
        Ok((request, response, status))
    }
}

impl Analysis<'_> {
    /// `MarkUnknownEntries` looks each unknown app up with
    /// `GetOrAddAppData(engine + cache, app)` and sets a flag byte on the
    /// record; the lookup's tree search gives the layout.
    fn app_info(&self, lookup: u32, mark: u32) -> Result<AppInfoLookup, String> {
        let tree = appinfo_cache::decode_tree(
            64,
            self.text.base as usize,
            self.text.bytes,
            lookup as usize,
            APP_DATA_LOOKUP_WINDOW,
        )
        .ok_or("GetOrAddAppData has no tree search")?;
        let body = self.body(mark, 0x400);
        let mut engines: std::collections::HashMap<Register, u64> =
            std::collections::HashMap::new();
        let mut cache: Option<(u64, u64)> = None;
        let mut found = None;
        for (index, instruction) in body.iter().enumerate() {
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.is_ip_rel_memory_operand()
            {
                engines.insert(
                    instruction.op0_register(),
                    instruction.ip_rel_memory_address(),
                );
                continue;
            }
            if instruction.mnemonic() == Mnemonic::Lea
                && instruction.op0_register() == Register::RCX
                && instruction.memory_index() == Register::None
            {
                cache = engines
                    .get(&instruction.memory_base())
                    .map(|&slot| (slot, instruction.memory_displacement64()));
                continue;
            }
            if near_call_target(instruction) == Some(u64::from(lookup)) {
                let Some((slot, offset)) = cache else {
                    continue;
                };
                let flag = body[index + 1..].iter().take(8).find_map(|store| {
                    (store.mnemonic() == Mnemonic::Mov
                        && store.op0_kind() == OpKind::Memory
                        && store.memory_base() == Register::RAX
                        && store.memory_index() == Register::None
                        && store.memory_size().size() == 1
                        && has_immediate(store, 1))
                    .then(|| store.memory_displacement64() as usize)
                });
                if let Some(flag) = flag {
                    found = Some((slot, offset, flag));
                    break;
                }
            }
            if matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            ) {
                for register in VOLATILE {
                    engines.remove(&register);
                }
            }
        }
        let (engine_slot, cache_offset, unknown_flag) =
            found.ok_or("MarkUnknownEntries does not flag a looked-up record")?;
        // The flag is a field near the start of the app record.
        if unknown_flag >= 0x100 {
            return Err("the unknown flag is outside the record".to_owned());
        }
        Ok(AppInfoLookup {
            rebuild: mark as usize,
            get_app_info: lookup as usize,
            cache_offset: cache_offset as usize,
            engine_slot: Some(engine_slot as usize),
            tree,
            unknown_flag,
        })
    }
}

impl Analysis<'_> {}

impl Analysis<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::WINDOWS_OVERRIDABLE;

    /// The shipped file declares every target the resolvers read, and no
    /// other, with recipes the Windows vocabulary covers.
    #[test]
    fn shipped_table_declares_every_windows_target() {
        let table = Table::embedded(PatternArchitecture::Win64, &VOCABULARY).unwrap();
        let mut declared: Vec<(&str, &str)> = table
            .entries()
            .iter()
            .map(|entry| (entry.module.as_str(), entry.name.as_str()))
            .collect();
        declared.sort_unstable();
        let mut expected: Vec<(&str, &str)> = WINDOWS_OVERRIDABLE.to_vec();
        expected.extend(
            [
                names::TICKET_EXT_DATA,
                names::UPDATE_TICKET,
                names::GET_ENCRYPTED_APP_TICKET,
                names::REQUIRES_LEGACY_CDKEY,
                names::IS_SUBSCRIBED_IN_TICKET,
                names::CUSER_GET_STEAM_ID,
                names::PROXY_GET_STEAM_ID,
                names::CONFIG_STORE_GET_UINT64,
                names::CONFIG_STORE_SET_UINT64,
                names::IS_APP_DLC_INSTALLED,
                names::B_IS_DLC_ENABLED,
                names::IS_CLOUD_ENABLED_FOR_APP,
                names::SET_CLOUD_ENABLED_FOR_APP,
                names::IS_CLOUD_ENABLED_FOR_ACCOUNT,
                names::NATIVE_DELIVERY,
                names::CLOUD_HTTP,
                names::APP_INFO,
                names::CURRENT_APP,
                names::PROXY_VTABLES,
                "CAppInfoCache::GetOrAddAppData",
                "CPICSJobRequestProductInfoUpdate::MarkUnknownEntries",
            ]
            .map(|name| ("steamclient", name)),
        );
        expected.push(("steamui", names::HTML_WINDOW));
        expected.sort_unstable();
        assert_eq!(declared, expected);
    }
}
