//! Hook targets in Windows `steamclient64.dll`, located by anchors that do not
//! depend on code generation: RTTI and IPC interface slots, the profiling
//! scope names Steam's functions load at entry, and calls between targets.
//! Every candidate is then checked against the facts the hooks rely on.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::appinfo_cache::{self, AppInfoLookup};
use crate::arg_flow::{self, Abi, Value};
use crate::cnet_packet::{self, PacketApi, PacketFields};
use crate::depot_key_loader::KeyBufferCalls;
use crate::msvc_vtable::{
    implementation_vtable, interface_layout, rtti_vtables, FunctionIndex, PeImage, RttiVtable,
};
use crate::registry::PatternRegistry;
use crate::scan::{self, PatternRef};
use crate::work_item_site::{self, WorkItemSite};

mod checks;

/// A self-named function loads its scope name within this many bytes of entry.
const SCOPE_NAME_WINDOW: u32 = 0x100;
const TRACE_WINDOW: usize = 0x400;
const BODY_WINDOW: usize = 0x800;

pub const RECV_PKT_SCOPE: &str = "CCMInterface::RecvPkt";
pub const SEND_FRAME_SCOPE: &str = "CWebSocketConnection::BBuildAndAsyncSendFrame";
pub const BUILD_DEPOT_DEPENDENCY_SCOPE: &str = "CUserAppManager::BuildDepotDependency";
const PACKET_DATA_ASSERT: &str = "pubData";
const DEPOT_KEY_FORMAT: &str = "Software\\Valve\\Steam\\Depots\\%u\\DecryptionKey";
pub const USER_RUN_FRAME_SCOPE: &str = "User().RunFrame()";
pub const UPDATE_LICENSES_SCOPE: &str = "CUser::BUpdateLicenses";
const UTL_MEMORY_GROW_ASSERT: &str = "num > 0";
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

    /// Follow a `jmp rel32` thunk to its target.
    fn through_thunk(&self, rva: u32) -> u32 {
        match self.decode(rva, 16).first() {
            Some(first)
                if first.mnemonic() == Mnemonic::Jmp
                    && first.op0_kind() == OpKind::NearBranch64 =>
            {
                first.near_branch_target() as u32
            }
            _ => rva,
        }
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

/// `CUser::SpawnProcess` names its inner scope and reports a failed launch.
const SPAWN_PROCESS_STRINGS: [&str; 2] = [
    "SpawnProcessInternal",
    "Failed running GameID %s: \"%s\" (OS Error %u)",
];
const IPC_SERVER_TYPE: &str = ".?AVCIPCServer@@";
/// The dispatch asserts the pipe it serves and reports unknown commands.
const IPC_DISPATCH_STRINGS: [&str; 2] = [
    "hSteamPipe == m_hSteamPipeCurrent",
    "Unknown IPC command code /+/ %u.  %s",
];
const APP_DATA_LOOKUP_SCOPE: &str = "CAppInfoCache::GetOrAddAppData";
const MARK_UNKNOWN_APPS_SCOPE: &str = "CPICSJobRequestProductInfoUpdate::MarkUnknownEntries";
/// `GetOrAddAppData` searches the tree before it creates a missing record.
const APP_DATA_LOOKUP_WINDOW: usize = 0x200;

const HTTP_START_STRINGS: [&str; 2] = ["threaded work (proxy/dns)", "checking cache"];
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
const SHADER_CACHE_DEPOT_KEY: &str = "shadercachedepot";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProxyVtables {
    pub user: u32,
    pub stats: u32,
    pub config_store: u32,
}

const REGISTER_CALLBACK_ASSERT: &str = "callback->m_pRegisteredWithMgr == nullptr";
const REFCOUNT_ASSERT: &str = "m_cRefCount == 0";
const USER_INTERFACE_SOURCE: &str = "\\userinterface.cpp";
/// `SteamAPICallCompleted_t`, posted when an API call's result is set.
const API_CALL_COMPLETED: u64 = 703;

/// `helper(*engine_slot)` returns the calling pipe's AppID in its low 24 bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentApp {
    pub engine_slot: u32,
    pub helper: u32,
}

fn text_of<'a>(image: &PeImage<'a>) -> Result<Text<'a>, String> {
    let text = image.section(".text").copied().ok_or("no .text section")?;
    Ok(Text {
        base: text.rva,
        bytes: image
            .slice(text.rva, text.virtual_size as usize)
            .ok_or(".text is not readable")?,
    })
}

/// Addresses of named targets that validated hotfix patterns located, as
/// RVAs. Each still has to pass the target's check before it is used.
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    rvas: std::collections::BTreeMap<String, u32>,
}

impl Overrides {
    pub fn insert(&mut self, name: &str, rva: u32) {
        self.rvas.insert(name.to_owned(), rva);
    }

    pub fn get(&self, name: &str) -> Option<u32> {
        self.rvas.get(name).copied()
    }

    pub fn is_empty(&self) -> bool {
        self.rvas.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.rvas.iter().map(|(name, &rva)| (name.as_str(), rva))
    }
}

/// Check that each named RVA is the target it names, by the same semantic
/// checks the resolver applies.
pub fn check_targets(image: &PeImage<'_>, located: &Overrides) -> Result<(), String> {
    let text = text_of(image)?;
    let functions = image.function_index();
    let vtables = rtti_vtables(image);
    let context = Context {
        image,
        text: &text,
        functions: &functions,
        vtables: &vtables,
        overrides: located,
    };
    for (name, rva) in located.iter() {
        context
            .check(name, rva)
            .map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(())
}

/// Locate the targets a hotfix names for `module` ("steamclient" or
/// "steamui") with their patterns. A pattern matching more than once is
/// settled by the target's check, and every located address must pass it.
pub fn locate_patterns(
    image: &PeImage<'_>,
    module: &str,
    registry: &PatternRegistry,
) -> Result<Overrides, String> {
    let text = text_of(image)?;
    let functions = image.function_index();
    let vtables = rtti_vtables(image);
    let none = Overrides::default();
    let context = Context {
        image,
        text: &text,
        functions: &functions,
        vtables: &vtables,
        overrides: &none,
    };
    let code = scan::CodeView::raw(text.bytes, scan::CodeArch::X86_64);
    let mut located = Overrides::default();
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
                    .map(|offset| text.rva(offset))
                    .filter(|&rva| context.check(name, rva).is_ok()),
            );
        }
        accepted.sort_unstable();
        accepted.dedup();
        let rva = match accepted[..] {
            [rva] => rva,
            [] => {
                return Err(format!(
                    "hotfix pattern {name:?}: no candidate passes its check"
                ))
            }
            _ => {
                return Err(format!(
                    "hotfix pattern {name:?}: {} candidates pass its check",
                    accepted.len()
                ))
            }
        };
        located.insert(name, rva);
    }
    Ok(located)
}

pub fn resolve(image: &PeImage<'_>, overrides: &Overrides) -> Result<WindowsTargets, String> {
    let text = text_of(image)?;
    let functions = image.function_index();
    let vtables = rtti_vtables(image);
    let context = Context {
        image,
        text: &text,
        functions: &functions,
        vtables: &vtables,
        overrides,
    };

    let check_app_ownership =
        context.locate("CUser::CheckAppOwnership", || context.check_app_ownership());
    let get_subscribed_apps =
        context.locate("CUser::GetSubscribedApps", || context.get_subscribed_apps());
    let cnet_packet_init = context
        .locate("CNetPacket::Init", || {
            context.cnet_packet_init().map(|(init, _)| init)
        })
        .and_then(|init| context.packet_fields(init).map(|fields| (init, fields)));
    let mark_license_as_changed = context.locate("CUser::MarkLicenseAsChanged", || {
        context.mark_license_as_changed()
    });
    let remove_site_licenses =
        context.locate(
            "CUser::RemoveSiteLicenses",
            || match &mark_license_as_changed {
                Ok(mark) => context.remove_site_licenses(*mark),
                Err(_) => Err("MarkLicenseAsChanged is unresolved".to_owned()),
            },
        );
    let native_delivery = match &cnet_packet_init {
        Ok((init, _)) => context.native_delivery(*init),
        Err(_) => Err("CNetPacket::Init is unresolved".to_owned()),
    };
    let build_depot_dependency =
        context.locate("BuildDepotDependency", || match &check_app_ownership {
            Ok(ownership) => context.build_depot_dependency(*ownership),
            Err(_) => Err("CheckAppOwnership is unresolved".to_owned()),
        });
    let get_package_info =
        context.locate(
            "CPackageInfo::GetPackageInfo",
            || match &get_subscribed_apps {
                Ok(subscribed) => context.get_package_info(*subscribed),
                Err(_) => Err("GetSubscribedApps is unresolved".to_owned()),
            },
        );
    let load_depot_key = context
        .locate("LoadDepotDecryptionKey", || {
            context.load_depot_key().map(|(loader, _)| loader)
        })
        .and_then(|loader| {
            context
                .depot_key_calls(loader)
                .map(|calls| (loader, calls))
                .ok_or_else(|| "the depot key loader's buffer calls do not decode".to_owned())
        });
    let cloud_http = context
        .locate("CHTTPRequestJob::Start", || context.http_start())
        .and_then(|start| context.cloud_http(start));
    Ok(WindowsTargets {
        get_subscribed_apps,
        recv_pkt: context.locate("CCMConnection::RecvPkt", || context.recv_pkt()),
        send_frame: context.locate("CWebSocketConnection::BBuildAndAsyncSendFrame", || {
            context.self_named(SEND_FRAME_SCOPE)
        }),
        cnet_packet_init,
        load_depot_key,
        user_run_frame: context.locate("CUser::RunFrame", || context.user_run_frame()),
        app_info: context.app_info(),
        spawn_process: context.locate("CUser::SpawnProcess", || context.spawn_process()),
        ipc_dispatch: context.locate("CIPCServer::ProcessMessage", || context.ipc_dispatch()),
        remove_site_licenses,
        mark_license_as_changed,
        get_package_info,
        grow_vector_u32: context.locate("CUtlVector<uint32>::GrowVector", || {
            context.grow_vector_u32()
        }),
        ticket_ext_data: context.ticket_ext_data(),
        update_ticket: context.user_method_reading("BUpdateAppOwnershipTicket", &[1, 2]),
        get_encrypted_app_ticket: context.user_method_reading("GetEncryptedAppTicket", &[1, 2, 3]),
        is_subscribed_in_ticket: context.is_subscribed_in_ticket(),
        cuser_get_steam_id: context.cuser_get_steam_id(),
        current_app: context.current_app(),
        register_internal_callback: context
            .locate("CSteamEngine::RegisterInternalCallback", || {
                context.register_internal_callback()
            }),
        user_interface_init: context
            .locate("CUserInterface::Init", || context.user_interface_init()),
        user_interface_destructor: context.locate("CUserInterface::~CUserInterface", || {
            context.user_interface_destructor()
        }),
        set_api_call_result: context.locate("CSteamEngine::SetAPICallResult", || {
            context.set_api_call_result()
        }),
        proxy_get_steam_id: context.proxy_method("IClientUser", "GetSteamID"),
        config_store_get_uint64: context.config_store_uint64("GetUint64", 3),
        config_store_set_uint64: context.config_store_uint64("SetUint64", 11),
        proxy_vtables: context.proxy_vtables(),
        proxy_methods: context.proxy_methods(),
        is_app_dlc_installed: context.proxy_method_reading(
            "IClientAppManager",
            "IsAppDlcInstalled",
            &[1, 2],
        ),
        b_is_dlc_enabled: context.proxy_method_reading(
            "IClientAppManager",
            "BIsDlcEnabled",
            &[1, 2, 3],
        ),
        is_cloud_enabled_for_app: context.proxy_method_reading(
            "IClientRemoteStorage",
            "IsCloudEnabledForApp",
            &[1],
        ),
        set_cloud_enabled_for_app: context.proxy_method_reading(
            "IClientRemoteStorage",
            "SetCloudEnabledForApp",
            &[1, 2],
        ),
        is_cloud_enabled_for_account: context.proxy_method_reading(
            "IClientRemoteStorage",
            "IsCloudEnabledForAccount",
            &[],
        ),
        requires_legacy_cdkey: context.user_method_reading("RequiresLegacyCDKey", &[1, 2]),
        remote_storage_file_write: context.locate("CConfigStore::WriteVdfFile", || {
            context.remote_storage_file_write()
        }),
        get_shader_cache_depot: context.locate("CShaderCacheManager::GetShaderCacheDepot", || {
            context.get_shader_cache_depot()
        }),
        get_locking_account: context.locate("CFamilySharing::GetLockingAccount", || {
            context.get_locking_account()
        }),
        native_delivery,
        cloud_http,
        check_app_ownership,
        build_depot_dependency,
    })
}

pub const APP_CONTROLLER_TYPE: &str = ".?AVCSteamUIAppController@@";
const STEAM_APP_TYPE: &str = ".?AVCSteamApp@@";
pub const FILL_IN_APP_OVERVIEW_SCOPE: &str = "CSteamUIAppController::FillInAppOverview";
pub const GET_APP_BY_ID_SCOPE: &str = "CSteamUIAppController::GetAppByID";
pub const MARK_APP_CHANGE_SCOPE: &str = "CUpdateManager::MarkAppChange";
pub const BUILD_COMPLETE_SCOPE: &str = "BuildCompleteAppOverviewChange";
pub const IS_VISIBLE_IN_GAMES_LIST_SCOPE: &str = "CSteamApp::IsVisibleInGamesList";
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

pub fn resolve_steamui(
    image: &PeImage<'_>,
    overrides: &Overrides,
) -> Result<SteamUiTargets, String> {
    let text = text_of(image)?;
    let functions = image.function_index();
    let vtables = rtti_vtables(image);
    let context = Context {
        image,
        text: &text,
        functions: &functions,
        vtables: &vtables,
        overrides,
    };
    let get_app_by_id = context.locate("CSteamUIAppController::GetAppByID", || {
        context.ui_get_app_by_id()
    });
    let build_complete = context.locate(
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
        || context.build_complete(),
    );
    let fill_in_app_overview = context
        .locate("CSteamUIAppController::FillInAppOverview", || {
            build_complete
                .as_ref()
                .map_err(|_| "BuildCompleteAppOverviewChange is unresolved".to_owned())
                .and_then(|&build_complete| context.fill_in_app_overview(build_complete))
        })
        .and_then(|function| context.steam_app_layout().map(|()| function));
    let is_visible_in_games_list = context
        .locate("CSteamApp::IsVisibleInGamesList", || {
            fill_in_app_overview
                .as_ref()
                .map_err(|_| "FillInAppOverview is unresolved".to_owned())
                .and_then(|&fill_in| context.is_visible_in_games_list(fill_in))
        })
        .and_then(|function| context.steam_app_layout().map(|()| function));
    let run_frame = context.locate("CSteamUIAppController::RunFrame", || {
        get_app_by_id
            .as_ref()
            .map_err(|_| "GetAppByID is unresolved".to_owned())
            .and_then(|&get_app_by_id| context.app_controller_run_frame(get_app_by_id))
    });
    let repeated_field = context
        .locate("google::protobuf::RepeatedField<uint32>::Add", || {
            context.repeated_field_u32().map(|field| field.add)
        })
        .and_then(|add| {
            context
                .repeated_field_add_shape(add)
                .ok_or_else(|| "RepeatedField<uint32>::Add does not call Reserve".to_owned())
        });
    Ok(SteamUiTargets {
        run_frame,
        fill_in_app_overview,
        build_complete,
        get_app_by_id,
        mark_app_change: context.locate("CUpdateManager::MarkAppChange", || {
            context.mark_app_change()
        }),
        is_visible_in_games_list,
        repeated_field,
        html_window: context.html_window(),
    })
}

/// Functions of `image` the check of target `name` accepts. A tool measure of
/// how specific a check is: each should accept exactly one function.
pub fn accepted_functions(image: &PeImage<'_>, name: &str) -> Result<Vec<u32>, String> {
    let text = text_of(image)?;
    let functions = image.function_index();
    let vtables = rtti_vtables(image);
    let overrides = Overrides::default();
    let context = Context {
        image,
        text: &text,
        functions: &functions,
        vtables: &vtables,
        overrides: &overrides,
    };
    let mut accepted = Vec::new();
    for function in functions.begins() {
        if functions.function_containing(image, function) != Some(function) {
            continue;
        }
        match context.check(name, function) {
            Ok(()) => accepted.push(function),
            Err(error) if error.ends_with("has no check") => return Err(error),
            Err(_) => {}
        }
    }
    Ok(accepted)
}

struct Context<'c, 'a> {
    image: &'c PeImage<'a>,
    text: &'c Text<'a>,
    functions: &'c FunctionIndex,
    vtables: &'c [RttiVtable],
    overrides: &'c Overrides,
}

impl Context<'_, '_> {
    /// The target `name`: the hotfix address when one is given, otherwise what
    /// `find` locates. Either way it must pass the target's check.
    fn locate(
        &self,
        name: &str,
        find: impl FnOnce() -> Result<u32, String>,
    ) -> Result<u32, String> {
        let function = match self.overrides.get(name) {
            Some(function) => function,
            None => find()?,
        };
        self.check(name, function)?;
        Ok(function)
    }

    fn packet_fields(&self, init: u32) -> Result<PacketFields, String> {
        let offset = self
            .text
            .offset(init)
            .ok_or("CNetPacket::Init is outside .text")?;
        cnet_packet::decode_init_with(Abi::Win64, self.text.bytes, offset)
            .map_err(|error| format!("CNetPacket::Init fields: {error}"))
    }
}

impl Context<'_, '_> {
    /// `class`'s implementation of `interface::method`, and the offset of the
    /// interface subobject its `this` points at.
    fn implementation(
        &self,
        class: &str,
        interface: &str,
        method: &str,
    ) -> Result<(u32, u32), String> {
        let layout = interface_layout(self.image, self.vtables, interface)
            .ok_or_else(|| format!("{interface} proxy vtable not found"))?;
        let slot = match layout.slots_of(method)[..] {
            [slot] => slot,
            ref slots => return Err(format!("{interface}::{method} has {} slots", slots.len())),
        };
        let vtable = implementation_vtable(self.image, self.vtables, class, interface)
            .ok_or_else(|| format!("{class} vtable for {interface} not found"))?;
        let entry = *vtable
            .slots
            .get(slot)
            .ok_or_else(|| format!("{class} vtable has no slot {slot}"))?;
        Ok((self.text.through_thunk(entry), vtable.subobject_offset))
    }

    /// `CUser::GetAppOwnershipInfo` moves `this` back to the `CUser` object and
    /// hands the AppID to `CheckAppOwnership` as its first call.
    fn check_app_ownership(&self) -> Result<u32, String> {
        let (adapter, subobject) =
            self.implementation("CUser", "IClientUser", "GetAppOwnershipInfo")?;
        let adjusts_this = self.text.decode(adapter, 0x80).iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Add
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::RCX
                && matches!(
                    instruction.op1_kind(),
                    OpKind::Immediate32to64 | OpKind::Immediate8to64
                )
                && instruction.immediate(1) as i64 == -i64::from(subobject)
        });
        if !adjusts_this {
            return Err("GetAppOwnershipInfo does not adjust this to CUser".to_owned());
        }
        let trace = self
            .text
            .trace(adapter)
            .ok_or("GetAppOwnershipInfo is outside .text")?;
        let call = trace
            .calls
            .iter()
            .find(|call| call.target.is_some())
            .ok_or("GetAppOwnershipInfo makes no direct call")?;
        if call.args[1] != Some(Value::Arg(1)) {
            return Err("GetAppOwnershipInfo does not pass the AppID on".to_owned());
        }
        Ok(self.text.rva(call.target.unwrap_or_default()))
    }

    fn get_subscribed_apps(&self) -> Result<u32, String> {
        let (function, _) = self.implementation("CUser", "IClientUser", "GetSubscribedApps")?;
        let trace = self
            .text
            .trace(function)
            .ok_or("GetSubscribedApps is outside .text")?;
        if !(1..=3).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err("GetSubscribedApps does not take the list, size and flag".to_owned());
        }
        Ok(function)
    }

    /// The one function that loads `scope` once, near its entry.
    fn self_named(&self, scope: &str) -> Result<u32, String> {
        let references = self.image.lea_references(&self.image.string_rvas(scope));
        let mut by_function: Vec<(u32, Vec<u32>)> = Vec::new();
        for reference in references {
            let Some(function) = self.functions.function_containing(self.image, reference) else {
                continue;
            };
            match by_function.iter_mut().find(|(entry, _)| *entry == function) {
                Some((_, list)) => list.push(reference),
                None => by_function.push((function, vec![reference])),
            }
        }
        let mut matches = by_function.iter().filter(|(function, list)| {
            matches!(list[..], [reference] if reference - function < SCOPE_NAME_WINDOW)
        });
        match (matches.next(), matches.next()) {
            (Some((function, _)), None) => Ok(*function),
            (None, _) => Err(format!("no function opens the {scope:?} scope")),
            (Some(_), Some(_)) => Err(format!("several functions open the {scope:?} scope")),
        }
    }

    fn recv_pkt(&self) -> Result<u32, String> {
        let function = self.self_named(RECV_PKT_SCOPE)?;
        let trace = self
            .text
            .trace(function)
            .ok_or("RecvPkt is outside .text")?;
        if !trace.arguments_read.contains(&1) {
            return Err("RecvPkt does not take the packet".to_owned());
        }
        Ok(function)
    }

    fn build_depot_dependency(&self, check_app_ownership: u32) -> Result<u32, String> {
        let function = self.self_named(BUILD_DEPOT_DEPENDENCY_SCOPE)?;
        let calls_ownership = self
            .text
            .decode(function, BODY_WINDOW)
            .iter()
            .any(|instruction| {
                instruction.flow_control() == FlowControl::Call
                    && instruction.op0_kind() == OpKind::NearBranch64
                    && instruction.near_branch_target() == u64::from(check_app_ownership)
            });
        if !calls_ownership {
            return Err("BuildDepotDependency does not check app ownership".to_owned());
        }
        Ok(function)
    }

    /// Functions whose code loads `literal`.
    fn functions_loading(&self, literal: &str) -> Vec<u32> {
        let mut functions: Vec<u32> = self
            .image
            .lea_references(&self.image.string_rvas(literal))
            .into_iter()
            .filter_map(|reference| self.functions.function_containing(self.image, reference))
            .collect();
        functions.sort_unstable();
        functions.dedup();
        functions
    }

    /// `CNetPacket::Init` asserts its data pointer; of the functions carrying
    /// that assertion it is the one that stores its arguments as packet fields.
    fn cnet_packet_init(&self) -> Result<(u32, PacketFields), String> {
        let mut decoded = self
            .functions_loading(PACKET_DATA_ASSERT)
            .into_iter()
            .filter_map(|function| {
                let offset = self.text.offset(function)?;
                cnet_packet::decode_init_with(Abi::Win64, self.text.bytes, offset)
                    .ok()
                    .map(|fields| (function, fields))
            });
        match (decoded.next(), decoded.next()) {
            (Some(found), None) => Ok(found),
            (None, _) => Err("no CNetPacket::Init candidate decodes".to_owned()),
            (Some(_), Some(_)) => Err("several CNetPacket::Init candidates decode".to_owned()),
        }
    }

    /// The loader takes the output buffer as its third argument and fills it
    /// through the reserve, config-store read and put-position sequence.
    fn load_depot_key(&self) -> Result<(u32, KeyBufferCalls), String> {
        let mut decoded = self
            .functions_loading(DEPOT_KEY_FORMAT)
            .into_iter()
            .filter_map(|function| Some((function, self.depot_key_calls(function)?)));
        match (decoded.next(), decoded.next()) {
            (Some(found), None) => Ok(found),
            (None, _) => Err("no depot key loader candidate decodes".to_owned()),
            (Some(_), Some(_)) => Err("several depot key loader candidates decode".to_owned()),
        }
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

    /// `CUser::RunFrame` names itself and is a virtual of `CUser`.
    fn user_run_frame(&self) -> Result<u32, String> {
        let function = self.self_named(USER_RUN_FRAME_SCOPE)?;
        let in_cuser = self.vtables.iter().any(|vtable| {
            vtable.type_name == ".?AVCUser@@"
                && vtable.subobject_offset == 0
                && vtable.slots.contains(&function)
        });
        if !in_cuser {
            return Err("RunFrame is not a CUser virtual".to_owned());
        }
        Ok(function)
    }

    /// `BUpdateLicenses` passes its own `this` to `MarkLicenseAsChanged` only.
    fn mark_license_as_changed(&self) -> Result<u32, String> {
        let function = self.self_named(UPDATE_LICENSES_SCOPE)?;
        let body = self.body(function, 0x1800);
        let saved_this = body.iter().take(16).find_map(|instruction| {
            (instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == Register::RCX
                && instruction.op0_register().size() == 8)
                .then(|| instruction.op0_register())
        });
        let saved_this = saved_this.ok_or("BUpdateLicenses does not keep this")?;
        let mut targets: Vec<u64> = Vec::new();
        for (index, instruction) in body.iter().enumerate() {
            if instruction.flow_control() != FlowControl::Call
                || instruction.op0_kind() != OpKind::NearBranch64
            {
                continue;
            }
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
            if passes_this && !targets.contains(&instruction.near_branch_target()) {
                targets.push(instruction.near_branch_target());
            }
        }
        let target = match targets[..] {
            [target] => target as u32,
            _ => {
                return Err(format!(
                    "BUpdateLicenses passes this to {} functions",
                    targets.len()
                ))
            }
        };
        let trace = self
            .text
            .trace(target)
            .ok_or("MarkLicenseAsChanged is outside .text")?;
        if !(0..=2).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err("MarkLicenseAsChanged does not take the package and flag".to_owned());
        }
        Ok(target)
    }

    /// `RemoveSiteLicenses` marks each site license (payment method 0x50 at
    /// +0x14 of a license entry) as changed, then ends with
    /// `RebuildLicensesCache(this); SendLicenseUpdates(this); return true`.
    fn remove_site_licenses(&self, mark: u32) -> Result<u32, String> {
        let mut found: Vec<u32> = Vec::new();
        for site in self.call_sites(mark) {
            let Some(function) = self.functions.function_containing(self.image, site) else {
                continue;
            };
            if found.contains(&function) {
                continue;
            }
            if self.is_remove_site_licenses(function) {
                found.push(function);
            }
        }
        match found[..] {
            [function] => Ok(function),
            _ => Err(format!(
                "{} MarkLicenseAsChanged callers filter site licenses and rebuild",
                found.len()
            )),
        }
    }

    /// `mov rcx, this; call A; mov rcx, this; call B; mov al, 1` with A != B.
    fn rebuilds_and_notifies(body: &[Instruction]) -> bool {
        let receiver = |instruction: &Instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::RCX
                && instruction.op1_kind() == OpKind::Register
        };
        let direct_call = |instruction: &Instruction| {
            instruction.mnemonic() == Mnemonic::Call
                && instruction.op0_kind() == OpKind::NearBranch64
        };
        body.windows(5).any(|window| {
            receiver(&window[0])
                && direct_call(&window[1])
                && receiver(&window[2])
                && window[2].op1_register() == window[0].op1_register()
                && direct_call(&window[3])
                && window[1].near_branch_target() != window[3].near_branch_target()
                && window[4].mnemonic() == Mnemonic::Mov
                && window[4].op0_register() == Register::AL
                && Self::has_immediate(&window[4], 1)
        })
    }

    /// `GetSubscribedApps` looks every license up through `GetPackageInfo`, a
    /// tree lookup that allocates the entry when it is missing.
    fn get_package_info(&self, subscribed: u32) -> Result<u32, String> {
        let mut targets: Vec<u32> = self
            .body(subscribed, 0x600)
            .iter()
            .filter(|instruction| {
                instruction.flow_control() == FlowControl::Call
                    && instruction.op0_kind() == OpKind::NearBranch64
            })
            .map(|instruction| instruction.near_branch_target() as u32)
            .filter(|&target| self.is_package_lookup(target))
            .collect();
        targets.dedup();
        match targets[..] {
            [target] => Ok(target),
            _ => Err(format!("{} package lookup candidates", targets.len())),
        }
    }

    /// The 4-byte element instance of `CUtlVector::GrowVector`: asserts a
    /// positive count, sizes the allocation for 4-byte elements and adds the
    /// count to the vector size at +0x10.
    fn grow_vector_u32(&self) -> Result<u32, String> {
        let mut matches = self
            .functions_loading(UTL_MEMORY_GROW_ASSERT)
            .into_iter()
            .filter(|&function| self.is_grow_vector_u32(function));
        match (matches.next(), matches.next()) {
            (Some(function), None) => Ok(function),
            (None, _) => Err("no 4-byte GrowVector instance".to_owned()),
            (Some(_), Some(_)) => Err("several 4-byte GrowVector instances".to_owned()),
        }
    }

    /// `CUser`'s implementation of `IClientUser::method`, required to read the
    /// given arguments.
    fn user_method_reading(&self, method: &str, arguments: &[u8]) -> Result<u32, String> {
        let (function, _) = self.implementation("CUser", "IClientUser", method)?;
        let trace = self
            .text
            .trace(function)
            .ok_or_else(|| format!("{method} is outside .text"))?;
        if !arguments
            .iter()
            .all(|argument| trace.arguments_read.contains(argument))
        {
            return Err(format!("{method} does not take its arguments"));
        }
        Ok(function)
    }

    /// The ticket reader moves `this` back to the `CUser` object first.
    fn ticket_ext_data(&self) -> Result<u32, String> {
        const METHOD: &str = "GetAppOwnershipTicketExtendedData";
        let (function, subobject) = self.implementation("CUser", "IClientUser", METHOD)?;
        if !self.adjusts_this(function, subobject) {
            return Err(format!("{METHOD} does not adjust this to CUser"));
        }
        // The AppID goes on to the ticket lookup in its register; the buffer
        // and its size are read here.
        self.user_method_reading(METHOD, &[2, 3])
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
    fn is_subscribed_in_ticket(&self) -> Result<u32, String> {
        const METHOD: &str = "IsUserSubscribedAppInTicket";
        let (adapter, subobject) = self.implementation("CUser", "IClientUser", METHOD)?;
        if !self.adjusts_this(adapter, subobject) {
            return Err(format!("{METHOD} does not adjust this to CUser"));
        }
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
            return Err(format!("{METHOD} does not keep its arguments"));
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
        let mut targets: Vec<u32> = body
            .iter()
            .enumerate()
            .filter(|(_, instruction)| {
                instruction.flow_control() == FlowControl::Call
                    && instruction.op0_kind() == OpKind::NearBranch64
            })
            .filter(|(index, _)| {
                let window = &body[index.saturating_sub(8)..*index];
                restores(window, Register::RDX, steam_id) && restores(window, Register::R9, app_id)
            })
            .map(|(_, instruction)| instruction.near_branch_target() as u32)
            .collect();
        targets.dedup();
        match targets[..] {
            [target] => Ok(target),
            _ => Err(format!("{METHOD} forwards to {} functions", targets.len())),
        }
    }

    /// `mov rax, [rcx + member]; mov [rdx], rax; mov rax, rdx; ret`.
    fn cuser_get_steam_id(&self) -> Result<u32, String> {
        let (function, _) = self.implementation("CUser", "IClientUser", "GetSteamID")?;
        let body = self.text.decode(function, 0x20);
        let shape = match body.get(..4) {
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
        };
        if !shape {
            return Err("GetSteamID is not the member copy".to_owned());
        }
        Ok(function)
    }

    /// `mov rcx, [rip + engine]; call helper; and eax, 0xFFFFFF`: the IPC
    /// methods of `CUser` and `CUserStats` that serve the calling app look it
    /// up this way. Every such site must name the same engine and helper.
    fn current_app(&self) -> Result<CurrentApp, String> {
        let mut functions = Vec::new();
        for (class, interface) in [("CUser", "IClientUser"), ("CUserStats", "IClientUserStats")] {
            let layout = interface_layout(self.image, self.vtables, interface)
                .ok_or_else(|| format!("{interface} proxy vtable not found"))?;
            let vtable = implementation_vtable(self.image, self.vtables, class, interface)
                .ok_or_else(|| format!("{class} vtable for {interface} not found"))?;
            functions.extend(
                layout
                    .methods
                    .iter()
                    .filter_map(|method| vtable.slots.get(method.slot))
                    .map(|&entry| self.text.through_thunk(entry)),
            );
        }
        let site = |function: u32| {
            let body = self.body(function, 0x400);
            (1..body.len().saturating_sub(1)).find_map(|index| {
                let call = &body[index];
                // The AppID is the low 24 bits of the result, masked right away
                // or on a copy a few instructions later.
                let masked_call = call.flow_control() == FlowControl::Call
                    && call.op0_kind() == OpKind::NearBranch64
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

    /// The registration function asserts the handler is not registered yet.
    /// Another function shares the assertion; registration is the one Steam
    /// calls from every internal callback's construction.
    fn register_internal_callback(&self) -> Result<u32, String> {
        let mut counted: Vec<(usize, u32)> = self
            .functions_loading(REGISTER_CALLBACK_ASSERT)
            .into_iter()
            .map(|function| (self.call_sites(function).len(), function))
            .collect();
        counted.sort_unstable_by(|a, b| b.cmp(a));
        match counted[..] {
            [(most, function), ref rest @ ..]
                if most >= 16 && rest.iter().all(|(count, _)| count * 4 < most) =>
            {
                Ok(function)
            }
            _ => Err(format!(
                "{} internal callback registration candidates",
                counted.len()
            )),
        }
    }

    fn proxy_vtable(&self, interface: &str) -> Result<u32, String> {
        interface_layout(self.image, self.vtables, interface)
            .map(|layout| layout.proxy_vtable_rva)
            .ok_or_else(|| format!("{interface} proxy vtable not found"))
    }

    fn proxy_methods(&self) -> Vec<(&'static str, Vec<(String, usize)>)> {
        ["IClientUser", "IClientUserStats", "IClientConfigStore"]
            .into_iter()
            .filter_map(|interface| {
                let layout = interface_layout(self.image, self.vtables, interface)?;
                let methods = layout
                    .methods
                    .into_iter()
                    .map(|method| (method.name, method.slot))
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

    /// The constructor of `interface`'s proxy: the one function storing its
    /// vtable.
    fn proxy_constructor(&self, interface: &str) -> Result<u32, String> {
        let vtable = self.proxy_vtable(interface)?;
        let mut functions: Vec<u32> = self
            .image
            .lea_references(&[vtable])
            .into_iter()
            .filter_map(|reference| self.functions.function_containing(self.image, reference))
            .collect();
        functions.sort_unstable();
        functions.dedup();
        match functions[..] {
            [function] => Ok(function),
            _ => Err(format!(
                "{} {interface} proxy constructors",
                functions.len()
            )),
        }
    }

    /// `CUserInterface::Init(owner, user, pipe)` constructs the user, stats and
    /// config store proxies and stores the user and pipe at +4 and +8.
    fn user_interface_init(&self) -> Result<u32, String> {
        let constructors = [
            self.proxy_constructor("IClientUser")?,
            self.proxy_constructor("IClientUserStats")?,
            self.proxy_constructor("IClientConfigStore")?,
        ];
        let callers = |constructor: u32| {
            let mut callers: Vec<u32> = self
                .call_sites(constructor)
                .into_iter()
                .filter_map(|site| self.functions.function_containing(self.image, site))
                .collect();
            callers.sort_unstable();
            callers.dedup();
            callers
        };
        let mut common = callers(constructors[0]);
        for &constructor in &constructors[1..] {
            let others = callers(constructor);
            common.retain(|caller| others.contains(caller));
        }
        let function = match common[..] {
            [function] => function,
            _ => return Err(format!("{} common proxy constructor callers", common.len())),
        };
        if !self.is_user_interface_init(function) {
            return Err("CUserInterface::Init does not store the user and pipe".to_owned());
        }
        Ok(function)
    }

    /// Direct call sites of `target` in `.text`.
    fn call_sites(&self, target: u32) -> Vec<u32> {
        let code = self.text.bytes;
        (0..code.len().saturating_sub(5))
            .filter(|&at| code[at] == 0xe8)
            .filter(|&at| {
                let relative =
                    i32::from_le_bytes([code[at + 1], code[at + 2], code[at + 3], code[at + 4]]);
                i64::from(self.text.rva(at)) + 5 + i64::from(relative) == i64::from(target)
            })
            .map(|at| self.text.rva(at))
            .collect()
    }

    /// The destructor asserts the owner's refcount is zero, in
    /// userinterface.cpp.
    fn user_interface_destructor(&self) -> Result<u32, String> {
        let source: Vec<u32> = self.image.string_rvas_ending(USER_INTERFACE_SOURCE);
        let in_source: Vec<u32> = self
            .image
            .lea_references(&source)
            .into_iter()
            .filter_map(|reference| self.functions.function_containing(self.image, reference))
            .collect();
        let mut matches: Vec<u32> = self
            .functions_loading(REFCOUNT_ASSERT)
            .into_iter()
            .filter(|function| in_source.contains(function))
            .collect();
        matches.dedup();
        match matches[..] {
            [function] => Ok(function),
            _ => Err(format!("{} CUserInterface destructors", matches.len())),
        }
    }

    /// `CSteamEngine::SetAPICallResult` looks the call up through the same
    /// helper as `IClientUtils::SetAPICallResultWithoutPostingCallback`, on the
    /// same engine member, and posts `SteamAPICallCompleted_t`.
    fn set_api_call_result(&self) -> Result<u32, String> {
        const METHOD: &str = "SetAPICallResultWithoutPostingCallback";
        let (without_posting, subobject) =
            self.implementation("CSteamEngine", "IClientUtils", METHOD)?;
        let body = self.body(without_posting, 0x100);
        let (lookup, member) = body
            .iter()
            .enumerate()
            .find_map(|(index, call)| {
                if call.flow_control() != FlowControl::Call
                    || call.op0_kind() != OpKind::NearBranch64
                {
                    return None;
                }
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
                Some((call.near_branch_target() as u32, member))
            })
            .ok_or_else(|| format!("{METHOD} does not look the call up"))?;
        let engine_member = member.wrapping_add(u64::from(subobject));
        let mut matches: Vec<u32> = self
            .call_sites(lookup)
            .into_iter()
            .filter_map(|site| self.functions.function_containing(self.image, site))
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
            .collect();
        matches.sort_unstable();
        matches.dedup();
        match matches[..] {
            [function] => Ok(function),
            _ => Err(format!("{} SetAPICallResult candidates", matches.len())),
        }
    }

    /// The proxy wrapper serializing `interface::method`.
    fn proxy_method(&self, interface: &str, method: &str) -> Result<u32, String> {
        let layout = interface_layout(self.image, self.vtables, interface)
            .ok_or_else(|| format!("{interface} proxy vtable not found"))?;
        let mut wrappers = layout.methods.iter().filter(|entry| entry.name == method);
        match (wrappers.next(), wrappers.next()) {
            (Some(entry), None) => Ok(entry.wrapper_rva),
            _ => Err(format!("{interface}::{method} is not one proxy slot")),
        }
    }

    /// `GetUint64(store, key, default)` / `SetUint64(store, key, value)`: the
    /// slot VF expects, with the store, key and value read as arguments 1–3.
    fn config_store_uint64(&self, method: &str, slot: usize) -> Result<u32, String> {
        let layout = interface_layout(self.image, self.vtables, "IClientConfigStore")
            .ok_or("IClientConfigStore proxy vtable not found")?;
        let entry = match layout
            .methods
            .iter()
            .filter(|entry| entry.name == method)
            .collect::<Vec<_>>()[..]
        {
            [entry] => entry,
            _ => return Err(format!("IClientConfigStore::{method} is not one slot")),
        };
        if entry.slot != slot {
            return Err(format!(
                "IClientConfigStore::{method} is slot {}, expected {slot}",
                entry.slot
            ));
        }
        let trace = self
            .text
            .trace(entry.wrapper_rva)
            .ok_or_else(|| format!("IClientConfigStore::{method} is outside .text"))?;
        if !(1..=3).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err(format!(
                "IClientConfigStore::{method} does not take store, key and value"
            ));
        }
        Ok(entry.wrapper_rva)
    }

    /// The proxy wrapper of `interface::method`, required to read `arguments`.
    fn proxy_method_reading(
        &self,
        interface: &str,
        method: &str,
        arguments: &[u8],
    ) -> Result<u32, String> {
        let wrapper = self.proxy_method(interface, method)?;
        let trace = self
            .text
            .trace(wrapper)
            .ok_or_else(|| format!("{interface}::{method} is outside .text"))?;
        if !arguments
            .iter()
            .all(|argument| trace.arguments_read.contains(argument))
        {
            return Err(format!("{interface}::{method} does not take its arguments"));
        }
        Ok(wrapper)
    }

    fn has_immediate(instruction: &Instruction, value: u64) -> bool {
        (0..instruction.op_count()).any(|operand| {
            matches!(
                instruction.op_kind(operand),
                OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64
            ) && instruction.immediate(operand) == value
        })
    }

    /// The remote storage write behind `IClientRemoteStorage::FileWrite`; it
    /// rejects data over 100 MB.
    fn remote_storage_file_write(&self) -> Result<u32, String> {
        let (function, _) =
            self.implementation("CUserRemoteStorage", "IClientRemoteStorage", "FileWrite")?;
        Ok(function)
    }

    /// The one function looking up the app's `shadercachedepot` key; it reads
    /// the AppID from its argument at +0xC.
    fn get_shader_cache_depot(&self) -> Result<u32, String> {
        let function = match self.functions_loading(SHADER_CACHE_DEPOT_KEY)[..] {
            [function] => function,
            ref found => return Err(format!("{} shader cache depot lookups", found.len())),
        };
        let reads_app_id = self.body(function, 0x100).iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_displacement64() == 0xc
                && instruction.memory_size().size() == 4
        });
        if !reads_app_id {
            return Err("shader cache depot lookup does not read the AppID".to_owned());
        }
        Ok(function)
    }

    /// Functions reached by direct calls from `function`, up to `depth` calls.
    fn callees(&self, function: u32, depth: usize) -> Vec<u32> {
        let mut seen = vec![function];
        let mut frontier = vec![function];
        for _ in 0..depth {
            let mut next = Vec::new();
            for &caller in &frontier {
                for instruction in self.body(caller, 0x1000) {
                    if instruction.flow_control() != FlowControl::Call
                        || instruction.op0_kind() != OpKind::NearBranch64
                    {
                        continue;
                    }
                    let target = instruction.near_branch_target() as u32;
                    if !seen.contains(&target) {
                        seen.push(target);
                        next.push(target);
                    }
                }
            }
            frontier = next;
        }
        seen.remove(0);
        seen
    }

    /// The lock owner lookup: a tree of 0x38-byte nodes keyed by AppID at
    /// +0x10, whose result is cleared when it is this account (the member
    /// `CUser::GetSteamID` reads). It is reached from `GetAppStateInfo`.
    fn get_locking_account(&self) -> Result<u32, String> {
        let (get_steam_id, steam_id_subobject) =
            self.implementation("CUser", "IClientUser", "GetSteamID")?;
        let steam_id_member = self
            .text
            .decode(get_steam_id, 0x10)
            .first()
            .filter(|load| load.op1_kind() == OpKind::Memory && load.memory_base() == Register::RCX)
            .map(|load| i64::from(steam_id_subobject) + load.memory_displacement64() as i64)
            .ok_or("GetSteamID does not read a member")?;
        // The account ID is the low half of the SteamID.
        let account_member = steam_id_member as u64;
        let (state_info, _) =
            self.implementation("CUserAppManager", "IClientAppManager", "GetAppStateInfo")?;
        let mut matches: Vec<u32> = self
            .callees(state_info, 2)
            .into_iter()
            .filter(|&function| {
                let body = self.body(function, 0x200);
                let stride = body.iter().any(|instruction| {
                    instruction.mnemonic() == Mnemonic::Imul
                        && Self::has_immediate(instruction, 0x38)
                });
                let key = body.iter().any(|instruction| {
                    instruction.mnemonic() == Mnemonic::Cmp
                        && instruction.op1_kind() == OpKind::Memory
                        && instruction.memory_displacement64() == 0x10
                });
                let own_account = body.iter().any(|instruction| {
                    instruction.mnemonic() == Mnemonic::Cmp
                        && instruction.op1_kind() == OpKind::Memory
                        && instruction.memory_displacement64() == account_member
                });
                stride && key && own_account
            })
            .collect();
        matches.dedup();
        match matches[..] {
            [function] => Ok(function),
            _ => Err(format!("{} locking account lookups", matches.len())),
        }
    }
}

impl Context<'_, '_> {
    /// Self-named with every argument in `arguments` consumed.
    fn self_named_reading(&self, scope: &str, arguments: &[u8]) -> Result<u32, String> {
        let function = self.self_named(scope)?;
        let trace = self
            .text
            .trace(function)
            .ok_or_else(|| format!("{scope} is outside .text"))?;
        if let Some(missing) = arguments
            .iter()
            .find(|argument| !trace.arguments_read.contains(argument))
        {
            return Err(format!("{scope} does not read argument {missing}"));
        }
        Ok(function)
    }

    fn ui_get_app_by_id(&self) -> Result<u32, String> {
        self.self_named_reading(GET_APP_BY_ID_SCOPE, &[1, 2])
    }

    fn mark_app_change(&self) -> Result<u32, String> {
        self.self_named_reading(MARK_APP_CHANGE_SCOPE, &[1, 2])
    }

    /// The change arrives as argument 1; the body marks its `overview` field
    /// present and sets `full_update`, which places `removed_appid` where the
    /// hook appends to it.
    fn build_complete(&self) -> Result<u32, String> {
        let function = self.self_named(BUILD_COMPLETE_SCOPE)?;
        if !self.is_build_complete(function) {
            return Err("BuildCompleteAppOverviewChange change layout differs".to_owned());
        }
        Ok(function)
    }

    fn fill_in_app_overview(&self, build_complete: u32) -> Result<u32, String> {
        let function = self.self_named_reading(FILL_IN_APP_OVERVIEW_SCOPE, &[1, 2])?;
        if !self.callees(build_complete, 1).contains(&function) {
            return Err(
                "BuildCompleteAppOverviewChange does not call FillInAppOverview".to_owned(),
            );
        }
        Ok(function)
    }

    fn is_visible_in_games_list(&self, fill_in: u32) -> Result<u32, String> {
        let function = self.self_named(IS_VISIBLE_IN_GAMES_LIST_SCOPE)?;
        if !self.callees(fill_in, 1).contains(&function) {
            return Err("FillInAppOverview does not call IsVisibleInGamesList".to_owned());
        }
        Ok(function)
    }

    /// `CSteamApp`'s first virtual returns the AppID, and it has getters for
    /// the ownership flags and the purchase time at the offsets the hooks use.
    fn steam_app_layout(&self) -> Result<(), String> {
        let vtable = self
            .vtables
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

    /// The `CSteamUIAppController` virtual that looks up apps by ID; the
    /// other primary virtuals never call `GetAppByID` directly.
    fn app_controller_run_frame(&self, get_app_by_id: u32) -> Result<u32, String> {
        let vtable = self
            .vtables
            .iter()
            .find(|vtable| vtable.type_name == APP_CONTROLLER_TYPE && vtable.subobject_offset == 0)
            .ok_or("CSteamUIAppController vtable not found")?;
        let mut matches: Vec<u32> = vtable
            .slots
            .iter()
            .map(|&slot| self.text.through_thunk(slot))
            .filter(|&function| {
                self.body(function, 0x2000).iter().any(|instruction| {
                    instruction.flow_control() == FlowControl::Call
                        && instruction.op0_kind() == OpKind::NearBranch64
                        && instruction.near_branch_target() == u64::from(get_app_by_id)
                })
            })
            .collect();
        matches.dedup();
        match matches[..] {
            [function] => Ok(function),
            _ => Err(format!(
                "{} CSteamUIAppController virtuals call GetAppByID",
                matches.len()
            )),
        }
    }

    /// The one 4-byte `RepeatedField::Add(const T&)`: it reads the size and
    /// capacity at +0 and +4, grows through `Reserve(capacity + 1)` when full,
    /// stores a dword at `size * 4` into the array at +8, and writes back the
    /// incremented size.
    fn repeated_field_u32(&self) -> Result<RepeatedFieldU32, String> {
        let mut matches: Vec<RepeatedFieldU32> = self
            .functions
            .begins()
            .filter_map(|function| self.repeated_field_add_shape(function))
            .collect();
        matches.dedup_by_key(|found| found.add);
        match matches[..] {
            [found] => Ok(found),
            _ => Err(format!(
                "{} RepeatedField<uint32>::Add candidates",
                matches.len()
            )),
        }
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

impl Context<'_, '_> {
    fn primary_vtable(&self, type_name: &str) -> Result<&RttiVtable, String> {
        self.vtables
            .iter()
            .find(|vtable| vtable.type_name == type_name && vtable.subobject_offset == 0)
            .ok_or_else(|| format!("{type_name} vtable not found"))
    }

    fn loads_vtable_of(&self, function: u32, type_name: &str) -> bool {
        self.body(function, BODY_WINDOW).iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Lea
                && instruction.is_ip_rel_memory_operand()
                && self.vtables.iter().any(|vtable| {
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
        let reference = match self
            .image
            .lea_references(&self.image.string_rvas(STRING_JS_METHOD))[..]
        {
            [reference] => reference,
            ref references => {
                return Err(format!(
                    "{} {STRING_JS_METHOD} registrations",
                    references.len()
                ))
            }
        };
        let site = self
            .functions
            .function_containing(self.image, reference)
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
            if instruction.flow_control() == FlowControl::Call
                && instruction.op0_kind() == OpKind::NearBranch64
            {
                let sized = index.checked_sub(1).is_some_and(|previous| {
                    let previous = &body[previous];
                    previous.mnemonic() == Mnemonic::Mov
                        && previous.op0_register() == Register::ECX
                        && Self::has_immediate(previous, JS_METHOD_BINDING_SIZE)
                });
                operator_new = sized.then_some(instruction.near_branch_target() as u32);
                handler = None;
            } else if instruction.mnemonic() == Mnemonic::Lea
                && instruction.is_ip_rel_memory_operand()
            {
                let target = instruction.ip_rel_memory_address();
                if let Some(vtable) = self
                    .vtables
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
                kind_one = Self::has_immediate(instruction, 1);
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
            .map(|&entry| self.text.through_thunk(entry))
            .ok_or_else(|| format!("CHTMLWindow has no slot {slot}"))?;

        let mut execute = window
            .slots
            .iter()
            .map(|&entry| self.text.through_thunk(entry))
            .filter(|&function| self.loads_vtable_of(function, EXECUTE_JAVASCRIPT_MESSAGE_TYPE));
        let execute_javascript = match (execute.next(), execute.next()) {
            (Some(function), None) => function,
            _ => return Err("CHTMLWindow::ExecuteJavaScript is not unique".to_owned()),
        };

        let mut destructors = window
            .slots
            .iter()
            .filter_map(|&entry| self.scalar_deleting_destructor(entry, operator_delete));
        let destructor = match (destructors.next(), destructors.next()) {
            (Some(function), None) => function,
            _ => return Err("CHTMLWindow destructor is not unique".to_owned()),
        };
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
                && Self::has_immediate(&pair[0], size)
                && pair[1].flow_control() == FlowControl::Call
                && pair[1].op0_kind() == OpKind::NearBranch64)
                .then(|| pair[1].near_branch_target() as u32)
        })
    }

    /// `function` is `D(this, flags)`: it runs the complete-object destructor,
    /// then frees `this` through `operator_delete` when bit 0 of the flags is
    /// set. Returns the complete-object destructor.
    fn scalar_deleting_destructor(&self, function: u32, operator_delete: u32) -> Option<u32> {
        let body = self.body(function, 0x60);
        let first_call = body.iter().position(|instruction| {
            instruction.flow_control() == FlowControl::Call
                && instruction.op0_kind() == OpKind::NearBranch64
        })?;
        let tests_flag = body[first_call + 1..]
            .first()
            .is_some_and(|test| test.mnemonic() == Mnemonic::Test && Self::has_immediate(test, 1));
        let frees = body[first_call + 1..].iter().any(|instruction| {
            instruction.flow_control() == FlowControl::Call
                && instruction.op0_kind() == OpKind::NearBranch64
                && instruction.near_branch_target() == u64::from(operator_delete)
        });
        (tests_flag && frees).then(|| body[first_call].near_branch_target() as u32)
    }
}

impl Context<'_, '_> {
    /// `Alloc` hands each caller of `CNetPacket::Init` the packet it fills,
    /// and `Release` drops the reference afterwards; the pair that agrees
    /// with `Init` about one object is taken.
    fn native_delivery(&self, init: u32) -> Result<NativeDelivery, String> {
        let init_offset = self.text.offset(init).ok_or("Init is outside .text")?;
        let mut allocs: Vec<usize> = Vec::new();
        let mut releases: Vec<usize> = Vec::new();
        for site in self.call_sites(init) {
            let Some(function) = self.functions.function_containing(self.image, site) else {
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
        let mut pairs = allocs.iter().flat_map(|&alloc| {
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
        let (alloc, release, packet) = match (pairs.next(), pairs.next()) {
            (Some(pair), None) => pair,
            (None, _) => return Err("no CNetPacket Alloc/Release pair agrees with Init".to_owned()),
            (Some(_), Some(_)) => {
                return Err("several CNetPacket Alloc/Release pairs agree with Init".to_owned())
            }
        };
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
        let mut sites: Vec<u32> = self
            .image
            .lea_references(&[delayed_close.vtable_rva])
            .into_iter()
            .filter_map(|reference| self.functions.function_containing(self.image, reference))
            .collect();
        sites.dedup();
        let site = match sites[..] {
            [site] => site,
            _ => return Err(format!("{} delayed-close posts", sites.len())),
        };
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
        let in_data = self.image.section(".data").is_some_and(|data| {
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

/// Where a register's value came from, for [`Context::member_calls`].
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

fn written_registers(
    factory: &mut iced_x86::InstructionInfoFactory,
    instruction: &Instruction,
) -> Vec<Register> {
    factory
        .info(instruction)
        .used_registers()
        .iter()
        .filter(|used| {
            matches!(
                used.access(),
                iced_x86::OpAccess::Write
                    | iced_x86::OpAccess::ReadWrite
                    | iced_x86::OpAccess::CondWrite
                    | iced_x86::OpAccess::ReadCondWrite
            )
        })
        .map(|used| used.register().full_register())
        .collect()
}

impl Context<'_, '_> {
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

    /// `Start` marks the handle as waiting on the cache or on threaded work.
    fn http_start(&self) -> Result<u32, String> {
        let mut functions = self.functions_loading(HTTP_START_STRINGS[0]);
        let second = self.functions_loading(HTTP_START_STRINGS[1]);
        functions.retain(|function| second.contains(function));
        let function = match functions[..] {
            [function] => function,
            _ => return Err(format!("{} HTTP job starts", functions.len())),
        };
        let trace = self.text.trace(function).ok_or("Start is outside .text")?;
        if !(1..=3).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err("Start does not take the handle, request and flag".to_owned());
        }
        Ok(function)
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
            if instruction.flow_control() == FlowControl::Call
                && instruction.op0_kind() == OpKind::NearBranch64
            {
                calls.push(MemberCall {
                    target: instruction.near_branch_target() as u32,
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
        match found[..] {
            [found] => Ok(found),
            _ => Err(format!("{} HTTP request constructors", found.len())),
        }
    }

    fn functions_loading_vtable(&self, type_name: &str) -> Result<Vec<u32>, String> {
        let vtable = self.primary_vtable(type_name)?;
        let mut functions: Vec<u32> = self
            .image
            .lea_references(&[vtable.vtable_rva])
            .into_iter()
            .filter_map(|reference| self.functions.function_containing(self.image, reference))
            .collect();
        functions.sort_unstable();
        functions.dedup();
        Ok(functions)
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
        match bodies[..] {
            [body] => Ok(body),
            _ => Err(format!("{} request body buffers", bodies.len())),
        }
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
                if let Some(wrapper) = self.functions.function_containing(self.image, site) {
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
            .filter_map(|site| self.functions.function_containing(self.image, site))
            .collect();
        sites.sort_unstable();
        sites.dedup();
        let mut found: Vec<(usize, usize, u32)> = sites
            .into_iter()
            .flat_map(|function| self.body_consumer_calls(function, &builders, request))
            .collect();
        found.sort_unstable();
        found.dedup();
        match found[..] {
            [found] => Ok(found),
            _ => Err(format!("{} streaming body consumers", found.len())),
        }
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
            if instruction.flow_control() == FlowControl::Call
                && instruction.op0_kind() == OpKind::NearBranch64
            {
                let target = instruction.near_branch_target() as u32;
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
        let function = match constructors[..] {
            [function] => function,
            _ => return Err(format!("{} HTTP handle constructors", constructors.len())),
        };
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
        let mut statuses = response_trace.stores.iter().filter(|store| {
            store.object == Value::Arg(0)
                && store.width == 4
                && store.value == Some(Value::Imm(HTTP_STATUS_UNSET as i64))
        });
        let status = match (statuses.next(), statuses.next()) {
            (Some(store), None) => usize::try_from(store.offset).map_err(|_| "status offset")?,
            _ => return Err("the response does not start its status at 500".to_owned()),
        };
        Ok((request, response, status))
    }
}

impl Context<'_, '_> {
    /// `MarkUnknownEntries` looks each unknown app up with
    /// `GetOrAddAppData(engine + cache, app)` and sets a flag byte on the
    /// record; the lookup's tree search gives the layout.
    fn app_info(&self) -> Result<AppInfoLookup, String> {
        let lookup = self.self_named(APP_DATA_LOOKUP_SCOPE)?;
        let mark = self.self_named(MARK_UNKNOWN_APPS_SCOPE)?;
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
            if instruction.flow_control() == FlowControl::Call
                && instruction.op0_kind() == OpKind::NearBranch64
                && instruction.near_branch_target() == u64::from(lookup)
            {
                let Some((slot, offset)) = cache else {
                    continue;
                };
                let flag = body[index + 1..].iter().take(8).find_map(|store| {
                    (store.mnemonic() == Mnemonic::Mov
                        && store.op0_kind() == OpKind::Memory
                        && store.memory_base() == Register::RAX
                        && store.memory_index() == Register::None
                        && store.memory_size().size() == 1
                        && Self::has_immediate(store, 1))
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

impl Context<'_, '_> {
    fn spawn_process(&self) -> Result<u32, String> {
        let mut functions = self.functions_loading(SPAWN_PROCESS_STRINGS[0]);
        let second = self.functions_loading(SPAWN_PROCESS_STRINGS[1]);
        functions.retain(|function| second.contains(function));
        let function = match functions[..] {
            [function] => function,
            _ => return Err(format!("{} SpawnProcess candidates", functions.len())),
        };
        let trace = self
            .text
            .trace(function)
            .ok_or("SpawnProcess is outside .text")?;
        // The command line and directory; the GameID arrives on the stack,
        // which the frame-pointer prologue hides from the trace.
        if !(2..=3).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err("SpawnProcess does not take the command line and directory".to_owned());
        }
        Ok(function)
    }
}

impl Context<'_, '_> {
    fn ipc_dispatch(&self) -> Result<u32, String> {
        let mut functions = self.functions_loading(IPC_DISPATCH_STRINGS[0]);
        let second = self.functions_loading(IPC_DISPATCH_STRINGS[1]);
        functions.retain(|function| second.contains(function));
        let function = match functions[..] {
            [function] => function,
            _ => return Err(format!("{} IPC dispatch candidates", functions.len())),
        };
        let virtual_of_server = self.vtables.iter().any(|vtable| {
            vtable.type_name == IPC_SERVER_TYPE
                && vtable
                    .slots
                    .iter()
                    .any(|&slot| self.text.through_thunk(slot) == function)
        });
        if !virtual_of_server {
            return Err("the IPC dispatch is not a CIPCServer virtual".to_owned());
        }
        let trace = self
            .text
            .trace(function)
            .ok_or("the IPC dispatch is outside .text")?;
        if !(1..=3).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err("the IPC dispatch does not take the pipe and both buffers".to_owned());
        }
        Ok(function)
    }
}
