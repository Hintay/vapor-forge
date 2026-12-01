// SteamUI library management: refresh the Steam library UI after
// pkg0 injection (add/remove apps, stamp purchase time).
//
// RunFrame supplies the live app controller when UI work is drained.
// GetAppByID provides a trampoline for app lookup, while MarkAppChange captures
// the update manager used to publish the completed library change.

use core::ffi::c_void;
use std::sync::atomic::Ordering;

#[cfg(target_arch = "x86")]
mod regparm;

use tracing::{error, info, warn};
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_steam_native_abi::steamui::CSteamApp;

use crate::hook_report::{log_drift_summary, log_hook_details, store_results, HookResult};
#[cfg(not(windows))]
use crate::pattern_resolver::resolve_pattern_entry;
use crate::pattern_resolver::CodeRegion;
use vapor_forge_hook_engine::original::detour_or_return;
use vapor_forge_hook_engine::plan::{validate_hook_target, AddressRange, HookTargetInput};
use vapor_forge_patterns::Pattern;

pub(crate) use super::library::queue_metadata_refreshes;
pub(crate) use super::library::reset_account_state;
pub use super::library::{forget_removal, queue_removal};
use super::state::{
    GetAppByIdFn, MarkAppChangeFn, RepeatedFieldAddFn, RepeatedFieldReserveFn, APP_CHANGE_SOURCE,
    GET_APP_BY_ID_DETOUR, MARK_APP_CHANGE_DETOUR,
};

type RunFrameFn = unsafe extern "C" fn(*mut c_void);
type FillInAppOverviewFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
type IsVisibleInGamesListFn = unsafe extern "C" fn(*mut c_void) -> bool;
type BuildCompleteChangeFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
const MAX_REPEATED_FIELD_CANDIDATES: usize = 256;

static mut REPEATED_FIELD_ADD: Option<RepeatedFieldAddFn> = None;
/// Capacity growth before the removed IDs are appended.
static mut REPEATED_FIELD_RESERVE: Option<RepeatedFieldReserveFn> = None;
static mut RUN_FRAME_DETOUR: Option<Detour<RunFrameFn>> = None;
static mut FILL_IN_OVERVIEW_DETOUR: Option<Detour<FillInAppOverviewFn>> = None;
static mut IS_VISIBLE_IN_GAMES_LIST_DETOUR: Option<Detour<IsVisibleInGamesListFn>> = None;
static mut BUILD_COMPLETE_DETOUR: Option<Detour<BuildCompleteChangeFn>> = None;

unsafe extern "C" fn hk_run_frame(controller: *mut c_void) {
    // SAFETY: detour set before hook enabled.
    let original = detour_or_return!("CSteamUIAppController::RunFrame", RUN_FRAME_DETOUR);
    /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
    unsafe { original(controller) };
    let ui_work_ready = crate::capability::is_ready(crate::capability::Capability::LibraryUi)
        || crate::capability::is_ready(crate::capability::Capability::ConflictUiBridge);
    if ui_work_ready && vapor_forge_features::toast::take_ui_work() {
        drain_ui_work(controller);
    }
}

fn drain_ui_work(controller: *mut c_void) {
    super::library::drain_pending_metadata_refreshes(controller);
    super::library::drain_pending_removals(controller);
    crate::ui::toast_bridge::drain();
}

unsafe extern "C" fn hk_fill_in_app_overview(
    this: *mut c_void,
    app_overview: *mut c_void,
    app: *mut c_void,
) {
    let original = detour_or_return!(
        "CSteamUIAppController::FillInAppOverview",
        FILL_IN_OVERVIEW_DETOUR
    );
    static FIRST_CALL: std::sync::Once = std::sync::Once::new();
    FIRST_CALL.call_once(|| info!("steamui: FillInAppOverview hook is running"));
    if crate::capability::is_ready(crate::capability::Capability::OverviewMetadata) {
        // SAFETY: app is the direct CSteamApp pointer for this ABI.
        unsafe { stamp_purchase_time(app) };
    }
    // SAFETY: forwards Steam's overview arguments to the original.
    unsafe { call_fill_in_app_overview(original, this, app_overview, app) };
}

/// The i686 copy Steam calls takes its arguments in registers.
#[cfg(target_arch = "x86")]
unsafe fn call_fill_in_app_overview(
    original: FillInAppOverviewFn,
    this: *mut c_void,
    app_overview: *mut c_void,
    app: *mut c_void,
) {
    // SAFETY: the resolved copy was validated as regparm(3).
    unsafe { regparm::call3(original as usize, this, app_overview, app) }
}

#[cfg(not(target_arch = "x86"))]
unsafe fn call_fill_in_app_overview(
    original: FillInAppOverviewFn,
    this: *mut c_void,
    app_overview: *mut c_void,
    app: *mut c_void,
) {
    // SAFETY: forwarded caller contract; the native ABI matches.
    unsafe { original(this, app_overview, app) }
}

pub(super) unsafe fn stamp_purchase_time(app: *mut c_void) {
    if app.is_null() {
        return;
    }
    let steam_app = app.cast::<CSteamApp>();
    // SAFETY: steam_app is the live CSteamApp supplied by SteamUI.
    let app_id = AppId(unsafe { (*steam_app).app_id });
    let runtime = crate::client::install::runtime_snapshot();
    if !vapor_forge_features::apps::classify_app(&runtime.config, app_id)
        .requires_injected_ownership()
    {
        return;
    }
    let purchase_time = runtime.purchase_time(app_id);
    if purchase_time != 0 {
        // SAFETY: steam_app remains valid for the synchronous overview call.
        unsafe { (*steam_app).purchased_time = purchase_time };
    }
}

unsafe extern "C" fn hk_is_visible_in_games_list(app: *mut c_void) -> bool {
    let original = detour_or_return!(
        "CSteamApp::IsVisibleInGamesList",
        IS_VISIBLE_IN_GAMES_LIST_DETOUR,
        false
    );
    if app.is_null() {
        // SAFETY: forwards Steam's original argument unchanged.
        return unsafe { original(app) };
    }

    let steam_app = app.cast::<CSteamApp>();
    // SAFETY: Steam supplied a live CSteamApp for this synchronous predicate.
    let app_id = AppId(unsafe { (*steam_app).app_id });
    let should_override = {
        let runtime = crate::client::install::runtime_snapshot();
        vapor_forge_features::apps::classify_app(&runtime.config, app_id)
            .requires_injected_library_visibility()
            && crate::client::install::package_state().is_injected_into_pkg0(app_id)
    };
    if !should_override {
        // SAFETY: forwards Steam's original argument unchanged.
        return unsafe { original(app) };
    }

    // SAFETY: ownership_flags belongs to the live CSteamApp and is restored
    // before returning from this synchronous call.
    let flags = unsafe { std::ptr::addr_of_mut!((*steam_app).ownership_flags) };
    // SAFETY: CSteamApp is packed, so the field may be unaligned.
    let original_flags = unsafe { flags.read_unaligned() };
    if original_flags & super::state::EAPP_OWNERSHIP_FLAG_LEGACY_FREE_SUB == 0 {
        // SAFETY: forwards Steam's original argument unchanged.
        return unsafe { original(app) };
    }

    // SAFETY: the temporary value only affects the original visibility predicate.
    unsafe {
        flags.write_unaligned(original_flags & !super::state::EAPP_OWNERSHIP_FLAG_LEGACY_FREE_SUB)
    };
    // SAFETY: the trampoline preserves the one-argument CSteamApp ABI.
    let visible = unsafe { original(app) };
    // SAFETY: restore the exact ownership flags observed before the call.
    unsafe { flags.write_unaligned(original_flags) };
    visible
}

unsafe extern "C" fn hk_build_complete_change(
    controller: *mut c_void,
    change: *mut c_void,
    callback_slot: *mut c_void,
) {
    // Call original first so the full snapshot is built.
    // SAFETY: detour set before hook enabled.
    let original = detour_or_return!(
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
        BUILD_COMPLETE_DETOUR
    );
    /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
    unsafe { original(controller, change, callback_slot) };

    if crate::capability::is_ready(crate::capability::Capability::LibrarySnapshot) {
        // SAFETY: both slots are resolved once at install time.
        let (add_fn, reserve_fn) = unsafe {
            (
                *std::ptr::addr_of!(REPEATED_FIELD_ADD),
                *std::ptr::addr_of!(REPEATED_FIELD_RESERVE),
            )
        };
        super::library::append_removed_appids(change, add_fn, reserve_fn);
    }
}

unsafe extern "C" fn hk_get_app_by_id(
    controller: *mut c_void,
    app_id: u32,
    b_create: bool,
) -> *mut c_void {
    // SAFETY: detour set before hook enabled.
    let original = detour_or_return!(
        "CSteamUIAppController::GetAppByID",
        GET_APP_BY_ID_DETOUR,
        std::ptr::null_mut()
    );
    // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
    unsafe { original(controller, app_id, b_create) }
}

unsafe extern "C" fn hk_mark_app_change(source: *mut c_void, app_id: u32, flags: u32) {
    if crate::capability::is_ready(crate::capability::Capability::LibraryUi)
        && APP_CHANGE_SOURCE
            .compare_exchange(0, source as usize, Ordering::Release, Ordering::Relaxed)
            .is_ok()
    {
        vapor_forge_features::toast::request_ui_work();
    }
    // SAFETY: detour set before hook enabled.
    let original = detour_or_return!("CUpdateManager::MarkAppChange", MARK_APP_CHANGE_DETOUR);
    /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
    unsafe { original(source, app_id, flags) };
}

#[cfg(windows)]
pub(crate) mod windows;

const HOOK_NAMES: [&str; 7] = [
    "CSteamUIAppController::RunFrame",
    "CSteamUIAppController::FillInAppOverview",
    "CSteamUIAppController::BuildCompleteAppOverviewChange",
    "CSteamUIAppController::GetAppByID",
    "CUpdateManager::MarkAppChange",
    "CSteamApp::IsVisibleInGamesList",
    "google::protobuf::RepeatedField<uint32>::Add",
];

#[cfg(not(windows))]
/// Install the steamui.so hooks after the loader reaches a consistent state.
pub fn install(
    steamui_code: &CodeRegion,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) -> bool {
    let names = HOOK_NAMES;
    let mut addrs = [0usize; 6];
    let mut all_found = true;
    for (i, name) in names[..6].iter().enumerate() {
        let entry = match registry.get(name) {
            Some(e) => e,
            None => {
                warn!(name, "steamui: pattern not in registry");
                all_found = false;
                continue;
            }
        };
        // The full name selects the entry's validator when several matches remain.
        match resolve_pattern_entry(steamui_code, name, &entry) {
            Some(a)
                if crate::pattern_resolver::validate_resolved_pattern(
                    "steamui",
                    steamui_code,
                    name,
                    a,
                ) =>
            {
                addrs[i] = a;
            }
            None => {
                warn!(name, "steamui: pattern not found in steamui.so");
                all_found = false;
            }
            Some(_) => {
                all_found = false;
            }
        };
    }
    // Resolve RepeatedField<uint32>::Add for BuildComplete protobuf mutation.
    let repeated_field_add = resolve_repeated_field_add(steamui_code, registry);
    install_resolved(steamui_code, addrs, repeated_field_add, all_found, || {
        super::reverse_bridge::install(steamui_code)
    })
}

/// Install the library hooks at resolved addresses; `REPEATED_FIELD_ADD` and
/// `REPEATED_FIELD_RESERVE` are set before this runs.
fn install_resolved(
    steamui_code: &CodeRegion,
    hook_addrs: [usize; 6],
    repeated_field_add: Option<usize>,
    all_found: bool,
    reverse_bridge: impl FnOnce() -> Vec<HookResult>,
) -> bool {
    use vapor_forge_hook_engine::detour;

    let names = HOOK_NAMES;
    let mut addrs = [0usize; 7];
    addrs[..6].copy_from_slice(&hook_addrs);

    macro_rules! try_detour {
        ($name:expr, $addr:expr, $fn:expr, $ty:ty, $slot:ident) => {{
            let mut installed = false;
            if $addr != 0 {
                let replacement_address = $fn as *const () as usize;
                let plan = validate_hook_target(HookTargetInput {
                    target_address: $addr,
                    replacement_address,
                    executable_range: AddressRange {
                        start: steamui_code.base,
                        end: steamui_code.base + steamui_code.bytes.len(),
                    },
                })
                .inspect_err(|error| {
                    warn!(hook = $name, %error, "steamui hook validation failed");
                })
                .ok();
                // SAFETY: the pattern-resolved target and typed replacement share $ty.
                let pending = plan.and_then(|plan| unsafe {
                    detour::create_detour::<$ty>($name, plan)
                });
                // SAFETY: single-threaded init writes each detour slot once.
                installed = unsafe {
                    detour::store_and_finalize($name, std::ptr::addr_of_mut!($slot), pending)
                };
            }
            installed
        }};
    }

    let mut hook_results = vec![
        HookResult {
            name: names[0],
            installed: false,
            addr: addrs[0],
        },
        HookResult {
            name: names[1],
            installed: false,
            addr: addrs[1],
        },
        HookResult {
            name: names[2],
            installed: false,
            addr: addrs[2],
        },
        HookResult {
            name: names[3],
            installed: false,
            addr: addrs[3],
        },
        HookResult {
            name: names[4],
            installed: false,
            addr: addrs[4],
        },
        HookResult {
            name: names[5],
            installed: false,
            addr: addrs[5],
        },
        HookResult {
            name: names[6],
            installed: false,
            addr: addrs[6],
        },
    ];

    hook_results[0].installed = try_detour!(
        "RunFrame",
        addrs[0],
        hk_run_frame as RunFrameFn,
        RunFrameFn,
        RUN_FRAME_DETOUR
    );
    // The i686 target takes regparm(3) arguments; its entry shim forwards
    // them to the cdecl hook.
    #[cfg(target_arch = "x86")]
    let fill_in_replacement = regparm::fill_in_app_overview_entry as *const ();
    #[cfg(not(target_arch = "x86"))]
    let fill_in_replacement = hk_fill_in_app_overview as *const ();
    hook_results[1].installed = try_detour!(
        "FillInAppOverview",
        addrs[1],
        fill_in_replacement,
        FillInAppOverviewFn,
        FILL_IN_OVERVIEW_DETOUR
    );
    hook_results[2].installed = try_detour!(
        "BuildComplete",
        addrs[2],
        hk_build_complete_change as BuildCompleteChangeFn,
        BuildCompleteChangeFn,
        BUILD_COMPLETE_DETOUR
    );
    hook_results[3].installed = try_detour!(
        "GetAppByID",
        addrs[3],
        hk_get_app_by_id as GetAppByIdFn,
        GetAppByIdFn,
        GET_APP_BY_ID_DETOUR
    );
    hook_results[4].installed = try_detour!(
        "MarkAppChange",
        addrs[4],
        hk_mark_app_change as MarkAppChangeFn,
        MarkAppChangeFn,
        MARK_APP_CHANGE_DETOUR
    );
    hook_results[5].installed = try_detour!(
        "IsVisibleInGamesList",
        addrs[5],
        hk_is_visible_in_games_list as IsVisibleInGamesListFn,
        IsVisibleInGamesListFn,
        IS_VISIBLE_IN_GAMES_LIST_DETOUR
    );

    if let Some(addr) = repeated_field_add {
        addrs[6] = addr;
        hook_results[6].addr = addr;
        hook_results[6].installed = true;
    }

    let reverse_bridge = reverse_bridge();
    let window_lifecycle_installed =
        !reverse_bridge.is_empty() && reverse_bridge.iter().all(|result| result.installed);
    let conflict_bridge_installed = hook_results[0].installed && window_lifecycle_installed;
    hook_results.extend(reverse_bridge);

    let library_ready = crate::capability::set_from_requirements(
        crate::capability::Capability::LibraryUi,
        &[
            (hook_results[0].name, hook_results[0].installed),
            (hook_results[2].name, hook_results[2].installed),
            (hook_results[3].name, hook_results[3].installed),
            (hook_results[4].name, hook_results[4].installed),
            (hook_results[5].name, hook_results[5].installed),
            (hook_results[6].name, hook_results[6].installed),
        ],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::OverviewMetadata,
        &[(hook_results[1].name, hook_results[1].installed)],
    );
    crate::capability::set_from_requirements(
        crate::capability::Capability::LibrarySnapshot,
        &[
            (hook_results[2].name, hook_results[2].installed),
            (hook_results[6].name, hook_results[6].installed),
            (
                "RepeatedField::Reserve",
                // SAFETY: single-threaded init reads the resolver slot after install attempt.
                unsafe { (*std::ptr::addr_of!(REPEATED_FIELD_RESERVE)).is_some() },
            ),
        ],
    );
    if library_ready {
        let runtime = crate::client::install::runtime_snapshot();
        queue_metadata_refreshes(runtime.purchase_time_app_ids());
    }
    super::reverse_bridge::set_runtime_ready(conflict_bridge_installed);
    let conflict_ui_ready = crate::ui::conflict_ui_ready();
    if conflict_bridge_installed {
        let config = crate::client::install::config();
        vapor_forge_features::toast::show_init_toast(&config);
    }

    if !all_found {
        warn!("steamui: hook capabilities are incomplete");
    }
    log_drift_summary(vapor_forge_memory::STEAMUI_MODULE, &hook_results);
    store_results(vapor_forge_memory::STEAMUI_MODULE, &hook_results);
    if crate::client::install::config().runtime.diagnostics {
        log_hook_details(vapor_forge_memory::STEAMUI_MODULE, &hook_results);
    }

    // SAFETY: single-threaded init reads the resolver slot after install attempt.
    let rfa = unsafe { (*std::ptr::addr_of!(REPEATED_FIELD_ADD)).is_some() };
    info!(
        run_frame = format_args!("{:#x}", addrs[0]),
        fill_in = format_args!("{:#x}", addrs[1]),
        build_complete = format_args!("{:#x}", addrs[2]),
        get_app = format_args!("{:#x}", addrs[3]),
        mark = format_args!("{:#x}", addrs[4]),
        is_visible = format_args!("{:#x}", addrs[5]),
        repeated_field_add = rfa,
        library_ready,
        conflict_bridge_installed,
        conflict_ui_ready,
        "steamui: hooks installed"
    );
    library_ready || conflict_bridge_installed
}

/// macOS inlines `RepeatedField<uint32>::Add` into every caller, so the
/// removed IDs are written into the capacity Reserve grows; the Reserve
/// address stands in for the append.
#[cfg(target_arch = "aarch64")]
fn resolve_repeated_field_add(
    steamui_code: &CodeRegion,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) -> Option<usize> {
    let reserve = resolve_repeated_field_reserve_address(steamui_code, registry)?;
    // SAFETY: reserve passed the live semantic validator for this ABI.
    let f: RepeatedFieldReserveFn = unsafe { std::mem::transmute(reserve) };
    // SAFETY: single-threaded init writes the resolver slot once.
    unsafe { std::ptr::addr_of_mut!(REPEATED_FIELD_RESERVE).write(Some(f)) };
    info!(
        addr = format_args!("{:#x}", reserve),
        "steamui: RepeatedField<uint32>::Reserve resolved, appending in place"
    );
    Some(reserve)
}

/// Resolve RepeatedField<uint32>::Add from steamui.so.
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
fn resolve_repeated_field_add(
    steamui_code: &CodeRegion,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) -> Option<usize> {
    let addr = resolve_repeated_field_add_address(steamui_code, registry)?;
    // Only the library snapshot needs Reserve; it is gated on this slot.
    if let Some(reserve) = resolve_repeated_field_reserve_address(steamui_code, registry) {
        // SAFETY: reserve passed the live semantic validator for this ABI.
        let f: RepeatedFieldReserveFn = unsafe { std::mem::transmute(reserve) };
        // SAFETY: single-threaded init writes the resolver slot once.
        unsafe { std::ptr::addr_of_mut!(REPEATED_FIELD_RESERVE).write(Some(f)) };
        info!(
            addr = format_args!("{:#x}", reserve),
            "steamui: RepeatedField<uint32>::Reserve resolved"
        );
    }

    // SAFETY: addr passed the live semantic validator for this concrete ABI.
    let f: RepeatedFieldAddFn = unsafe { std::mem::transmute(addr) };
    // SAFETY: single-threaded init writes the resolver slot once.
    unsafe { std::ptr::addr_of_mut!(REPEATED_FIELD_ADD).write(Some(f)) };
    info!(
        addr = format_args!("{:#x}", addr),
        "steamui: RepeatedField<uint32>::Add resolved"
    );
    Some(addr)
}

pub(crate) fn resolve_repeated_field_add_address(
    steamui_code: &CodeRegion,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) -> Option<usize> {
    let entry = registry.get("google::protobuf::RepeatedField<uint32>::Add")?;
    #[cfg(target_pointer_width = "64")]
    let addr = {
        let mut match_count = 0usize;
        let mut resolved = None;
        for variant in entry.variants() {
            let pattern = match Pattern::parse(variant.pattern()) {
                Ok(pattern) => pattern,
                Err(error) => {
                    error!(%error, "steamui: invalid RepeatedField<uint32>::Add pattern");
                    return None;
                }
            };
            let matches =
                match pattern.find_all_bounded(steamui_code.bytes, MAX_REPEATED_FIELD_CANDIDATES) {
                    Ok(matches) => matches,
                    Err(error) => {
                        error!(%error, "steamui: RepeatedField<uint32>::Add pattern is too broad");
                        return None;
                    }
                };
            match_count += matches.len();
            if let Some(offset) = matches.into_iter().find(|&offset| {
                is_repeated_field_u32_add_abi(steamui_code, steamui_code.base + offset)
            }) {
                resolved = Some(steamui_code.base + offset);
                break;
            }
        }
        let addr = resolved.or_else(|| {
            error!(
                match_count,
                "steamui: no ABI-compatible RepeatedField<uint32>::Add candidate"
            );
            None
        })?;
        info!(
            match_count,
            addr = format_args!("{:#x}", addr),
            "steamui: selected ABI-compatible RepeatedField<uint32>::Add"
        );
        addr
    };

    #[cfg(target_pointer_width = "32")]
    let addr = resolve_pattern_entry(
        steamui_code,
        "google::protobuf::RepeatedField<uint32>::Add",
        &entry,
    )?;

    if !crate::pattern_resolver::validate_resolved_pattern(
        "steamui",
        steamui_code,
        "google::protobuf::RepeatedField<uint32>::Add",
        addr,
    ) {
        return None;
    }

    Some(addr)
}

/// Every 4-byte RepeatedField instantiation shares the Reserve body, so the
/// first candidate that passes semantic validation is used.
pub(crate) fn resolve_repeated_field_reserve_address(
    steamui_code: &CodeRegion,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) -> Option<usize> {
    const NAME: &str = "google::protobuf::RepeatedField<uint32>::Reserve";
    let Some(entry) = registry.get(NAME) else {
        error!("steamui: RepeatedField<uint32>::Reserve pattern not in registry");
        return None;
    };
    // arm64 patterns follow to the function entry, where the validator picks
    // among the template's equivalent copies.
    #[cfg(target_arch = "aarch64")]
    {
        let address = resolve_pattern_entry(steamui_code, NAME, &entry)?;
        crate::pattern_resolver::validate_resolved_pattern("steamui", steamui_code, NAME, address)
            .then_some(address)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for variant in entry.variants() {
            let pattern = match Pattern::parse(variant.pattern()) {
                Ok(pattern) => pattern,
                Err(error) => {
                    error!(%error, "steamui: invalid RepeatedField<uint32>::Reserve pattern");
                    return None;
                }
            };
            let matches = match pattern
                .find_all_bounded(steamui_code.bytes, MAX_REPEATED_FIELD_CANDIDATES)
            {
                Ok(matches) => matches,
                Err(error) => {
                    error!(%error, "steamui: RepeatedField<uint32>::Reserve pattern is too broad");
                    return None;
                }
            };
            let valid = matches
                .into_iter()
                .map(|offset| steamui_code.base + offset)
                .find(|&addr| {
                    crate::pattern_resolver::validate_resolved_pattern(
                        "steamui",
                        steamui_code,
                        NAME,
                        addr,
                    )
                });
            if valid.is_some() {
                return valid;
            }
        }
        error!("steamui: no valid RepeatedField<uint32>::Reserve candidate");
        None
    }
}

#[cfg(target_pointer_width = "64")]
fn is_repeated_field_u32_add_abi(code: &CodeRegion, addr: usize) -> bool {
    let Some(offset) = addr.checked_sub(code.base) else {
        return false;
    };
    let Some(bytes) = code.bytes.get(offset..offset.saturating_add(0x90)) else {
        return false;
    };

    bytes.windows(4).any(|w| w == [0x8b, 0x13, 0x41, 0x89])
        && bytes.windows(4).any(|w| w == [0x41, 0x89, 0x14, 0x80])
}

/// Resolve the steamui code region from dyld.
#[cfg(target_os = "macos")]
pub fn get_steamui_code() -> Option<CodeRegion> {
    crate::pattern_resolver::loaded_image_code(vapor_forge_memory::STEAMUI_MODULE)
}

/// Resolve steamui.so code region from /proc/self/maps.
#[cfg(target_os = "linux")]
pub fn get_steamui_code() -> Option<CodeRegion> {
    use vapor_forge_memory::find_proc_self_maps_targets;

    // steamclient's patched pages precede steamui in the address space.
    let entries = find_proc_self_maps_targets(crate::client::install::MAX_TARGET_MAPPINGS).ok()?;
    let exec_entry = entries
        .iter()
        .find(|e| e.permissions.starts_with("r-xp") && e.path.ends_with("/steamui.so"))?;

    let base = exec_entry.range.base.0;
    let size = exec_entry.range.size;
    // SAFETY: reading the executable mapping of steamui.so.
    let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
    Some(CodeRegion { base, bytes })
}
