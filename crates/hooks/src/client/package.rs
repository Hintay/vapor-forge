use core::ffi::c_void;
use core::ptr::NonNull;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use tracing::{debug, error, info, warn};
use vapor_forge_config::AppId;
use vapor_forge_features::package::ReloadDiff;
use vapor_forge_steam_native_abi::{
    package_info, CUtlMemoryGrowFn, GetPackageInfoArchFn, MarkLicenseAsChangedFn,
    RemoveSiteLicensesFn,
};
use vapor_forge_steam_protocol::LicensedPackage;
#[cfg(not(windows))]
use vapor_forge_targets::names;

#[cfg(not(windows))]
use crate::module_targets::{CodeRegion, ModuleTargets};
use vapor_forge_targets::appinfo_cache::{AppInfoLookup, TreeLayout};
#[cfg(not(windows))]
use vapor_forge_targets::unix::engine_work_item_site::EngineWorkItemSite;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Access token for pkg0.
pub const PKG0_ACCESS_TOKEN: u64 = 10660652434190618804;

/// Batch grow size for CUtlMemory reallocation.
const GROW_BATCH: i32 = 16;

/// PackageInfo::status value for Available.
const PKG_STATUS_AVAILABLE: u32 = 0;

#[cfg(not(windows))]
const MAX_MAPS_ENTRIES: usize = 4096;

#[cfg(unix)]
static WORK_ITEM_NAME: &[u8] = b"VaporPackageUpdate\0";

// ---------------------------------------------------------------------------
// Static state for raw function pointers resolved via pattern matching
// ---------------------------------------------------------------------------

static mut FN_MARK_LICENSE: Option<MarkLicenseAsChangedFn> = None;
static mut FN_REMOVE_SITE_LICENSES: Option<RemoveSiteLicensesFn> = None;
static mut FN_GROW: Option<CUtlMemoryGrowFn> = None;
static mut FN_GET_PKG_INFO: Option<GetPackageInfoArchFn> = None;

#[cfg(not(windows))]
static ENGINE_WORK_ITEM_SITE: OnceLock<EngineWorkItemSite> = OnceLock::new();

/// Captured IClientUser `this` pointer from CheckAppOwnership.
static CUSER_PTR: AtomicUsize = AtomicUsize::new(0);
static CUSER_GENERATION: AtomicU64 = AtomicU64::new(0);
static CUSER_GUARD: RwLock<()> = RwLock::new(());

/// Captured package helper `this` pointer.
static CPKG_INFO_PTR: AtomicUsize = AtomicUsize::new(0);

/// Captured pkg0 PackageInfo pointer.
static PKG0_PTR: AtomicUsize = AtomicUsize::new(0);

/// App-info cache lookup decoded from the license cache rebuild.
static APPINFO_LOOKUP: OnceLock<AppInfoLookup> = OnceLock::new();
/// Injected IDs moved from a pkg0's app list to its depot list, keyed by that
/// pkg0's address. An account reset may keep the same pkg0 and its entries;
/// entries for any other pkg0 are dropped when a new one is captured. Unloading
/// an app removes the depot entry only when it was appended here.
static MOVED_TO_DEPOTS: Mutex<BTreeMap<(usize, u32), DepotOrigin>> = Mutex::new(BTreeMap::new());

#[derive(Clone, Copy, PartialEq, Eq)]
enum DepotOrigin {
    Native,
    Appended,
}

/// A pass moving unknown app IDs is queued on the engine thread.
static RECLASSIFY_POSTED: AtomicBool = AtomicBool::new(false);
/// Upper bound on red-black tree descent; the cache holds far fewer than 2^32 apps.
const MAX_TREE_DEPTH: usize = 64;
/// The Steam client app, whose app info is cached for every signed-in account.
const STEAM_CLIENT_APP: u32 = 7;

struct PendingUpdate {
    controlled: Vec<AppId>,
    generation: u64,
}

struct UpdateDispatch {
    pending: Option<PendingUpdate>,
    posted_generation: Option<u64>,
}

impl UpdateDispatch {
    fn replace_pending(&mut self, controlled: Vec<AppId>, generation: u64) {
        self.pending = Some(PendingUpdate {
            controlled,
            generation,
        });
    }

    fn arm(&mut self, generation: u64) -> bool {
        if self.posted_generation.is_some()
            || self
                .pending
                .as_ref()
                .is_none_or(|pending| pending.generation != generation)
        {
            return false;
        }
        self.posted_generation = Some(generation);
        true
    }

    fn take_for(&mut self, generation: u64) -> Option<Vec<AppId>> {
        if self.posted_generation != Some(generation) {
            return None;
        }
        self.pending
            .take()
            .filter(|pending| pending.generation == generation)
            .map(|pending| pending.controlled)
    }

    fn complete(&mut self, generation: u64) -> bool {
        if self.posted_generation != Some(generation) {
            return false;
        }
        self.posted_generation = None;
        true
    }

    fn reject_post(&mut self, generation: u64) {
        if !self.complete(generation) {
            return;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.generation == generation)
        {
            self.pending = None;
        }
    }
}

static UPDATE_DISPATCH: Mutex<UpdateDispatch> = Mutex::new(UpdateDispatch {
    pending: None,
    posted_generation: None,
});

struct InjectionResult {
    appended: Vec<AppId>,
    /// IDs an earlier pass of this process already moved to pkg0's depots.
    adopted: Vec<AppId>,
    complete: bool,
}

pub(crate) struct SteamPackageAccess {
    pkg0: NonNull<u8>,
    cuser: NonNull<c_void>,
    mark_license: MarkLicenseAsChangedFn,
    remove_site_licenses: RemoveSiteLicensesFn,
    grow: CUtlMemoryGrowFn,
}

impl SteamPackageAccess {
    fn from_current(cuser: *mut c_void) -> Option<Self> {
        let pkg0 = NonNull::new(PKG0_PTR.load(Ordering::Acquire) as *mut u8)?;
        let cuser = NonNull::new(cuser)?;
        if cuser.as_ptr() as usize != CUSER_PTR.load(Ordering::Acquire) {
            return None;
        }
        // SAFETY: initialization writes each slot before hooks are enabled and
        // never mutates it afterward.
        let (mark_license, remove_site_licenses, grow) = unsafe {
            (
                (*std::ptr::addr_of!(FN_MARK_LICENSE))?,
                (*std::ptr::addr_of!(FN_REMOVE_SITE_LICENSES))?,
                (*std::ptr::addr_of!(FN_GROW))?,
            )
        };
        Some(Self {
            pkg0,
            cuser,
            mark_license,
            remove_site_licenses,
            grow,
        })
    }

    fn app_ids(&mut self) -> &mut vapor_forge_steam_native_abi::CUtlVector<u32> {
        // SAFETY: construction is restricted to the live Steam callback after
        // pkg0 validation, and the returned borrow cannot outlive this access.
        unsafe { &mut *package_info::app_id_vec(self.pkg0.as_ptr()) }
    }

    fn publish_package_change(&self) {
        // Marking pkg0 makes the changed-license set non-empty, so Steam's
        // site-license sweep rebuilds the license cache and sends the license
        // update notices without waiting for appinfo of every licensed ID.
        // SAFETY: the capability holds the current CUser and the
        // architecture-matched functions resolved before work is posted.
        let rebuilt = unsafe {
            (self.mark_license)(self.cuser.as_ptr(), 0, true);
            (self.remove_site_licenses)(self.cuser.as_ptr())
        };
        if rebuilt {
            debug!("package: license cache rebuilt");
        } else {
            warn!("package: Steam did not rebuild the license cache");
        }
    }

    fn inject(&mut self, app_ids: &[AppId]) -> InjectionResult {
        if app_ids.is_empty() {
            debug!("package: no apps to inject");
            return InjectionResult {
                appended: Vec::new(),
                adopted: Vec::new(),
                complete: true,
            };
        }

        let mut appended = Vec::new();
        let mut adopted = Vec::new();
        let mut complete = true;
        for &app_id in app_ids {
            let raw_id = app_id.0;
            // SAFETY: `app_ids` returns the validated pkg0 vector for this capability.
            if unsafe { self.app_ids().contains(&raw_id) } {
                continue;
            }
            if moved_to_depots().contains_key(&(self.pkg0.as_ptr() as usize, raw_id))
                // SAFETY: as above, for the depot vector.
                && unsafe { self.depot_ids().contains(&raw_id) }
            {
                crate::ui::install::forget_removal(app_id);
                adopted.push(app_id);
                continue;
            }
            if self.append(raw_id) {
                crate::ui::install::forget_removal(app_id);
                appended.push(app_id);
            } else {
                complete = false;
                error!(app_id = raw_id, "package: failed to append (grow failed)");
            }
        }

        if !appended.is_empty() {
            self.publish_package_change();
            info!(
                injected = appended.len(),
                total = app_ids.len(),
                "package: app IDs appended to pkg0"
            );
        }
        InjectionResult {
            appended,
            adopted,
            complete,
        }
    }

    fn depot_ids(&mut self) -> &mut vapor_forge_steam_native_abi::CUtlVector<u32> {
        // SAFETY: construction is restricted to the live Steam callback after
        // pkg0 validation, and the returned borrow cannot outlive this access.
        unsafe { &mut *package_info::depot_id_vec(self.pkg0.as_ptr()) }
    }

    fn append(&mut self, value: u32) -> bool {
        let grow = self.grow;
        append_grown(self.app_ids(), grow, value)
    }

    fn append_depot(&mut self, value: u32) -> bool {
        let grow = self.grow;
        append_grown(self.depot_ids(), grow, value)
    }

    /// Move injected IDs the app-info cache marks unknown from the app list to
    /// the depot list. Steam requests app info for every app-list ID and waits
    /// for it before processing license updates, while depot-list IDs still
    /// grant depot ownership through the license cache.
    fn move_unknown_to_depots(&mut self, cache: &AppInfoCache, injected: impl Fn(u32) -> bool) {
        let candidates: Vec<u32> = {
            let apps = self.app_ids();
            (0..apps.len())
                // SAFETY: index is below the live vector length.
                .map(|index| unsafe { *apps.get(index) })
                // SAFETY: the cache was validated for this engine thread pass.
                .filter(|&id| injected(id) && unsafe { cache.is_unknown(id) })
                .collect()
        };
        let mut moved = Vec::new();
        for id in candidates {
            // SAFETY: the capability guarantees a live readable pkg0 vector.
            let listed = unsafe { self.depot_ids().contains(&id) };
            if !listed && !self.append_depot(id) {
                error!(app_id = id, "package: failed to append to pkg0 depots");
                continue;
            }
            // SAFETY: the capability guarantees a live writable pkg0 vector.
            if unsafe { self.app_ids().find_and_fast_remove(&id) } {
                let key = (self.pkg0.as_ptr() as usize, id);
                if listed {
                    moved_to_depots().entry(key).or_insert(DepotOrigin::Native);
                } else {
                    moved_to_depots().insert(key, DepotOrigin::Appended);
                }
                moved.push(id);
            }
        }
        if moved.is_empty() {
            return;
        }
        self.publish_package_change();
        info!(
            moved = moved.len(),
            sample = ?moved.iter().take(16).collect::<Vec<_>>(),
            "package: app IDs Steam reports unknown moved to pkg0 depots"
        );
    }

    fn apply_reload_diff(&mut self, diff: &ReloadDiff) -> ReloadDiff {
        let mut applied = ReloadDiff {
            additions: Vec::new(),
            removals: Vec::new(),
        };

        for &app_id in &diff.removals {
            let raw_id = app_id.0;
            // SAFETY: the capability guarantees live writable pkg0 vectors.
            let removed = unsafe { self.app_ids().find_and_fast_remove(&raw_id) };
            let origin = moved_to_depots().remove(&(self.pkg0.as_ptr() as usize, raw_id));
            if origin == Some(DepotOrigin::Appended) {
                // SAFETY: the capability guarantees a live writable pkg0 vector.
                unsafe { self.depot_ids().find_and_fast_remove(&raw_id) };
            }
            if removed || origin.is_some() {
                debug!(app_id = raw_id, "package: removed from pkg0");
                crate::ui::install::queue_removal(app_id);
                applied.removals.push(app_id);
            }
        }

        for &app_id in &diff.additions {
            let raw_id = app_id.0;
            // SAFETY: the capability guarantees live readable pkg0 vectors.
            let present = unsafe { self.app_ids().contains(&raw_id) }
                || (moved_to_depots().contains_key(&(self.pkg0.as_ptr() as usize, raw_id))
                    // SAFETY: as above.
                    && unsafe { self.depot_ids().contains(&raw_id) });
            if present {
                continue;
            }
            if self.append(raw_id) {
                crate::ui::install::forget_removal(app_id);
                debug!(app_id = raw_id, "package: added to pkg0");
                applied.additions.push(app_id);
            } else {
                error!(app_id = raw_id, "package: failed to append on reload");
            }
        }

        if !applied.additions.is_empty() || !applied.removals.is_empty() {
            info!(
                additions = applied.additions.len(),
                removals = applied.removals.len(),
                "package: reload mutation applied on Steam engine thread"
            );
            self.publish_package_change();
        }
        applied
    }
}

fn append_grown(
    vec: &mut vapor_forge_steam_native_abi::CUtlVector<u32>,
    grow: CUtlMemoryGrowFn,
    value: u32,
) -> bool {
    // SAFETY: the caller holds the only mutable pkg0 access for the callback.
    if unsafe { vec.try_append(value) } {
        return true;
    }
    // The memory leads the vector, so a pointer to the whole vector is also
    // one to its memory, and it still covers the size a GrowVector-based
    // callable adjusts.
    const _: () =
        assert!(std::mem::offset_of!(vapor_forge_steam_native_abi::CUtlVector<u32>, m_memory) == 0);
    // SAFETY: `vec` is Steam's live CUtlVector<u32> and `grow` is the matching
    // CUtlMemory implementation resolved before hook activation.
    unsafe {
        grow(std::ptr::from_mut(vec).cast::<c_void>(), GROW_BATCH);
        vec.try_append(value)
    }
}

fn moved_to_depots() -> std::sync::MutexGuard<'static, BTreeMap<(usize, u32), DepotOrigin>> {
    MOVED_TO_DEPOTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Steam's app-info cache in the current engine object.
struct AppInfoCache {
    base: *const u8,
    tree: TreeLayout,
    unknown_flag: usize,
    nodes: *const u8,
    /// Node indices below this stay inside the readable memory of the node
    /// array, whatever the tree links say.
    node_limit: usize,
}

impl AppInfoCache {
    /// The cache addressed through the decoded engine slot, admitted only if
    /// it finds the Steam client app's record.
    fn current() -> Option<Self> {
        let lookup = APPINFO_LOOKUP.get()?;
        #[cfg(not(windows))]
        let engine_slot = ENGINE_WORK_ITEM_SITE.get()?.engine_slot;
        #[cfg(windows)]
        let engine_slot = lookup.engine_slot?;
        // SAFETY: the slot is aligned, mapped steamclient data admitted at install.
        let engine = unsafe { (engine_slot as *const *const u8).read_volatile() };
        if engine.is_null() {
            return None;
        }
        // SAFETY: the rebuild addresses the cache at this engine offset.
        let base = unsafe { engine.add(lookup.cache_offset) };
        let tree = lookup.tree;
        // SAFETY: the decoded node array pointer belongs to the live cache.
        let nodes = unsafe { base.add(tree.nodes).cast::<*const u8>().read_unaligned() };
        if nodes.is_null() || tree.stride == 0 {
            return None;
        }
        let readable_end = crate::platform::readable_end(nodes as usize)?;
        let cache = Self {
            base,
            tree,
            unknown_flag: lookup.unknown_flag,
            nodes,
            node_limit: (readable_end - nodes as usize) / tree.stride,
        };
        // SAFETY: read on the engine thread that owns the cache.
        unsafe { cache.record(STEAM_CLIENT_APP) }.map(|_| cache)
    }

    /// The record GetAppInfo's tree search finds, without its data checks.
    ///
    /// # Safety
    /// Must run on the engine thread, with `self` from [`Self::current`].
    unsafe fn record(&self, app_id: u32) -> Option<*const u8> {
        let tree = self.tree;
        // SAFETY: the decoded root field belongs to the live cache.
        let mut index = unsafe { self.base.add(tree.root).cast::<i32>().read_unaligned() };
        for _ in 0..MAX_TREE_DEPTH {
            let index_value = usize::try_from(index)
                .ok()
                .filter(|&value| value < self.node_limit)?;
            // SAFETY: the index is below node_limit, so the node lies inside
            // the node array's readable memory.
            let node = unsafe { self.nodes.add(index_value * tree.stride) };
            // SAFETY: the decoded key field lies inside the node.
            let key = unsafe { node.add(tree.key).cast::<u32>().read_unaligned() };
            let child = if app_id < key {
                TreeLayout::LEFT
            } else if key < app_id {
                TreeLayout::RIGHT
            } else {
                // SAFETY: the decoded value field lies inside the node.
                let record = unsafe { node.add(tree.value).cast::<*const u8>().read_unaligned() };
                return (!record.is_null()).then_some(record);
            };
            // SAFETY: the child links lie inside the node.
            index = unsafe { node.add(child).cast::<i32>().read_unaligned() };
        }
        None
    }

    /// Whether the server reported `app_id` unknown in an app-info response.
    ///
    /// # Safety
    /// As for [`Self::record`].
    unsafe fn is_unknown(&self, app_id: u32) -> bool {
        // SAFETY: inherited from this function's contract.
        unsafe { self.record(app_id) }
            // SAFETY: the decoded flag lies inside the record GetAppInfo checks.
            .is_some_and(|record| unsafe { record.add(self.unknown_flag).read() } != 0)
    }
}

// ---------------------------------------------------------------------------
// Resolution called from install::do_install
// ---------------------------------------------------------------------------

/// Resolve the callables and engine queue layout needed for pkg0 mutation.
/// # Safety
/// The registry must have been validated against `code` from the live
/// steamclient executable mapping.
#[cfg(not(windows))]
pub unsafe fn resolve_functions(targets: &impl ModuleTargets) {
    if let Some(addr) = targets.address(names::MARK_LICENSE_AS_CHANGED) {
        // SAFETY: the registry entry identifies this concrete Steam function ABI.
        unsafe {
            std::ptr::addr_of_mut!(FN_MARK_LICENSE)
                .write(Some(std::mem::transmute::<usize, MarkLicenseAsChangedFn>(
                    addr,
                )));
        }
    }
    if let Some(addr) = targets.address(names::REMOVE_SITE_LICENSES) {
        // SAFETY: the registry entry identifies this concrete Steam function ABI.
        unsafe {
            std::ptr::addr_of_mut!(FN_REMOVE_SITE_LICENSES)
                .write(Some(std::mem::transmute::<usize, RemoveSiteLicensesFn>(
                    addr,
                )));
        }
    }
    // The copy the package parser calls; the template has many instances.
    if let Some(addr) = targets.address(names::UTL_MEMORY_GROW) {
        // SAFETY: the registry entry identifies this concrete Steam function ABI.
        unsafe {
            std::ptr::addr_of_mut!(FN_GROW)
                .write(Some(std::mem::transmute::<usize, CUtlMemoryGrowFn>(addr)));
        }
    }
    if let Some(addr) = targets.address(names::GET_PACKAGE_INFO) {
        // SAFETY: the registry entry identifies this architecture-specific ABI.
        unsafe {
            std::ptr::addr_of_mut!(FN_GET_PKG_INFO)
                .write(Some(std::mem::transmute::<usize, GetPackageInfoArchFn>(
                    addr,
                )));
        }
    }
    resolve_engine_work_item_site(targets.code());
    #[cfg(not(windows))]
    resolve_appinfo_lookup(targets.code());
}

/// `CUtlVector<uint32>::GrowVector`, which Windows builds provide instead of a
/// callable `CUtlMemory::Grow`.
#[cfg(windows)]
static GROW_VECTOR: AtomicUsize = AtomicUsize::new(0);

/// `CUtlMemory::Grow` built on `GrowVector`: the memory is the vector's first
/// field, and the element count GrowVector adds is taken back.
///
/// # Safety
/// `memory` must be the `CUtlMemory` at the start of a live `CUtlVector<u32>`.
#[cfg(windows)]
unsafe extern "C" fn grow_memory_through_vector(memory: *mut c_void, count: i32) {
    type GrowVectorFn = unsafe extern "C" fn(*mut c_void, i32);
    // SAFETY: set once before the callable is published and never changed.
    let grow =
        unsafe { std::mem::transmute::<usize, GrowVectorFn>(GROW_VECTOR.load(Ordering::Acquire)) };
    // SAFETY: `memory` is a live vector, which GrowVector receives as `this`.
    unsafe { grow(memory, count) };
    let size = std::mem::offset_of!(vapor_forge_steam_native_abi::CUtlVector<u32>, m_size);
    // SAFETY: the vector's element count lives at this offset of the object.
    unsafe {
        let size = memory.cast::<u8>().add(size).cast::<i32>();
        size.write(size.read() - count);
    }
}

/// Publish the app-info cache lookup located in steamclient64.dll; its engine
/// slot is absolute.
#[cfg(windows)]
pub(crate) fn set_appinfo_lookup(lookup: AppInfoLookup) {
    info!(
        engine_slot = format_args!("0x{:x}", lookup.engine_slot.unwrap_or_default()),
        cache_offset = format_args!("0x{:x}", lookup.cache_offset),
        tree = ?lookup.tree,
        unknown_flag = format_args!("0x{:x}", lookup.unknown_flag),
        "package: app-info lookup located"
    );
    let _ = APPINFO_LOOKUP.set(lookup);
}

/// Addresses of the package callables located in steamclient64.dll.
#[cfg(windows)]
pub(crate) struct WindowsPackageFunctions {
    pub(crate) mark_license_as_changed: usize,
    pub(crate) remove_site_licenses: usize,
    pub(crate) grow_vector_u32: usize,
    pub(crate) get_package_info: usize,
}

/// # Safety
/// Every address must be the named function of the loaded steamclient64.dll,
/// and this must run before any hook that uses them is enabled.
#[cfg(windows)]
pub(crate) unsafe fn set_windows_functions(functions: WindowsPackageFunctions) {
    GROW_VECTOR.store(functions.grow_vector_u32, Ordering::Release);
    // SAFETY: the caller guarantees each address has the slot's ABI.
    unsafe {
        std::ptr::addr_of_mut!(FN_MARK_LICENSE).write(Some(std::mem::transmute::<
            usize,
            MarkLicenseAsChangedFn,
        >(
            functions.mark_license_as_changed
        )));
        std::ptr::addr_of_mut!(FN_REMOVE_SITE_LICENSES).write(Some(std::mem::transmute::<
            usize,
            RemoveSiteLicensesFn,
        >(
            functions.remove_site_licenses,
        )));
        std::ptr::addr_of_mut!(FN_GROW).write(Some(grow_memory_through_vector as CUtlMemoryGrowFn));
        std::ptr::addr_of_mut!(FN_GET_PKG_INFO)
            .write(Some(std::mem::transmute::<usize, GetPackageInfoArchFn>(
                functions.get_package_info,
            )));
    }
}

#[cfg(not(windows))]
fn resolve_appinfo_lookup(code: &CodeRegion) {
    let Some(site) = ENGINE_WORK_ITEM_SITE.get() else {
        return;
    };
    let lookup = match decode_appinfo_lookup(code) {
        Ok(lookup) => lookup,
        Err(error) => {
            warn!(
                %error,
                "package: app-info lookup did not decode, unknown app IDs stay in pkg0 apps"
            );
            return;
        }
    };
    if lookup
        .engine_slot
        .is_some_and(|slot| slot != site.engine_slot)
    {
        warn!(
            lookup_slot = format_args!("0x{:x}", lookup.engine_slot.unwrap_or_default()),
            engine_slot = format_args!("0x{:x}", site.engine_slot),
            "package: app-info cache is not addressed through the engine slot"
        );
        return;
    }
    info!(
        get_app_info = format_args!("0x{:x}", lookup.get_app_info),
        cache_offset = format_args!("0x{:x}", lookup.cache_offset),
        tree = ?lookup.tree,
        unknown_flag = format_args!("0x{:x}", lookup.unknown_flag),
        "package: app-info lookup decoded"
    );
    let _ = APPINFO_LOOKUP.set(lookup);
}

/// x86-64 Linux and macOS builds: through `MarkUnknownEntries`, found by its
/// profiling scope name in the mapped module.
#[cfg(all(not(windows), target_arch = "x86_64"))]
fn decode_appinfo_lookup(code: &CodeRegion) -> Result<AppInfoLookup, String> {
    let (image, slide) = crate::module_targets::unix::mapped_image(code)?;
    let lookup = vapor_forge_targets::appinfo_cache::locate_by_scopes(&image)?;
    let slide = slide as usize;
    Ok(AppInfoLookup {
        rebuild: lookup.rebuild + slide,
        get_app_info: lookup.get_app_info + slide,
        engine_slot: lookup.engine_slot.map(|slot| slot + slide),
        ..lookup
    })
}

/// arm64 builds: through `MarkUnknownEntries`, found by its profiling scope
/// name, reading GOT-indirect globals through the loader's relocations.
#[cfg(target_arch = "aarch64")]
fn decode_appinfo_lookup(code: &CodeRegion) -> Result<AppInfoLookup, String> {
    vapor_forge_targets::appinfo_cache::arm64::locate_by_scopes(
        code.base,
        code.bytes,
        &crate::module_targets::unix::function_starts_of(code),
        &crate::module_targets::unix::got_reader(code, vapor_forge_memory::STEAMCLIENT_MODULE),
    )
}

/// 32-bit Linux builds, which no longer change: from the license cache
/// rebuild `RemoveSiteLicenses` ends with.
#[cfg(target_pointer_width = "32")]
fn decode_appinfo_lookup(code: &CodeRegion) -> Result<AppInfoLookup, String> {
    // SAFETY: written above during install and read-only afterward.
    let remove = unsafe { *std::ptr::addr_of!(FN_REMOVE_SITE_LICENSES) }
        .ok_or("RemoveSiteLicenses is unresolved")?;
    vapor_forge_targets::appinfo_cache::decode(usize::BITS, code.base, code.bytes, remove as usize)
        .map_err(str::to_owned)
}

#[cfg(not(windows))]
fn resolve_engine_work_item_site(code: &CodeRegion) {
    #[cfg(target_arch = "aarch64")]
    let discovered = vapor_forge_targets::unix::engine_work_item_site::arm64::discover(
        code.base,
        code.bytes,
        &crate::module_targets::unix::got_reader(code, vapor_forge_memory::STEAMCLIENT_MODULE),
    );
    #[cfg(not(target_arch = "aarch64"))]
    let discovered = vapor_forge_targets::unix::engine_work_item_site::discover(
        usize::BITS,
        code.base,
        code.bytes,
    );
    let discovered = match discovered {
        Ok(discovered) => discovered,
        Err(error) => {
            warn!(error, "package: engine work-item queue was not discovered");
            return;
        }
    };
    let code_end = code.base.saturating_add(code.bytes.len());
    if !(code.base..code_end).contains(&discovered.site.grow)
        || !(code.base..code_end).contains(&discovered.site.allocate)
    {
        warn!(
            grow = format_args!("0x{:x}", discovered.site.grow),
            allocate = format_args!("0x{:x}", discovered.site.allocate),
            "package: decoded queue functions are outside steamclient code"
        );
        return;
    }
    let data = vapor_forge_memory::find_proc_self_module_data(
        vapor_forge_memory::STEAMCLIENT_MODULE,
        MAX_MAPS_ENTRIES,
    )
    .unwrap_or_default();
    let engine_slot = discovered.site.engine_slot;
    if engine_slot % std::mem::align_of::<usize>() != 0
        || !data
            .iter()
            .any(|range| (range.base.0..range.end.0).contains(&engine_slot))
    {
        warn!(
            engine_slot = format_args!("0x{engine_slot:x}"),
            "package: decoded engine slot is outside steamclient data"
        );
        return;
    }
    info!(
        engine_slot = format_args!("0x{engine_slot:x}"),
        mutex_offset = format_args!("0x{:x}", discovered.site.mutex_offset),
        queue_offset = format_args!("0x{:x}", discovered.site.queue_offset),
        grow = format_args!("0x{:x}", discovered.site.grow),
        allocate = format_args!("0x{:x}", discovered.site.allocate),
        item_size = discovered.site.item_size,
        producers = discovered.agreeing_producers,
        "package: engine work-item queue discovered"
    );
    let _ = ENGINE_WORK_ITEM_SITE.set(discovered.site);
}

/// Get the resolved GetPackageInfo function address (for hooking).
pub fn get_package_info_addr() -> Option<usize> {
    // SAFETY: FN_GET_PKG_INFO written once during init, read-only after.
    unsafe { (*std::ptr::addr_of!(FN_GET_PKG_INFO)).map(|f| f as usize) }
}

/// # Safety
/// `this` must be the live CPackageInfo receiver for the active Steam callback.
pub(crate) unsafe fn capture_pkg_info_this(this: *mut c_void) {
    if CPKG_INFO_PTR.load(Ordering::Acquire) == 0 {
        CPKG_INFO_PTR.store(this as usize, Ordering::Release);
        info!(
            "package: captured package helper this at 0x{:x}",
            this as usize
        );
    }
}

#[cfg(target_pointer_width = "32")]
/// # Safety
/// `this` must be the live CPackageInfo receiver for the active Steam callback.
pub(crate) unsafe fn try_capture_pkg0_from_package_info(this: *mut c_void) {
    if PKG0_PTR.load(Ordering::Acquire) != 0 {
        return;
    }

    // SAFETY: inherited from this function's contract.
    unsafe { capture_pkg_info_this(this) };
    // SAFETY: inherited from this function's contract.
    let Some(pkg_ptr) = (unsafe { query_pkg0(this) }) else {
        return;
    };
    // SAFETY: pkg_ptr was returned by Steam's typed package lookup.
    unsafe { capture_validated_pkg0(pkg_ptr) };
}

#[cfg(target_pointer_width = "32")]
unsafe fn query_pkg0(this: *mut c_void) -> Option<*mut u8> {
    // SAFETY: resolved once before hook installation and read-only afterward.
    let get_pkg = unsafe { *std::ptr::addr_of!(FN_GET_PKG_INFO) }?;

    // The 32-bit lookup receives package_id and access_token directly.
    // SAFETY: caller guarantees the receiver is live and the function slot was resolved.
    let pkg_ptr = unsafe { get_pkg(this, 0, PKG0_ACCESS_TOKEN) };

    if pkg_ptr.is_null() {
        debug!("package: GetPackageInfo(pkg0 token) returned null");
        None
    } else {
        Some(pkg_ptr)
    }
}

/// Check whether all required functions are resolved.
pub fn all_functions_resolved() -> bool {
    // SAFETY: these are only written once during do_install, read-only after.
    unsafe {
        let common = (*std::ptr::addr_of!(FN_MARK_LICENSE)).is_some()
            && (*std::ptr::addr_of!(FN_REMOVE_SITE_LICENSES)).is_some()
            && (*std::ptr::addr_of!(FN_GROW)).is_some()
            && engine_thread_ready();

        common && (*std::ptr::addr_of!(FN_GET_PKG_INFO)).is_some()
    }
}

pub(crate) fn pkg0_captured() -> bool {
    PKG0_PTR.load(Ordering::Acquire) != 0
}

#[cfg(debug_assertions)]
pub(crate) fn cuser_captured() -> bool {
    CUSER_PTR.load(Ordering::Acquire) != 0
}

/// # Safety
/// `this` must be the live CUser receiver for the active Steam callback.
pub(crate) unsafe fn capture_cuser(this: *mut c_void) {
    let generation = vapor_forge_features::identity::generation();
    if CUSER_PTR.load(Ordering::Acquire) != this as usize
        || CUSER_GENERATION.load(Ordering::Acquire) != generation
    {
        let _guard = CUSER_GUARD
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = CUSER_PTR.load(Ordering::Acquire);
        let previous_generation = CUSER_GENERATION.load(Ordering::Acquire);
        if previous != this as usize || previous_generation != generation {
            CUSER_PTR.store(this as usize, Ordering::Release);
            CUSER_GENERATION.store(generation, Ordering::Release);
            debug!("package: updated CUser at 0x{:x}", this as usize);
        }
    }
    queue_initial_injection();
}

pub(crate) fn reset_account_state() {
    {
        let _guard = CUSER_GUARD
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        CUSER_PTR.store(0, Ordering::Release);
        CUSER_GENERATION.store(0, Ordering::Release);
    }
    CPKG_INFO_PTR.store(0, Ordering::Release);
    PKG0_PTR.store(0, Ordering::Release);
    RECLASSIFY_POSTED.store(false, Ordering::Release);
    LAST_RESTORE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    let mut dispatch = UPDATE_DISPATCH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    dispatch.pending = None;
    dispatch.posted_generation = None;
}

#[cfg(test)]
pub(crate) fn seed_account_state_for_test() {
    CUSER_PTR.store(1, Ordering::Release);
    CUSER_GENERATION.store(1, Ordering::Release);
    CPKG_INFO_PTR.store(2, Ordering::Release);
    PKG0_PTR.store(3, Ordering::Release);
    let mut dispatch = UPDATE_DISPATCH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    dispatch.replace_pending(vec![AppId(4)], 1);
    dispatch.posted_generation = Some(1);
}

#[cfg(test)]
pub(crate) fn account_state_is_clear_for_test() -> bool {
    CUSER_PTR.load(Ordering::Acquire) == 0
        && CUSER_GENERATION.load(Ordering::Acquire) == 0
        && CPKG_INFO_PTR.load(Ordering::Acquire) == 0
        && PKG0_PTR.load(Ordering::Acquire) == 0
        && {
            let dispatch = UPDATE_DISPATCH
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dispatch.pending.is_none() && dispatch.posted_generation.is_none()
        }
}

// ---------------------------------------------------------------------------
// One-shot engine work item
// ---------------------------------------------------------------------------

pub fn queue_reload(controlled: Vec<AppId>) {
    let generation = vapor_forge_features::identity::generation();
    if generation == 0 {
        return;
    }
    UPDATE_DISPATCH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .replace_pending(controlled, generation);
    try_post_update();
}

// ---------------------------------------------------------------------------
// Genuine ownership from the account's license list
// ---------------------------------------------------------------------------

// Packages from the last CMsgClientLicenseList, kept until every package's
// info is available and the controlled apps were re-evaluated.
static PENDING_LICENSES: Mutex<Option<PendingLicenses>> = Mutex::new(None);
const MAX_LICENSE_REFRESH_ATTEMPTS: u32 = 40;

struct PendingLicenses {
    packages: Vec<LicensedPackage>,
    self_account_id: u32,
    attempts: u32,
}

/// Remember the account's licenses; the next GetSubscribedApps call, which
/// Steam makes after processing a license change, re-evaluates ownership.
pub(crate) fn note_license_list(packages: Vec<LicensedPackage>, self_account_id: u32) {
    let mut pending = PENDING_LICENSES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *pending = Some(PendingLicenses {
        packages,
        self_account_id,
        attempts: 0,
    });
}

/// Re-derive which controlled apps the account genuinely owns from the
/// licensed packages' app lists. Package 0 is never consulted, so the result is
/// independent of pkg0 injection; a purchase, gift or refund made while Steam
/// runs therefore updates the ownership cache instead of being frozen at the
/// pre-injection snapshot. Retries on later calls while package info is still
/// arriving from PICS.
pub(crate) fn run_pending_ownership_refresh(config: &vapor_forge_config::RuntimeConfig) {
    let packages = {
        let mut guard = PENDING_LICENSES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(pending) = guard.as_mut() else {
            return;
        };
        if CPKG_INFO_PTR.load(Ordering::Acquire) == 0 {
            // Package store not captured yet: keep the list for a later call.
            return;
        }
        pending.attempts += 1;
        if pending.attempts > MAX_LICENSE_REFRESH_ATTEMPTS {
            warn!(
                packages = pending.packages.len(),
                "package: license list refresh gave up, package info never completed"
            );
            *guard = None;
            return;
        }
        (pending.packages.clone(), pending.self_account_id)
    };
    let (packages, self_account_id) = packages;
    // SAFETY: resolved once before hook installation and read-only afterward.
    let Some(get_pkg) = (unsafe { *std::ptr::addr_of!(FN_GET_PKG_INFO) }) else {
        return;
    };
    let this = CPKG_INFO_PTR.load(Ordering::Acquire) as *mut c_void;
    let mut owned: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut family: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut missing = 0usize;
    for license in &packages {
        // SAFETY: the receiver was captured from Steam's own GetPackageInfo
        // call and the callable was validated against this ABI.
        let pkg = unsafe { get_pkg(this, license.package_id, license.access_token) };
        if pkg.is_null() {
            missing += 1;
            continue;
        }
        // SAFETY: pkg was returned by Steam's typed package lookup.
        if unsafe { package_info::status(pkg) } != PKG_STATUS_AVAILABLE {
            missing += 1;
            continue;
        }
        // SAFETY: pkg was returned by Steam's typed package lookup.
        let app_ids = unsafe { &*package_info::app_id_vec(pkg) };
        let count = app_ids.len();
        let base = app_ids.m_memory.m_p_memory;
        if count > 0 && !base.is_null() {
            // SAFETY: Steam's vector header describes `count` live u32 elements.
            let apps = unsafe { std::slice::from_raw_parts(base as *const u32, count) };
            if self_account_id != 0 && license.is_held_by_other_account(self_account_id) {
                family.extend(apps);
            } else {
                owned.extend(apps);
            }
        }
    }
    let runtime = crate::client::install::runtime_snapshot();
    let controlled =
        vapor_forge_features::package::controlled_app_ids(config, &runtime.script_state.apps);
    // With package info still missing for some licenses only positive findings
    // are safe to record: an app absent from the packages seen so far may live
    // in one of the missing ones. Downgrades wait for a complete picture.
    let complete = missing == 0;
    let mut changed = Vec::new();
    let mut family_changed = Vec::new();
    let mut owned_controlled = 0usize;
    for &app_id in &controlled {
        let self_owned = owned.contains(&app_id.0);
        let family_shared = !self_owned && family.contains(&app_id.0);
        let is_owned = self_owned || family_shared;
        if is_owned {
            owned_controlled += 1;
        }
        if !is_owned && !complete {
            continue;
        }
        let before = vapor_forge_features::apps::actual_ownership(app_id);
        vapor_forge_features::apps::record_actual_ownership(app_id, is_owned);
        if before != vapor_forge_features::apps::actual_ownership(app_id) {
            changed.push(app_id.0);
        }
        if (family_shared || complete)
            && vapor_forge_features::apps::record_family_shared(app_id, family_shared)
        {
            family_changed.push(app_id.0);
        }
    }
    let attempts = {
        let mut guard = PENDING_LICENSES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let attempts = guard.as_ref().map_or(0, |pending| pending.attempts);
        if complete {
            *guard = None;
        }
        attempts
    };
    if complete || attempts == 1 || !changed.is_empty() {
        info!(
            packages = packages.len(),
            missing,
            complete,
            owned_controlled,
            changed = changed.len(),
            changed_apps = ?changed.iter().take(16).collect::<Vec<_>>(),
            family_changed_apps = ?family_changed.iter().take(16).collect::<Vec<_>>(),
            "package: ownership refreshed from license list"
        );
    }
    // Family-shared apps stay out of pkg0, so a change in that set changes
    // what pkg0 has to carry.
    if !family_changed.is_empty() && crate::client::install::PKG0_INJECTED.load(Ordering::Acquire) {
        queue_reload(controlled);
    }
}

// Apps the last pkg0 restore was queued for, so an app Steam keeps leaving
// out of its listing does not queue the same restore on every enumeration.
static LAST_RESTORE: Mutex<Vec<AppId>> = Mutex::new(Vec::new());

/// Compare the apps Steam enumerated from its licenses with what pkg0 should
/// carry. Steam rebuilds pkg0 when it downloads a newer pkg0, which removes the
/// appended apps; queue a restore when that happened.
pub(crate) fn check_subscribed_listing(listed: &[u32]) {
    if !crate::client::install::PKG0_INJECTED.load(Ordering::Acquire) {
        return;
    }
    let package_state = crate::client::install::package_state();
    if !package_state.is_active() {
        return;
    }
    let runtime = crate::client::install::runtime_snapshot();
    let controlled = vapor_forge_features::package::controlled_app_ids(
        &runtime.config,
        &runtime.script_state.apps,
    );
    let in_depots: std::collections::HashSet<u32> =
        moved_to_depots().keys().map(|&(_, id)| id).collect();
    let missing = package_state.missing_from_listing(&controlled, listed, |app_id| {
        in_depots.contains(&app_id.0) || vapor_forge_features::apps::is_family_shared(app_id)
    });
    {
        let mut last = LAST_RESTORE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *last == missing {
            return;
        }
        last.clone_from(&missing);
    }
    if missing.is_empty() {
        return;
    }
    warn!(
        missing = missing.len(),
        sample = ?missing.iter().take(16).collect::<Vec<_>>(),
        "package: pkg0 no longer carries injected apps, restoring"
    );
    if !refresh_pkg0_ptr() {
        // Retry the lookup on the next enumeration.
        LAST_RESTORE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
    queue_reload(controlled);
}

/// Look pkg0 up again and publish it if Steam replaced the object. Returns
/// whether a valid pkg0 is published afterward.
fn refresh_pkg0_ptr() -> bool {
    let this = CPKG_INFO_PTR.load(Ordering::Acquire) as *mut c_void;
    if this.is_null() {
        return pkg0_captured();
    }
    // SAFETY: resolved once before hook installation and read-only afterward.
    let Some(get_pkg) = (unsafe { *std::ptr::addr_of!(FN_GET_PKG_INFO) }) else {
        return pkg0_captured();
    };
    // SAFETY: the receiver was captured from Steam's own GetPackageInfo call
    // and the callable was validated against this ABI.
    let current = unsafe { get_pkg(this, 0, PKG0_ACCESS_TOKEN) };
    let previous = PKG0_PTR.load(Ordering::Acquire);
    if current as usize == previous {
        return previous != 0;
    }
    warn!(
        previous = format_args!("0x{previous:x}"),
        current = format_args!("0x{:x}", current as usize),
        "package: Steam replaced pkg0"
    );
    PKG0_PTR.store(0, Ordering::Release);
    if !current.is_null() {
        // SAFETY: current was returned by Steam's typed package lookup.
        unsafe { capture_validated_pkg0(current) };
    }
    pkg0_captured()
}

fn queue_initial_injection() {
    if crate::client::install::PKG0_INJECTED.load(Ordering::Acquire) {
        try_post_update();
        return;
    }
    let generation = vapor_forge_features::identity::generation();
    if generation == 0
        || CUSER_PTR.load(Ordering::Acquire) == 0
        || CUSER_GENERATION.load(Ordering::Acquire) != generation
        || PKG0_PTR.load(Ordering::Acquire) == 0
    {
        return;
    }
    let runtime = crate::client::install::runtime_snapshot();
    let controlled = vapor_forge_features::package::controlled_app_ids(
        &runtime.config,
        &runtime.script_state.apps,
    );
    UPDATE_DISPATCH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .replace_pending(controlled, generation);
    try_post_update();
}

fn try_post_update() {
    let generation = vapor_forge_features::identity::generation();
    if !crate::capability::is_ready(crate::capability::Capability::PackageInjection)
        || CUSER_PTR.load(Ordering::Acquire) == 0
        || CUSER_GENERATION.load(Ordering::Acquire) != generation
        || PKG0_PTR.load(Ordering::Acquire) == 0
        || !engine_thread_ready()
    {
        return;
    }
    let should_post = {
        let mut dispatch = UPDATE_DISPATCH
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dispatch.arm(generation)
    };
    if !should_post {
        return;
    }
    if post_engine_work_item(generation, package_update_invoker) {
        debug!(generation, "package: update work item posted");
        return;
    }

    let mut dispatch = UPDATE_DISPATCH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    dispatch.reject_post(generation);
    warn!(generation, "package: update work item could not be posted");
}

/// Controlled apps that pkg0 should carry. An app a family member's license
/// already grants is left to Steam, which then presents it as borrowed from
/// that member instead of as a license of this account.
fn without_family_shared(controlled: &[AppId]) -> Vec<AppId> {
    controlled
        .iter()
        .copied()
        .filter(|&app_id| !vapor_forge_features::apps::is_family_shared(app_id))
        .collect()
}

fn run_update_work_item(generation: u64) {
    let controlled = {
        let mut dispatch = UPDATE_DISPATCH
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dispatch.take_for(generation)
    };
    let Some(controlled) = controlled else {
        complete_update_work_item(generation);
        return;
    };

    if generation != vapor_forge_features::identity::generation() {
        complete_update_work_item(generation);
        return;
    }
    let result = in_steam_context(generation, || {
        let _cuser_guard = CUSER_GUARD
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if CUSER_GENERATION.load(Ordering::Acquire) != generation {
            return false;
        }
        let cuser = CUSER_PTR.load(Ordering::Acquire) as *mut c_void;
        let Some(mut access) = SteamPackageAccess::from_current(cuser) else {
            return false;
        };
        let package_state = crate::client::install::package_state();
        if !crate::client::install::PKG0_INJECTED.load(Ordering::Acquire) {
            if !super::ownership::snapshot_actual_ownership(cuser, &controlled) {
                return false;
            }
            let plan = package_state.compute_injection(&without_family_shared(&controlled));
            let injection = access.inject(&plan.app_ids);
            package_state.record_injected(&injection.appended);
            package_state.record_injected(&injection.adopted);
            if !injection.complete {
                return false;
            }
            package_state.set_active();
            crate::client::install::PKG0_INJECTED.store(true, Ordering::Release);
            info!(
                controlled = controlled.len(),
                injected = injection.appended.len(),
                "package: initial injection completed"
            );
            return true;
        }
        if !package_state.is_active() {
            return false;
        }
        let diff = package_state.compute_hot_reload_diff(&without_family_shared(&controlled));
        if !super::ownership::snapshot_actual_ownership(cuser, &diff.additions) {
            return false;
        }
        // The snapshot may have found family licenses for new additions.
        let eligible = without_family_shared(&controlled);
        let mut diff = package_state.compute_hot_reload_diff(&eligible);
        // Steam rebuilds pkg0 when it refetches package info, which drops the
        // apps appended earlier; append whichever of them pkg0 lost.
        diff.additions
            .extend(package_state.recorded_injections(&eligible));
        let applied = access.apply_reload_diff(&diff);
        package_state.apply_diff(&applied);
        info!(
            additions = applied.additions.len(),
            removals = applied.removals.len(),
            "package: hot reload work item completed"
        );
        true
    });
    if !matches!(result, Ok(true)) {
        warn!(generation, "package: update work item did not complete");
    }
    complete_update_work_item(generation);
}

fn complete_update_work_item(generation: u64) {
    {
        let mut dispatch = UPDATE_DISPATCH
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !dispatch.complete(generation) {
            return;
        }
    }
    try_post_update();
}

type WorkItemInvoker = unsafe extern "C" fn(*const c_void);

/// Run `call` against the Steam context `generation` belongs to.
#[cfg(unix)]
fn in_steam_context<T>(generation: u64, call: impl FnOnce() -> T) -> Result<T, &'static str> {
    let captured = super::steam_context::capture().ok_or("no current Steam context")?;
    if captured.identity_generation != generation {
        return Err("Steam context changed");
    }
    super::steam_context::checked_call(captured, call)
}

/// On Windows work runs inside `CUser::RunFrame` of the captured CUser (see
/// [`run_frame_work`]), so that CUser is alive for the whole call, and each
/// work item re-checks the identity and CUser generations. The Linux and macOS
/// engine queue gives no such receiver, which is why they check the captured
/// interface context. Package work does not use those interfaces, and the
/// context is only captured once Steam calls `CUserInterface::Init` after
/// logon, so requiring it here would only delay the first injection.
#[cfg(windows)]
fn in_steam_context<T>(_generation: u64, call: impl FnOnce() -> T) -> Result<T, &'static str> {
    Ok(call())
}

/// Whether work can be handed to Steam's engine thread.
fn engine_thread_ready() -> bool {
    #[cfg(unix)]
    {
        ENGINE_WORK_ITEM_SITE.get().is_some()
    }
    #[cfg(windows)]
    {
        FRAME_HOOK_READY.load(Ordering::Acquire)
    }
}

#[cfg(unix)]
fn post_engine_work_item(generation: u64, invoker: WorkItemInvoker) -> bool {
    let Some(site) = ENGINE_WORK_ITEM_SITE.get().copied() else {
        return false;
    };
    // SAFETY: the discovered site was validated against multiple native
    // producers and its global slot was checked against steamclient data.
    unsafe { post_engine_work_item_unchecked(site, generation, invoker) }
}

/// Work waiting for the next `CUser::RunFrame` on Steam's engine thread.
#[cfg(windows)]
static FRAME_WORK: Mutex<Vec<(u64, WorkItemInvoker)>> = Mutex::new(Vec::new());
#[cfg(windows)]
static FRAME_HOOK_READY: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
pub(crate) fn set_frame_hook_ready() {
    FRAME_HOOK_READY.store(true, Ordering::Release);
}

#[cfg(windows)]
fn post_engine_work_item(generation: u64, invoker: WorkItemInvoker) -> bool {
    if !FRAME_HOOK_READY.load(Ordering::Acquire) {
        return false;
    }
    FRAME_WORK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((generation, invoker));
    true
}

/// Run queued package work from `CUser::RunFrame` of `cuser`, before the frame
/// itself. Work queued for another CUser waits.
#[cfg(windows)]
pub(crate) fn run_frame_work(cuser: *mut c_void) {
    if cuser as usize != CUSER_PTR.load(Ordering::Acquire) {
        return;
    }
    let work = std::mem::take(
        &mut *FRAME_WORK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    for (generation, invoker) in work {
        // SAFETY: the invoker reads the generation from the storage pointer,
        // the same contract the Linux engine queue item provides.
        unsafe { invoker((&generation as *const u64).cast()) };
    }
}

#[cfg(unix)]
unsafe fn post_engine_work_item_unchecked(
    site: EngineWorkItemSite,
    generation: u64,
    invoker: WorkItemInvoker,
) -> bool {
    if site.item_size != std::mem::size_of::<QueuedItem>() {
        return false;
    }
    // SAFETY: the slot is aligned, mapped steamclient data admitted at install.
    let engine = unsafe { (site.engine_slot as *const *mut u8).read_volatile() };
    if engine.is_null() {
        return false;
    }
    // SAFETY: offsets and the mutex relationship were proved by the native
    // producer decoder. The engine owns this mutex for the queue's lifetime.
    let mutex = unsafe {
        engine
            .add(site.mutex_offset)
            .cast::<libc::pthread_mutex_t>()
    };
    // SAFETY: mutex points to Steam's live queue mutex.
    if unsafe { libc::pthread_mutex_lock(mutex) } != 0 {
        return false;
    }
    // SAFETY: the mutex remains locked and engine_slot remains mapped.
    let current_engine = unsafe { (site.engine_slot as *const *mut u8).read_volatile() };
    let inserted = if current_engine != engine {
        false
    } else {
        // SAFETY: queue_offset identifies the native CUtlVector<void *> header.
        unsafe { append_engine_work_item(site, engine, generation, invoker) }
    };
    // SAFETY: this call balances the successful lock above.
    let unlock_result = unsafe { libc::pthread_mutex_unlock(mutex) };
    if unlock_result != 0 {
        warn!(unlock_result, "package: engine queue mutex unlock failed");
    }
    inserted
}

#[cfg(unix)]
unsafe fn append_engine_work_item(
    site: EngineWorkItemSite,
    engine: *mut u8,
    generation: u64,
    invoker: WorkItemInvoker,
) -> bool {
    let pointer_size = std::mem::size_of::<usize>();
    // SAFETY: caller holds the decoded queue mutex and engine is current.
    let queue = unsafe { engine.add(site.queue_offset) };
    let allocation_offset = pointer_size;
    let count_offset = if pointer_size == 8 {
        pointer_size * 2
    } else {
        pointer_size * 3
    };
    // SAFETY: the decoded CUtlVector header contains these live fields.
    let mut capacity = unsafe { queue.add(allocation_offset).cast::<i32>().read() };
    // SAFETY: the decoded CUtlVector header contains these live fields.
    let count = unsafe { queue.add(count_offset).cast::<i32>().read() };
    if count < 0 || capacity < 0 || count > capacity {
        return false;
    }
    if count == capacity {
        type GrowFn = unsafe extern "C" fn(*mut c_void, i32);
        // SAFETY: discovery followed this exact queue producer's typed Grow call.
        let grow = unsafe { std::mem::transmute::<usize, GrowFn>(site.grow) };
        // SAFETY: queue is the matching CUtlMemory<void *> prefix.
        unsafe { grow(queue.cast(), 1) };
        // SAFETY: Grow updates the live allocation field in place.
        capacity = unsafe { queue.add(allocation_offset).cast::<i32>().read() };
        if capacity <= count {
            return false;
        }
    }
    // SAFETY: the queue pointer is the first field of the decoded vector header.
    let storage = unsafe { queue.cast::<*mut *mut c_void>().read() };
    if storage.is_null() || !storage.is_aligned() {
        return false;
    }
    type AllocateFn = unsafe extern "C" fn(usize) -> *mut u8;
    // SAFETY: discovery captured the native producer's size-only allocation call.
    let allocate = unsafe { std::mem::transmute::<usize, AllocateFn>(site.allocate) };
    // SAFETY: the same native allocation entry creates Steam's own queue items.
    let item = unsafe { allocate(site.item_size) };
    if item.is_null() {
        return false;
    }
    // No fallible operation remains before ownership passes to Steam's queue.
    // SAFETY: the native allocator returned item_size writable bytes.
    unsafe {
        item.write_bytes(0, site.item_size);
        let item = item.cast::<QueuedItem>();
        core::ptr::addr_of_mut!((*item).name).write(WORK_ITEM_NAME.as_ptr());
        write_queued_callable(
            core::ptr::addr_of_mut!((*item).callable),
            generation,
            invoker,
        );
    }
    // SAFETY: capacity exceeds count and caller holds the native queue mutex.
    unsafe {
        storage.add(count as usize).write(item.cast());
        queue.add(count_offset).cast::<i32>().write(count + 1);
    }
    true
}

/// A `CSteamEngine` next-frame work item: its name, then the queued
/// `std::function<void()>`.
#[cfg(unix)]
#[repr(C)]
struct QueuedItem {
    name: *const u8,
    callable: QueuedCallable,
}

/// libstdc++ `std::function<void()>`: two words of storage holding the
/// generation, then its manager and invoker.
#[cfg(target_os = "linux")]
#[repr(C)]
struct QueuedCallable {
    storage: [usize; 2],
    manager: unsafe extern "C" fn(*mut c_void, *const c_void, i32) -> bool,
    invoker: WorkItemInvoker,
}

/// libc++ `std::function<void()>`: in-place storage for three words, aligned
/// like `max_align_t`, then the pointer to the stored functor.
#[cfg(target_os = "macos")]
#[repr(C)]
struct QueuedCallable {
    storage: FunctorStorage,
    functor: *mut QueuedFunctor,
}

#[cfg(target_os = "macos")]
#[cfg_attr(target_arch = "x86_64", repr(C, align(16)))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
struct FunctorStorage([usize; 3]);

/// # Safety
/// `callable` must address the item's writable callable.
#[cfg(target_os = "linux")]
unsafe fn write_queued_callable(
    callable: *mut QueuedCallable,
    generation: u64,
    invoker: WorkItemInvoker,
) {
    // SAFETY: the caller provides the item's callable.
    unsafe {
        core::ptr::addr_of_mut!((*callable).storage)
            .cast::<u64>()
            .write_unaligned(generation);
        core::ptr::addr_of_mut!((*callable).manager).write(package_update_manager);
        core::ptr::addr_of_mut!((*callable).invoker).write(invoker);
    }
}

/// Stores the functor `{vptr, generation, invoker}` in the callable's
/// in-place storage and points the callable at it.
///
/// # Safety
/// `callable` must address the item's writable callable.
#[cfg(target_os = "macos")]
unsafe fn write_queued_callable(
    callable: *mut QueuedCallable,
    generation: u64,
    invoker: WorkItemInvoker,
) {
    const _: () =
        assert!(std::mem::size_of::<QueuedFunctor>() <= std::mem::size_of::<FunctorStorage>());
    // SAFETY: the caller provides the item's callable; the storage holds a
    // functor and is at least as aligned.
    unsafe {
        let functor = core::ptr::addr_of_mut!((*callable).storage).cast::<QueuedFunctor>();
        functor.write(QueuedFunctor {
            vtable: QUEUED_FUNCTOR_VTABLE.address_point(),
            generation,
            invoker,
        });
        core::ptr::addr_of_mut!((*callable).functor).write(functor);
    }
}

/// libc++ `std::__function::__base<void()>`.
#[cfg(target_os = "macos")]
#[repr(C)]
struct QueuedFunctorVtable {
    destructor: unsafe extern "C" fn(*mut QueuedFunctor),
    deleting_destructor: unsafe extern "C" fn(*mut QueuedFunctor),
    clone: unsafe extern "C" fn(*const QueuedFunctor) -> *mut QueuedFunctor,
    clone_into: unsafe extern "C" fn(*const QueuedFunctor, *mut QueuedFunctor),
    destroy: unsafe extern "C" fn(*mut QueuedFunctor),
    destroy_deallocate: unsafe extern "C" fn(*mut QueuedFunctor),
    call: unsafe extern "C" fn(*mut QueuedFunctor),
    target: unsafe extern "C" fn(*const QueuedFunctor, *const c_void) -> *const c_void,
    target_type: unsafe extern "C" fn(*const QueuedFunctor) -> *const c_void,
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct QueuedFunctor {
    vtable: *const QueuedFunctorVtable,
    generation: u64,
    invoker: WorkItemInvoker,
}

#[cfg(target_os = "macos")]
static QUEUED_FUNCTOR_TYPE: super::cxx_rtti::TypeInfo =
    super::cxx_rtti::TypeInfo::new(c"N10VaporForge13QueuedFunctorE");

#[cfg(target_os = "macos")]
static QUEUED_FUNCTOR_VTABLE: super::cxx_rtti::CxxVtable<QueuedFunctorVtable> =
    super::cxx_rtti::CxxVtable::new(
        &QUEUED_FUNCTOR_TYPE,
        QueuedFunctorVtable {
            destructor: queued_functor_noop,
            deleting_destructor: queued_functor_free,
            clone: queued_functor_clone,
            clone_into: queued_functor_clone_into,
            destroy: queued_functor_noop,
            destroy_deallocate: queued_functor_free,
            call: queued_functor_call,
            target: queued_functor_target,
            target_type: queued_functor_target_type,
        },
    );

#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_noop(_functor: *mut QueuedFunctor) {}

/// Releases a functor `queued_functor_clone` allocated; the in-place one is
/// only ever destroyed.
#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_free(functor: *mut QueuedFunctor) {
    // SAFETY: only heap clones made by queued_functor_clone reach here.
    unsafe { libc::free(functor.cast()) };
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_clone(functor: *const QueuedFunctor) -> *mut QueuedFunctor {
    // SAFETY: allocating a functor-sized block from libc.
    let copy =
        unsafe { libc::malloc(std::mem::size_of::<QueuedFunctor>()) }.cast::<QueuedFunctor>();
    if !copy.is_null() {
        // SAFETY: both point to functor-sized storage.
        unsafe { copy.write(*functor) };
    }
    copy
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_clone_into(
    functor: *const QueuedFunctor,
    destination: *mut QueuedFunctor,
) {
    // SAFETY: libc++ passes in-place storage sized for this functor.
    unsafe { destination.write(*functor) };
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_call(functor: *mut QueuedFunctor) {
    // SAFETY: libc++ calls the stored functor; the generation is its first
    // data word, as the invokers expect.
    unsafe { ((*functor).invoker)(core::ptr::addr_of!((*functor).generation).cast()) };
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_target(
    _functor: *const QueuedFunctor,
    _type: *const c_void,
) -> *const c_void {
    core::ptr::null()
}

#[cfg(target_os = "macos")]
unsafe extern "C" fn queued_functor_target_type(_functor: *const QueuedFunctor) -> *const c_void {
    core::ptr::addr_of!(QUEUED_FUNCTOR_TYPE).cast()
}

unsafe extern "C" fn package_update_invoker(storage: *const c_void) {
    if storage.is_null() {
        return;
    }
    // SAFETY: Steam passes the two-word callable storage beginning at item + 1 pointer.
    let generation = unsafe { storage.cast::<u64>().read_unaligned() };
    run_update_work_item(generation);
}

unsafe extern "C" fn package_reclassify_invoker(storage: *const c_void) {
    if storage.is_null() {
        return;
    }
    // SAFETY: Steam passes the two-word callable storage beginning at item + 1 pointer.
    let generation = unsafe { storage.cast::<u64>().read_unaligned() };
    run_reclassify_work_item(generation);
}

/// Steam finished an app-info update. Queue a pass that moves injected IDs
/// the server reported unknown into pkg0's depot list.
pub(crate) fn note_app_info_update() {
    let generation = vapor_forge_features::identity::generation();
    if generation == 0
        || !crate::client::install::PKG0_INJECTED.load(Ordering::Acquire)
        || APPINFO_LOOKUP.get().is_none()
        || RECLASSIFY_POSTED.swap(true, Ordering::AcqRel)
    {
        return;
    }
    if !post_engine_work_item(generation, package_reclassify_invoker) {
        RECLASSIFY_POSTED.store(false, Ordering::Release);
        warn!(generation, "package: unknown app pass could not be posted");
    }
}

fn run_reclassify_work_item(generation: u64) {
    RECLASSIFY_POSTED.store(false, Ordering::Release);
    if generation != vapor_forge_features::identity::generation() {
        return;
    }
    let _ = in_steam_context(generation, || {
        let _cuser_guard = CUSER_GUARD
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if CUSER_GENERATION.load(Ordering::Acquire) != generation
            || !crate::client::install::PKG0_INJECTED.load(Ordering::Acquire)
        {
            return false;
        }
        let cuser = CUSER_PTR.load(Ordering::Acquire) as *mut c_void;
        let Some(mut access) = SteamPackageAccess::from_current(cuser) else {
            return false;
        };
        let Some(cache) = AppInfoCache::current() else {
            warn_once_unvalidated_cache();
            return false;
        };
        let package_state = crate::client::install::package_state();
        access.move_unknown_to_depots(&cache, |id| package_state.is_injected_into_pkg0(AppId(id)));
        true
    });
}

fn warn_once_unvalidated_cache() {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        warn!(
            "package: app-info cache has no Steam client record, unknown app IDs stay in pkg0 apps"
        );
    }
}

#[cfg(target_os = "linux")]
unsafe extern "C" fn package_update_manager(
    _destination: *mut c_void,
    _source: *const c_void,
    _operation: i32,
) -> bool {
    false
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// # Safety
/// `pkg_ptr` must point to a live PackageInfo returned by Steam. This function
/// validates the identifying fields and vector header before publishing it.
pub(crate) unsafe fn capture_validated_pkg0(pkg_ptr: *mut u8) {
    if pkg_ptr.is_null() {
        return;
    }

    // SAFETY: caller found pkg_ptr through Steam's package structures.
    let package_id = unsafe { package_info::package_id(pkg_ptr) };
    if package_id != 0 {
        warn!(
            package_id = package_id,
            "package: token lookup did not return pkg0, skipping"
        );
        return;
    }

    // SAFETY: caller found pkg_ptr through Steam's package structures.
    let status = unsafe { package_info::status(pkg_ptr) };
    if status != PKG_STATUS_AVAILABLE {
        warn!(
            status = status,
            "package: pkg0 status != Available, skipping"
        );
        return;
    }

    // SAFETY: caller guarantees pkg_ptr points to a live PackageInfo.
    let app_ids = unsafe { &*package_info::app_id_vec(pkg_ptr) };
    let size = app_ids.m_size;
    let capacity = app_ids.m_memory.m_n_allocation_count;
    let memory = app_ids.m_memory.m_p_memory;
    if size < 0
        || size as u32 > capacity
        || (capacity > 0 && (memory.is_null() || !memory.is_aligned()))
    {
        warn!(size, capacity, "package: pkg0 app vector header is invalid");
        return;
    }

    moved_to_depots().retain(|&(pkg0, _), _| pkg0 == pkg_ptr as usize);
    PKG0_PTR.store(pkg_ptr as usize, Ordering::Release);
    info!("package: captured pkg0 at 0x{:x}", pkg_ptr as usize);
    queue_initial_injection();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use vapor_forge_steam_native_abi::{CUtlMemory, CUtlVector};

    #[cfg(unix)]
    unsafe extern "C" fn no_queue_growth(_queue: *mut c_void, _count: i32) {}

    #[cfg(unix)]
    fn queue_site(allocate: unsafe extern "C" fn(usize) -> *mut u8) -> EngineWorkItemSite {
        EngineWorkItemSite {
            engine_slot: 0,
            mutex_offset: 0,
            queue_offset: 0,
            grow: no_queue_growth as *const () as usize,
            allocate: allocate as *const () as usize,
            item_size: std::mem::size_of::<QueuedItem>(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn queue_item_uses_native_allocator_and_preserves_callable_storage() {
        static REQUESTED_SIZE: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn allocate(size: usize) -> *mut u8 {
            REQUESTED_SIZE.store(size, Ordering::Relaxed);
            // SAFETY: the test releases the returned allocation with this same libc.
            unsafe { libc::malloc(size).cast() }
        }
        let site = queue_site(allocate);
        let mut slots = [core::ptr::null_mut::<c_void>(); 1];
        let mut queue = CUtlVector {
            m_memory: CUtlMemory {
                m_p_memory: slots.as_mut_ptr(),
                m_n_allocation_count: 1,
                m_n_grow_size: 0,
            },
            m_size: 0,
        };
        let generation = 0x1234_5678_9abc_def0;
        // SAFETY: queue has one writable slot and no concurrent readers.
        assert!(unsafe {
            append_engine_work_item(
                site,
                (&mut queue as *mut CUtlVector<_>).cast(),
                generation,
                package_update_invoker,
            )
        });
        assert_eq!(REQUESTED_SIZE.load(Ordering::Relaxed), site.item_size);
        assert_eq!(queue.m_size, 1);
        assert!(!slots[0].is_null());
        let item = slots[0].cast::<QueuedItem>();
        // SAFETY: append published a fully initialized native item.
        unsafe {
            assert_eq!((*item).name, WORK_ITEM_NAME.as_ptr());
            let callable = &(*item).callable;
            #[cfg(target_os = "linux")]
            {
                assert_eq!(
                    core::ptr::addr_of!(callable.storage)
                        .cast::<u64>()
                        .read_unaligned(),
                    generation
                );
                assert_eq!(
                    callable.manager as usize,
                    package_update_manager as *const () as usize
                );
                assert_eq!(
                    callable.invoker as usize,
                    package_update_invoker as *const () as usize
                );
            }
            #[cfg(target_os = "macos")]
            {
                let functor = callable.functor;
                assert_eq!(
                    functor.cast_const(),
                    core::ptr::addr_of!(callable.storage).cast::<QueuedFunctor>()
                );
                assert_eq!((*functor).vtable, QUEUED_FUNCTOR_VTABLE.address_point());
                assert_eq!((*functor).generation, generation);
                assert_eq!(
                    (*functor).invoker as usize,
                    package_update_invoker as *const () as usize
                );
            }
            libc::free(item.cast());
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejected_queue_never_allocates_a_native_item() {
        static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn allocate(_size: usize) -> *mut u8 {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            core::ptr::null_mut()
        }
        let site = queue_site(allocate);
        for (count, capacity) in [(-1, 1), (2, 1), (0, 0), (0, 1)] {
            let mut queue = CUtlVector::<*mut c_void> {
                m_memory: CUtlMemory {
                    m_p_memory: core::ptr::null_mut(),
                    m_n_allocation_count: capacity,
                    m_n_grow_size: 0,
                },
                m_size: count,
            };
            // SAFETY: the header is live; invalid states must be rejected before allocation.
            assert!(!unsafe {
                append_engine_work_item(
                    site,
                    (&mut queue as *mut CUtlVector<_>).cast(),
                    7,
                    package_update_invoker,
                )
            });
        }
        assert_eq!(ALLOCATIONS.load(Ordering::Relaxed), 0);
    }

    fn dispatch() -> UpdateDispatch {
        UpdateDispatch {
            pending: None,
            posted_generation: None,
        }
    }

    #[test]
    fn reload_dispatch_keeps_only_the_latest_state() {
        let mut dispatch = dispatch();
        dispatch.replace_pending(vec![AppId(1)], 7);
        dispatch.replace_pending(vec![AppId(2), AppId(3)], 7);
        assert!(dispatch.arm(7));
        assert_eq!(dispatch.take_for(7), Some(vec![AppId(2), AppId(3)]));
    }

    #[test]
    fn reload_arriving_during_execution_arms_a_second_item() {
        let mut dispatch = dispatch();
        dispatch.replace_pending(vec![AppId(1)], 7);
        assert!(dispatch.arm(7));
        assert_eq!(dispatch.take_for(7), Some(vec![AppId(1)]));

        dispatch.replace_pending(vec![AppId(2)], 7);
        assert!(!dispatch.arm(7));
        assert!(dispatch.complete(7));
        assert!(dispatch.arm(7));
        assert_eq!(dispatch.take_for(7), Some(vec![AppId(2)]));
    }

    #[test]
    fn stale_item_cannot_disarm_a_new_generation() {
        let mut dispatch = dispatch();
        dispatch.replace_pending(vec![AppId(1)], 7);
        assert!(dispatch.arm(7));
        dispatch.pending = None;
        dispatch.posted_generation = None;

        dispatch.replace_pending(vec![AppId(2)], 8);
        assert!(dispatch.arm(8));
        assert!(!dispatch.complete(7));
        assert_eq!(dispatch.posted_generation, Some(8));
        assert_eq!(dispatch.take_for(8), Some(vec![AppId(2)]));
    }

    #[test]
    fn rejected_post_is_terminal_for_its_generation() {
        let mut dispatch = dispatch();
        dispatch.replace_pending(vec![AppId(1)], 7);
        assert!(dispatch.arm(7));
        dispatch.reject_post(7);
        assert!(dispatch.pending.is_none());
        assert!(dispatch.posted_generation.is_none());
    }
}
