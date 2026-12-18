// Repairs for copied PEB state, using exported NT APIs and public list links.

use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::OnceLock;

use crate::loader::{log, log_args};
use crate::loader_fix::{read, write};
use crate::loader_state::{
    repair_is_noop, shared_list_repairs, snapshot_heaps, HeapArray, HeapEpoch, ListNode,
    LoaderList, PebView,
};
use crate::pe_context::UnixScope;

const PEB_LDR: usize = 0x18;
const PEB_PROCESS_HEAP: usize = 0x30;
const PEB_NUMBER_OF_HEAPS: usize = 0xe8;
const PEB_MAXIMUM_NUMBER_OF_HEAPS: usize = 0xec;
const PEB_PROCESS_HEAPS: usize = 0xf0;
const PEB_VIEW_WORDS: usize = (PEB_PROCESS_HEAPS - PEB_LDR) / 8 + 1;
const TEB_SELF: usize = 0x30;
const TEB_PEB: usize = 0x60;
const LIST_OFFSETS: [usize; 3] = [0x10, 0x20, 0x30];
const MAX_LIST_LEN: usize = 2048;
const LDR_LOCK_TRY_ONLY: u32 = 2;
const LDR_LOCK_ACQUIRED: u32 = 1;

static API: OnceLock<NtdllApi> = OnceLock::new();
static ORIGINAL_PEB: AtomicUsize = AtomicUsize::new(0);
static HEAP_BUSY: AtomicBool = AtomicBool::new(false);
static HEAP_DIRTY: AtomicBool = AtomicBool::new(false);
static OBSERVED_PEB: AtomicUsize = AtomicUsize::new(0);
static HEAP_TABLE: AtomicPtr<HeapTable> = AtomicPtr::new(core::ptr::null_mut());
static HEAP_EPOCH: HeapEpoch = HeapEpoch::new();
static CREATE_HEAP_TRAMPOLINE: AtomicUsize = AtomicUsize::new(0);
static DESTROY_HEAP_TRAMPOLINE: AtomicUsize = AtomicUsize::new(0);
static LOOKUP_TRAMPOLINE: AtomicUsize = AtomicUsize::new(0);

type GetHeapsFn = unsafe extern "win64" fn(u32, *mut usize) -> u32;
type AllocateFn = unsafe extern "win64" fn(usize, *mut usize, usize, *mut usize, u32, u32) -> i32;
type CreateHeapFn = unsafe extern "win64" fn(u32, usize, usize, usize, usize, usize) -> usize;
type DestroyHeapFn = unsafe extern "win64" fn(usize) -> usize;
type LockLoaderFn = unsafe extern "win64" fn(u32, *mut u32, *mut usize) -> i32;
type UnlockLoaderFn = unsafe extern "win64" fn(u32, usize) -> i32;
type PebLockFn = unsafe extern "win64" fn();
type LookupFn = unsafe extern "win64" fn(
    u32,
    *mut u16,
    *mut u32,
    *mut crate::nt_types::UnicodeString,
    *mut *mut core::ffi::c_void,
) -> i32;

struct NtdllApi {
    get_heaps: GetHeapsFn,
    allocate: AllocateFn,
    lock_loader: LockLoaderFn,
    unlock_loader: UnlockLoaderFn,
    acquire_peb: PebLockFn,
    release_peb: PebLockFn,
}

/// Resolve exports during initialization; no TEB access occurs here.
pub fn initialize(base: usize, bytes: &[u8]) {
    let export = |name| crate::pe::find_export_rva(bytes, name).map(|rva| base + rva as usize);
    let (
        Some(heaps),
        Some(allocate),
        Some(create),
        Some(destroy),
        Some(lock),
        Some(unlock),
        Some(acquire),
        Some(release),
        Some(lookup),
    ) = (
        export("RtlGetProcessHeaps"),
        export("NtAllocateVirtualMemory"),
        export("RtlCreateHeap"),
        export("RtlDestroyHeap"),
        export("LdrLockLoaderLock"),
        export("LdrUnlockLoaderLock"),
        export("RtlAcquirePebLock"),
        export("RtlReleasePebLock"),
        export("LdrGetDllHandleEx"),
    )
    else {
        log("loader compatibility: required ntdll exports are missing");
        return;
    };
    // SAFETY: the resolved exports use the corresponding NT API signatures.
    let api = unsafe {
        NtdllApi {
            get_heaps: std::mem::transmute::<usize, GetHeapsFn>(heaps),
            allocate: std::mem::transmute::<usize, AllocateFn>(allocate),
            lock_loader: std::mem::transmute::<usize, LockLoaderFn>(lock),
            unlock_loader: std::mem::transmute::<usize, UnlockLoaderFn>(unlock),
            acquire_peb: std::mem::transmute::<usize, PebLockFn>(acquire),
            release_peb: std::mem::transmute::<usize, PebLockFn>(release),
        }
    };
    let _ = API.set(api);
    install_lookup_guard(lookup);
    let created = install_heap_guard(
        create,
        create_heap_guard as *const () as usize,
        &CREATE_HEAP_TRAMPOLINE,
    );
    let destroyed = install_heap_guard(
        destroy,
        destroy_heap_guard as *const () as usize,
        &DESTROY_HEAP_TRAMPOLINE,
    );
    if created && destroyed {
        HEAP_EPOCH.observe();
    }
}

fn install_heap_guard(target: usize, hook: usize, trampoline: &AtomicUsize) -> bool {
    // SAFETY: initialization resolves the exported heap function and matching hook.
    let Some(prepared) = (unsafe { crate::detour::PreparedDetour::prepare(target, hook) }) else {
        log("loader compatibility: heap observation detour preparation failed");
        return false;
    };
    trampoline.store(prepared.trampoline(), Ordering::Release);
    // SAFETY: initialization is serialized before other PE threads execute the export.
    if unsafe { prepared.activate() }.is_none() {
        trampoline.store(0, Ordering::Release);
        log("loader compatibility: heap observation detour activation failed");
        return false;
    }
    true
}

unsafe extern "win64" fn create_heap_guard(
    flags: u32,
    base: usize,
    reserve: usize,
    commit: usize,
    lock: usize,
    parameters: usize,
) -> usize {
    // SAFETY: installation publishes the matching trampoline before activating the hook.
    let original: CreateHeapFn =
        unsafe { std::mem::transmute(CREATE_HEAP_TRAMPOLINE.load(Ordering::Acquire)) };
    // SAFETY: forwards the caller's heap creation arguments unchanged.
    let heap = unsafe { original(flags, base, reserve, commit, lock, parameters) };
    if heap != 0 {
        HEAP_EPOCH.changed();
        // SAFETY: the hook runs on the Wine PE thread that called RtlCreateHeap.
        let mut scope = unsafe { UnixScope::enter() };
        refresh_current_heaps(&mut scope);
    }
    heap
}

unsafe extern "win64" fn destroy_heap_guard(heap: usize) -> usize {
    // SAFETY: installation publishes the matching trampoline before activating the hook.
    let original: DestroyHeapFn =
        unsafe { std::mem::transmute(DESTROY_HEAP_TRAMPOLINE.load(Ordering::Acquire)) };
    // SAFETY: forwards the caller's heap handle unchanged.
    let result = unsafe { original(heap) };
    if result == 0 {
        HEAP_EPOCH.changed();
        // SAFETY: the hook runs on the Wine PE thread that called RtlDestroyHeap.
        let mut scope = unsafe { UnixScope::enter() };
        refresh_current_heaps(&mut scope);
    }
    result
}

fn refresh_current_heaps(scope: &mut UnixScope) {
    if let (Some(api), Some(peb)) = (API.get(), current_peb()) {
        refresh_heaps(peb, api, scope);
    }
}

fn install_lookup_guard(target: usize) {
    if LOOKUP_TRAMPOLINE.load(Ordering::Acquire) != 0 {
        return;
    }
    // SAFETY: initialize resolves this exported function from the executable ntdll image.
    let Some(prepared) = (unsafe {
        crate::detour::PreparedDetour::prepare(target, lookup_guard as *const () as usize)
    }) else {
        log("loader compatibility: module lookup detour preparation failed");
        return;
    };
    LOOKUP_TRAMPOLINE.store(prepared.trampoline(), Ordering::Release);
    // SAFETY: initialization is serialized before other PE threads execute the export.
    if unsafe { prepared.activate() }.is_none() {
        LOOKUP_TRAMPOLINE.store(0, Ordering::Release);
        log("loader compatibility: module lookup detour activation failed");
        return;
    }
    log("loader compatibility: module lookup guard installed");
}

unsafe extern "win64" fn lookup_guard(
    flags: u32,
    path: *mut u16,
    characteristics: *mut u32,
    name: *mut crate::nt_types::UnicodeString,
    handle: *mut *mut core::ffi::c_void,
) -> i32 {
    // Lookups on the original PEB are settled without leaving PE context.
    if !original_peb_settled() {
        // SAFETY: the guard runs on the Wine PE thread that called
        // LdrGetDllHandleEx.
        let mut scope = unsafe { UnixScope::enter() };
        repair_current_peb(&mut scope);
    }
    // SAFETY: installation publishes the matching trampoline before activating the guard.
    let original: LookupFn =
        unsafe { std::mem::transmute(LOOKUP_TRAMPOLINE.load(Ordering::Acquire)) };
    // SAFETY: forwards the original module query unchanged with the same NT ABI.
    unsafe { original(flags, path, characteristics, name, handle) }
}

/// Called only on PE threads inside a Unix scope around loader APIs.
pub(crate) fn repair_current_peb(scope: &mut UnixScope) {
    if !crate::loader_fix::enabled() {
        return;
    }
    let Some(api) = API.get() else { return };
    let Some(peb) = current_peb() else { return };
    if repair_settled(peb) {
        return;
    }
    if read::<usize>(peb + PEB_LDR).is_none_or(|ldr| ldr == 0) {
        return;
    }
    let original = match ORIGINAL_PEB.compare_exchange(0, peb, Ordering::AcqRel, Ordering::Acquire)
    {
        Ok(_) => peb,
        Err(original) => original,
    };
    let Some(mut loader_lock) = LoaderLock::try_acquire(api, scope) else {
        return;
    };
    if peb != original {
        repair_shared_loader(peb, original);
    }
    refresh_heaps(peb, api, loader_lock.scope());
}

/// Reads the TEB directly, so it is safe in PE context.
fn current_peb() -> Option<usize> {
    let teb: usize;
    // SAFETY: the callers run on Wine PE threads, where gs holds the TEB.
    unsafe {
        core::arch::asm!(
            "mov {teb}, qword ptr gs:[{offset}]",
            teb = out(reg) teb,
            offset = const TEB_SELF,
            options(nostack, readonly, preserves_flags)
        );
    }
    if teb == 0 {
        return None;
    }
    // SAFETY: the running thread's TEB stays mapped while the thread runs.
    let peb = unsafe { std::ptr::read_volatile((teb + TEB_PEB) as *const usize) };
    (peb != 0).then_some(peb)
}

/// Settles a lookup on the original PEB without syscalls.
fn original_peb_settled() -> bool {
    let original = ORIGINAL_PEB.load(Ordering::Acquire);
    original != 0 && current_peb() == Some(original) && repair_settled(original)
}

/// Whether a repair of `peb` would change nothing. Only a copied PEB is read
/// through process_vm_readv, so the original PEB needs no Unix scope.
fn repair_settled(peb: usize) -> bool {
    let original = ORIGINAL_PEB.load(Ordering::Acquire);
    if original == 0 {
        return false;
    }
    // SAFETY: the first repair records Wine's own PEB from the LdrLoadDll
    // hook during process start, before game code can replace a thread's
    // PEB. Wine keeps that PEB mapped for the life of the process.
    let original_view =
        peb_view(|offset| unsafe { std::ptr::read_volatile((original + offset) as *const usize) });
    let current = if peb == original {
        original_view
    } else {
        // Game-owned copies may be unmapped, so the copy is read checked.
        let Some(words) = read::<[usize; PEB_VIEW_WORDS]>(peb + PEB_LDR) else {
            return false;
        };
        peb_view(|offset| words[(offset - PEB_LDR) / 8])
    };
    let table = HEAP_TABLE.load(Ordering::Acquire);
    // SAFETY: table descriptors are immutable and retained after publication.
    let table = unsafe { table.as_ref() };
    let current_table = table
        .filter(|_| HEAP_EPOCH.is_current())
        .map(|table| HeapArray {
            pointer: table.pointer,
            count: table.count,
            capacity: table.capacity,
        });
    repair_is_noop(
        &current,
        (peb != original).then_some(&original_view),
        current_table,
        |pointer| table.is_some_and(|table| table.owns(pointer)),
    )
}

/// Collects the repair inputs from 8-byte words addressed by PEB offset.
fn peb_view(word: impl Fn(usize) -> usize) -> PebView {
    // NumberOfHeaps and MaximumNumberOfHeaps share one little-endian word.
    let counts = word(PEB_NUMBER_OF_HEAPS);
    PebView {
        ldr: word(PEB_LDR),
        process_heap: word(PEB_PROCESS_HEAP),
        heaps: word(PEB_PROCESS_HEAPS),
        heap_count: counts as u32,
        heap_capacity: (counts >> 32) as u32,
    }
}

/// Loader-lock acquisition that keeps the scope it was taken in, so the
/// release also runs as PE code.
struct LoaderLock<'a> {
    api: &'a NtdllApi,
    scope: &'a mut UnixScope,
    cookie: usize,
}

impl<'a> LoaderLock<'a> {
    fn try_acquire(api: &'a NtdllApi, scope: &'a mut UnixScope) -> Option<Self> {
        let mut disposition = 0u32;
        let mut cookie = 0usize;
        // SAFETY: both output pointers are writable for the matching NT API.
        let status = scope.call_pe(|| unsafe {
            (api.lock_loader)(LDR_LOCK_TRY_ONLY, &mut disposition, &mut cookie)
        });
        (status >= 0 && disposition == LDR_LOCK_ACQUIRED).then(|| Self { api, scope, cookie })
    }

    fn scope(&mut self) -> &mut UnixScope {
        self.scope
    }
}

impl Drop for LoaderLock<'_> {
    fn drop(&mut self) {
        let (unlock, cookie) = (self.api.unlock_loader, self.cookie);
        // SAFETY: this thread owns the loader-lock acquisition represented by cookie.
        self.scope.call_pe(|| unsafe { unlock(0, cookie) });
    }
}

/// Read only LIST_ENTRY links; private LDR_DATA_TABLE_ENTRY fields are untouched.
fn snapshot_list(head: usize, other_head: usize) -> Option<LoaderList> {
    let first = read::<usize>(head)?;
    let last = read::<usize>(head.checked_add(8)?)?;
    let mut cursor = first;
    let mut nodes = Vec::new();
    while cursor != head && cursor != other_head {
        if cursor == 0
            || cursor % 8 != 0
            || nodes.len() >= MAX_LIST_LEN
            || nodes.iter().any(|node: &ListNode| node.address == cursor)
        {
            return None;
        }
        let next = read::<usize>(cursor)?;
        let previous = read::<usize>(cursor.checked_add(8)?)?;
        nodes.push(ListNode {
            address: cursor,
            next,
            previous,
        });
        cursor = next;
    }
    Some(LoaderList {
        head,
        first,
        last,
        nodes,
        end: cursor,
    })
}

/// Traverse backward so modules appended to the canonical head remain visible.
fn snapshot_reverse(head: usize, other_head: usize) -> Option<LoaderList> {
    let first = read::<usize>(head)?;
    let last = read::<usize>(head.checked_add(8)?)?;
    let mut cursor = last;
    let mut nodes = Vec::new();
    while cursor != head && cursor != other_head {
        if cursor == 0
            || cursor % 8 != 0
            || nodes.len() >= MAX_LIST_LEN
            || nodes.iter().any(|node: &ListNode| node.address == cursor)
        {
            return None;
        }
        let next = read::<usize>(cursor)?;
        let previous = read::<usize>(cursor.checked_add(8)?)?;
        nodes.push(ListNode {
            address: cursor,
            next,
            previous,
        });
        cursor = previous;
    }
    nodes.reverse();
    Some(LoaderList {
        head,
        first,
        last,
        nodes,
        end: cursor,
    })
}

/// The caller must hold Wine's loader lock on the current PE thread.
fn repair_shared_loader(peb: usize, original_peb: usize) -> bool {
    let Some(original) = read::<usize>(original_peb + PEB_LDR).filter(|ldr| *ldr != 0) else {
        return false;
    };
    let Some(copied) = read::<usize>(peb + PEB_LDR).filter(|ldr| *ldr != 0 && *ldr != original)
    else {
        return false;
    };
    let mut originals = Vec::with_capacity(3);
    let mut copies = Vec::with_capacity(3);
    for offset in LIST_OFFSETS {
        let (Some(real_head), Some(copy_head)) =
            (original.checked_add(offset), copied.checked_add(offset))
        else {
            return false;
        };
        let (Some(real), Some(copy)) = (
            snapshot_reverse(real_head, copy_head),
            snapshot_list(copy_head, real_head),
        ) else {
            return false;
        };
        originals.push(real);
        copies.push(copy);
    }
    let (Ok(originals), Ok(copies)) = (originals.try_into(), copies.try_into()) else {
        return false;
    };
    let Some(repairs) = shared_list_repairs(&originals, &copies) else {
        return false;
    };
    // Recheck the pointer and affected links before publishing any changes.
    if read::<usize>(peb + PEB_LDR) != Some(copied)
        || repairs
            .iter()
            .any(|repair| read::<usize>(repair.address) != Some(repair.expected))
    {
        return false;
    }
    let written = repairs
        .iter()
        .take_while(|repair| write(repair.address, &repair.value))
        .count();
    // Preserve the canonical head, including modules appended after the copy.
    if written < repairs.len() || !write(peb + PEB_LDR, &original) {
        // Put back the links already changed, so the copied list stays whole.
        for repair in repairs[..written].iter().rev() {
            write(repair.address, &repair.expected);
        }
        return false;
    }
    log("loader compatibility: restored shared module lists to the process loader");
    true
}

struct HeapTable {
    pointer: usize,
    count: u32,
    capacity: u32,
    previous: Option<&'static HeapTable>,
}

impl HeapTable {
    fn owns(&self, pointer: usize) -> bool {
        let mut table = Some(self);
        while let Some(current) = table {
            if pointer == current.pointer {
                return true;
            }
            table = current.previous;
        }
        false
    }

    fn matches(&self, heaps: &[usize]) -> bool {
        if heaps.len() != self.count as usize {
            return false;
        }
        // SAFETY: published arrays are immutable NT allocations retained for the process lifetime.
        unsafe { std::slice::from_raw_parts(self.pointer as *const usize, heaps.len()) == heaps }
    }
}

fn refresh_heaps(peb: usize, api: &NtdllApi, scope: &mut UnixScope) {
    // The primary heap is assigned after early RtlCreateHeap initialization.
    if read::<usize>(peb + PEB_PROCESS_HEAP).is_none_or(|heap| heap == 0) {
        return;
    }
    OBSERVED_PEB.store(peb, Ordering::Release);
    HEAP_DIRTY.store(true, Ordering::Release);
    if HEAP_BUSY.swap(true, Ordering::AcqRel) {
        return;
    }
    loop {
        HEAP_DIRTY.store(false, Ordering::Release);
        synchronize_heaps(OBSERVED_PEB.load(Ordering::Acquire), api, scope);
        HEAP_BUSY.store(false, Ordering::Release);
        if !HEAP_DIRTY.load(Ordering::Acquire)
            || HEAP_BUSY
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return;
        }
    }
}

fn synchronize_heaps(peb: usize, api: &NtdllApi, scope: &mut UnixScope) {
    let epoch = HEAP_EPOCH.begin();
    let Some(heaps) = snapshot_heaps(|buffer| {
        let length = buffer.len() as u32;
        let pointer = if buffer.is_empty() {
            core::ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        // SAFETY: the query receives either a null size-query buffer or a complete array.
        scope.call_pe(|| unsafe { (api.get_heaps)(length, pointer) })
    }) else {
        return;
    };
    let previous = HEAP_TABLE.load(Ordering::Acquire);
    // SAFETY: table descriptors are immutable and retained after publication.
    let previous = unsafe { previous.as_ref() };
    let original = ORIGINAL_PEB.load(Ordering::Acquire);
    // SAFETY: this PE thread pairs the lock with the release below.
    scope.call_pe(|| unsafe { (api.acquire_peb)() });
    update_heap_tables(peb, original, api, previous, &heaps, scope);
    // SAFETY: this thread owns the acquisition above.
    scope.call_pe(|| unsafe { (api.release_peb)() });
    // SAFETY: table descriptors are immutable and retained after publication.
    if unsafe { HEAP_TABLE.load(Ordering::Acquire).as_ref() }.is_some_and(|t| t.matches(&heaps)) {
        HEAP_EPOCH.synced(epoch);
    }
}

fn needs_heap_table(peb: usize, previous: Option<&HeapTable>) -> bool {
    peb != 0
        && read::<usize>(peb + PEB_PROCESS_HEAPS).is_some_and(|pointer| {
            pointer == 0 || previous.is_some_and(|table| table.owns(pointer))
        })
}

/// The caller holds the PEB lock across the eligibility check and publication.
fn update_heap_tables(
    peb: usize,
    original: usize,
    api: &NtdllApi,
    previous: Option<&'static HeapTable>,
    heaps: &[usize],
    scope: &mut UnixScope,
) {
    if !needs_heap_table(peb, previous)
        && (original == peb || !needs_heap_table(original, previous))
    {
        return;
    }
    let table = match previous.filter(|table| table.matches(heaps)) {
        Some(table) => table,
        None => {
            let Some(table) = allocate_heap_table(api, heaps, previous, scope) else {
                return;
            };
            HEAP_TABLE.store(
                table as *const HeapTable as *mut HeapTable,
                Ordering::Release,
            );
            table
        }
    };
    if original != 0 && original != peb {
        publish_heaps(original, table);
    }
    publish_heaps(peb, table);
}

fn allocate_heap_table(
    api: &NtdllApi,
    heaps: &[usize],
    previous: Option<&'static HeapTable>,
    scope: &mut UnixScope,
) -> Option<&'static HeapTable> {
    let mut pointer = 0usize;
    let mut size = std::mem::size_of_val(heaps);
    // SAFETY: the outputs are writable locals; the current process receives a new committed region.
    let status = scope
        .call_pe(|| unsafe { (api.allocate)(usize::MAX, &mut pointer, 0, &mut size, 0x3000, 4) });
    if status < 0 || pointer == 0 || !pointer.is_multiple_of(std::mem::align_of::<usize>()) {
        return None;
    }
    let capacity = u32::try_from(size / std::mem::size_of::<usize>()).ok()?;
    let count = u32::try_from(heaps.len()).ok()?;
    if capacity < count {
        return None;
    }
    // SAFETY: NtAllocateVirtualMemory returned a zero-filled region large enough for every handle.
    unsafe { std::ptr::copy_nonoverlapping(heaps.as_ptr(), pointer as *mut usize, heaps.len()) };
    // Copied PEBs may retain older arrays, so both allocations and descriptors remain valid.
    let table = Box::leak(Box::new(HeapTable {
        pointer,
        count,
        capacity,
        previous,
    }));
    log_args(format_args!(
        "loader compatibility: process heap snapshot contains {count} heaps with capacity {capacity}"
    ));
    Some(table)
}

/// The caller must hold the PEB lock and only replace missing or helper-owned arrays.
fn publish_heaps(peb: usize, table: &HeapTable) -> bool {
    let Some(pointer) = read::<usize>(peb + PEB_PROCESS_HEAPS) else {
        return false;
    };
    if pointer != 0 && !table.owns(pointer) {
        return false;
    }
    let (Some(old_count), Some(old_maximum)) = (
        read::<u32>(peb + PEB_NUMBER_OF_HEAPS),
        read::<u32>(peb + PEB_MAXIMUM_NUMBER_OF_HEAPS),
    ) else {
        return false;
    };
    if pointer == table.pointer && old_count == table.count && old_maximum == table.capacity {
        return true;
    }
    // Lock-free readers index ProcessHeaps by NumberOfHeaps. Lower the count
    // before switching arrays and raise it only after the new array and its
    // capacity are visible, so no reader sees a count beyond its array.
    if old_count > table.count && !write(peb + PEB_NUMBER_OF_HEAPS, &table.count) {
        return false;
    }
    if !write(peb + PEB_PROCESS_HEAPS, &table.pointer) {
        let _ = write(peb + PEB_NUMBER_OF_HEAPS, &old_count);
        return false;
    }
    write(peb + PEB_MAXIMUM_NUMBER_OF_HEAPS, &table.capacity)
        && write(peb + PEB_NUMBER_OF_HEAPS, &table.count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repairs_shared_heads_without_copying_entries_or_other_peb_fields() {
        let mut original_peb = [0usize; 8];
        let mut copied_peb = [0usize; 8];
        let mut original_ldr = [0usize; 12];
        let mut copied_ldr = [0usize; 12];
        let mut entries = [[0usize; 6]; 2];
        let original = original_ldr.as_ptr() as usize;
        let copied = copied_ldr.as_ptr() as usize;
        let entry_addresses = entries.each_ref().map(|entry| entry.as_ptr() as usize);
        original_peb[3] = original;
        copied_peb[3] = copied;
        copied_peb[2] = 0x12345678;
        for (index, offset) in LIST_OFFSETS.into_iter().enumerate() {
            let link = index * 0x10;
            let first = entry_addresses[0] + link;
            let last = entry_addresses[1] + link;
            original_ldr[offset / 8] = first;
            original_ldr[offset / 8 + 1] = last;
            copied_ldr[offset / 8] = first;
            copied_ldr[offset / 8 + 1] = last;
            entries[0][link / 8] = last;
            entries[0][link / 8 + 1] = copied + offset;
            entries[1][link / 8] = copied + offset;
            entries[1][link / 8 + 1] = first;
        }
        std::hint::black_box((
            &original_peb,
            &copied_peb,
            &original_ldr,
            &copied_ldr,
            &entries,
        ));
        // All list storage belongs to this test and has no concurrent readers.
        assert!(repair_shared_loader(
            copied_peb.as_ptr() as usize,
            original_peb.as_ptr() as usize
        ));
        assert_eq!(
            read::<usize>(copied_peb.as_ptr() as usize + PEB_LDR),
            Some(original)
        );
        assert_eq!(
            read::<usize>(copied_peb.as_ptr() as usize + 0x10),
            Some(0x12345678)
        );
        for (index, offset) in LIST_OFFSETS.into_iter().enumerate() {
            assert_eq!(
                read::<usize>(entry_addresses[0] + index * 0x10 + 8),
                Some(original + offset)
            );
            assert_eq!(
                read::<usize>(entry_addresses[1] + index * 0x10),
                Some(original + offset)
            );
        }
        assert!(!repair_shared_loader(
            copied_peb.as_ptr() as usize,
            original_peb.as_ptr() as usize
        ));
    }

    #[test]
    fn reconnects_a_copied_tail_without_losing_new_canonical_modules() {
        let mut original_peb = [0usize; 8];
        let mut copied_peb = [0usize; 8];
        let mut original_ldr = [0usize; 12];
        let mut copied_ldr = [0usize; 12];
        let mut entries = [[0usize; 6]; 2];
        let original = original_ldr.as_ptr() as usize;
        let copied = copied_ldr.as_ptr() as usize;
        let addresses = entries.each_ref().map(|entry| entry.as_ptr() as usize);
        original_peb[3] = original;
        copied_peb[3] = copied;
        for (index, offset) in LIST_OFFSETS.into_iter().enumerate() {
            let link = index * 0x10;
            let first = addresses[0] + link;
            let added = addresses[1] + link;
            original_ldr[offset / 8] = first;
            original_ldr[offset / 8 + 1] = added;
            copied_ldr[offset / 8] = first;
            copied_ldr[offset / 8 + 1] = first;
            entries[0][link / 8] = copied + offset;
            entries[0][link / 8 + 1] = original + offset;
            entries[1][link / 8] = original + offset;
            entries[1][link / 8 + 1] = first;
        }
        std::hint::black_box((
            &original_peb,
            &copied_peb,
            &original_ldr,
            &copied_ldr,
            &entries,
        ));
        assert!(repair_shared_loader(
            copied_peb.as_ptr() as usize,
            original_peb.as_ptr() as usize
        ));
        for (index, offset) in LIST_OFFSETS.into_iter().enumerate() {
            assert_eq!(
                read::<usize>(addresses[0] + index * 0x10),
                Some(addresses[1] + index * 0x10)
            );
            assert_eq!(
                read::<usize>(original + offset + 8),
                Some(addresses[1] + index * 0x10)
            );
            assert_eq!(
                read::<usize>(addresses[1] + index * 0x10),
                Some(original + offset)
            );
        }
        assert_eq!(
            read::<usize>(copied_peb.as_ptr() as usize + PEB_LDR),
            Some(original)
        );
    }

    #[test]
    fn reads_repair_inputs_from_peb_offsets() {
        let mut peb = [0usize; 32];
        peb[PEB_LDR / 8] = 0x1000;
        peb[PEB_PROCESS_HEAP / 8] = 0x2000;
        peb[PEB_PROCESS_HEAPS / 8] = 0x3000;
        peb[PEB_NUMBER_OF_HEAPS / 8] = (512usize << 32) | 4;
        std::hint::black_box(&peb);
        let words = read::<[usize; PEB_VIEW_WORDS]>(peb.as_ptr() as usize + PEB_LDR).unwrap();
        let view = peb_view(|offset| words[(offset - PEB_LDR) / 8]);
        assert_eq!(
            view,
            PebView {
                ldr: 0x1000,
                process_heap: 0x2000,
                heaps: 0x3000,
                heap_count: 4,
                heap_capacity: 512,
            }
        );
        assert_eq!(peb_view(|offset| peb[offset / 8]), view);
    }

    #[test]
    fn never_overwrites_an_existing_heap_array() {
        let mut peb = [0usize; 32];
        peb[PEB_PROCESS_HEAPS / 8] = 0x12340000;
        peb[PEB_NUMBER_OF_HEAPS / 8] = (10usize << 32) | 5;
        std::hint::black_box(&peb);
        let table = HeapTable {
            pointer: 0x56780000,
            count: 2,
            capacity: 512,
            previous: None,
        };
        assert!(!needs_heap_table(peb.as_ptr() as usize, None));
        assert!(!needs_heap_table(peb.as_ptr() as usize, Some(&table)));
        assert!(!publish_heaps(peb.as_ptr() as usize, &table));
        assert_eq!(
            read::<usize>(peb.as_ptr() as usize + PEB_PROCESS_HEAPS),
            Some(0x12340000)
        );
        assert_eq!(
            read::<u32>(peb.as_ptr() as usize + PEB_NUMBER_OF_HEAPS),
            Some(5)
        );
        assert_eq!(
            read::<u32>(peb.as_ptr() as usize + PEB_MAXIMUM_NUMBER_OF_HEAPS),
            Some(10)
        );
    }

    #[test]
    fn publishes_an_actual_heap_array_without_a_fixed_capacity() {
        let peb = [0usize; 32];
        let heaps: Vec<usize> = (1..=600).collect();
        let address = peb.as_ptr() as usize;
        std::hint::black_box(&peb);
        let table = HeapTable {
            pointer: heaps.as_ptr() as usize,
            count: 600,
            capacity: 1024,
            previous: None,
        };
        assert!(needs_heap_table(address, None));
        assert!(publish_heaps(address, &table));
        assert_eq!(
            read::<usize>(address + PEB_PROCESS_HEAPS),
            Some(heaps.as_ptr() as usize)
        );
        assert_eq!(read::<u32>(address + PEB_NUMBER_OF_HEAPS), Some(600));
        assert_eq!(
            read::<u32>(address + PEB_MAXIMUM_NUMBER_OF_HEAPS),
            Some(1024)
        );
    }

    #[test]
    fn refreshes_owned_snapshots_and_preserves_foreign_copies() {
        let previous = Box::leak(Box::new(HeapTable {
            pointer: 0x1000,
            count: 1,
            capacity: 512,
            previous: None,
        }));
        let table = HeapTable {
            pointer: 0x2000,
            count: 4,
            capacity: 512,
            previous: Some(previous),
        };
        let mut owned = [0usize; 32];
        owned[PEB_PROCESS_HEAPS / 8] = previous.pointer;
        owned[PEB_NUMBER_OF_HEAPS / 8] = (512usize << 32) | 1;
        let mut foreign = owned;
        foreign[PEB_PROCESS_HEAPS / 8] = 0x3000;
        let foreign_before = foreign;
        std::hint::black_box((&owned, &foreign));
        assert!(needs_heap_table(owned.as_ptr() as usize, Some(&table)));
        assert!(publish_heaps(owned.as_ptr() as usize, &table));
        assert_eq!(owned[PEB_PROCESS_HEAPS / 8], table.pointer);
        assert_eq!(
            read::<u32>(owned.as_ptr() as usize + PEB_NUMBER_OF_HEAPS),
            Some(4)
        );
        assert!(!publish_heaps(foreign.as_ptr() as usize, &table));
        assert_eq!(foreign, foreign_before);
    }

    #[test]
    fn unlocks_only_successful_loader_lock_acquisitions() {
        static DISPOSITION: AtomicUsize = AtomicUsize::new(0);
        static UNLOCKS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "win64" fn lock(
            _flags: u32,
            disposition: *mut u32,
            cookie: *mut usize,
        ) -> i32 {
            // SAFETY: try_acquire supplies valid output locals for both arguments.
            unsafe {
                *disposition = DISPOSITION.load(Ordering::Relaxed) as u32;
                *cookie = 42;
            }
            0
        }
        unsafe extern "win64" fn unlock(_flags: u32, _cookie: usize) -> i32 {
            UNLOCKS.fetch_add(1, Ordering::Relaxed);
            0
        }
        unsafe extern "win64" fn heaps(_length: u32, _buffer: *mut usize) -> u32 {
            0
        }
        unsafe extern "win64" fn allocate(
            _process: usize,
            _base: *mut usize,
            _bits: usize,
            _size: *mut usize,
            _kind: u32,
            _protect: u32,
        ) -> i32 {
            -1
        }
        unsafe extern "win64" fn peb_lock() {}
        let api = NtdllApi {
            get_heaps: heaps,
            allocate,
            lock_loader: lock,
            unlock_loader: unlock,
            acquire_peb: peb_lock,
            release_peb: peb_lock,
        };
        let mut scope = UnixScope::detached();
        assert!(LoaderLock::try_acquire(&api, &mut scope).is_none());
        assert_eq!(UNLOCKS.load(Ordering::Relaxed), 0);
        DISPOSITION.store(LDR_LOCK_ACQUIRED as usize, Ordering::Relaxed);
        let guard = LoaderLock::try_acquire(&api, &mut scope).unwrap();
        assert_eq!(UNLOCKS.load(Ordering::Relaxed), 0);
        drop(guard);
        assert_eq!(UNLOCKS.load(Ordering::Relaxed), 1);
    }
}
