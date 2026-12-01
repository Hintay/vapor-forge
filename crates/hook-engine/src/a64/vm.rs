//! Executable memory for AArch64 macOS detours.
//!
//! Apple Silicon refuses pages that are writable and executable at once. Each
//! trampoline page is therefore mapped twice: an RX view placed within branch
//! range of the hook target, and an RW view used for writing. Code inside a
//! loaded image is patched the same way, through a temporary RW view of the
//! page, so no page that other threads may be executing ever loses `X`.

use core::ffi::c_void;
use std::sync::Mutex;

use crate::mach::{
    mach_vm_allocate, mach_vm_deallocate, mach_vm_protect, mach_vm_remap, sys_icache_invalidate,
    task, KERN_SUCCESS, VM_FLAGS_ANYWHERE, VM_FLAGS_FIXED, VM_INHERIT_NONE, VM_PROT_EXECUTE,
    VM_PROT_READ, VM_PROT_WRITE,
};

/// Largest distance a `B` may cover, less one page of margin.
const BRANCH_REACH: u64 = (128 << 20) - 0x4000;

pub(crate) fn page_size() -> u64 {
    // SAFETY: sysconf is thread-safe and does not retain pointers.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}

struct Region {
    rx: u64,
    rw: u64,
    size: u64,
    used: u64,
}

static REGIONS: Mutex<Vec<Region>> = Mutex::new(Vec::new());

/// A block of code written to the arena.
pub(crate) struct Placed {
    pub address: u64,
}

/// Copy `code` into executable memory within branch range of `near`.
pub(crate) fn place_near(near: u64, code: &[u32]) -> Option<Placed> {
    let len = (code.len() as u64) * 4;
    let mut regions = REGIONS.lock().ok()?;
    let index = match regions
        .iter()
        .position(|r| r.size - r.used >= len && within_reach(near, r.rx, r.rx + r.size))
    {
        Some(index) => index,
        None => {
            regions.push(map_region_near(near, len)?);
            regions.len() - 1
        }
    };
    let region = &mut regions[index];
    let offset = region.used;
    // SAFETY: the RW view spans `size` bytes and `offset + len <= size`.
    unsafe {
        std::ptr::copy_nonoverlapping(
            code.as_ptr().cast::<u8>(),
            (region.rw + offset) as *mut u8,
            len as usize,
        );
    }
    let address = region.rx + offset;
    // SAFETY: the range was just written through the RW view of this page.
    unsafe { sys_icache_invalidate(address as *mut c_void, len as usize) };
    // Keep each block 16-byte aligned so 64-bit literals stay aligned.
    region.used = (offset + len + 15) & !15;
    Some(Placed { address })
}

fn within_reach(from: u64, start: u64, end: u64) -> bool {
    from.abs_diff(start) < BRANCH_REACH && from.abs_diff(end) < BRANCH_REACH
}

fn map_region_near(near: u64, min_len: u64) -> Option<Region> {
    let page = page_size();
    let size = min_len.div_ceil(page).max(1) * page;
    let mut rw = 0u64;
    // SAFETY: the kernel writes the chosen address into `rw`.
    if unsafe { mach_vm_allocate(task(), &mut rw, size, VM_FLAGS_ANYWHERE) } != KERN_SUCCESS {
        return None;
    }
    for candidate in free_placements(near, size, page) {
        if let Some(rx) = alias_at(rw, candidate, size) {
            return Some(Region {
                rx,
                rw,
                size,
                used: 0,
            });
        }
    }
    // SAFETY: `rw` was allocated above and has no other users.
    unsafe { mach_vm_deallocate(task(), rw, size) };
    None
}

/// Page-aligned addresses for a `size`-byte block in the unmapped gaps
/// within branch range of `near`, nearest first. Each gap offers the
/// position closest to `near` that keeps the whole block inside it.
fn free_placements(near: u64, size: u64, page: u64) -> Vec<u64> {
    let low = near.saturating_sub(BRANCH_REACH) & !(page - 1);
    let high = near.saturating_add(BRANCH_REACH);
    let mut gaps = Vec::new();
    let mut cursor = low.max(page);
    for (start, end) in crate::mach::mapped_regions(low, high) {
        if start > cursor {
            gaps.push((cursor, start));
        }
        cursor = cursor.max(end);
    }
    if cursor < high {
        gaps.push((cursor, high));
    }
    let mut placements = gaps
        .into_iter()
        .filter_map(|(start, end)| {
            let start = start.div_ceil(page) * page;
            let last = end.checked_sub(size)? & !(page - 1);
            (start <= last).then(|| (near & !(page - 1)).clamp(start, last))
        })
        .filter(|&address| within_reach(near, address, address + size))
        .collect::<Vec<_>>();
    placements.sort_by_key(|&address| address.abs_diff(near));
    placements
}

/// Map `rw` a second time at exactly `address` and make that view RX.
fn alias_at(rw: u64, address: u64, size: u64) -> Option<u64> {
    let mut target = address;
    let mut current = 0;
    let mut maximum = 0;
    // SAFETY: VM_FLAGS_FIXED without OVERWRITE fails instead of replacing an
    // existing mapping, so only free address space is claimed.
    let rc = unsafe {
        mach_vm_remap(
            task(),
            &mut target,
            size,
            0,
            VM_FLAGS_FIXED,
            task(),
            rw,
            0,
            &mut current,
            &mut maximum,
            VM_INHERIT_NONE,
        )
    };
    if rc != KERN_SUCCESS {
        return None;
    }
    // SAFETY: `target` is the alias created above.
    let rc = unsafe { mach_vm_protect(task(), target, size, 0, VM_PROT_READ | VM_PROT_EXECUTE) };
    if rc != KERN_SUCCESS {
        // SAFETY: `target` is the alias created above.
        unsafe { mach_vm_deallocate(task(), target, size) };
        return None;
    }
    Some(target)
}

/// Atomically replace the aligned instruction at `address`.
///
/// Writes through a temporary RW view of the page so the original mapping
/// keeps its protection for threads running in it.
///
/// # Safety
/// `address` must be a 4-byte aligned instruction inside a mapped image.
pub(crate) unsafe fn write_instruction(address: u64, insn: u32) -> bool {
    let page = page_size();
    let page_start = address & !(page - 1);
    let mut alias = 0u64;
    let mut current = 0;
    let mut maximum = 0;
    // SAFETY: shares the page's backing object into a fresh address.
    let rc = unsafe {
        mach_vm_remap(
            task(),
            &mut alias,
            page,
            0,
            VM_FLAGS_ANYWHERE,
            task(),
            page_start,
            0,
            &mut current,
            &mut maximum,
            VM_INHERIT_NONE,
        )
    };
    if rc != KERN_SUCCESS {
        return false;
    }
    // SAFETY: `alias` is the private view created above.
    let rc = unsafe { mach_vm_protect(task(), alias, page, 0, VM_PROT_READ | VM_PROT_WRITE) };
    let written = rc == KERN_SUCCESS;
    if written {
        let slot = (alias + (address - page_start)) as *mut u32;
        // SAFETY: the alias is writable and `slot` is 4-byte aligned. An
        // aligned word store is single-copy atomic for instruction fetch.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(slot) }
            .store(insn, core::sync::atomic::Ordering::Release);
        // SAFETY: the instruction was modified through the alias above.
        unsafe { sys_icache_invalidate(address as *mut c_void, 4) };
    }
    // SAFETY: `alias` is the view created above and is no longer used.
    unsafe { mach_vm_deallocate(task(), alias, page) };
    written
}
