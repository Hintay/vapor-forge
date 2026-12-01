//! Executable memory for AArch64 detours.
//!
//! Trampoline pages are mapped twice: an RX view placed within branch range
//! of the hook target, and an RW view used for writing, so no page is ever
//! writable and executable at once (Apple Silicon refuses that outright).
//! The platform backend supplies the shared backing, the aliasing, the
//! address-space walk and in-place instruction patching.

use std::sync::Mutex;

#[cfg(target_os = "linux")]
use crate::linux_vm as sys;
#[cfg(target_os = "macos")]
use crate::mach as sys;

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
    unsafe { sys::invalidate_icache(address, len) };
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
    let backing = sys::allocate_backing(size)?;
    for candidate in free_placements(near, size, page) {
        if let Some(rx) = sys::alias_rx_at(&backing, candidate, size) {
            return Some(Region {
                rx,
                rw: backing.rw(),
                size,
                used: 0,
            });
        }
    }
    sys::release_backing(backing, size);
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
    for (start, end) in sys::mapped_regions(low, high) {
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

/// Atomically replace the aligned instruction at `address`, keeping the
/// page executable for threads running in it.
///
/// # Safety
/// `address` must be a 4-byte aligned instruction inside a mapped image.
pub(crate) unsafe fn write_instruction(address: u64, insn: u32) -> bool {
    // SAFETY: forwarded caller contract.
    unsafe { sys::write_instruction(address, insn) }
}

/// Make freshly written instructions visible to instruction fetch.
///
/// # Safety
/// `[address, address + len)` must be mapped.
#[cfg(test)]
pub(crate) unsafe fn invalidate_icache(address: u64, len: u64) {
    // SAFETY: forwarded caller contract.
    unsafe { sys::invalidate_icache(address, len) }
}
