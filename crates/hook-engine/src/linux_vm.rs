//! Executable memory primitives for AArch64 Linux detours.
//!
//! Trampoline regions are a memfd mapped twice: shared RW for writing and
//! shared RX within branch range of the target. Code inside a loaded image is
//! patched by briefly adding write access to its page, as the x86 backend
//! does; the page keeps execute access throughout.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// A memfd backing a trampoline region and its RW view.
pub(crate) struct Backing {
    fd: OwnedFd,
    rw: u64,
}

impl Backing {
    pub(crate) fn rw(&self) -> u64 {
        self.rw
    }
}

pub(crate) fn allocate_backing(size: u64) -> Option<Backing> {
    // glibc only wraps memfd_create from 2.27, above the supported baseline,
    // so the system call is made directly.
    // SAFETY: the name is a NUL-terminated literal; the returned descriptor
    // is owned below.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"vapor-forge-trampolines".as_ptr(),
            libc::MFD_CLOEXEC,
        )
    } as libc::c_int;
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a fresh descriptor owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: plain syscall on the descriptor above.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size as libc::off_t) } != 0 {
        return None;
    }
    // SAFETY: a new shared mapping of the memfd; the kernel picks the address.
    let rw = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    (rw != libc::MAP_FAILED).then(|| Backing { fd, rw: rw as u64 })
}

pub(crate) fn release_backing(backing: Backing, size: u64) {
    // SAFETY: the RW view was mapped by `allocate_backing` and has no other
    // users; the descriptor closes when `backing` drops.
    unsafe { libc::munmap(backing.rw as *mut libc::c_void, size as usize) };
}

/// Map `backing` RX at exactly `address`, only if that range is free.
pub(crate) fn alias_rx_at(backing: &Backing, address: u64, size: u64) -> Option<u64> {
    // SAFETY: MAP_FIXED_NOREPLACE never replaces an existing mapping.
    let rx = unsafe {
        libc::mmap(
            address as *mut libc::c_void,
            size as usize,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_SHARED | libc::MAP_FIXED_NOREPLACE,
            backing.fd.as_raw_fd(),
            0,
        )
    };
    if rx == libc::MAP_FAILED {
        return None;
    }
    if rx as u64 != address {
        // Kernels before 4.17 take the flag as a hint and map elsewhere.
        // SAFETY: `rx` is the mapping created above.
        unsafe { libc::munmap(rx, size as usize) };
        return None;
    }
    Some(address)
}

/// Mapped regions overlapping `[from, to)`, ascending, as `(start, end)`.
pub(crate) fn mapped_regions(from: u64, to: u64) -> Vec<(u64, u64)> {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return Vec::new();
    };
    maps.lines()
        .filter_map(|line| {
            let (start, end) = line.split_whitespace().next()?.split_once('-')?;
            Some((
                u64::from_str_radix(start, 16).ok()?,
                u64::from_str_radix(end, 16).ok()?,
            ))
        })
        .filter(|&(start, end)| end > from && start < to)
        .collect()
}

/// Clean the data cache and invalidate the instruction cache over
/// `[address, address + len)`, as `__clear_cache` does.
///
/// # Safety
/// `[address, address + len)` must be mapped.
pub(crate) unsafe fn invalidate_icache(address: u64, len: u64) {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable from EL0 on Linux.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let dline = 4u64 << ((ctr >> 16) & 0xF);
    let iline = 4u64 << (ctr & 0xF);
    let end = address + len;
    // Order the stores, which may go through another mapping of the same
    // memory, before the cleans.
    // SAFETY: barrier only.
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    let mut line = address & !(dline - 1);
    while line < end {
        // SAFETY: cache maintenance by VA on a mapped line.
        unsafe { core::arch::asm!("dc cvau, {}", in(reg) line, options(nostack)) };
        line += dline;
    }
    // SAFETY: barrier only.
    unsafe { core::arch::asm!("dsb ish", options(nostack)) };
    let mut line = address & !(iline - 1);
    while line < end {
        // SAFETY: cache maintenance by VA on a mapped line.
        unsafe { core::arch::asm!("ic ivau, {}", in(reg) line, options(nostack)) };
        line += iline;
    }
    // SAFETY: barriers only.
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

/// Atomically replace the aligned instruction at `address`.
///
/// Adds write access to the page for the store and restores its protection
/// afterwards; execute access stays on, so threads running in the page are
/// unaffected.
///
/// # Safety
/// `address` must be a 4-byte aligned instruction inside a mapped image.
pub(crate) unsafe fn write_instruction(address: u64, insn: u32) -> bool {
    let page = crate::a64::vm::page_size();
    let page_start = address & !(page - 1);
    let Some(protection) = page_protection(page_start) else {
        return false;
    };
    // SAFETY: the page is mapped; only access bits change.
    if unsafe {
        libc::mprotect(
            page_start as *mut libc::c_void,
            page as usize,
            protection | libc::PROT_WRITE,
        )
    } != 0
    {
        return false;
    }
    // SAFETY: the page is writable now and `address` is 4-byte aligned. An
    // aligned word store is single-copy atomic for instruction fetch.
    unsafe { core::sync::atomic::AtomicU32::from_ptr(address as *mut u32) }
        .store(insn, core::sync::atomic::Ordering::Release);
    // SAFETY: the instruction was just modified.
    unsafe { invalidate_icache(address, 4) };
    // SAFETY: restores the access bits read above.
    unsafe { libc::mprotect(page_start as *mut libc::c_void, page as usize, protection) == 0 }
}

/// Protection of the mapping containing `address`, as `PROT_*` flags.
fn page_protection(address: u64) -> Option<i32> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        let (start, end) = (
            u64::from_str_radix(start, 16).ok()?,
            u64::from_str_radix(end, 16).ok()?,
        );
        if !(start..end).contains(&address) {
            return None;
        }
        let permissions = fields.next()?.as_bytes();
        let mut protection = libc::PROT_NONE;
        for (flag, bit) in [
            (b'r', libc::PROT_READ),
            (b'w', libc::PROT_WRITE),
            (b'x', libc::PROT_EXEC),
        ] {
            if permissions.contains(&flag) {
                protection |= bit;
            }
        }
        Some(protection)
    })
}
