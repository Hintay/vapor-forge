//! Mach VM bindings for macOS.

use core::ffi::c_void;

pub(crate) type KernReturn = i32;
pub(crate) type MachPort = u32;
pub(crate) type VmProt = i32;

const KERN_SUCCESS: KernReturn = 0;
#[cfg(target_arch = "aarch64")]
const VM_FLAGS_FIXED: i32 = 0;
#[cfg(target_arch = "aarch64")]
const VM_FLAGS_ANYWHERE: i32 = 1;
const VM_PROT_READ: VmProt = 1;
const VM_PROT_WRITE: VmProt = 2;
const VM_PROT_EXECUTE: VmProt = 4;
#[cfg(target_arch = "aarch64")]
const VM_INHERIT_NONE: u32 = 2;
const VM_REGION_BASIC_INFO_64: i32 = 9;

#[repr(C, packed(4))]
#[derive(Default)]
struct VmRegionBasicInfo64 {
    protection: VmProt,
    max_protection: VmProt,
    inheritance: u32,
    shared: i32,
    reserved: i32,
    offset: u64,
    behavior: i32,
    user_wired_count: u16,
}

extern "C" {
    static mach_task_self_: MachPort;
    #[cfg(target_arch = "aarch64")]
    fn mach_vm_allocate(task: MachPort, address: *mut u64, size: u64, flags: i32) -> KernReturn;
    #[cfg(target_arch = "aarch64")]
    fn mach_vm_deallocate(task: MachPort, address: u64, size: u64) -> KernReturn;
    #[cfg(target_arch = "aarch64")]
    fn mach_vm_protect(
        task: MachPort,
        address: u64,
        size: u64,
        set_maximum: i32,
        protection: VmProt,
    ) -> KernReturn;
    #[cfg(target_arch = "aarch64")]
    #[allow(clippy::too_many_arguments)]
    fn mach_vm_remap(
        target_task: MachPort,
        target_address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        src_task: MachPort,
        src_address: u64,
        copy: i32,
        cur_protection: *mut VmProt,
        max_protection: *mut VmProt,
        inheritance: u32,
    ) -> KernReturn;
    fn mach_vm_region(
        task: MachPort,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut c_void,
        info_count: *mut u32,
        object_name: *mut MachPort,
    ) -> KernReturn;
    #[cfg(target_arch = "aarch64")]
    fn sys_icache_invalidate(start: *mut c_void, len: usize);
}

fn task() -> MachPort {
    // SAFETY: `mach_task_self_` is initialized by libSystem before any image
    // initializer runs and never changes afterwards.
    unsafe { mach_task_self_ }
}

/// Mapped regions overlapping `[from, to)`, ascending, as `(start, end)`.
#[cfg(target_arch = "aarch64")]
pub(crate) fn mapped_regions(from: u64, to: u64) -> Vec<(u64, u64)> {
    let mut regions = Vec::new();
    let mut address = from;
    while address < to {
        let mut start = address;
        let mut size = 0u64;
        let mut info = VmRegionBasicInfo64::default();
        let mut count = (core::mem::size_of::<VmRegionBasicInfo64>() / 4) as u32;
        let mut object = 0;
        // SAFETY: all out-pointers reference live locals of the expected size.
        let rc = unsafe {
            mach_vm_region(
                task(),
                &mut start,
                &mut size,
                VM_REGION_BASIC_INFO_64,
                (&mut info as *mut VmRegionBasicInfo64).cast(),
                &mut count,
                &mut object,
            )
        };
        if rc != KERN_SUCCESS || start >= to || size == 0 {
            break;
        }
        let end = start.saturating_add(size);
        regions.push((start, end));
        address = end;
    }
    regions
}

/// Current protection of the region containing `[address, address + len)`,
/// as `PROT_*` flags, or `None` when the range is not inside one region.
pub(crate) fn region_protection(address: usize, len: usize) -> Option<i32> {
    let mut start = address as u64;
    let mut size = 0u64;
    let mut info = VmRegionBasicInfo64::default();
    let mut count = (core::mem::size_of::<VmRegionBasicInfo64>() / 4) as u32;
    let mut object = 0;
    // SAFETY: all out-pointers reference live locals of the expected size.
    let rc = unsafe {
        mach_vm_region(
            task(),
            &mut start,
            &mut size,
            VM_REGION_BASIC_INFO_64,
            (&mut info as *mut VmRegionBasicInfo64).cast(),
            &mut count,
            &mut object,
        )
    };
    let end = (address as u64).checked_add(len as u64)?;
    if rc != KERN_SUCCESS || start > address as u64 || end > start + size {
        return None;
    }
    let vm = info.protection;
    let mut protection = libc::PROT_NONE;
    if vm & VM_PROT_READ != 0 {
        protection |= libc::PROT_READ;
    }
    if vm & VM_PROT_WRITE != 0 {
        protection |= libc::PROT_WRITE;
    }
    if vm & VM_PROT_EXECUTE != 0 {
        protection |= libc::PROT_EXEC;
    }
    Some(protection)
}

/// Anonymous memory backing a trampoline region; its RX alias is mapped
/// with `mach_vm_remap`.
#[cfg(target_arch = "aarch64")]
pub(crate) struct Backing {
    rw: u64,
}

#[cfg(target_arch = "aarch64")]
impl Backing {
    pub(crate) fn rw(&self) -> u64 {
        self.rw
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn allocate_backing(size: u64) -> Option<Backing> {
    let mut rw = 0u64;
    // SAFETY: the kernel writes the chosen address into `rw`.
    (unsafe { mach_vm_allocate(task(), &mut rw, size, VM_FLAGS_ANYWHERE) } == KERN_SUCCESS)
        .then_some(Backing { rw })
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn release_backing(backing: Backing, size: u64) {
    // SAFETY: the backing was allocated by `allocate_backing` and has no
    // other users.
    unsafe { mach_vm_deallocate(task(), backing.rw, size) };
}

/// Map `backing` a second time at exactly `address` and make that view RX.
#[cfg(target_arch = "aarch64")]
pub(crate) fn alias_rx_at(backing: &Backing, address: u64, size: u64) -> Option<u64> {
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
            backing.rw,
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

/// # Safety
/// `[address, address + len)` must be mapped.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn invalidate_icache(address: u64, len: u64) {
    // SAFETY: forwarded caller contract.
    unsafe { sys_icache_invalidate(address as *mut c_void, len as usize) };
}

/// Atomically replace the aligned instruction at `address`.
///
/// Writes through a temporary RW view of the page so the original mapping
/// keeps its protection for threads running in it.
///
/// # Safety
/// `address` must be a 4-byte aligned instruction inside a mapped image.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn write_instruction(address: u64, insn: u32) -> bool {
    let page = crate::a64::vm::page_size();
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
        unsafe { invalidate_icache(address, 4) };
    }
    // SAFETY: `alias` is the view created above and is no longer used.
    unsafe { mach_vm_deallocate(task(), alias, page) };
    written
}
