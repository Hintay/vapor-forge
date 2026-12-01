//! Mach VM bindings for macOS.

use core::ffi::c_void;

pub(crate) type KernReturn = i32;
pub(crate) type MachPort = u32;
pub(crate) type VmProt = i32;

pub(crate) const KERN_SUCCESS: KernReturn = 0;
pub(crate) const VM_FLAGS_FIXED: i32 = 0;
pub(crate) const VM_FLAGS_ANYWHERE: i32 = 1;
pub(crate) const VM_PROT_READ: VmProt = 1;
pub(crate) const VM_PROT_WRITE: VmProt = 2;
pub(crate) const VM_PROT_EXECUTE: VmProt = 4;
pub(crate) const VM_INHERIT_NONE: u32 = 2;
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
    pub(crate) fn mach_vm_allocate(
        task: MachPort,
        address: *mut u64,
        size: u64,
        flags: i32,
    ) -> KernReturn;
    pub(crate) fn mach_vm_deallocate(task: MachPort, address: u64, size: u64) -> KernReturn;
    pub(crate) fn mach_vm_protect(
        task: MachPort,
        address: u64,
        size: u64,
        set_maximum: i32,
        protection: VmProt,
    ) -> KernReturn;
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mach_vm_remap(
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
    pub(crate) fn sys_icache_invalidate(start: *mut c_void, len: usize);
}

pub(crate) fn task() -> MachPort {
    // SAFETY: `mach_task_self_` is initialized by libSystem before any image
    // initializer runs and never changes afterwards.
    unsafe { mach_task_self_ }
}

/// Mapped regions overlapping `[from, to)`, ascending, as `(start, end)`.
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
