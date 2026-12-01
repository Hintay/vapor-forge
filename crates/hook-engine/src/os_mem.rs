//! Page protection used when patching code and data in place.

/// Size of a memory page.
pub fn page_size() -> usize {
    imp::page_size()
}

/// Make `[address, address + len)` readable and executable.
///
/// # Safety
/// The range must be mapped and must not be in use as data that needs write
/// access.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub unsafe fn set_rx(address: usize, len: usize) -> bool {
    // SAFETY: the caller upholds the mapping requirements.
    unsafe { imp::protect(address, len, imp::RX) }
}

/// Make `[address, address + len)` readable, writable and executable.
///
/// # Safety
/// The range must be mapped.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub unsafe fn set_rwx(address: usize, len: usize) -> bool {
    // SAFETY: the caller upholds the mapping requirements.
    unsafe { imp::protect(address, len, imp::RWX) }
}

/// Run `write` with `[address, address + len)` writable, then restore the
/// range's original protection. Returns `None` when the range could not be
/// made writable; `write` is not run then.
///
/// # Safety
/// The range must be mapped, and `write` must only touch memory inside it.
pub unsafe fn with_writable<R>(address: usize, len: usize, write: impl FnOnce() -> R) -> Option<R> {
    let page_size = page_size();
    let start = address & !(page_size - 1);
    let end = address.checked_add(len)?.checked_add(page_size - 1)? & !(page_size - 1);
    // SAFETY: the caller upholds the mapping requirements for this range.
    unsafe { imp::with_writable(start, end - start, write) }
}

#[cfg(unix)]
mod imp {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub(super) const RX: i32 = libc::PROT_READ | libc::PROT_EXEC;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub(super) const RWX: i32 = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;

    pub(super) fn page_size() -> usize {
        // SAFETY: sysconf is thread-safe and does not retain pointers.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }

    pub(super) unsafe fn protect(address: usize, len: usize, protection: i32) -> bool {
        // SAFETY: the caller guarantees the range is mapped.
        unsafe { libc::mprotect(address as *mut libc::c_void, len, protection) == 0 }
    }

    pub(super) unsafe fn with_writable<R>(
        start: usize,
        len: usize,
        write: impl FnOnce() -> R,
    ) -> Option<R> {
        let original = mapping_protection(start, len)?;
        // SAFETY: the caller guarantees the range is mapped.
        if unsafe { !protect(start, len, original | libc::PROT_WRITE) } {
            return None;
        }
        let result = write();
        // SAFETY: restoring the protection read above on the same range.
        if unsafe { !protect(start, len, original) } {
            tracing::error!("mprotect restore failed after in-place write");
        }
        Some(result)
    }

    #[cfg(target_os = "macos")]
    fn mapping_protection(address: usize, len: usize) -> Option<i32> {
        crate::mach::region_protection(address, len)
    }

    #[cfg(not(target_os = "macos"))]
    fn mapping_protection(address: usize, len: usize) -> Option<i32> {
        let end = address.checked_add(len)?;
        let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
        maps.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            let mut bounds = fields.next()?.splitn(2, '-');
            let start = usize::from_str_radix(bounds.next()?, 16).ok()?;
            let mapping_end = usize::from_str_radix(bounds.next()?, 16).ok()?;
            let permissions = fields.next()?.as_bytes();
            if address < start || end > mapping_end || permissions.len() < 3 {
                return None;
            }
            let mut protection = libc::PROT_NONE;
            if permissions[0] == b'r' {
                protection |= libc::PROT_READ;
            }
            if permissions[1] == b'w' {
                protection |= libc::PROT_WRITE;
            }
            if permissions[2] == b'x' {
                protection |= libc::PROT_EXEC;
            }
            Some(protection)
        })
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Memory::{
        VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    pub(super) const RX: PAGE_PROTECTION_FLAGS = PAGE_EXECUTE_READ;
    pub(super) const RWX: PAGE_PROTECTION_FLAGS = PAGE_EXECUTE_READWRITE;

    pub(super) fn page_size() -> usize {
        // SAFETY: GetSystemInfo only writes the provided struct.
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: info is a valid out pointer.
        unsafe { GetSystemInfo(&mut info) };
        info.dwPageSize as usize
    }

    pub(super) unsafe fn protect(
        address: usize,
        len: usize,
        protection: PAGE_PROTECTION_FLAGS,
    ) -> bool {
        let mut old = 0;
        // SAFETY: the caller guarantees the range is mapped.
        unsafe { VirtualProtect(address as *const _, len, protection, &mut old) != 0 }
    }

    pub(super) unsafe fn with_writable<R>(
        start: usize,
        len: usize,
        write: impl FnOnce() -> R,
    ) -> Option<R> {
        // SAFETY: VirtualQuery only reads the address space description.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: info is a valid out pointer of the size passed.
        let queried = unsafe {
            VirtualQuery(
                start as *const _,
                &mut info,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 {
            return None;
        }
        let executable = info.Protect
            & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
            != 0;
        let writable = if executable {
            PAGE_EXECUTE_READWRITE
        } else {
            PAGE_READWRITE
        };
        let mut original = 0;
        // SAFETY: the caller guarantees the range is mapped.
        if unsafe { VirtualProtect(start as *const _, len, writable, &mut original) } == 0 {
            return None;
        }
        let result = write();
        let mut ignored = 0;
        // SAFETY: restoring the protection VirtualProtect reported.
        if unsafe { VirtualProtect(start as *const _, len, original, &mut ignored) } == 0 {
            tracing::error!("VirtualProtect restore failed after in-place write");
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn with_writable_writes_and_keeps_the_page_usable() {
        let mut value = Box::new(7usize);
        let address = (&mut *value) as *mut usize as usize;

        // SAFETY: the range is the boxed value, mapped and writable already.
        let written = unsafe {
            super::with_writable(address, std::mem::size_of::<usize>(), || {
                *(address as *mut usize) = 9;
            })
        };

        assert!(written.is_some());
        assert_eq!(*value, 9);
        *value = 11;
        assert_eq!(*value, 11);
    }

    #[test]
    fn page_size_is_a_power_of_two() {
        assert!(super::page_size().is_power_of_two());
    }
}
