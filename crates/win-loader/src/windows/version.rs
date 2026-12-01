//! The documented `version.dll` exports, each calling the same function of
//! the system `version.dll`. The system copy is loaded from the system
//! directory on first use, wherever Windows is installed.

use core::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{SetLastError, ERROR_PROC_NOT_FOUND, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

/// The system `version.dll`, or null when it cannot be loaded.
fn system_version() -> HMODULE {
    static MODULE: OnceLock<usize> = OnceLock::new();
    *MODULE.get_or_init(|| {
        let mut directory = vec![0u16; 1024];
        // SAFETY: directory is writable for the length passed.
        let len = unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) };
        if len == 0 || len as usize >= directory.len() {
            return 0;
        }
        directory.truncate(len as usize);
        let path: Vec<u16> = directory
            .into_iter()
            .chain("\\version.dll".encode_utf16())
            .chain([0])
            .collect();
        // SAFETY: path is a NUL-terminated absolute path, so this DLL, which
        // is also named version.dll, is not matched.
        unsafe { LoadLibraryW(path.as_ptr()) as usize }
    }) as HMODULE
}

/// Address of the system export `name` (NUL-terminated), or 0.
fn system_export(name: &'static str) -> usize {
    let module = system_version();
    if module.is_null() {
        return 0;
    }
    // SAFETY: module is loaded and name is NUL-terminated.
    unsafe { GetProcAddress(module, name.as_ptr()) }.map_or(0, |function| function as usize)
}

macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
        /// Calls the system `version.dll` export of the same name.
        ///
        /// # Safety
        /// The caller upholds the contract of the system function.
        #[no_mangle]
        #[allow(non_snake_case)]
        pub unsafe extern "system" fn $name($($arg: $ty),*) -> $ret {
            static ADDRESS: OnceLock<usize> = OnceLock::new();
            let address = *ADDRESS.get_or_init(|| system_export(concat!(stringify!($name), "\0")));
            if address == 0 {
                // SAFETY: SetLastError only stores the thread's error code.
                unsafe { SetLastError(ERROR_PROC_NOT_FOUND) };
                return 0;
            }
            type Function = unsafe extern "system" fn($($ty),*) -> $ret;
            // SAFETY: the system export has this signature.
            let function = unsafe { std::mem::transmute::<usize, Function>(address) };
            // SAFETY: forwarded under the caller's contract.
            unsafe { function($($arg),*) }
        }
    )*};
}

forward! {
    GetFileVersionInfoA(file: *const u8, handle: u32, len: u32, data: *mut c_void) -> i32;
    GetFileVersionInfoW(file: *const u16, handle: u32, len: u32, data: *mut c_void) -> i32;
    GetFileVersionInfoExA(
        flags: u32, file: *const u8, handle: u32, len: u32, data: *mut c_void
    ) -> i32;
    GetFileVersionInfoExW(
        flags: u32, file: *const u16, handle: u32, len: u32, data: *mut c_void
    ) -> i32;
    GetFileVersionInfoSizeA(file: *const u8, handle: *mut u32) -> u32;
    GetFileVersionInfoSizeW(file: *const u16, handle: *mut u32) -> u32;
    GetFileVersionInfoSizeExA(flags: u32, file: *const u8, handle: *mut u32) -> u32;
    GetFileVersionInfoSizeExW(flags: u32, file: *const u16, handle: *mut u32) -> u32;
    VerFindFileA(
        flags: u32,
        file: *const u8,
        windows_dir: *const u8,
        app_dir: *const u8,
        current_dir: *mut u8,
        current_dir_len: *mut u32,
        destination_dir: *mut u8,
        destination_dir_len: *mut u32
    ) -> u32;
    VerFindFileW(
        flags: u32,
        file: *const u16,
        windows_dir: *const u16,
        app_dir: *const u16,
        current_dir: *mut u16,
        current_dir_len: *mut u32,
        destination_dir: *mut u16,
        destination_dir_len: *mut u32
    ) -> u32;
    VerInstallFileA(
        flags: u32,
        source_file: *const u8,
        destination_file: *const u8,
        source_dir: *const u8,
        destination_dir: *const u8,
        current_dir: *const u8,
        temporary_file: *mut u8,
        temporary_file_len: *mut u32
    ) -> u32;
    VerInstallFileW(
        flags: u32,
        source_file: *const u16,
        destination_file: *const u16,
        source_dir: *const u16,
        destination_dir: *const u16,
        current_dir: *const u16,
        temporary_file: *mut u16,
        temporary_file_len: *mut u32
    ) -> u32;
    VerLanguageNameA(language: u32, name: *mut u8, len: u32) -> u32;
    VerLanguageNameW(language: u32, name: *mut u16, len: u32) -> u32;
    VerQueryValueA(
        block: *const c_void, sub_block: *const u8, buffer: *mut *mut c_void, len: *mut u32
    ) -> i32;
    VerQueryValueW(
        block: *const c_void, sub_block: *const u16, buffer: *mut *mut c_void, len: *mut u32
    ) -> i32;
}
