use core::ffi::c_void;
use std::os::windows::ffi::OsStringExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use vapor_forge_diagnostics::log_early;
use vapor_forge_hooks::{
    ensure_runtime_initialized, install_hook_batch, restore_trampoline_pages_rx, HookBatch,
};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, TRUE, UNICODE_STRING};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleA, GetModuleHandleW,
    GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;

mod version;

const STEAMCLIENT: &str = "steamclient64.dll";
const STEAMUI: &str = "steamui.dll";
const LDR_DLL_NOTIFICATION_REASON_LOADED: u32 = 1;

/// `LDR_DLL_LOADED_NOTIFICATION_DATA`; the unloaded variant shares the layout.
#[repr(C)]
struct DllNotificationData {
    flags: u32,
    full_dll_name: *const UNICODE_STRING,
    base_dll_name: *const UNICODE_STRING,
    dll_base: *mut c_void,
    size_of_image: u32,
}

type DllNotificationFn =
    unsafe extern "system" fn(reason: u32, data: *const DllNotificationData, context: *mut c_void);
type LdrRegisterDllNotificationFn = unsafe extern "system" fn(
    flags: u32,
    callback: DllNotificationFn,
    context: *mut c_void,
    cookie: *mut *mut c_void,
) -> i32;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static PENDING: Mutex<Vec<HookBatch>> = Mutex::new(Vec::new());
static WORKER_SCHEDULED: AtomicBool = AtomicBool::new(false);

/// # Safety
/// Called by the Windows loader with the loader lock held.
#[no_mangle]
pub unsafe extern "system" fn DllMain(module: HMODULE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        // SAFETY: module is this DLL's handle, passed in by the loader.
        unsafe { DisableThreadLibraryCalls(module) };
        on_process_attach();
    }
    TRUE
}

fn on_process_attach() {
    if !is_steam_client_process() {
        return;
    }
    ACTIVE.store(true, Ordering::Release);
    log_early("win-loader: attached to steam.exe");
    if !register_dll_notification() {
        log_early("win-loader: LdrRegisterDllNotification unavailable; hooks disabled");
        return;
    }
    // Modules loaded before this DLL are not reported by the notification.
    for (name, batch) in [
        (STEAMCLIENT, HookBatch::SteamClient),
        (STEAMUI, HookBatch::SteamUi),
    ] {
        if module_loaded(name) {
            schedule(batch);
        }
    }
}

fn is_steam_client_process() -> bool {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: a null module names the process executable; buffer is writable
    // for the length passed.
    let len = unsafe {
        GetModuleFileNameW(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    if len == 0 || len as usize >= buffer.len() {
        return false;
    }
    let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len as usize]));
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("steam.exe"))
}

fn module_loaded(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: wide is NUL-terminated; GetModuleHandleW never loads a module.
    !unsafe { GetModuleHandleW(wide.as_ptr()) }.is_null()
}

fn register_dll_notification() -> bool {
    // SAFETY: ntdll is always loaded; both names are NUL-terminated.
    let register = unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        if ntdll.is_null() {
            return false;
        }
        GetProcAddress(ntdll, c"LdrRegisterDllNotification".as_ptr().cast())
    };
    let Some(register) = register else {
        return false;
    };
    // SAFETY: the export has this signature on every Windows version that
    // provides it, and on Wine.
    let register: LdrRegisterDllNotificationFn = unsafe { std::mem::transmute(register) };
    let mut cookie = std::ptr::null_mut();
    // SAFETY: the callback is a static function that lives as long as this DLL,
    // which is never unloaded while Steam runs.
    let status = unsafe { register(0, on_dll_notification, std::ptr::null_mut(), &mut cookie) };
    status >= 0
}

/// Runs with the loader lock held: only record the module and hand work off.
unsafe extern "system" fn on_dll_notification(
    reason: u32,
    data: *const DllNotificationData,
    _context: *mut c_void,
) {
    if reason != LDR_DLL_NOTIFICATION_REASON_LOADED || data.is_null() {
        return;
    }
    // SAFETY: the loader passes valid notification data for the call.
    let name = unsafe { unicode_string((*data).base_dll_name) };
    if name.eq_ignore_ascii_case(STEAMCLIENT) {
        schedule(HookBatch::SteamClient);
    } else if name.eq_ignore_ascii_case(STEAMUI) {
        schedule(HookBatch::SteamUi);
    }
}

/// # Safety
/// `string` must be null or point to a valid `UNICODE_STRING`.
unsafe fn unicode_string(string: *const UNICODE_STRING) -> String {
    if string.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    let string = unsafe { &*string };
    if string.Buffer.is_null() {
        return String::new();
    }
    // SAFETY: Length is the byte length of the valid Buffer.
    let units = unsafe { std::slice::from_raw_parts(string.Buffer, string.Length as usize / 2) };
    String::from_utf16_lossy(units)
}

fn schedule(batch: HookBatch) {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(batch);
    if WORKER_SCHEDULED.swap(true, Ordering::AcqRel) {
        return;
    }
    // The thread starts running once the loader lock is released.
    let spawned = std::thread::Builder::new()
        .name("vf-win-loader".into())
        .spawn(run_pending);
    if spawned.is_err() {
        WORKER_SCHEDULED.store(false, Ordering::Release);
        log_early("win-loader: failed to start the runtime thread");
    }
}

/// The load notification arrives once the module is mapped, before its
/// imports are bound and its initializers run. Loading it again goes through
/// the loader lock, so it returns once that first load has finished.
fn wait_until_initialized(batch: HookBatch) {
    let name = match batch {
        HookBatch::SteamClient => STEAMCLIENT,
        HookBatch::SteamUi => STEAMUI,
    };
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: wide is NUL-terminated; the module is already mapped, so this
    // only waits for its load to finish and takes a reference.
    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    if !module.is_null() {
        // SAFETY: releases the reference taken just above.
        unsafe { FreeLibrary(module) };
    }
}

fn run_pending() {
    loop {
        let batches: Vec<HookBatch> = std::mem::take(
            &mut *PENDING
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        if batches.is_empty() {
            WORKER_SCHEDULED.store(false, Ordering::Release);
            // A batch queued between the take and the store found the worker
            // still marked as running; pick it up.
            let empty = PENDING
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty();
            if empty || WORKER_SCHEDULED.swap(true, Ordering::AcqRel) {
                return;
            }
            continue;
        }
        if !ensure_runtime_initialized() {
            log_early("win-loader: runtime initialization rejected; hooks disabled");
            return;
        }
        for batch in batches {
            wait_until_initialized(batch);
            install_hook_batch(batch);
        }
        // Trampolines stay executable but stop being writable; the next
        // detour reopens them before it is built.
        restore_trampoline_pages_rx();
    }
}
