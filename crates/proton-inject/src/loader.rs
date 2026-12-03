// Orchestration: install LdrLoadDll detour, detect trigger, load user DLL.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::detour::PreparedDetour;
use crate::maps;
use crate::nt_types::{LdrLoadDllFn, UnicodeString, STATUS_SUCCESS};
use crate::pe;
use crate::pe_context::UnixScope;
use crate::trigger;

static TRAMPOLINE: AtomicUsize = AtomicUsize::new(0);
static INSTALL_LOCK: Mutex<()> = Mutex::new(());
static HELPER_LOADING: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(false);

const PE_NTDLL_SUFFIX: &str = "x86_64-windows/ntdll.dll";

/// Try to install the LdrLoadDll detour. Returns true if installed.
pub fn install_trigger() -> bool {
    let Ok(_install_guard) = INSTALL_LOCK.lock() else {
        log("detour install lock poisoned");
        return false;
    };
    if TRAMPOLINE.load(Ordering::Acquire) != 0 {
        return true;
    }

    let maps = maps::parse_self_maps();
    let (pe_base, pe_path) = match maps::find_module_with_path(&maps, PE_NTDLL_SUFFIX) {
        Some(v) => v,
        None => return false,
    };

    let pe_bytes = match std::fs::read(pe_path) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let load_rva = match pe::find_export_rva(&pe_bytes, "LdrLoadDll") {
        Some(rva) => rva,
        None => {
            log("no LdrLoadDll export in PE ntdll");
            return false;
        }
    };
    let target = pe_base + load_rva as usize;
    // SAFETY: target is LdrLoadDll's address in the mapped PE ntdll.
    let prepared =
        match unsafe { PreparedDetour::prepare(target, hook_ldr_load_dll as *const () as usize) } {
            Some(prepared) => prepared,
            None => {
                log("detour preparation failed");
                return false;
            }
        };

    let trampoline = prepared.trampoline();
    TRAMPOLINE.store(trampoline, Ordering::Release);

    // SAFETY: install_trigger is serialized. The loader invokes this during
    // pre-initialization or its dedicated retry path, before publishing success.
    let detour = match unsafe { prepared.activate() } {
        Some(detour) => detour,
        None => {
            let _ = TRAMPOLINE.compare_exchange(trampoline, 0, Ordering::AcqRel, Ordering::Acquire);
            log("detour activation failed");
            return false;
        }
    };
    debug_assert_eq!(detour.trampoline, trampoline);

    log("LdrLoadDll detour installed");

    // Start the bridge worker from Unix context, before Wine enables syscall
    // user dispatch on its threads.
    crate::ipc::try_connect();

    if crate::loader_fix::enabled() {
        crate::loader_compat::initialize(pe_base, &pe_bytes);
        crate::forwarding::start();
        crate::suspend_guard::install(pe_base, &pe_bytes);
    }

    // Check if trigger DLL was already loaded before the detour
    if trigger::trigger_already_loaded(&maps) {
        mark_pending();
        log("trigger already loaded, pending pickup armed");
    }
    true
}

pub fn mark_pending() {
    PENDING.store(true, Ordering::Release);
}

/// Called from the LdrLoadDll hook inside a Unix scope. Reports module
/// observations and activates injection when a Steam trigger module appears.
pub fn on_ldr_load_dll(name: &[u16], base_address: *mut core::ffi::c_void, scope: &mut UnixScope) {
    let dll_name = dll_name_to_string(name);
    if !dll_name.is_empty() {
        crate::ipc::send_dll_loaded(&dll_name);
    }

    // Check for Denuvo DLL names in every loaded DLL.
    if pe::is_denuvo_dll_name(name) {
        log("Denuvo DLL name detected");
        crate::ipc::send_denuvo_detected();
    }

    // Scan PE sections of the loaded module for DRM indicators.
    if !base_address.is_null() {
        scan_loaded_pe(base_address);
    }

    // Runs on this PE thread, where the TEB is available.
    crate::loader_compat::repair_current_peb(scope);
    crate::loader_fix::on_module_loaded();

    let trigger_seen = trigger::is_trigger_name(name);
    let pending_pickup = PENDING.swap(false, Ordering::AcqRel);

    if trigger_seen || pending_pickup {
        // Ensure the asynchronous bridge transport exists before loading the DLL.
        crate::ipc::try_connect();
        load_helper_now(scope);
    }
}

fn dll_name_to_string(name: &[u16]) -> String {
    String::from_utf16_lossy(name)
        .trim_end_matches('\0')
        .to_owned()
}

fn scan_loaded_pe(base: *mut core::ffi::c_void) {
    const MAX_HEADER_READ: usize = 4096;
    let addr = base as usize;
    let readable = crate::maps::readable_span_at(addr).unwrap_or(0);
    if readable == 0 {
        return;
    }
    let len = readable.min(MAX_HEADER_READ);
    // SAFETY: reading within the verified mapping region of a loaded module.
    let header = unsafe { std::slice::from_raw_parts(addr as *const u8, len) };
    let sections = pe::section_names(header);
    for name in &sections {
        if pe::DENUVO_SECTIONS
            .iter()
            .any(|&ds| name.eq_ignore_ascii_case(ds))
        {
            log(&format!("Denuvo section detected: {name}"));
            crate::ipc::send_denuvo_detected();
            crate::ipc::send_pe_section(name);
        }
    }
}

fn load_helper_now(scope: &mut UnixScope) {
    if HELPER_LOADING.swap(true, Ordering::AcqRel) {
        return; // already loading/loaded
    }

    let dll_path = match std::env::var("VAPOR_FORGE_INJECT_DLL") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            log("VAPOR_FORGE_INJECT_DLL not set");
            HELPER_LOADING.store(false, Ordering::Release);
            return;
        }
    };

    log(&format!("loading DLL: {}", dll_path));

    let wine_path = trigger::linux_path_to_wine_nt(&dll_path);
    let tramp = TRAMPOLINE.load(Ordering::Acquire);
    if tramp == 0 {
        log("trampoline not available");
        HELPER_LOADING.store(false, Ordering::Release);
        return;
    }

    // SAFETY: calling the original LdrLoadDll through the trampoline.
    let orig: LdrLoadDllFn = unsafe { std::mem::transmute(tramp) };
    let mut us = UnicodeString {
        length: ((wine_path.len() - 1) * 2) as u16, // exclude NUL
        max_length: (wine_path.len() * 2) as u16,
        buffer: wine_path.as_ptr() as *mut u16,
    };
    let mut base: *mut core::ffi::c_void = std::ptr::null_mut();

    // SAFETY: orig is the relocated LdrLoadDll trampoline and all pointers live
    // through the call.
    let status = scope.call_pe(|| unsafe {
        orig(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut us,
            &mut base,
        )
    });
    if status == STATUS_SUCCESS {
        log("DLL loaded successfully");
        crate::ipc::send_dll_inject_result(true);
    } else {
        log(&format!("LdrLoadDll failed: 0x{:08X}", status));
        crate::ipc::send_dll_inject_result(false);
        HELPER_LOADING.store(false, Ordering::Release);
    }
}

/// The hook function called from Wine PE threads via the detour.
/// Uses `extern "win64"` (Microsoft x64 ABI) to match LdrLoadDll's
/// calling convention.
///
/// # Safety
/// Called from Wine's PE code. Must not panic (would unwind through PE stack).
unsafe extern "win64" fn hook_ldr_load_dll(
    search_path: *mut u16,
    dll_characteristics: *mut u32,
    dll_name: *mut UnicodeString,
    base_address: *mut *mut core::ffi::c_void,
) -> i32 {
    let tramp = TRAMPOLINE.load(Ordering::Acquire);
    if tramp == 0 {
        return -1;
    }

    // SAFETY: TRAMPOLINE is written by Detour::install with a valid
    // LdrLoadDll-compatible trampoline address before this hook is active.
    let orig: LdrLoadDllFn = unsafe { std::mem::transmute(tramp) };
    // SAFETY: the detour runs on the Wine PE thread that called LdrLoadDll.
    let mut scope = unsafe { UnixScope::enter() };
    // Wrap hook work in catch_unwind: a panic would unwind through PE frames.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::loader_compat::repair_current_peb(&mut scope);
    }));
    // A skipped DLL is answered with kernel32.dll (see skip_dlls).
    let mut stand_in_buffer = crate::skip_dlls::STAND_IN;
    let mut stand_in = UnicodeString {
        length: ((stand_in_buffer.len() - 1) * 2) as u16,
        max_length: (stand_in_buffer.len() * 2) as u16,
        buffer: stand_in_buffer.as_mut_ptr(),
    };
    // SAFETY: dll_name is checked for null; Wine provides a valid
    // UNICODE_STRING for the duration of the call.
    let skipped = (!dll_name.is_null() && crate::skip_dlls::enabled())
        .then(|| unsafe { (*dll_name).as_slice() })
        .filter(|name| crate::skip_dlls::is_skipped(name));
    let requested = if let Some(name) = skipped {
        log_args(format_args!(
            "skipped {} (answered with kernel32.dll)",
            String::from_utf16_lossy(name)
        ));
        &mut stand_in as *mut UnicodeString
    } else {
        dll_name
    };
    // SAFETY: The hook forwards LdrLoadDll's original arguments, or the
    // stand-in name that lives on this frame through the call, to the original
    // trampoline with the same ABI.
    let status = scope
        .call_pe(|| unsafe { orig(search_path, dll_characteristics, requested, base_address) });

    if status == STATUS_SUCCESS && !dll_name.is_null() {
        let base = if base_address.is_null() {
            std::ptr::null_mut()
        } else {
            // SAFETY: On STATUS_SUCCESS, LdrLoadDll initialized base_address
            // when the caller supplied a non-null out pointer.
            unsafe { *base_address }
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: dll_name is checked for null above. Wine provides a
            // valid UNICODE_STRING for the duration of the callback.
            let name = unsafe { (*dll_name).as_slice() };
            on_ldr_load_dll(name, base, &mut scope);
        }));
    }

    status
}

/// Fixed-size formatting target that truncates instead of allocating.
struct StackText<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackText<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> std::fmt::Write for StackText<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let take = s.len().min(N - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// Log formatted text without heap allocation, truncated to 256 bytes.
pub(crate) fn log_args(args: std::fmt::Arguments<'_>) {
    let mut text = StackText::<256>::new();
    let _ = std::fmt::Write::write_fmt(&mut text, args);
    log_bytes(text.as_bytes());
}

pub(crate) fn log(msg: &str) {
    log_bytes(msg.as_bytes());
}

fn log_bytes(msg: &[u8]) {
    static PATH: std::sync::OnceLock<std::ffi::CString> = std::sync::OnceLock::new();
    let path = PATH.get_or_init(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        std::ffi::CString::new(format!(
            "{home}/.config/vapor-forge/vapor-forge-proton-inject.log"
        ))
        .unwrap_or_else(|_| std::ffi::CString::new("/tmp/vapor-forge-proton-inject.log").unwrap())
    });

    const MAX_LOG_SIZE: libc::off_t = 512 * 1024;

    // SAFETY: all libc calls use the valid CString path or stack/string buffers,
    // and failures are handled by returning early or ignoring diagnostic output.
    unsafe {
        let fd = libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
            0o644,
        );
        if fd < 0 {
            return;
        }
        let pos = libc::lseek(fd, 0, libc::SEEK_END);
        if pos > MAX_LOG_SIZE {
            libc::ftruncate(fd, 0);
            libc::lseek(fd, 0, libc::SEEK_SET);
        }
        let pid = libc::getpid();
        let mut header = StackText::<48>::new();
        let _ = std::fmt::Write::write_fmt(
            &mut header,
            format_args!("[vapor-forge-proton-inject][{pid}] "),
        );
        libc::write(fd, header.as_bytes().as_ptr() as *const _, header.len);
        libc::write(fd, msg.as_ptr() as *const _, msg.len());
        libc::write(fd, b"\n".as_ptr() as *const _, 1);
        libc::close(fd);
    }
}
