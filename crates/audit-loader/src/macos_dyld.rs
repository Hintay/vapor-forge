//! macOS entry point, loaded through `DYLD_INSERT_LIBRARIES`.
//!
//! An image initializer registers a dyld add-image callback. dyld runs the
//! callback for every image already loaded and then for each new one after
//! its fixups are applied and before its initializers run, the same point
//! LD_AUDIT's consistent-state notification gives on Linux, so hooks are
//! installed from the callback that reports a Steam module.

use core::ffi::{c_char, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

use vapor_forge_diagnostics::log_early;

use super::STEAM_MODULES;

extern "C" {
    fn _dyld_register_func_for_add_image(callback: extern "C" fn(*const c_void, isize));
    fn _NSGetExecutablePath(buf: *mut c_char, bufsize: *mut u32) -> i32;
}

#[used]
#[link_section = "__DATA,__mod_init_func"]
static INITIALIZER: extern "C" fn() = initialize;

extern "C" fn initialize() {
    if !is_steam_client_process() {
        return;
    }
    log_early("dyld: loaded into the Steam client");
    super::macos_relaunch::remember_launcher();
    // SAFETY: registering a callback with the expected signature; it stays
    // valid for the process lifetime because this image is never unloaded.
    unsafe { _dyld_register_func_for_add_image(on_add_image) };
}

extern "C" fn on_add_image(header: *const c_void, _slide: isize) {
    let mut info = core::mem::MaybeUninit::<libc::Dl_info>::zeroed();
    // SAFETY: `header` is a loaded image's header; dladdr fills `info`.
    if unsafe { libc::dladdr(header, info.as_mut_ptr()) } == 0 {
        return;
    }
    // SAFETY: dladdr succeeded, so `info` is initialized.
    let info = unsafe { info.assume_init() };
    if info.dli_fname.is_null() {
        return;
    }
    // SAFETY: dladdr returns a loader-owned NUL-terminated path.
    let path = unsafe { core::ffi::CStr::from_ptr(info.dli_fname) }.to_string_lossy();
    let Some(kind) = STEAM_MODULES.mark_seen_by_name(&path) else {
        return;
    };
    log_early(&format!("dyld: {} loaded", kind.as_str()));
    clear_insert_env_for_children();
    install_hooks();
}

fn install_hooks() {
    use vapor_forge_hooks::{
        ensure_runtime_initialized, install_hook_batch, is_hook_batch_finished, HookBatch,
    };

    if !ensure_runtime_initialized() {
        log_early("dyld: runtime initialization rejected; hooks disabled");
        return;
    }
    let steamclient_seen = STEAM_MODULES.steamclient_seen();
    let steamui_seen = STEAM_MODULES.steamui_seen();
    if steamclient_seen {
        install_hook_batch(HookBatch::SteamClient);
    }
    if steamui_seen {
        install_hook_batch(HookBatch::SteamUi);
    }
    let steamclient_finished = !steamclient_seen || is_hook_batch_finished(HookBatch::SteamClient);
    let steamui_finished = !steamui_seen || is_hook_batch_finished(HookBatch::SteamUi);
    if steamclient_finished && steamui_finished {
        vapor_forge_hooks::restore_trampoline_pages_rx();
    }
}

/// Stop child processes (web helpers, games) from inheriting the injection.
/// Cleared only once Steam's own libraries load, so a client that re-executes
/// itself during bootstrap still carries the variable.
fn clear_insert_env_for_children() {
    static CLEARED: AtomicBool = AtomicBool::new(false);
    if CLEARED.swap(true, Ordering::AcqRel) {
        return;
    }
    // SAFETY: this image is already loaded, so removing the variable only
    // affects processes spawned from now on.
    if unsafe { libc::unsetenv(c"DYLD_INSERT_LIBRARIES".as_ptr()) } == 0 {
        log_early("dyld: cleared inherited DYLD_INSERT_LIBRARIES");
    }
    super::macos_relaunch::clear_launcher_env();
}

fn is_steam_client_process() -> bool {
    let mut buf = [0 as c_char; 4096];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` bytes; the call NUL-terminates on success.
    if unsafe { _NSGetExecutablePath(buf.as_mut_ptr(), &mut len) } != 0 {
        return false;
    }
    // SAFETY: NUL-terminated on success.
    let path = unsafe { core::ffi::CStr::from_ptr(buf.as_ptr()) };
    is_steam_executable_path(&path.to_string_lossy())
}

fn is_steam_executable_path(path: &str) -> bool {
    path.rsplit('/').next() == Some("steam_osx")
}

#[cfg(test)]
mod tests {
    use super::is_steam_executable_path;

    #[test]
    fn identifies_the_steam_client_executable() {
        assert!(is_steam_executable_path(
            "/Users/u/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/steam_osx"
        ));
        assert!(!is_steam_executable_path(
            "/Users/u/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/Frameworks/Steam Helper.app/Contents/MacOS/Steam Helper"
        ));
        assert!(!is_steam_executable_path(
            "/Applications/Steam.app/Contents/MacOS/steam_osx.sh"
        ));
    }
}
