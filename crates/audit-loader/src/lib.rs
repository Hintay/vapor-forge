#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(any(target_os = "linux", target_os = "macos"))]
use once_cell::sync::Lazy;
#[cfg(target_os = "linux")]
use vapor_forge_core::Lifecycle;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use vapor_forge_core::SteamModuleState;

#[cfg(target_os = "linux")]
static LIFECYCLE: Lazy<Lifecycle> = Lazy::new(Lifecycle::new);
#[cfg(any(target_os = "linux", target_os = "macos"))]
static STEAM_MODULES: Lazy<SteamModuleState> = Lazy::new(SteamModuleState::new);

#[cfg(target_os = "macos")]
mod macos_dyld;
#[cfg(target_os = "macos")]
mod macos_relaunch;

#[cfg(target_os = "linux")]
mod linux_audit {
    use core::ffi::{c_char, c_uint, c_void, CStr};
    use std::path::{Path, PathBuf};

    use vapor_forge_core::audit_list::without_own_audit_entries;
    use vapor_forge_diagnostics::{log_cstr, log_early};
    use vapor_forge_memory::is_steam_target_name;

    use super::{LIFECYCLE, STEAM_MODULES};

    const LAV_CURRENT: c_uint = 2;

    /// Every process started with LD_AUDIT, games included, runs these
    /// callbacks, and its stderr usually ends up in the journal. Per-object
    /// loader events are therefore written only when this variable is set.
    const AUDIT_TRACE_ENV: &str = "VAPOR_FORGE_AUDIT_TRACE";

    /// Set by the steamrt bootstrap for the client it re-executes.
    const STEAMRT_RECURSION_GUARD_ENV: &str = "STEAM_STEAMRT_RECURSION_GUARD";

    type Lmid = libc::c_long;

    fn audit_trace_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            std::env::var_os(AUDIT_TRACE_ENV).is_some_and(|value| !value.is_empty())
        })
    }

    fn trace(message: &str) {
        if audit_trace_enabled() {
            log_early(message);
        }
    }

    /// # Safety
    /// `value` must be null or a readable NUL-terminated C string.
    unsafe fn trace_cstr(prefix: &str, value: *const c_char) {
        if audit_trace_enabled() {
            // SAFETY: forwarded from the caller.
            unsafe { log_cstr(prefix, value) };
        }
    }

    #[repr(C)]
    struct LinkMap {
        l_addr: usize,
        l_name: *mut c_char,
        l_ld: *mut c_void,
        l_next: *mut LinkMap,
        l_prev: *mut LinkMap,
    }

    #[no_mangle]
    pub extern "C" fn la_version(version: c_uint) -> c_uint {
        // Every process Steam starts inherits LD_AUDIT, but the hooks only
        // live in the Steam executable. Returning 0 makes ld.so unload the
        // module, so other processes get no audit callbacks. The variable
        // itself stays in their environment and still reaches the client
        // through Steam's launcher chain.
        if version == 0 {
            return 0;
        }
        if !is_steam_client_process() {
            if is_launcher_service_process() {
                remove_own_entries_for_launcher_service();
            }
            return 0;
        }
        LIFECYCLE.mark_version_seen();
        trace("la_version");
        LAV_CURRENT.min(version)
    }

    #[no_mangle]
    pub unsafe extern "C" fn la_objsearch(
        name: *const c_char,
        _cookie: *mut usize,
        _flag: c_uint,
    ) -> *mut c_char {
        // SAFETY: glibc passes a valid C string for the object name.
        unsafe { trace_cstr("la_objsearch", name) };
        name.cast_mut()
    }

    #[no_mangle]
    pub unsafe extern "C" fn la_objopen(
        map: *mut c_void,
        _lmid: Lmid,
        _cookie: *mut usize,
    ) -> c_uint {
        LIFECYCLE.mark_object_seen();

        if map.is_null() {
            trace("la_objopen: <null link_map>");
        } else {
            let map = map.cast::<LinkMap>();
            // SAFETY: glibc calls la_objopen with a valid link_map pointer.
            let name = unsafe { (*map).l_name };
            // SAFETY: link_map.l_name is a loader-owned C string.
            unsafe { trace_cstr("la_objopen", name) };

            // SAFETY: bounded read of loader-owned C string.
            let module_name = unsafe { bounded_cstr_to_string(name, 4096) };
            if audit_trace_enabled() && module_name.as_deref().is_some_and(is_steam_target_name) {
                log_early("la_objopen: Steam target module observed");
            }
            let target_kind = module_name
                .as_deref()
                .and_then(|n| STEAM_MODULES.mark_seen_by_name(n));

            if let Some(kind) = target_kind {
                if audit_trace_enabled() {
                    log_early(&format!("la_objopen: marked {} seen", kind.as_str()));
                }
                // Don't install from la_objopen because relocations aren't complete.
                // la_activity(LA_ACT_CONSISTENT) will fire after dlmopen finishes.
            }
        }

        0
    }

    #[no_mangle]
    pub extern "C" fn la_preinit(_cookie: *mut usize) {
        LIFECYCLE.mark_ready_for_heavy_init();
        trace("la_preinit: ready for heavy init");
        // Do not install hooks here. Even if steamclient is already mapped,
        // relocations may not be complete. la_activity(LA_ACT_CONSISTENT)
        // is the reliable signal that all pending relocations are done.

        // The client copies its environment for the processes it starts
        // before it loads its modules, so the entries have to go before its
        // main runs, while it is still single-threaded. The steamrt bootstrap
        // is a `steam` binary too and must pass them on to the client it
        // re-executes.
        if !is_steamrt_bootstrap() {
            remove_own_entries_for_client();
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn la_objclose(_cookie: *mut usize) -> c_uint {
        LIFECYCLE.mark_closing();
        0
    }

    /// Called by the dynamic linker when the link map reaches a consistent state.
    /// LA_ACT_CONSISTENT (1) fires after dlmopen completes all relocations.
    #[no_mangle]
    pub extern "C" fn la_activity(_cookie: *mut usize, flag: c_uint) {
        const LA_ACT_CONSISTENT: c_uint = 1;
        if flag != LA_ACT_CONSISTENT || !LIFECYCLE.has_reached_ready_for_heavy_init() {
            return;
        }
        let steamclient_seen = STEAM_MODULES.steamclient_seen();
        let steamui_seen = STEAM_MODULES.steamui_seen();
        if !steamclient_seen && !steamui_seen {
            return;
        }
        use vapor_forge_hooks::{ensure_runtime_initialized, install_hook_batch, HookBatch};

        if !ensure_runtime_initialized() {
            log_early("la_activity: runtime initialization rejected; hooks disabled");
            return;
        }
        if steamclient_seen {
            install_hook_batch(HookBatch::SteamClient);
        }
        if steamui_seen {
            install_hook_batch(HookBatch::SteamUi);
        }
    }

    fn remove_own_entries_for_client() {
        match remove_own_audit_entries() {
            Removal::Unchanged => {}
            Removal::Removed => log_early("audit: removed Vapor Forge from inherited LD_AUDIT"),
            Removal::Failed => log_early("audit: failed to remove Vapor Forge from LD_AUDIT"),
        }
    }

    /// pressure-vessel's launcher service starts on the bootstrap's side of
    /// the container and runs what the client asks to run outside it: games,
    /// Proton's shader and prefix tasks, system helpers. It is not on the way
    /// to the client, so it drops the entries for everything it starts.
    fn remove_own_entries_for_launcher_service() {
        match remove_own_audit_entries() {
            Removal::Unchanged => {}
            Removal::Removed => {
                trace("audit: removed Vapor Forge from the launcher service's LD_AUDIT")
            }
            Removal::Failed => log_early(
                "audit: failed to remove Vapor Forge from the launcher service's LD_AUDIT",
            ),
        }
    }

    enum Removal {
        Unchanged,
        Removed,
        Failed,
    }

    /// Take this library's entries out of LD_AUDIT, keeping other audit
    /// libraries.
    ///
    /// This module's libc is a separate copy whose environment starts out as
    /// the same array, holding the same strings, as the process's own libc.
    /// The value is shortened in place inside its existing string, so the
    /// process sees the change even after its libc has moved the array. A
    /// value left empty is then unset, which reaches the process while the
    /// array is still shared; an empty LD_AUDIT loads nothing either way.
    fn remove_own_audit_entries() -> Removal {
        // SAFETY: the key is a static C string. Called from la_version or
        // la_preinit, before the process's main runs and while it has one
        // thread, so nothing else reads or writes the environment.
        let value = unsafe { libc::getenv(c"LD_AUDIT".as_ptr()) };
        if value.is_null() {
            return Removal::Unchanged;
        }
        // SAFETY: getenv returned a NUL-terminated string in the environment.
        let current = unsafe { CStr::from_ptr(value) }.to_bytes();
        let kept = without_own_audit_entries(current);
        if kept == current {
            return Removal::Unchanged;
        }
        // SAFETY: `kept` is no longer than the current value, so it and its
        // terminator fit in the writable environment string getenv points
        // into. The single-threaded contract above still holds.
        unsafe {
            core::ptr::copy_nonoverlapping(kept.as_ptr(), value.cast::<u8>(), kept.len());
            *value.add(kept.len()) = 0;
        }
        if kept.is_empty() {
            // SAFETY: as above.
            if unsafe { libc::unsetenv(c"LD_AUDIT".as_ptr()) } != 0 {
                return Removal::Failed;
            }
        }
        Removal::Removed
    }

    fn current_executable() -> Option<&'static Path> {
        static EXECUTABLE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
        EXECUTABLE
            .get_or_init(|| std::fs::read_link("/proc/self/exe").ok())
            .as_deref()
    }

    /// Whether this process runs the Steam client executable. Launcher scripts
    /// are named `steam` too; their executed image is the interpreter, so
    /// /proc/self/exe excludes them.
    fn is_steam_client_process() -> bool {
        current_executable().is_some_and(is_steam_executable_path)
    }

    fn is_launcher_service_process() -> bool {
        current_executable().is_some_and(is_launcher_service_path)
    }

    /// The steamrt bootstrap runs from a `steamrt*` directory and re-executes
    /// the same binary as the client with its recursion guard set.
    fn is_steamrt_bootstrap() -> bool {
        let guarded =
            std::env::var_os(STEAMRT_RECURSION_GUARD_ENV).is_some_and(|value| !value.is_empty());
        !guarded && current_executable().is_some_and(is_steamrt_path)
    }

    fn is_steam_executable_path(path: &Path) -> bool {
        path.file_name().is_some_and(|name| name == "steam")
    }

    fn is_steamrt_path(path: &Path) -> bool {
        path.parent()
            .and_then(Path::file_name)
            .is_some_and(|dir| dir.as_encoded_bytes().starts_with(b"steamrt"))
    }

    /// The service is installed as `steam-runtime-launcher-service` and, in the
    /// pressure-vessel runtime, as a per-architecture
    /// `<multiarch tuple>-srt-launcher-service`.
    fn is_launcher_service_path(path: &Path) -> bool {
        path.file_name().is_some_and(|name| {
            name == "steam-runtime-launcher-service"
                || name.as_encoded_bytes().ends_with(b"-srt-launcher-service")
        })
    }

    unsafe fn bounded_cstr_to_string(ptr: *const c_char, max_len: usize) -> Option<String> {
        if ptr.is_null() {
            return None;
        }

        let mut len = 0usize;
        while len < max_len {
            // SAFETY: Caller provides a loader-owned C string pointer. Reads are
            // bounded so this helper does not walk arbitrary memory forever.
            let byte = unsafe { *ptr.add(len).cast::<u8>() };
            if byte == 0 {
                break;
            }
            len += 1;
        }

        if len == 0 || len == max_len {
            return None;
        }

        // SAFETY: The byte range was checked above up to the first NUL byte.
        let bytes = unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) };
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    #[cfg(test)]
    mod tests {
        use std::path::Path;

        use super::{is_launcher_service_path, is_steam_executable_path, is_steamrt_path};

        #[test]
        fn identifies_the_steam_client_executable() {
            let is_client = |path: &str| is_steam_executable_path(Path::new(path));
            assert!(is_client("/home/deck/.local/share/Steam/ubuntu12_32/steam"));
            assert!(is_client("/home/deck/.local/share/Steam/steamrt64/steam"));
            assert!(is_client("steam"));
            assert!(!is_client("/usr/bin/steam.sh"));
            assert!(!is_client("/usr/bin/steamwebhelper"));
            assert!(!is_client(
                "/home/deck/.local/share/Steam/steamrt64/steamwebhelper"
            ));
        }

        #[test]
        fn identifies_the_steamrt_directories() {
            let in_steamrt = |path: &str| is_steamrt_path(Path::new(path));
            assert!(in_steamrt("/home/deck/.local/share/Steam/steamrt64/steam"));
            assert!(in_steamrt(
                "/home/deck/.local/share/Steam/steamrtarm64/steam"
            ));
            assert!(!in_steamrt(
                "/home/deck/.local/share/Steam/ubuntu12_32/steam"
            ));
            assert!(!in_steamrt("steam"));
        }

        #[test]
        fn identifies_the_launcher_service() {
            let is_service = |path: &str| is_launcher_service_path(Path::new(path));
            assert!(is_service(
                "/home/deck/.local/share/Steam/steamrt64/pv-runtime/steam-runtime-steamrt/\
                 pressure-vessel/libexec/steam-runtime-tools-0/x86_64-linux-gnu-srt-launcher-service"
            ));
            assert!(is_service(
                "/usr/libexec/steam-runtime-tools-0/i386-linux-gnu-srt-launcher-service"
            ));
            assert!(is_service(
                "/home/deck/.local/share/Steam/ubuntu12_32/steam-runtime/amd64/usr/bin/\
                 steam-runtime-launcher-service"
            ));
            assert!(!is_service(
                "/home/deck/.local/share/Steam/steamrt64/pv-runtime/steam-runtime-steamrt/\
                 pressure-vessel/bin/steam-runtime-launch-client"
            ));
            assert!(!is_service(
                "/usr/libexec/steam-runtime-tools-0/x86_64-linux-gnu-srt-bwrap"
            ));
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod host_stub {
    #[allow(dead_code)]
    pub fn audit_loader_host_stub() {}
}
