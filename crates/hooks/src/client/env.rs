use core::ffi::{c_char, c_void};

use tracing::warn;
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_targets::names;

use vapor_forge_hook_engine::original::detour_or_return;

use super::install::config;

// ---------------------------------------------------------------------------
// Function type aliases
// ---------------------------------------------------------------------------

// CUser::SpawnProcess: launches a game. On x86_64 SysV, this/exe/command/dir/
// CGameID/extra are register args and later flags stay on the native ABI stack.
// pCommandLine contains user launch options.
pub(crate) type SpawnProcessFn = unsafe extern "C" fn(
    *mut c_void,   // this (CUser)
    *const c_char, // pExePath
    *const c_char, // pCommandLine
    *const c_char, // pWorkingDir
    *mut c_void,   // pGameID (CGameID*)
    *const c_char, // pExtraString
    u32,           // flags1
    u32,           // flags2
    u32,           // launchSource
    u32,           // flags3
    *mut u32,      // pPID
) -> i32;

// ---------------------------------------------------------------------------
// Static state
// ---------------------------------------------------------------------------

pub(crate) static mut SPAWN_PROCESS_DETOUR: Option<Detour<SpawnProcessFn>> = None;

// ---------------------------------------------------------------------------
// Hook replacement functions -- CUser::SpawnProcess (flag evaluation)
// ---------------------------------------------------------------------------

pub(crate) unsafe extern "C" fn hk_spawn_process(
    this: *mut c_void,
    exe_path: *const c_char,
    command_line: *const c_char,
    working_dir: *const c_char,
    game_id: *mut c_void,
    extra: *const c_char,
    flags1: u32,
    flags2: u32,
    launch_source: u32,
    flags3: u32,
    p_pid: *mut u32,
) -> i32 {
    let original = detour_or_return!(names::SPAWN_PROCESS, SPAWN_PROCESS_DETOUR, -1);
    if !crate::capability::is_ready(crate::capability::Capability::LaunchEnvironment) {
        // SAFETY: forwards Steam's untouched launch arguments.
        return unsafe {
            original(
                this,
                exe_path,
                command_line,
                working_dir,
                game_id,
                extra,
                flags1,
                flags2,
                launch_source,
                flags3,
                p_pid,
            )
        };
    }
    // Extract AppId from CGameID (low 24 bits).
    if !game_id.is_null() {
        // SAFETY: game_id is a non-null CGameID pointer supplied by Steam.
        let raw = unsafe { *(game_id as *const u32) };
        let app_id = AppId(raw & 0x00FF_FFFF);

        // Read command line for flag evaluation
        let launch_opts = if !command_line.is_null() {
            // SAFETY: command_line is a non-null C string supplied by Steam.
            unsafe { bounded_cstr_to_string(command_line, 4096) }
        } else {
            String::new()
        };

        let cfg = config();
        if !cfg.app_avatar.rules.is_empty() {
            vapor_forge_features::app_avatar::on_launch_app(
                app_id,
                &cfg.app_avatar.rules,
                &launch_opts,
            );
        }
        // Windows games get their libraries when they handshake with Steam.
        #[cfg(windows)]
        super::game_inject::note_launch(app_id, &launch_opts);
        // Library injection writes the Linux loader environment, which a
        // Windows game does not read.
        #[cfg(not(windows))]
        if vapor_forge_features::library_inject::section_is_active(&cfg.library_inject) {
            vapor_forge_features::library_inject::on_launch_section(
                app_id,
                &cfg.library_inject,
                &launch_opts,
            );
        }
    }

    // SAFETY: forwards Steam's launch arguments after recording the configured flags.
    unsafe {
        original(
            this,
            exe_path,
            command_line,
            working_dir,
            game_id,
            extra,
            flags1,
            flags2,
            launch_source,
            flags3,
            p_pid,
        )
    }
}

/// Bounded read of a C string into a Rust String.
unsafe fn bounded_cstr_to_string(ptr: *const c_char, max_len: usize) -> String {
    let mut len = 0usize;
    while len < max_len {
        // SAFETY: caller guarantees ptr is readable through its NUL terminator;
        // max_len provides an additional upper bound.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 {
        return String::new();
    }
    // SAFETY: the loop above just read the complete [0, len) range.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    String::from_utf8_lossy(bytes).into_owned()
}

// ---------------------------------------------------------------------------
// Helper resolution
// ---------------------------------------------------------------------------

const PROTON_HELPER_NAME: &str = "libvapor_forge_proton_inject.so";

/// Resolve the 64-bit proton inject helper path.
/// Priority: config override > same dir as our .so > /usr/lib > /usr/lib64.
pub(crate) fn resolve_helper_path(configured: &str) -> Option<String> {
    if !configured.is_empty() {
        let p = std::path::Path::new(configured);
        if p.exists() {
            return Some(configured.to_owned());
        }
        warn!(
            path = configured,
            "library_inject: configured helper_path not found"
        );
    }

    // Same directory as our own .so
    if let Some(dir) = own_library_dir() {
        let candidate = std::path::Path::new(&dir).join(PROTON_HELPER_NAME);
        if candidate.exists() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }

    // Standard system paths (helper is 64-bit)
    for dir in ["/usr/lib", "/usr/lib64"] {
        let candidate = std::path::Path::new(dir).join(PROTON_HELPER_NAME);
        if candidate.exists() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }

    None
}

/// Get the directory containing the vapor-forge module.
pub(crate) fn own_library_dir() -> Option<String> {
    crate::platform::own_library_dir().map(|dir| dir.to_string_lossy().into_owned())
}
