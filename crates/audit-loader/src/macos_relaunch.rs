//! Keeps Vapor Forge across Steam's own restart after an update.
//!
//! The client restarts itself with
//! `posix_spawn("/bin/sh", ["-c", "sleep 1; open -n <app> --args ..."])`.
//! That goes through LaunchServices, and `/bin/sh` drops `DYLD_*` variables,
//! so the restarted client would run without the library. When the client
//! was started by the Vapor Forge launcher, which names itself in
//! `VAPOR_FORGE_LAUNCHER`, the restart opens the launcher instead and keeps
//! Steam's arguments, led by [`RESTART_FLAG`] so the launcher waits for this
//! client to exit before starting the next one with the library.

use core::ffi::{c_char, c_int, c_void, CStr};
use std::ffi::CString;
use std::sync::OnceLock;

use vapor_forge_diagnostics::log_early;

/// The launcher's bundle path, read before the environment is cleared.
static LAUNCHER: OnceLock<String> = OnceLock::new();

const LAUNCHER_ENV: &CStr = c"VAPOR_FORGE_LAUNCHER";
const RESTART_PREFIX: &str = "sleep 1; open -n";
const ARGS_MARKER: &str = " --args";
/// Tells the launcher the client is restarting itself. The launcher removes
/// it from the client's arguments.
const RESTART_FLAG: &str = "--vapor-forge-restart";

/// Record the launcher that started this client.
pub(super) fn remember_launcher() {
    let Some(path) = std::env::var_os("VAPOR_FORGE_LAUNCHER") else {
        return;
    };
    let Some(path) = path.to_str().filter(|path| !path.is_empty()) else {
        return;
    };
    if LAUNCHER.set(path.to_owned()).is_ok() {
        log_early(&format!("dyld: restarts go through the launcher at {path}"));
    }
}

/// Stop child processes from seeing the launcher variable.
pub(super) fn clear_launcher_env() {
    // SAFETY: removing a variable only affects processes spawned later.
    unsafe { libc::unsetenv(LAUNCHER_ENV.as_ptr()) };
}

/// The restart command with the opened application replaced by `launcher`,
/// or `None` when `command` is not Steam's restart.
fn redirect_restart(command: &str, launcher: &str) -> Option<String> {
    let rest = command.strip_prefix(RESTART_PREFIX)?;
    let app_end = rest.find(ARGS_MARKER).unwrap_or(rest.len());
    if rest[..app_end].trim().is_empty() {
        return None;
    }
    let quoted = format!("'{}'", launcher.replace('\'', r"'\''"));
    let arguments = rest[app_end..]
        .strip_prefix(ARGS_MARKER)
        .unwrap_or_default();
    Some(format!(
        "{RESTART_PREFIX} {quoted}{ARGS_MARKER} {RESTART_FLAG}{arguments}"
    ))
}

#[repr(C)]
struct Interpose {
    replacement: *const c_void,
    original: *const c_void,
}

// SAFETY: both fields are addresses of functions, read only by dyld.
unsafe impl Sync for Interpose {}

#[used]
#[link_section = "__DATA,__interpose"]
static INTERPOSE_POSIX_SPAWN: Interpose = Interpose {
    replacement: posix_spawn as *const c_void,
    original: libc::posix_spawn as *const c_void,
};

/// Steam's calls to `posix_spawn` land here; calls made from this image
/// reach the real function.
unsafe extern "C" fn posix_spawn(
    pid: *mut libc::pid_t,
    path: *const c_char,
    file_actions: *const libc::posix_spawn_file_actions_t,
    attributes: *const libc::posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    // SAFETY: the arguments are Steam's, forwarded as received or with one
    // argument replaced by a string that outlives the call.
    unsafe {
        if let Some(command) = restart_through_launcher(path, argv) {
            let replaced = [
                *argv,
                *argv.add(1),
                command.as_ptr().cast_mut(),
                core::ptr::null_mut(),
            ];
            log_early(&format!(
                "dyld: restart redirected: {}",
                command.to_string_lossy()
            ));
            return libc::posix_spawn(pid, path, file_actions, attributes, replaced.as_ptr(), envp);
        }
        libc::posix_spawn(pid, path, file_actions, attributes, argv, envp)
    }
}

/// The replacement `-c` command when this spawn is Steam's restart.
///
/// # Safety
/// `path` and `argv` must be valid for `posix_spawn`.
unsafe fn restart_through_launcher(
    path: *const c_char,
    argv: *const *mut c_char,
) -> Option<CString> {
    let launcher = LAUNCHER.get()?;
    if path.is_null() || argv.is_null() {
        return None;
    }
    // SAFETY: posix_spawn's path and argv are NUL-terminated strings, and
    // argv is NULL-terminated, so each element is read only after the
    // previous one was non-null.
    unsafe {
        if CStr::from_ptr(path) != c"/bin/sh" {
            return None;
        }
        let shell = *argv;
        let flag = if shell.is_null() {
            core::ptr::null_mut()
        } else {
            *argv.add(1)
        };
        if flag.is_null() || CStr::from_ptr(flag) != c"-c" {
            return None;
        }
        let command = *argv.add(2);
        if command.is_null() || !(*argv.add(3)).is_null() {
            return None;
        }
        let command = CStr::from_ptr(command).to_str().ok()?;
        CString::new(redirect_restart(command, launcher)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::redirect_restart;

    const LAUNCHER: &str = "/Applications/Vapor Forge Steam.app";

    #[test]
    fn replaces_the_opened_application_and_keeps_the_arguments() {
        assert_eq!(
            redirect_restart(
                "sleep 1; open -n \"/Users/u/Library/Application Support/Steam/Steam.AppBundle/Steam\" --args -noarchrestart -foo",
                LAUNCHER,
            )
            .as_deref(),
            Some("sleep 1; open -n '/Applications/Vapor Forge Steam.app' --args --vapor-forge-restart -noarchrestart -foo")
        );
        assert_eq!(
            redirect_restart("sleep 1; open -n /Applications/Steam.app", LAUNCHER).as_deref(),
            Some("sleep 1; open -n '/Applications/Vapor Forge Steam.app' --args --vapor-forge-restart")
        );
    }

    #[test]
    fn quotes_the_launcher_path_for_the_shell() {
        assert_eq!(
            redirect_restart("sleep 1; open -n /x --args -a", "/tmp/it's.app").as_deref(),
            Some(r"sleep 1; open -n '/tmp/it'\''s.app' --args --vapor-forge-restart -a")
        );
    }

    #[test]
    fn leaves_other_commands_alone() {
        assert_eq!(redirect_restart("launchctl load x", LAUNCHER), None);
        assert_eq!(
            redirect_restart("sleep 1; open -n --args -x", LAUNCHER),
            None
        );
    }
}
