//! The game's spawn environment on Linux and macOS: `BuildSpawnEnvBlock`
//! builds the child's environment, and its `SetEnvString` writer is detoured
//! so native libraries reach the loader's preload variable.

use core::ffi::{c_char, c_void};

use tracing::{debug, info, warn};
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_hook_engine::original::detour_or_return;
use vapor_forge_targets::names;

use super::env::resolve_helper_path;
use super::install::{config, IPC_SERVER};
use crate::module_targets::ModuleTargets;

// ---------------------------------------------------------------------------
// Function type aliases
// ---------------------------------------------------------------------------

// Library injection: BuildSpawnEnvBlock builds the child process env block for
// a game launch. CGameID is passed by pointer and is 8 bytes on both i686 and
// x86_64: low 24 bits = AppId, byte 3 = type (2 = app).
pub(crate) type BuildSpawnEnvBlockFn = unsafe extern "C" fn(
    *mut c_void,   // CGameID*
    *const c_char, // pExePath
    *const c_char, // pWorkingDir
    *mut c_void,   // pLaunchOptionsOrContext
    u32,           // flags
    *mut c_void,   // pSomething
    *mut c_void,   // pEnvMap
    *mut c_void,   // pContext
) -> i32;

// SetEnvString(pEnvMap, key, value): the helper that writes into the env map
// built by BuildSpawnEnvBlock.
pub(crate) type SetEnvStringFn = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char);

// Builds from 1790380355 on take two more: a mode flag, and the separator used
// when the flag asks to append. Steam passes 0 and ':' at every call site.
pub(crate) type SetEnvStringSepFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, u32, u32);

// ---------------------------------------------------------------------------
// Static state
// ---------------------------------------------------------------------------

pub(crate) static mut BUILD_SPAWN_ENV_DETOUR: Option<Detour<BuildSpawnEnvBlockFn>> = None;
pub(crate) static mut SET_ENV_STRING_FN: Option<SetEnvStringFn> = None;
pub(crate) static mut SET_ENV_STRING_SEP_FN: Option<SetEnvStringSepFn> = None;
pub(crate) static mut SET_ENV_STRING_DETOUR: Option<Detour<SetEnvStringFn>> = None;
pub(crate) static mut SET_ENV_STRING_SEP_DETOUR: Option<Detour<SetEnvStringSepFn>> = None;

/// The variable the dynamic loader preloads libraries from.
#[cfg(not(target_os = "macos"))]
const PRELOAD_KEY: &std::ffi::CStr = c"LD_PRELOAD";
#[cfg(target_os = "macos")]
const PRELOAD_KEY: &std::ffi::CStr = c"DYLD_INSERT_LIBRARIES";

/// Mode of the writer call that stores Steam's own preload list: a plain
/// write on Linux, the separator-joined mode for the overlay on macOS.
#[cfg(not(target_os = "macos"))]
const PRELOAD_WRITE_MODE: u32 = 0;
#[cfg(target_os = "macos")]
const PRELOAD_WRITE_MODE: u32 = 3;

/// Writer mode that removes the key from the child's environment. Launches
/// that go through pressure-vessel's launcher service start from that
/// service's environment and apply the map on top as set/unset edits, so a
/// key missing from the map keeps the service's value.
#[cfg(not(target_os = "macos"))]
const UNSET_MODE: u32 = 1;

// Native libraries to merge into the preload value Steam writes while the
// tagged env map's BuildSpawnEnvBlock call is active.
static PENDING_PRELOAD: std::sync::Mutex<Option<(usize, Vec<String>)>> =
    std::sync::Mutex::new(None);

/// The env-map writer in whichever calling convention this build uses.
#[derive(Clone, Copy)]
pub(crate) enum EnvWriter {
    KeyValue(SetEnvStringFn),
    KeyValueSeparator(SetEnvStringSepFn),
}

impl EnvWriter {
    /// Write one entry.
    ///
    /// # Safety
    /// `map` must be Steam's live env map and both strings NUL-terminated for
    /// the duration of the call.
    unsafe fn write(self, map: *mut c_void, key: *const c_char, value: *const c_char) {
        match self {
            // SAFETY: the caller's contract.
            Self::KeyValue(write) => unsafe { write(map, key, value) },
            // SAFETY: the caller's contract. The trailing pair mirrors Steam's
            // own call sites, which all ask for a plain write with the path
            // separator.
            Self::KeyValueSeparator(write) => unsafe {
                write(
                    map,
                    key,
                    value,
                    0,
                    vapor_forge_targets::unix::env_writer::PATH_SEPARATOR,
                )
            },
        }
    }

    /// Remove `key` from the child's environment, a value inherited by
    /// whatever starts the child included. The three-argument writer has no
    /// removal mode and sets the value empty instead.
    ///
    /// # Safety
    /// `map` must be Steam's live env map and `key` NUL-terminated for the
    /// duration of the call.
    #[cfg(not(target_os = "macos"))]
    unsafe fn unset(self, map: *mut c_void, key: *const c_char) {
        match self {
            // SAFETY: the caller's contract; the value is a static C string.
            Self::KeyValue(write) => unsafe { write(map, key, c"".as_ptr()) },
            // SAFETY: the caller's contract. The writer accepts a null value
            // in this mode only.
            Self::KeyValueSeparator(write) => unsafe {
                write(
                    map,
                    key,
                    core::ptr::null(),
                    UNSET_MODE,
                    vapor_forge_targets::unix::env_writer::PATH_SEPARATOR,
                )
            },
        }
    }
}

/// Writer for the env map: the trampoline when the detour is installed, the raw
/// resolved function otherwise.
fn env_writer() -> Option<EnvWriter> {
    // SAFETY: installation publishes every slot before any hook can run.
    unsafe {
        if (*std::ptr::addr_of!(SET_ENV_STRING_DETOUR)).is_some() {
            return vapor_forge_hook_engine::original::original_detour(
                names::SET_ENV_STRING,
                std::ptr::addr_of!(SET_ENV_STRING_DETOUR),
            )
            .map(EnvWriter::KeyValue);
        }
        if (*std::ptr::addr_of!(SET_ENV_STRING_SEP_DETOUR)).is_some() {
            return vapor_forge_hook_engine::original::original_detour(
                names::SET_ENV_STRING,
                std::ptr::addr_of!(SET_ENV_STRING_SEP_DETOUR),
            )
            .map(EnvWriter::KeyValueSeparator);
        }
        if let Some(write) = *std::ptr::addr_of!(SET_ENV_STRING_FN) {
            return Some(EnvWriter::KeyValue(write));
        }
        (*std::ptr::addr_of!(SET_ENV_STRING_SEP_FN)).map(EnvWriter::KeyValueSeparator)
    }
}

// ---------------------------------------------------------------------------
// Hook replacement functions: SetEnvString (LD_PRELOAD merge)
// ---------------------------------------------------------------------------

/// Steam composes the child's LD_PRELOAD from its own environment plus the
/// overlay renderers and writes it after the launch hooks ran, which discards
/// anything stored in the map earlier. Prepend the pending native libraries.
/// The value Steam should write instead, when this write is the LD_PRELOAD one
/// for a launch that has native libraries pending.
///
/// # Safety
/// `key` and `value` must be null or NUL-terminated for the duration of the call.
unsafe fn merged_preload(
    env_map: *mut c_void,
    key: *const c_char,
    value: *const c_char,
) -> Option<std::ffi::CString> {
    if key.is_null() || value.is_null() {
        return None;
    }
    // SAFETY: Steam passes NUL-terminated strings for the duration of the call.
    let is_preload = unsafe { std::ffi::CStr::from_ptr(key) } == PRELOAD_KEY;
    if !is_preload {
        return None;
    }
    let (map, libs) = PENDING_PRELOAD
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or(None)?;
    if map != env_map as usize {
        return None;
    }
    // SAFETY: value is a live NUL-terminated string from Steam.
    let steam_value = unsafe { std::ffi::CStr::from_ptr(value) }
        .to_string_lossy()
        .into_owned();
    let merged = vapor_forge_features::library_inject::merge_ld_preload(&libs, &steam_value);
    let merged = std::ffi::CString::new(merged).ok()?;
    info!(
        key = %PRELOAD_KEY.to_string_lossy(),
        value = %merged.to_string_lossy(),
        "library_inject: preload list merged with Steam's"
    );
    Some(merged)
}

pub(crate) unsafe extern "C" fn hk_set_env_string(
    env_map: *mut c_void,
    key: *const c_char,
    value: *const c_char,
) {
    let original = detour_or_return!(names::SET_ENV_STRING, SET_ENV_STRING_DETOUR);
    // SAFETY: Steam's strings stay valid for this call.
    let merged = unsafe { merged_preload(env_map, key, value) };
    let value = merged.as_ref().map_or(value, |merged| merged.as_ptr());
    // SAFETY: forwards Steam's map and key, with our value when one was built.
    unsafe { original(env_map, key, value) }
}

/// The same merge for builds whose writer takes the mode flag and separator.
pub(crate) unsafe extern "C" fn hk_set_env_string_sep(
    env_map: *mut c_void,
    key: *const c_char,
    value: *const c_char,
    flag: u32,
    separator: u32,
) {
    let original = detour_or_return!(names::SET_ENV_STRING, SET_ENV_STRING_SEP_DETOUR);
    // Steam writes its preload list in one mode; other writes of the key are
    // forwarded untouched.
    let merged = if flag == PRELOAD_WRITE_MODE {
        // SAFETY: Steam's strings stay valid for this call.
        unsafe { merged_preload(env_map, key, value) }
    } else {
        None
    };
    let value = merged.as_ref().map_or(value, |merged| merged.as_ptr());
    // SAFETY: forwards Steam's arguments, with our value when one was built.
    unsafe { original(env_map, key, value, flag, separator) }
}

// ---------------------------------------------------------------------------
// Hook replacement functions: BuildSpawnEnvBlock (native .so injection)
// ---------------------------------------------------------------------------

pub(crate) unsafe extern "C" fn hk_build_spawn_env_block(
    game_id: *mut c_void,
    exe_path: *const c_char,
    working_dir: *const c_char,
    launch_ctx: *mut c_void,
    flags: u32,
    something: *mut c_void,
    env_map: *mut c_void,
    context: *mut c_void,
) -> i32 {
    // SAFETY: BUILD_SPAWN_ENV_DETOUR set before hook enabled, never modified after.
    let original = detour_or_return!(names::BUILD_SPAWN_ENV_BLOCK, BUILD_SPAWN_ENV_DETOUR, 0);

    let mut native_libs = None;
    if crate::capability::is_ready(crate::capability::Capability::LaunchEnvironment)
        && !env_map.is_null()
    {
        let mut audit_set = false;
        if !game_id.is_null() {
            // BuildSpawnEnvBlock forks and executes the child while the original
            // call is active. Update its input map before Steam snapshots the
            // environment.
            // SAFETY: both pointers were validated above and belong to this invocation.
            let injected = unsafe { inject_spawn_environment(game_id, env_map) };
            native_libs = injected.native_libs;
            audit_set = injected.audit_set;
        }
        if !audit_set {
            // SAFETY: env_map is this invocation's live map.
            unsafe { drop_inherited_audit(env_map) };
        }
    }

    // Steam overwrites LD_PRELOAD inside the original call; let the
    // SetEnvString detour merge our libraries into that write.
    if let Some(libs) = native_libs.clone() {
        if let Ok(mut pending) = PENDING_PRELOAD.lock() {
            *pending = Some((env_map as usize, libs));
        }
    }

    // SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract.
    let result = unsafe {
        original(
            game_id,
            exe_path,
            working_dir,
            launch_ctx,
            flags,
            something,
            env_map,
            context,
        )
    };

    if native_libs.is_some() {
        if let Ok(mut pending) = PENDING_PRELOAD.lock() {
            *pending = None;
        }
    }
    result
}

/// What [`inject_spawn_environment`] wrote into the map.
#[derive(Default)]
struct SpawnInjection {
    /// The native libraries written as the preload list, which the caller
    /// keeps merged into Steam's later write.
    native_libs: Option<Vec<String>>,
    /// Whether LD_AUDIT now names the Proton helper.
    audit_set: bool,
}

/// The child inherits LD_AUDIT from the process that starts it, which may
/// still list Vapor Forge's audit library. Set it to the client's list without
/// Vapor Forge's entries, or remove it when nothing else is listed, unless
/// this launch set the Proton helper.
///
/// # Safety
/// `env_map` must be the live map of the active BuildSpawnEnvBlock call.
#[cfg(not(target_os = "macos"))]
unsafe fn drop_inherited_audit(env_map: *mut c_void) {
    use vapor_forge_core::audit_list::without_own_audit_entries;

    let Some(writer) = env_writer() else {
        return;
    };
    let current = std::env::var_os("LD_AUDIT").unwrap_or_default();
    let kept = without_own_audit_entries(current.as_encoded_bytes());
    if kept.is_empty() {
        // SAFETY: the caller's contract; the key is a static C string.
        unsafe { writer.unset(env_map, c"LD_AUDIT".as_ptr()) };
        debug!("launch environment: inherited LD_AUDIT removed");
        return;
    }
    let Ok(value) = std::ffi::CString::new(kept) else {
        return;
    };
    // SAFETY: the caller's contract; both strings are NUL-terminated.
    unsafe { writer.write(env_map, c"LD_AUDIT".as_ptr(), value.as_ptr()) };
    debug!(value = %value.to_string_lossy(), "launch environment: LD_AUDIT kept without Vapor Forge");
}

/// The macOS client is not loaded through LD_AUDIT, so there is nothing to
/// remove.
///
/// # Safety
/// No requirement; the signature matches the other platforms.
#[cfg(target_os = "macos")]
unsafe fn drop_inherited_audit(_env_map: *mut c_void) {}

unsafe fn inject_spawn_environment(game_id: *mut c_void, env_map: *mut c_void) -> SpawnInjection {
    // CGameID low 24 bits = AppId.
    // SAFETY: game_id is a valid CGameID* from Steam's caller.
    let raw = unsafe { *(game_id as *const u32) };
    let app_id = AppId(raw & 0x00FF_FFFF);

    let injection = vapor_forge_features::library_inject::take_pending(app_id);
    let cfg = config();
    let ipc_server = IPC_SERVER.get();

    if injection.is_none() && ipc_server.is_none() {
        return SpawnInjection::default();
    }

    let Some(set_env) = env_writer() else {
        warn!(app = app_id.0, "library_inject: SetEnvString unresolved");
        return SpawnInjection::default();
    };
    let mut audit_set = false;

    // Native library injection through the loader's preload variable.
    let mut native_libs = None;
    if let Some(ref inj) = injection {
        if !inj.native_libs.is_empty() {
            let preload = inj.native_libs.join(":");
            if let Ok(value) = std::ffi::CString::new(preload.as_str()) {
                /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                unsafe { set_env.write(env_map, PRELOAD_KEY.as_ptr(), value.as_ptr()) };
                info!(
                    app = app_id.0,
                    key = %PRELOAD_KEY.to_string_lossy(),
                    paths = %preload,
                    "library_inject: preload list set"
                );
                native_libs = Some(inj.native_libs.clone());
            }
        }
    }

    let has_proton_dll = injection
        .as_ref()
        .and_then(|i| i.proton_dll.as_ref())
        .is_some();

    if injection.as_ref().is_some_and(|i| i.steam_client) {
        // Launch wrappers preloaded into Proton may turn its Steam client
        // bridge off; an explicit value set here is kept.
        /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
        unsafe {
            set_env.write(
                env_map,
                c"PROTON_DISABLE_LSTEAMCLIENT".as_ptr(),
                c"0".as_ptr(),
            )
        };
        info!(
            app = app_id.0,
            "library_inject: Proton Steam client bridge kept on"
        );
    }

    // Loader fixes and skipped DLLs are handled by the Proton helper, which has
    // to be loaded and told what to do; the DLL and IPC paths below set
    // LD_AUDIT themselves, so only add it here when neither of them will.
    let loader_fix = injection.as_ref().is_some_and(|i| i.loader_fix);
    let skip_dlls = injection
        .as_ref()
        .map(|i| i.skip_dlls.join(":"))
        .unwrap_or_default();
    if loader_fix {
        /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
        unsafe { set_env.write(env_map, c"VAPOR_FORGE_LOADER_FIX".as_ptr(), c"1".as_ptr()) };
    }
    if !skip_dlls.is_empty() {
        // ':' cannot appear in a Windows file name.
        match std::ffi::CString::new(skip_dlls.as_str()) {
            /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
            Ok(value) => unsafe {
                set_env.write(env_map, c"VAPOR_FORGE_SKIP_DLLS".as_ptr(), value.as_ptr())
            },
            Err(_) => warn!(
                app = app_id.0,
                "library_inject: skip_dlls name contains NUL"
            ),
        }
    }
    if loader_fix || !skip_dlls.is_empty() {
        if !has_proton_dll && ipc_server.is_none() {
            match resolve_helper_path(&cfg.library_inject.helper_path) {
                Some(path) => {
                    if let Ok(audit_val) = std::ffi::CString::new(path.as_str()) {
                        /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                        unsafe { set_env.write(env_map, c"LD_AUDIT".as_ptr(), audit_val.as_ptr()) };
                        audit_set = true;
                        info!(
                            app = app_id.0,
                            helper = %path,
                            loader_fix,
                            skip_dlls = %skip_dlls,
                            "library_inject: proton helper armed"
                        );
                    }
                }
                None => warn!(app = app_id.0, "library_inject: proton helper not found"),
            }
        } else {
            info!(
                app = app_id.0,
                loader_fix, skip_dlls = %skip_dlls, "library_inject: proton helper armed"
            );
        }
    }

    // IPC token injection: register a per-launch token whenever the IPC
    // server is running, regardless of whether this game has a DLL to
    // inject. The helper may be loaded solely for PE scanning.
    if let Some(server) = ipc_server {
        if let Ok(token) = vapor_forge_game_bridge::generate_token() {
            server.register_token(token, app_id.0);
            let hex = vapor_forge_game_bridge::token_to_hex(&token);
            if let (Ok(key), Ok(val)) = (
                std::ffi::CString::new(vapor_forge_game_bridge::ENV_GAME_BRIDGE_TOKEN),
                std::ffi::CString::new(hex.as_str()),
            ) {
                /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                unsafe { set_env.write(env_map, key.as_ptr(), val.as_ptr()) };
            }
            if let (Ok(key), Ok(val)) = (
                std::ffi::CString::new(vapor_forge_game_bridge::ENV_GAME_BRIDGE_SOCK),
                std::ffi::CString::new(server.socket_path()),
            ) {
                /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                unsafe { set_env.write(env_map, key.as_ptr(), val.as_ptr()) };
            }
            debug!(app = app_id.0, "library_inject: IPC token injected");
        }

        // If no DLL injection is configured but IPC is needed, load the
        // proton helper anyway so it can scan PEs and report back.
        if !has_proton_dll {
            if let Some(path) = resolve_helper_path(&cfg.library_inject.helper_path) {
                if let Ok(audit_val) = std::ffi::CString::new(path.as_str()) {
                    /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                    unsafe { set_env.write(env_map, c"LD_AUDIT".as_ptr(), audit_val.as_ptr()) };
                    audit_set = true;
                    debug!(app = app_id.0, helper = %path, "library_inject: helper loaded for IPC only");
                }
            }
        }
    }

    // Proton .dll injection via LD_AUDIT helper
    if let Some(ref inj) = injection {
        if let Some(dll_path) = &inj.proton_dll {
            let resolved = resolve_helper_path(&cfg.library_inject.helper_path);
            match resolved {
                Some(path) => {
                    if let (Ok(audit_val), Ok(dll_val)) = (
                        std::ffi::CString::new(path.as_str()),
                        std::ffi::CString::new(dll_path.as_str()),
                    ) {
                        /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                        unsafe { set_env.write(env_map, c"LD_AUDIT".as_ptr(), audit_val.as_ptr()) };
                        audit_set = true;
                        /* SAFETY: the typed Steam function and arguments satisfy the active FFI callback contract. */
                        unsafe {
                            set_env.write(
                                env_map,
                                c"VAPOR_FORGE_INJECT_DLL".as_ptr(),
                                dll_val.as_ptr(),
                            )
                        };
                        info!(app = app_id.0, dll = %dll_path, helper = %path, "library_inject: Proton DLL injection set");
                    }
                }
                None => {
                    warn!(app = app_id.0, "library_inject: proton helper not found");
                }
            }
        }
    }
    SpawnInjection {
        native_libs,
        audit_set,
    }
}

pub(crate) fn resolve_set_env_string(targets: &impl ModuleTargets) {
    let code = targets.code();
    let Some(call_addr) = targets.address(names::SET_ENV_STRING) else {
        return;
    };
    let Some(offset) = call_addr.checked_sub(code.base) else {
        warn!("SetEnvString resolved outside the module");
        return;
    };
    // Builds differ in whether the writer takes a mode flag and a separator,
    // so the convention is read from the function itself. Calling it with the wrong one would hand a
    // five-parameter callee three arguments.
    #[cfg(target_arch = "aarch64")]
    let abi = vapor_forge_targets::unix::env_writer::arm64::decode_abi(code.bytes, offset);
    #[cfg(not(target_arch = "aarch64"))]
    let abi = vapor_forge_targets::unix::env_writer::decode_abi(usize::BITS, code.bytes, offset);
    match abi {
        Some(vapor_forge_targets::unix::env_writer::EnvWriterAbi::KeyValue) => {
            // SAFETY: call_addr is a validated code address of this convention.
            let write: SetEnvStringFn = unsafe { std::mem::transmute(call_addr) };
            // SAFETY: installation is single-threaded and publishes this slot once.
            unsafe { std::ptr::addr_of_mut!(SET_ENV_STRING_FN).write(Some(write)) };
        }
        Some(vapor_forge_targets::unix::env_writer::EnvWriterAbi::KeyValueSeparator) => {
            // SAFETY: call_addr is a validated code address of this convention.
            let write: SetEnvStringSepFn = unsafe { std::mem::transmute(call_addr) };
            // SAFETY: installation is single-threaded and publishes this slot once.
            unsafe { std::ptr::addr_of_mut!(SET_ENV_STRING_SEP_FN).write(Some(write)) };
        }
        None => {
            warn!(
                addr = format_args!("0x{:x}", call_addr),
                "SetEnvString convention is unrecognised, library injection stays off"
            );
            return;
        }
    }
    debug!(
        addr = format_args!("0x{:x}", call_addr),
        ?abi,
        "SetEnvString resolved"
    );
}

/// Which convention the resolved writer uses, once it has been resolved.
pub(crate) fn set_env_string_abi() -> Option<vapor_forge_targets::unix::env_writer::EnvWriterAbi> {
    use vapor_forge_targets::unix::env_writer::EnvWriterAbi;
    // SAFETY: installation is the only writer and publishes the slots before this read.
    unsafe {
        if (*std::ptr::addr_of!(SET_ENV_STRING_FN)).is_some() {
            Some(EnvWriterAbi::KeyValue)
        } else {
            (*std::ptr::addr_of!(SET_ENV_STRING_SEP_FN)).map(|_| EnvWriterAbi::KeyValueSeparator)
        }
    }
}

pub(crate) fn set_env_string_ready() -> bool {
    set_env_string_abi().is_some()
}
