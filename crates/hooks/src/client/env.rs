use core::ffi::{c_char, c_void};

use tracing::{debug, info, warn};
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_patterns::registry::PatternRegistry;

use crate::pattern_resolver::CodeRegion;
use vapor_forge_hook_engine::original::detour_or_return;

use super::install::{config, IPC_SERVER};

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

pub(crate) static mut BUILD_SPAWN_ENV_DETOUR: Option<Detour<BuildSpawnEnvBlockFn>> = None;
pub(crate) static mut SPAWN_PROCESS_DETOUR: Option<Detour<SpawnProcessFn>> = None;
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
                    vapor_forge_patterns::env_writer::PATH_SEPARATOR,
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
                "SetEnvString",
                std::ptr::addr_of!(SET_ENV_STRING_DETOUR),
            )
            .map(EnvWriter::KeyValue);
        }
        if (*std::ptr::addr_of!(SET_ENV_STRING_SEP_DETOUR)).is_some() {
            return vapor_forge_hook_engine::original::original_detour(
                "SetEnvString",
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
    let original = detour_or_return!("SetEnvString", SET_ENV_STRING_DETOUR);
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
    let original = detour_or_return!("SetEnvString", SET_ENV_STRING_SEP_DETOUR);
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
    let original = detour_or_return!("BuildSpawnEnvBlock", BUILD_SPAWN_ENV_DETOUR, 0);

    let mut native_libs = None;
    if crate::capability::is_ready(crate::capability::Capability::LaunchEnvironment)
        && !game_id.is_null()
        && !env_map.is_null()
    {
        // BuildSpawnEnvBlock forks and executes the child while the original call
        // is active. Update its input map before Steam snapshots the environment.
        // SAFETY: both pointers were validated above and belong to this invocation.
        native_libs = unsafe { inject_spawn_environment(game_id, env_map) };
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

/// Returns the native libraries written as LD_PRELOAD, if any, so the caller
/// can keep them merged into Steam's later write.
unsafe fn inject_spawn_environment(
    game_id: *mut c_void,
    env_map: *mut c_void,
) -> Option<Vec<String>> {
    // CGameID low 24 bits = AppId.
    // SAFETY: game_id is a valid CGameID* from Steam's caller.
    let raw = unsafe { *(game_id as *const u32) };
    let app_id = AppId(raw & 0x00FF_FFFF);

    let injection = vapor_forge_features::library_inject::take_pending(app_id);
    let cfg = config();
    let ipc_server = IPC_SERVER.get();

    if injection.is_none() && ipc_server.is_none() {
        return None;
    }

    let Some(set_env) = env_writer() else {
        warn!(app = app_id.0, "library_inject: SetEnvString unresolved");
        return None;
    };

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
    native_libs
}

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
    let original = detour_or_return!("SpawnProcess", SPAWN_PROCESS_DETOUR, -1);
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

pub(crate) fn resolve_set_env_string(registry: &PatternRegistry, code: &CodeRegion) {
    let Some(call_addr) =
        crate::pattern_resolver::resolve_target(registry, code, "steamclient", "SetEnvString")
    else {
        return;
    };
    if !crate::pattern_resolver::validate_resolved_pattern(
        "steamclient",
        code,
        "SetEnvString",
        call_addr,
    ) {
        return;
    }
    let Some(offset) = call_addr.checked_sub(code.base) else {
        warn!("SetEnvString resolved outside the module");
        return;
    };
    // Builds differ in whether the writer takes a mode flag and a separator,
    // so the convention is read from the function itself. Calling it with the wrong one would hand a
    // five-parameter callee three arguments.
    #[cfg(target_arch = "aarch64")]
    let abi = vapor_forge_patterns::env_writer::arm64::decode_abi(code.bytes, offset);
    #[cfg(not(target_arch = "aarch64"))]
    let abi = vapor_forge_patterns::env_writer::decode_abi(usize::BITS, code.bytes, offset);
    match abi {
        Some(vapor_forge_patterns::env_writer::EnvWriterAbi::KeyValue) => {
            // SAFETY: call_addr is a validated code address of this convention.
            let write: SetEnvStringFn = unsafe { std::mem::transmute(call_addr) };
            // SAFETY: installation is single-threaded and publishes this slot once.
            unsafe { std::ptr::addr_of_mut!(SET_ENV_STRING_FN).write(Some(write)) };
        }
        Some(vapor_forge_patterns::env_writer::EnvWriterAbi::KeyValueSeparator) => {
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
pub(crate) fn set_env_string_abi() -> Option<vapor_forge_patterns::env_writer::EnvWriterAbi> {
    use vapor_forge_patterns::env_writer::EnvWriterAbi;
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
