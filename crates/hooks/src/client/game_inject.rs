//! DLL injection into Windows games, following OpenSteamTool: when a process
//! completes Steam's IPC handshake (inside `SteamAPI_Init`), a game process
//! gets the configured DLLs that match its architecture, loaded by a remote
//! `LoadLibraryW` thread. Steam's own processes and processes without Steam's
//! app environment are left alone, and each process is handled once.

use core::ffi::c_void;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing::{debug, info, warn};
use vapor_forge_config::{AppId, LibraryInjectEntry};
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_hook_engine::original::detour_or_return;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BAD_LENGTH, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
    MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetCurrentProcessId, GetExitCodeThread, GetProcessTimes, IsWow64Process,
    OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_CREATE_THREAD,
    PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

pub(crate) const IPC_DISPATCH_NAME: &str = "CIPCServer::ProcessMessage";

/// `(server, pipe, read, write) -> handled`.
pub(crate) type IpcDispatchFn =
    unsafe extern "C" fn(*mut c_void, u32, *mut c_void, *mut c_void) -> bool;

pub(crate) static mut IPC_DISPATCH_DETOUR: Option<Detour<IpcDispatchFn>> = None;

/// The handshake command, followed by the client's version, PID and TID.
const IPC_HANDSHAKE: u8 = 9;
const HANDSHAKE_LEN: usize = 13;
/// `CUtlBuffer`: data pointer, then get and put positions at 0x10 and 0x14.
const UTL_BUFFER_GET: usize = 0x10;
const UTL_BUFFER_PUT: usize = 0x14;
/// How long one handshake may wait for all of its remote loads. The wait
/// holds Steam's IPC dispatch, so it is shared by every library.
const REMOTE_LOAD_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_ENVIRONMENT_BYTES: usize = 1 << 20;
/// Module snapshots taken before giving up on a changing module list.
const SNAPSHOT_ATTEMPTS: u32 = 10;
const STEAM_PROCESS_NAMES: [&str; 6] = [
    "steam.exe",
    "steamwebhelper.exe",
    "steamservice.exe",
    "steamerrorreporter.exe",
    "gameoverlayui.exe",
    "gameoverlayui64.exe",
];
/// Steam's app environment, most specific first.
const APP_ENVIRONMENT: [(&str, bool); 3] = [
    ("SteamOverlayGameId", true),
    ("SteamGameId", true),
    ("SteamAppId", false),
];
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const PROCESS_BASIC_INFORMATION: u32 = 0;
const PROCESS_WOW64_INFORMATION: u32 = 26;

static LAUNCH_OPTIONS: Mutex<Option<HashMap<u32, String>>> = Mutex::new(None);
/// `(pid, creation time)` of every process already handled.
static HANDLED: Mutex<Option<HashSet<(u32, u64)>>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Architecture {
    X86,
    X64,
}

impl Architecture {
    fn machine(self) -> u16 {
        match self {
            Self::X86 => IMAGE_FILE_MACHINE_I386,
            Self::X64 => IMAGE_FILE_MACHINE_AMD64,
        }
    }
}

/// Remember the launch options Steam starts `app` with; rules with a flag
/// match against them when the game handshakes.
pub(crate) fn note_launch(app: AppId, options: &str) {
    if let Ok(mut map) = LAUNCH_OPTIONS.lock() {
        map.get_or_insert_with(HashMap::new)
            .insert(app.0, options.to_owned());
    }
}

pub(crate) unsafe extern "C" fn hk_ipc_dispatch(
    server: *mut c_void,
    pipe: u32,
    read: *mut c_void,
    write: *mut c_void,
) -> bool {
    let original = detour_or_return!(IPC_DISPATCH_NAME, IPC_DISPATCH_DETOUR, false);
    if crate::capability::is_ready(crate::capability::Capability::LaunchEnvironment)
        && injects_libraries()
    {
        if let Some(pid) = handshake_pid(read) {
            // Before Steam answers, so the libraries are loaded by the time
            // the game's SteamAPI_Init returns.
            on_handshake(pid);
        }
    }
    // SAFETY: forwards Steam's untouched dispatch arguments.
    unsafe { original(server, pipe, read, write) }
}

fn is_dll(path: &str) -> bool {
    path.len() >= 4 && path.as_bytes()[path.len() - 4..].eq_ignore_ascii_case(b".dll")
}

/// Whether any configured library can be injected, checked before touching
/// a dispatched message.
fn injects_libraries() -> bool {
    crate::client::install::runtime_snapshot()
        .config
        .library_inject
        .libs
        .iter()
        .any(|entry| is_dll(&entry.path))
}

/// The client PID of a handshake message waiting in `read`.
fn handshake_pid(read: *mut c_void) -> Option<u32> {
    if read.is_null() {
        return None;
    }
    // The CUtlBuffer head: data pointer, then the get and put offsets.
    let mut head = [0u8; UTL_BUFFER_PUT + 4];
    if crate::platform::read_memory(read as usize, &mut head) != head.len() {
        return None;
    }
    let field =
        |at: usize| i32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let data = usize::from_le_bytes(head[..size_of::<usize>()].try_into().ok()?);
    let get = usize::try_from(field(UTL_BUFFER_GET)).ok()?;
    let put = usize::try_from(field(UTL_BUFFER_PUT)).ok()?;
    if data == 0 || put < get + HANDSHAKE_LEN {
        return None;
    }
    let mut message = [0u8; HANDSHAKE_LEN];
    if crate::platform::read_memory(data + get, &mut message[..1]) != 1
        || message[0] != IPC_HANDSHAKE
        || crate::platform::read_memory(data + get, &mut message) != HANDSHAKE_LEN
    {
        return None;
    }
    Some(u32::from_le_bytes([
        message[5], message[6], message[7], message[8],
    ]))
}

fn on_handshake(pid: u32) {
    let config = crate::client::install::config();
    let libraries: Vec<&LibraryInjectEntry> = config
        .library_inject
        .libs
        .iter()
        .filter(|entry| is_dll(&entry.path))
        .collect();
    // SAFETY: no preconditions.
    if libraries.is_empty() || pid == 0 || pid == unsafe { GetCurrentProcessId() } {
        return;
    }
    let Some(process) = Process::open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else {
        return;
    };
    let Some(created) = process.creation_time() else {
        return;
    };
    {
        let Ok(mut handled) = HANDLED.lock() else {
            return;
        };
        if !handled
            .get_or_insert_with(HashSet::new)
            .insert((pid, created))
        {
            return;
        }
    }
    let Some(image) = process.image_path() else {
        return;
    };
    let image_name = image
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if STEAM_PROCESS_NAMES.contains(&image_name.as_str()) {
        return;
    }
    let Some(app) = process
        .environment()
        .and_then(|environment| app_from(&environment))
    else {
        debug!(pid, image = %image.display(), "game-inject: no Steam app environment");
        return;
    };
    let Some(architecture) = process.architecture() else {
        return;
    };
    drop(process);

    let launch_options = LAUNCH_OPTIONS
        .lock()
        .ok()
        .and_then(|map| map.as_ref()?.get(&app.0).cloned())
        .unwrap_or_default();
    let selected = select_libraries(&libraries, app, &launch_options, architecture);
    if selected.is_empty() {
        debug!(
            pid,
            app = app.0,
            ?architecture,
            "game-inject: no library applies"
        );
        return;
    }
    let deadline = std::time::Instant::now() + REMOTE_LOAD_BUDGET;
    for path in selected {
        match inject_library(pid, architecture, &path, deadline) {
            Ok(()) => info!(
                pid,
                app = app.0,
                ?architecture,
                path = %path.display(),
                "game-inject: library loaded"
            ),
            Err(error) => warn!(
                pid,
                app = app.0,
                ?architecture,
                path = %path.display(),
                error,
                "game-inject: library not loaded"
            ),
        }
    }
}

/// The app ID Steam's environment gives the process.
fn app_from(environment: &[(String, String)]) -> Option<AppId> {
    APP_ENVIRONMENT.iter().find_map(|&(name, game_id)| {
        let value = environment
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))?
            .1
            .trim();
        let id = if game_id {
            (value.parse::<u64>().ok()? & 0x00ff_ffff) as u32
        } else {
            value.parse::<u32>().ok()?
        };
        (id != 0).then_some(AppId(id))
    })
}

/// The configured DLLs that apply to `app` and match `architecture`, as
/// absolute paths; relative paths are taken from the Steam directory.
fn select_libraries(
    libraries: &[&LibraryInjectEntry],
    app: AppId,
    launch_options: &str,
    architecture: Architecture,
) -> Vec<PathBuf> {
    let steam_root = crate::client::install::steam_install_root();
    libraries
        .iter()
        .filter(|entry| {
            vapor_forge_features::library_inject::entry_applies(entry, app, launch_options)
        })
        .filter_map(|entry| {
            let path = PathBuf::from(&entry.path);
            let path = if path.is_absolute() {
                path
            } else {
                steam_root.as_ref()?.join(path)
            };
            match pe_machine(&path) {
                Some(machine) if machine == architecture.machine() => Some(path),
                Some(_) => None,
                None => {
                    warn!(path = %path.display(), "game-inject: library is not a readable PE file");
                    None
                }
            }
        })
        .collect()
}

/// The machine field of a PE file's header.
fn pe_machine(path: &Path) -> Option<u16> {
    use std::io::Read;
    let mut header = [0u8; 0x400];
    let read = std::fs::File::open(path).ok()?.read(&mut header).ok()?;
    let header = &header[..read];
    let pe = u32::from_le_bytes(header.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if header.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    Some(u16::from_le_bytes(
        header.get(pe + 4..pe + 6)?.try_into().ok()?,
    ))
}

/// An owned process handle.
struct Process(HANDLE);

impl Process {
    fn open(pid: u32, access: u32) -> Option<Self> {
        // SAFETY: OpenProcess has no pointer arguments.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }

    fn creation_time(&self) -> Option<u64> {
        let mut times = [FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        }; 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: every out pointer refers to a live FILETIME.
        let ok = unsafe { GetProcessTimes(self.0, created, exited, kernel, user) };
        (ok != 0)
            .then(|| u64::from(times[0].dwHighDateTime) << 32 | u64::from(times[0].dwLowDateTime))
    }

    fn image_path(&self) -> Option<PathBuf> {
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        // SAFETY: buffer holds `size` UTF-16 units.
        let ok = unsafe {
            QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut size)
        };
        if ok == 0 {
            return None;
        }
        use std::os::windows::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_wide(
            &buffer[..size as usize],
        )))
    }

    fn architecture(&self) -> Option<Architecture> {
        let mut wow64 = 0;
        // SAFETY: the out pointer refers to a live BOOL.
        let ok = unsafe { IsWow64Process(self.0, &mut wow64) };
        (ok != 0).then_some(if wow64 != 0 {
            Architecture::X86
        } else {
            Architecture::X64
        })
    }

    fn read(&self, address: usize, destination: &mut [u8]) -> Option<usize> {
        let mut read = 0usize;
        // SAFETY: destination is writable for its length; the call checks
        // the remote range itself.
        let ok = unsafe {
            ReadProcessMemory(
                self.0,
                address as *const c_void,
                destination.as_mut_ptr().cast(),
                destination.len(),
                &mut read,
            )
        };
        if ok != 0 {
            return Some(read);
        }
        // A range running into an unreadable page yields the part before it.
        const PAGE: usize = 0x1000;
        let to_page_end = PAGE - address % PAGE;
        if to_page_end < destination.len() {
            return self.read(address, &mut destination[..to_page_end]);
        }
        None
    }

    fn read_word(&self, address: usize, width: usize) -> Option<usize> {
        let mut bytes = [0u8; 8];
        (self.read(address, &mut bytes[..width])? == width)
            .then(|| u64::from_le_bytes(bytes) as usize)
    }

    /// The process environment block, as `(name, value)` pairs.
    fn environment(&self) -> Option<Vec<(String, String)>> {
        let query = query_information_process()?;
        let mut peb32 = 0usize;
        // SAFETY: the buffer is a ULONG_PTR, the size ProcessWow64Information
        // writes.
        let status = unsafe {
            query(
                self.0,
                PROCESS_WOW64_INFORMATION,
                (&mut peb32 as *mut usize).cast(),
                size_of::<usize>() as u32,
                std::ptr::null_mut(),
            )
        };
        let environment = if status >= 0 && peb32 != 0 {
            // PEB32 +0x10 process parameters, then +0x48 environment.
            let parameters = self.read_word(peb32 + 0x10, 4)?;
            self.read_word(parameters + 0x48, 4)?
        } else {
            let mut basic = [0usize; 6];
            // SAFETY: the buffer is PROCESS_BASIC_INFORMATION-sized.
            let status = unsafe {
                query(
                    self.0,
                    PROCESS_BASIC_INFORMATION,
                    basic.as_mut_ptr().cast(),
                    size_of_val(&basic) as u32,
                    std::ptr::null_mut(),
                )
            };
            if status < 0 || basic[1] == 0 {
                return None;
            }
            // PEB +0x20 process parameters, then +0x80 environment.
            let parameters = self.read_word(basic[1] + 0x20, 8)?;
            self.read_word(parameters + 0x80, 8)?
        };
        if environment == 0 {
            return None;
        }
        let mut region = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
        // SAFETY: the buffer is a MEMORY_BASIC_INFORMATION.
        let written = unsafe {
            VirtualQueryEx(
                self.0,
                environment as *const c_void,
                region.as_mut_ptr(),
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            return None;
        }
        // SAFETY: a non-zero return means the structure was filled in.
        let region = unsafe { region.assume_init() };
        let end = (region.BaseAddress as usize).checked_add(region.RegionSize)?;
        let len = end.checked_sub(environment)?.min(MAX_ENVIRONMENT_BYTES) & !1;
        let mut bytes = vec![0u8; len];
        let read = self.read(environment, &mut bytes)? & !1;
        let units: Vec<u16> = bytes[..read]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Some(parse_environment(&units))
    }
}

/// `(name, value)` pairs of a UTF-16 environment block.
fn parse_environment(units: &[u16]) -> Vec<(String, String)> {
    units
        .split(|&unit| unit == 0)
        .take_while(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let entry = String::from_utf16_lossy(entry);
            // Names may start with '=' (per-drive directories).
            let first = entry.chars().next()?.len_utf8();
            let split = entry[first..].find('=')? + first;
            Some((entry[..split].to_owned(), entry[split + 1..].to_owned()))
        })
        .collect()
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

type QueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

fn query_information_process() -> Option<QueryInformationProcessFn> {
    let ntdll = crate::platform::LoadedModule::open(c"ntdll.dll")?;
    let address = ntdll.symbol(c"NtQueryInformationProcess");
    // SAFETY: ntdll exports NtQueryInformationProcess with this signature.
    (!address.is_null())
        .then(|| unsafe { std::mem::transmute::<*mut c_void, QueryInformationProcessFn>(address) })
}

/// A module loaded in another process.
struct RemoteModule {
    name: String,
    path: PathBuf,
    base: usize,
}

fn remote_modules(pid: u32, architecture: Architecture) -> Vec<RemoteModule> {
    let flags = match architecture {
        Architecture::X86 => TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
        Architecture::X64 => TH32CS_SNAPMODULE,
    };
    // The snapshot fails with ERROR_BAD_LENGTH while the module list changes.
    let mut attempts = 0;
    let snapshot = loop {
        // SAFETY: no pointer arguments.
        let snapshot = unsafe { CreateToolhelp32Snapshot(flags, pid) };
        if !snapshot.is_null() && snapshot != INVALID_HANDLE_VALUE {
            break Process(snapshot);
        }
        attempts += 1;
        // SAFETY: no preconditions.
        if attempts == SNAPSHOT_ATTEMPTS || unsafe { GetLastError() } != ERROR_BAD_LENGTH {
            return Vec::new();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut modules = Vec::new();
    // SAFETY: MODULEENTRY32W is plain data; dwSize is set before use.
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
    // SAFETY: entry is a live MODULEENTRY32W with its size set.
    let mut more = unsafe { Module32FirstW(snapshot.0, &mut entry) } != 0;
    while more {
        let text = |units: &[u16]| {
            let end = units
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(units.len());
            String::from_utf16_lossy(&units[..end])
        };
        modules.push(RemoteModule {
            name: text(&entry.szModule).to_ascii_lowercase(),
            path: PathBuf::from(text(&entry.szExePath)),
            base: entry.modBaseAddr as usize,
        });
        // SAFETY: as above.
        more = unsafe { Module32NextW(snapshot.0, &mut entry) } != 0;
    }
    modules
}

/// Address of `module!symbol` in `process`, whose modules are `modules`,
/// following export forwarders. Exports are read from the images as mapped in
/// the process, so a 32-bit process resolves against its own system DLLs.
fn remote_export(
    process: &Process,
    architecture: Architecture,
    modules: &[RemoteModule],
    module: &str,
    symbol: &str,
) -> Option<usize> {
    let mut module = module.to_ascii_lowercase();
    let mut symbol = symbol.to_owned();
    for _ in 0..8 {
        let name = if module.starts_with("api-ms-win-") {
            "kernelbase.dll"
        } else {
            module.as_str()
        };
        let (base, export) = modules
            .iter()
            .filter(|candidate| candidate.name == name)
            .find_map(|candidate| {
                let read = |rva: u32, destination: &mut [u8]| {
                    candidate
                        .base
                        .checked_add(rva as usize)
                        .and_then(|address| process.read(address, destination))
                        .unwrap_or(0)
                };
                Some((candidate.base, mapped_export(&read, architecture, &symbol)?))
            })?;
        match export {
            Export::Rva(rva) => return base.checked_add(rva as usize),
            Export::Forward(target) => {
                let (forward_module, forward_symbol) = target.split_once('.')?;
                if forward_symbol.starts_with('#') {
                    return None;
                }
                module = format!("{}.dll", forward_module.to_ascii_lowercase());
                symbol = forward_symbol.to_owned();
            }
        }
    }
    None
}

enum Export {
    Rva(u32),
    Forward(String),
}

/// A named export of a mapped PE image whose bytes `read` copies by RVA,
/// returning how many it copied. Images of the other architecture have no
/// exports here.
fn mapped_export(
    read: &dyn Fn(u32, &mut [u8]) -> usize,
    architecture: Architecture,
    symbol: &str,
) -> Option<Export> {
    let u16_at = |rva: u32| {
        let mut bytes = [0u8; 2];
        (read(rva, &mut bytes) == bytes.len()).then(|| u16::from_le_bytes(bytes))
    };
    let u32_at = |rva: u32| {
        let mut bytes = [0u8; 4];
        (read(rva, &mut bytes) == bytes.len()).then(|| u32::from_le_bytes(bytes))
    };
    // A name may end close to the end of the image, so a short read counts
    // as long as the terminator is in it.
    let cstring = |rva: u32| -> Option<Vec<u8>> {
        let mut text = Vec::new();
        let mut chunk = [0u8; 64];
        while text.len() < 512 {
            let at = rva.checked_add(u32::try_from(text.len()).ok()?)?;
            let copied = read(at, &mut chunk);
            let chunk = chunk.get(..copied).filter(|chunk| !chunk.is_empty())?;
            match chunk.iter().position(|&byte| byte == 0) {
                Some(end) => {
                    text.extend_from_slice(&chunk[..end]);
                    return Some(text);
                }
                None if copied < 64 => return None,
                None => text.extend_from_slice(chunk),
            }
        }
        None
    };
    let pe = u32_at(0x3c)?;
    if u32_at(pe)? != u32::from_le_bytes(*b"PE\0\0") {
        return None;
    }
    let optional = pe.checked_add(24)?;
    let directories = match (u16_at(optional)?, architecture) {
        (0x10b, Architecture::X86) => optional + 96,
        (0x20b, Architecture::X64) => optional + 112,
        _ => return None,
    };
    let export_rva = u32_at(directories)?;
    let export_size = u32_at(directories + 4)?;
    if export_rva == 0 {
        return None;
    }
    let names = u32_at(export_rva.checked_add(0x18)?)?;
    let functions = u32_at(export_rva + 0x1c)?;
    let name_table = u32_at(export_rva + 0x20)?;
    let ordinals = u32_at(export_rva + 0x24)?;
    // The name table is sorted, which the loader relies on as well.
    let (mut low, mut high) = (0u32, names);
    let index = loop {
        if low >= high {
            return None;
        }
        let middle = low + (high - low) / 2;
        let name = cstring(u32_at(name_table.checked_add(middle.checked_mul(4)?)?)?)?;
        match name.as_slice().cmp(symbol.as_bytes()) {
            std::cmp::Ordering::Equal => break middle,
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
        }
    };
    let ordinal = u32::from(u16_at(ordinals.checked_add(index.checked_mul(2)?)?)?);
    let rva = u32_at(functions.checked_add(ordinal.checked_mul(4)?)?)?;
    if (export_rva..export_rva.saturating_add(export_size)).contains(&rva) {
        Some(Export::Forward(String::from_utf8(cstring(rva)?).ok()?))
    } else {
        Some(Export::Rva(rva))
    }
}

/// Load `path` into process `pid` through a remote `LoadLibraryW` thread.
fn inject_library(
    pid: u32,
    architecture: Architecture,
    path: &Path,
    deadline: std::time::Instant,
) -> Result<(), &'static str> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err("the time for remote loads ran out");
    }
    let access = PROCESS_CREATE_THREAD
        | PROCESS_QUERY_INFORMATION
        | PROCESS_VM_OPERATION
        | PROCESS_VM_WRITE
        | PROCESS_VM_READ;
    let process = Process::open(pid, access).ok_or("the process cannot be opened")?;
    let modules = remote_modules(pid, architecture);
    let load_library = remote_export(
        &process,
        architecture,
        &modules,
        "kernel32.dll",
        "LoadLibraryW",
    )
    .ok_or("LoadLibraryW is not resolved in the process")?;

    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let size = wide.len() * 2;
    // SAFETY: a fresh remote allocation of `size` bytes.
    let remote = unsafe {
        VirtualAllocEx(
            process.0,
            std::ptr::null(),
            size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err("remote allocation failed");
    }
    let free = || {
        // SAFETY: `remote` is this function's own remote allocation.
        unsafe { VirtualFreeEx(process.0, remote, 0, MEM_RELEASE) };
    };
    let mut written = 0usize;
    // SAFETY: `wide` holds `size` bytes; the remote range was just allocated.
    let ok =
        unsafe { WriteProcessMemory(process.0, remote, wide.as_ptr().cast(), size, &mut written) };
    if ok == 0 || written != size {
        free();
        return Err("writing the library path failed");
    }
    // SAFETY: LoadLibraryW has the thread start signature (one pointer
    // argument, a pointer-sized result) in the target's architecture.
    let start = unsafe {
        std::mem::transmute::<usize, unsafe extern "system" fn(*mut c_void) -> u32>(load_library)
    };
    // SAFETY: start is LoadLibraryW in the target, and its argument is the
    // remote path written above.
    let thread = unsafe {
        CreateRemoteThread(
            process.0,
            std::ptr::null(),
            0,
            Some(start),
            remote,
            0,
            std::ptr::null_mut(),
        )
    };
    if thread.is_null() {
        free();
        return Err("the remote thread was not created");
    }
    let thread = Process(thread);
    let wait = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: the thread handle is owned and live.
    if unsafe { WaitForSingleObject(thread.0, wait) } != 0 {
        // The thread may still read the path, so it stays allocated.
        return Err("the remote load did not finish in time");
    }
    free();
    let mut module = 0u32;
    // SAFETY: the out pointer refers to a live u32.
    let ok = unsafe { GetExitCodeThread(thread.0, &mut module) };
    if ok == 0 {
        return Err("the remote load result is unavailable");
    }
    // The exit code holds only the low 32 bits of the module handle, which
    // can be zero for a loaded module, so a zero is checked against the
    // process's module list.
    if module == 0 && !is_loaded(pid, architecture, path) {
        return Err("LoadLibraryW failed in the process");
    }
    Ok(())
}

/// Whether `path` is among the modules loaded in process `pid`.
fn is_loaded(pid: u32, architecture: Architecture, path: &Path) -> bool {
    let wanted = path.to_string_lossy().to_ascii_lowercase();
    remote_modules(pid, architecture)
        .iter()
        .any(|module| module.path.to_string_lossy().to_ascii_lowercase() == wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_names_may_start_with_any_character() {
        let block: Vec<u16> = "=C:=C:\\games\0\u{e4}pfel=1\0SteamAppId=480\0\0"
            .encode_utf16()
            .collect();
        assert_eq!(
            parse_environment(&block),
            pairs(&[
                ("=C:", "C:\\games"),
                ("\u{e4}pfel", "1"),
                ("SteamAppId", "480")
            ])
        );
    }

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn app_comes_from_the_most_specific_steam_variable() {
        let environment = pairs(&[("SteamAppId", "480"), ("SteamGameId", "16777216000730")]);
        assert_eq!(app_from(&environment), Some(AppId(730)));
        assert_eq!(app_from(&pairs(&[("steamappid", "480")])), Some(AppId(480)));
        assert_eq!(app_from(&pairs(&[("PATH", "C:\\")])), None);
    }

    #[test]
    fn system_kernel32_exports_load_library() {
        let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
        let kernel32 = system.join("System32").join("kernel32.dll");
        assert_eq!(pe_machine(&kernel32), Some(IMAGE_FILE_MACHINE_AMD64));
    }

    #[test]
    fn mapped_kernel32_exports_load_library_for_its_architecture() {
        let kernel32 = crate::platform::LoadedModule::open(c"kernel32.dll").unwrap();
        let image = kernel32.image().unwrap();
        let read = |rva: u32, destination: &mut [u8]| {
            let bytes = image.get(rva as usize..).unwrap_or_default();
            let copied = bytes.len().min(destination.len());
            destination[..copied].copy_from_slice(&bytes[..copied]);
            copied
        };
        let Some(Export::Rva(rva)) = mapped_export(&read, Architecture::X64, "LoadLibraryW") else {
            panic!("LoadLibraryW is not a direct export");
        };
        assert_eq!(
            kernel32.base() + rva as usize,
            kernel32.symbol(c"LoadLibraryW") as usize
        );
        assert!(mapped_export(&read, Architecture::X64, "NoSuchExport").is_none());
        assert!(mapped_export(&read, Architecture::X86, "LoadLibraryW").is_none());
    }

    #[test]
    fn an_export_name_may_end_at_the_end_of_the_image() {
        // A PE32+ header whose only export is named at the image's last bytes.
        let mut image = vec![0u8; 0x153];
        let put = |image: &mut Vec<u8>, at: usize, bytes: &[u8]| {
            image[at..at + bytes.len()].copy_from_slice(bytes);
        };
        put(&mut image, 0x3c, &0x40u32.to_le_bytes());
        put(&mut image, 0x40, b"PE\0\0");
        put(&mut image, 0x58, &0x20bu16.to_le_bytes());
        put(&mut image, 0xc8, &0x100u32.to_le_bytes());
        put(&mut image, 0xcc, &0x40u32.to_le_bytes());
        put(&mut image, 0x118, &1u32.to_le_bytes());
        put(&mut image, 0x11c, &0x140u32.to_le_bytes());
        put(&mut image, 0x120, &0x144u32.to_le_bytes());
        put(&mut image, 0x124, &0x148u32.to_le_bytes());
        put(&mut image, 0x140, &0x1234u32.to_le_bytes());
        put(&mut image, 0x144, &0x150u32.to_le_bytes());
        put(&mut image, 0x150, b"Fn\0");
        let read = |rva: u32, destination: &mut [u8]| {
            let bytes = image.get(rva as usize..).unwrap_or_default();
            let copied = bytes.len().min(destination.len());
            destination[..copied].copy_from_slice(&bytes[..copied]);
            copied
        };
        assert!(matches!(
            mapped_export(&read, Architecture::X64, "Fn"),
            Some(Export::Rva(0x1234))
        ));
        assert!(mapped_export(&read, Architecture::X64, "Fo").is_none());
    }
}
