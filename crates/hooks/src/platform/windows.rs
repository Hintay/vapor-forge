//! Windows implementations of [`super`].

use core::ffi::{c_void, CStr};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleA, GetModuleHandleExW, GetProcAddress,
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, WaitOnAddress, WakeByAddressSingle, INFINITE,
};

pub(super) fn read_memory(address: usize, destination: &mut [u8]) -> usize {
    if let Some(read) = copy_memory(address, destination) {
        return read;
    }
    // A range running into an unreadable page fails as a whole, so the
    // readable prefix is read on its own.
    let readable = readable_end(address).map_or(0, |end| end - address);
    if readable == 0 || readable >= destination.len() {
        return 0;
    }
    copy_memory(address, &mut destination[..readable]).unwrap_or(0)
}

fn copy_memory(address: usize, destination: &mut [u8]) -> Option<usize> {
    let mut read = 0usize;
    // SAFETY: destination is writable for its full length; ReadProcessMemory
    // validates the source range and reports failure instead of faulting.
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as *const c_void,
            destination.as_mut_ptr().cast(),
            destination.len(),
            &mut read,
        )
    };
    (ok != 0).then_some(read)
}

fn query(address: usize) -> Option<windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION> {
    use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};
    let mut info = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
    // SAFETY: VirtualQuery fills at most the given size and reports how much
    // it wrote; any address is a valid query.
    let written = unsafe {
        VirtualQuery(
            address as *const c_void,
            info.as_mut_ptr(),
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    // SAFETY: a non-zero return means the structure was filled in.
    (written != 0).then(|| unsafe { info.assume_init() })
}

/// What a committed mapping allows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RangeAccess {
    read: bool,
    write: bool,
    execute: bool,
    /// Backed by a loaded image or a mapped file.
    file_backed: bool,
}

/// Access of a committed, accessible region; `None` otherwise.
fn region_access(
    info: &windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION,
) -> Option<RangeAccess> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, PAGE_GUARD, PAGE_NOACCESS,
    };
    if info.State != MEM_COMMIT || info.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
        return None;
    }
    let protect = info.Protect & 0xff;
    Some(RangeAccess {
        read: matches!(protect, 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80),
        write: matches!(protect, 0x04 | 0x08 | 0x40 | 0x80),
        execute: matches!(protect, 0x10 | 0x20 | 0x40 | 0x80),
        file_backed: info.Type == MEM_IMAGE || info.Type == MEM_MAPPED,
    })
}

/// The access of `[address, address + len)`, or `None` when part of it is
/// not committed or its parts differ.
fn range_access(address: usize, len: usize) -> Option<RangeAccess> {
    let end = address.checked_add(len.max(1))?;
    let mut cursor = address;
    let mut access: Option<RangeAccess> = None;
    while cursor < end {
        let info = query(cursor)?;
        let region = region_access(&info)?;
        match access {
            Some(previous) if previous != region => return None,
            _ => access = Some(region),
        }
        cursor = (info.BaseAddress as usize).checked_add(info.RegionSize)?;
    }
    access
}

/// Whether every query's range is mapped with the asked access.
pub(crate) fn ranges_match(queries: &[vapor_forge_memory::ProcessRangeQuery]) -> bool {
    queries.iter().all(|query| {
        range_access(query.address, query.len).is_some_and(|access| {
            query.read.is_none_or(|expected| access.read == expected)
                && query.write.is_none_or(|expected| access.write == expected)
                && query
                    .execute
                    .is_none_or(|expected| access.execute == expected)
                && (!query.file_backed || access.file_backed)
        })
    })
}

/// End of the readable memory that starts at or contains `address`.
pub(crate) fn readable_end(address: usize) -> Option<usize> {
    let mut end = address;
    while let Some(info) = query(end) {
        if !region_access(&info).is_some_and(|access| access.read) {
            break;
        }
        end = (info.BaseAddress as usize).checked_add(info.RegionSize)?;
    }
    (end > address).then_some(end)
}

/// Block while `word` still holds `observed`; spurious wakeups are allowed.
pub(crate) fn wait_on(word: &'static AtomicU32, observed: u32) {
    // SAFETY: both pointers are valid for 4 bytes for the duration of the call.
    unsafe {
        WaitOnAddress(
            word.as_ptr().cast::<c_void>(),
            (&observed as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>(),
            INFINITE,
        );
    }
}

/// Wake one thread blocked in [`wait_on`] for `word`.
pub(crate) fn wake_one(word: &'static AtomicU32) {
    // SAFETY: waking an address with no waiter is allowed.
    unsafe { WakeByAddressSingle(word.as_ptr().cast::<c_void>()) };
}

pub(super) fn current_thread() -> usize {
    // SAFETY: GetCurrentThreadId has no preconditions.
    unsafe { GetCurrentThreadId() as usize }
}

pub(super) fn own_library_dir(address: *const c_void) -> Option<PathBuf> {
    let mut module: HMODULE = std::ptr::null_mut();
    // SAFETY: address names code in this module; the handle is not referenced.
    let found = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            address.cast(),
            &mut module,
        )
    };
    if found == 0 {
        return None;
    }
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: buffer is writable for the length passed.
    let len = unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) };
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len as usize]));
    path.parent().map(Path::to_path_buf)
}

/// Handle of an already-loaded module. `GetModuleHandleA` takes no reference,
/// so there is nothing to release.
pub(super) fn open_loaded(name: &CStr) -> *mut c_void {
    // SAFETY: name is NUL-terminated; GetModuleHandleA never loads a module.
    unsafe { GetModuleHandleA(name.as_ptr().cast()) }
}

pub(super) fn symbol(module: *mut c_void, name: &CStr) -> *mut c_void {
    // SAFETY: module is a loaded module and name is NUL-terminated.
    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
        .map_or(std::ptr::null_mut(), |symbol| symbol as *mut c_void)
}

/// One worker thread per directory waits on an overlapped
/// `ReadDirectoryChangesW` and forwards entries through a channel. The worker
/// owns the directory handle and closes it; [`DirWatcher::remove`] only
/// signals the worker's stop event. [`DirWatcher::add`] returns only after
/// the first read is armed, so changes made right after it returns are never
/// missed.
pub(crate) struct DirWatcher {
    sender: std::sync::mpsc::Sender<super::DirEvent>,
    receiver: std::sync::mpsc::Receiver<super::DirEvent>,
    watches: std::collections::HashMap<super::WatchId, DirWatch>,
    paths: std::collections::HashMap<PathBuf, super::WatchId>,
    next_id: super::WatchId,
}

struct DirWatch {
    path: PathBuf,
    stop: std::sync::Arc<OwnedHandle>,
}

/// A handle closed when its last owner drops it.
struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: kernel handles may be used and closed from any thread.
unsafe impl Send for OwnedHandle {}
// SAFETY: as above; the handle value itself is never mutated.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// A new manual-reset event, not signalled.
    fn event() -> std::io::Result<Self> {
        use windows_sys::Win32::System::Threading::CreateEventW;
        // SAFETY: no security attributes and no name.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self(event))
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

/// State one pending read needs; it stays at a fixed heap address while the
/// kernel owns it.
struct PendingRead {
    overlapped: windows_sys::Win32::System::IO::OVERLAPPED,
    /// DWORD-aligned, as `ReadDirectoryChangesW` requires.
    buffer: [u32; 16 * 1024],
}

const NOTIFY_FILTER: u32 = windows_sys::Win32::Storage::FileSystem::FILE_NOTIFY_CHANGE_FILE_NAME
    | windows_sys::Win32::Storage::FileSystem::FILE_NOTIFY_CHANGE_DIR_NAME
    | windows_sys::Win32::Storage::FileSystem::FILE_NOTIFY_CHANGE_LAST_WRITE
    | windows_sys::Win32::Storage::FileSystem::FILE_NOTIFY_CHANGE_SIZE;

impl DirWatcher {
    pub(crate) fn new() -> std::io::Result<Self> {
        let (sender, receiver) = std::sync::mpsc::channel();
        Ok(Self {
            sender,
            receiver,
            watches: std::collections::HashMap::new(),
            paths: std::collections::HashMap::new(),
            next_id: 1,
        })
    }

    pub(crate) fn add(&mut self, dir: &Path) -> std::io::Result<super::WatchId> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        if let Some(&id) = self.paths.get(dir) {
            return Ok(id);
        }
        let stop = std::sync::Arc::new(OwnedHandle::event()?);
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: wide is NUL-terminated; the returned handle is owned below.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY | GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        let directory = OwnedHandle(handle);
        let id = self.next_id;
        let worker_stop = stop.clone();
        let sender = self.sender.clone();
        let (armed_tx, armed_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("vf-dir-watch".into())
            .spawn(move || watch_directory(directory, id, sender, &worker_stop, armed_tx))?;
        armed_rx
            .recv()
            .map_err(|_| std::io::Error::other("directory watcher thread exited"))??;
        self.next_id += 1;
        self.watches.insert(
            id,
            DirWatch {
                path: dir.to_path_buf(),
                stop,
            },
        );
        self.paths.insert(dir.to_path_buf(), id);
        Ok(id)
    }

    pub(crate) fn remove(&mut self, watch: super::WatchId) {
        use windows_sys::Win32::System::Threading::SetEvent;
        let Some(entry) = self.watches.remove(&watch) else {
            return;
        };
        self.paths.remove(&entry.path);
        // SAFETY: the event stays open while this Arc and the worker's share
        // it; signalling a worker that already stopped has no effect.
        unsafe { SetEvent(entry.stop.0) };
    }

    /// Wait until at least one event is available and return what is queued.
    pub(crate) fn wait(&mut self) -> std::io::Result<Vec<super::DirEvent>> {
        let first = self
            .receiver
            .recv()
            .map_err(|_| std::io::Error::other("directory watcher stopped"))?;
        let mut events = vec![first];
        events.extend(self.receiver.try_iter());
        Ok(events)
    }

    /// Return whatever is queued without blocking.
    pub(crate) fn drain(&mut self) -> std::io::Result<Vec<super::DirEvent>> {
        Ok(self.receiver.try_iter().collect())
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        let ids: Vec<_> = self.watches.keys().copied().collect();
        for id in ids {
            self.remove(id);
        }
    }
}

/// Start an overlapped directory read into `pending`, signalling `event`.
///
/// # Safety
/// `directory` must be opened with `FILE_FLAG_OVERLAPPED`, and `pending` must
/// stay allocated and untouched until the read completes.
unsafe fn issue_read(
    directory: &OwnedHandle,
    event: &OwnedHandle,
    pending: &mut PendingRead,
) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::ReadDirectoryChangesW;
    // SAFETY: OVERLAPPED is plain data; all-zero is its documented initial state.
    pending.overlapped = unsafe { std::mem::zeroed() };
    pending.overlapped.hEvent = event.0;
    // SAFETY: guaranteed by the caller; the byte length matches the buffer.
    let ok = unsafe {
        ReadDirectoryChangesW(
            directory.0,
            pending.buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&pending.buffer) as u32,
            0,
            NOTIFY_FILTER,
            std::ptr::null_mut(),
            &mut pending.overlapped,
            None,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Read `directory` until `stop` is signalled or the receiver is gone. The
/// directory handle is closed when this returns, after any pending read has
/// finished.
fn watch_directory(
    directory: OwnedHandle,
    watch: super::WatchId,
    sender: std::sync::mpsc::Sender<super::DirEvent>,
    stop: &OwnedHandle,
    armed: std::sync::mpsc::SyncSender<std::io::Result<()>>,
) {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{ResetEvent, WaitForMultipleObjects, INFINITE};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};

    let read_event = match OwnedHandle::event() {
        Ok(event) => event,
        Err(error) => {
            let _ = armed.send(Err(error));
            return;
        }
    };
    // SAFETY: OVERLAPPED and the buffer are plain data; all-zero is valid.
    let mut pending: Box<PendingRead> = unsafe { Box::new(std::mem::zeroed()) };
    // SAFETY: the directory was opened for overlapped reads and pending
    // outlives the read.
    let first = unsafe { issue_read(&directory, &read_event, &mut pending) };
    let failed = first.is_err();
    let _ = armed.send(first);
    if failed {
        return;
    }

    loop {
        let handles = [read_event.0, stop.0];
        // SAFETY: both handles stay open for the call.
        let woke = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if woke != WAIT_OBJECT_0 {
            break;
        }
        let mut returned = 0u32;
        // SAFETY: the read on the directory targets pending, which this
        // thread owns; the event says it has completed.
        let ok = unsafe { GetOverlappedResult(directory.0, &pending.overlapped, &mut returned, 1) };
        if ok == 0 {
            return;
        }
        // SAFETY: the event is owned by this thread.
        unsafe { ResetEvent(read_event.0) };
        // A read that succeeds with nothing returned means the changes did
        // not fit in the buffer and were discarded.
        let events = if returned == 0 {
            vec![super::DirEvent::Overflow]
        } else {
            let bytes = (returned as usize).min(std::mem::size_of_val(&pending.buffer));
            parse_notifications(&pending.buffer, bytes, watch)
        };
        // Re-arm before forwarding so changes made in reaction to these events
        // are captured.
        // SAFETY: as for the first read.
        if unsafe { issue_read(&directory, &read_event, &mut pending) }.is_err() {
            return;
        }
        if events.into_iter().any(|event| sender.send(event).is_err()) {
            break;
        }
    }
    let mut returned = 0u32;
    // SAFETY: cancel the outstanding read and wait for the kernel to finish
    // with pending before it is dropped.
    unsafe {
        CancelIoEx(directory.0, &pending.overlapped);
        GetOverlappedResult(directory.0, &pending.overlapped, &mut returned, 1);
    }
}

fn parse_notifications(
    buffer: &[u32],
    bytes: usize,
    watch: super::WatchId,
) -> Vec<super::DirEvent> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_OLD_NAME, FILE_NOTIFY_INFORMATION,
    };
    let base = buffer.as_ptr().cast::<u8>();
    let mut events = Vec::new();
    let mut offset = 0usize;
    let name_offset = std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
    // The header ends where FileName begins; a record holding a one-character
    // name is shorter than the struct.
    while offset + name_offset <= bytes {
        // SAFETY: offset stays inside the filled, DWORD-aligned buffer and the
        // header fields before FileName end within it (checked above).
        let (next, action, name_bytes) = unsafe {
            let record = base.add(offset).cast::<FILE_NOTIFY_INFORMATION>();
            (
                std::ptr::addr_of!((*record).NextEntryOffset).read(),
                std::ptr::addr_of!((*record).Action).read(),
                std::ptr::addr_of!((*record).FileNameLength).read(),
            )
        };
        let name_len = name_bytes as usize / 2;
        let name_start = offset + name_offset;
        if name_start + name_len * 2 > bytes {
            break;
        }
        // SAFETY: the name lies inside the filled buffer (checked above).
        let name =
            unsafe { std::slice::from_raw_parts(base.add(name_start).cast::<u16>(), name_len) };
        events.push(super::DirEvent::Entry {
            watch,
            name: std::ffi::OsString::from_wide(name),
            removed: action == FILE_ACTION_REMOVED || action == FILE_ACTION_RENAMED_OLD_NAME,
        });
        if next == 0 {
            break;
        }
        offset += next as usize;
    }
    events
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
        PAGE_NOACCESS, PAGE_READWRITE,
    };

    #[test]
    fn read_memory_returns_the_readable_prefix() {
        const PAGE: usize = 0x1000;
        // SAFETY: a fresh two-page allocation, released below.
        let base = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                2 * PAGE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        } as usize;
        assert_ne!(base, 0);
        let mut old = 0;
        // SAFETY: the second page belongs to the allocation above.
        let protected =
            unsafe { VirtualProtect((base + PAGE) as *const _, PAGE, PAGE_NOACCESS, &mut old) };
        assert_ne!(protected, 0);
        let mut out = [0u8; 16];
        assert_eq!(super::read_memory(base + PAGE - 8, &mut out), 8);
        assert_eq!(super::read_memory(base + PAGE, &mut out), 0);
        // SAFETY: releases the allocation made above.
        unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
    }

    #[test]
    fn a_final_record_with_a_one_character_name_is_kept() {
        // Two records: "ab" (16 bytes) and then "c", whose record ends at
        // byte 30, before a full FILE_NOTIFY_INFORMATION would.
        let mut buffer = [0u32; 8];
        buffer[0] = 16;
        buffer[1] = 1;
        buffer[2] = 4;
        buffer[3] = u32::from(b'a') | (u32::from(b'b') << 16);
        buffer[5] = 2;
        buffer[6] = 2;
        buffer[7] = u32::from(b'c');
        let events = super::parse_notifications(&buffer, 30, 7);
        let names = events
            .iter()
            .map(|event| match event {
                super::super::DirEvent::Entry {
                    watch,
                    name,
                    removed,
                } => {
                    assert_eq!(*watch, 7);
                    (name.to_string_lossy().into_owned(), *removed)
                }
                super::super::DirEvent::Overflow => panic!("unexpected overflow"),
            })
            .collect::<Vec<_>>();
        assert_eq!(names, [("ab".to_owned(), false), ("c".to_owned(), true)]);
    }
}
