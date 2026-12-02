use std::collections::HashMap;
use std::ffi::{c_void, CStr, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;

use super::{DirEvent, WatchId};

type KernReturn = i32;
const KERN_SUCCESS: KernReturn = 0;
/// `UL_COMPARE_AND_WAIT`: wait while a 32-bit word holds a value.
const UL_COMPARE_AND_WAIT: u32 = 1;

extern "C" {
    static mach_task_self_: u32;
    fn mach_vm_read_overwrite(
        task: u32,
        address: u64,
        size: u64,
        data: u64,
        out_size: *mut u64,
    ) -> KernReturn;
    fn __ulock_wait(operation: u32, address: *mut c_void, value: u64, timeout_us: u32) -> i32;
    fn __ulock_wake(operation: u32, address: *mut c_void, wake_value: u64) -> i32;
    fn _dyld_image_count() -> u32;
    fn _dyld_get_image_name(index: u32) -> *const std::ffi::c_char;
}

fn read_exact(address: usize, out: &mut [u8]) -> bool {
    let mut copied = 0u64;
    // SAFETY: `mach_task_self_` is set by libSystem before any code runs.
    let task = unsafe { mach_task_self_ };
    // SAFETY: the kernel copies into `out`, which is writable for its full
    // length, and validates the source range itself.
    let rc = unsafe {
        mach_vm_read_overwrite(
            task,
            address as u64,
            out.len() as u64,
            out.as_mut_ptr() as u64,
            &mut copied,
        )
    };
    rc == KERN_SUCCESS && copied == out.len() as u64
}

pub(super) fn read_memory(address: usize, out: &mut [u8]) -> usize {
    if read_exact(address, out) {
        return out.len();
    }
    // The whole range is not readable: copy page by page up to the first
    // hole, as a short read.
    let page = vapor_forge_hook_engine::os_mem::page_size();
    let mut done = 0;
    while done < out.len() {
        let start = address + done;
        let chunk = (page - start % page).min(out.len() - done);
        if !read_exact(start, &mut out[done..done + chunk]) {
            break;
        }
        done += chunk;
    }
    done
}

/// End of the readable memory that starts at or contains `address`.
pub(crate) fn readable_end(address: usize) -> Option<usize> {
    vapor_forge_memory::current_process_readable_end(address)
        .ok()
        .flatten()
}

/// Whether every query's range is mapped with the asked access.
pub(crate) fn ranges_match(queries: &[vapor_forge_memory::ProcessRangeQuery]) -> bool {
    vapor_forge_memory::current_process_ranges_match(queries).unwrap_or(false)
}

/// Block while `word` still holds `observed`; spurious wakeups are allowed.
pub(crate) fn wait_on(word: &'static AtomicU32, observed: u32) {
    // SAFETY: the word is aligned and lives for the process.
    unsafe {
        __ulock_wait(
            UL_COMPARE_AND_WAIT,
            word.as_ptr().cast(),
            u64::from(observed),
            0,
        );
    }
}

/// Wake one thread blocked in [`wait_on`] for `word`.
pub(crate) fn wake_one(word: &'static AtomicU32) {
    // SAFETY: waking an address with no waiter is allowed.
    unsafe {
        __ulock_wake(UL_COMPARE_AND_WAIT, word.as_ptr().cast(), 0);
    }
}

/// Full path of the loaded image whose file name is `leaf`.
fn loaded_image_path(leaf: &[u8]) -> Option<std::ffi::CString> {
    // SAFETY: dyld's image list accessors are thread-safe.
    let count = unsafe { _dyld_image_count() };
    (0..count).find_map(|index| {
        // SAFETY: `index` is below the image count; a null name is skipped.
        let name = unsafe { _dyld_get_image_name(index) };
        if name.is_null() {
            return None;
        }
        // SAFETY: dyld returns a NUL-terminated path owned by the loader.
        let path = unsafe { CStr::from_ptr(name) };
        let bytes = path.to_bytes();
        let file = bytes.rsplit(|&byte| byte == b'/').next()?;
        (file == leaf).then(|| path.to_owned())
    })
}

pub(super) fn open_loaded(name: &CStr) -> *mut c_void {
    let bytes = name.to_bytes();
    let path = if bytes.contains(&b'/') {
        name.to_owned()
    } else {
        match loaded_image_path(bytes) {
            Some(path) => path,
            None => return std::ptr::null_mut(),
        }
    };
    // SAFETY: RTLD_NOLOAD only returns a reference to an image already loaded.
    unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) }
}

/// What identifies one directory entry's content for change detection.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    inode: u64,
    size: u64,
    modified: (i64, i64),
}

type Snapshot = HashMap<OsString, Stamp>;

fn snapshot(dir: &Path) -> Snapshot {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Snapshot::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let metadata = entry.metadata().ok()?;
            Some((
                entry.file_name(),
                Stamp {
                    inode: metadata.ino(),
                    size: metadata.size(),
                    modified: (metadata.mtime(), metadata.mtime_nsec()),
                },
            ))
        })
        .collect()
}

/// Most files of one directory watched for in-place writes. Each takes a
/// descriptor in Steam's process; entries past this still report creation,
/// removal and renames through the directory itself.
const MAX_FILE_WATCHES: usize = 128;

/// Vnode changes that mean a directory's entries or a file's content moved.
const VNODE_EVENTS: u32 = libc::NOTE_WRITE
    | libc::NOTE_EXTEND
    | libc::NOTE_ATTRIB
    | libc::NOTE_DELETE
    | libc::NOTE_RENAME;

/// Open `path` only to receive events on it; it does not keep a volume busy.
fn open_for_events(path: &Path) -> Option<OwnedFd> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is NUL-terminated and outlives the call.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
    // SAFETY: a non-negative return is a descriptor this call now owns.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

struct Watched {
    path: PathBuf,
    snapshot: Snapshot,
    /// Kept open for its registration; closing it removes the event.
    _dir: OwnedFd,
    files: HashMap<OsString, (Stamp, OwnedFd)>,
}

/// Directory and file changes delivered by kqueue vnode events. The
/// directory's own events cover entries appearing, disappearing and being
/// renamed; each file's events cover writes into it. Which entries changed is
/// then read by comparing the directory with its last snapshot.
pub(crate) struct DirWatcher {
    queue: OwnedFd,
    dirs: HashMap<WatchId, Watched>,
    next: WatchId,
}

impl DirWatcher {
    pub(crate) fn new() -> std::io::Result<Self> {
        // SAFETY: kqueue takes no arguments.
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: kqueue returned a descriptor this watcher now owns.
            queue: unsafe { OwnedFd::from_raw_fd(queue) },
            dirs: HashMap::new(),
            next: 1,
        })
    }

    fn register(&self, fd: &OwnedFd) -> std::io::Result<()> {
        let change = libc::kevent {
            ident: fd.as_raw_fd() as usize,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: VNODE_EVENTS,
            data: 0,
            udata: core::ptr::null_mut(),
        };
        // SAFETY: one change record, no event buffer.
        let rc = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                &change,
                1,
                core::ptr::null_mut(),
                0,
                core::ptr::null(),
            )
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Watch the directory's current regular files and stop watching the
    /// ones that are gone or were replaced by another file.
    fn sync_files(&self, watched: &mut Watched) {
        watched.files.retain(|name, (stamp, _)| {
            watched
                .snapshot
                .get(name)
                .is_some_and(|current| current.inode == stamp.inode)
        });
        for (name, stamp) in &watched.snapshot {
            if watched.files.len() >= MAX_FILE_WATCHES {
                break;
            }
            if watched.files.contains_key(name) {
                continue;
            }
            let path = watched.path.join(name);
            if !path.is_file() {
                continue;
            }
            if let Some(fd) = open_for_events(&path) {
                if self.register(&fd).is_ok() {
                    watched.files.insert(name.clone(), (*stamp, fd));
                }
            }
        }
    }

    pub(crate) fn add(&mut self, dir: &Path) -> std::io::Result<WatchId> {
        if !dir.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        }
        if let Some((&id, _)) = self.dirs.iter().find(|(_, watched)| watched.path == dir) {
            return Ok(id);
        }
        let fd = open_for_events(dir).ok_or_else(std::io::Error::last_os_error)?;
        self.register(&fd)?;
        let mut watched = Watched {
            path: dir.to_path_buf(),
            snapshot: snapshot(dir),
            _dir: fd,
            files: HashMap::new(),
        };
        self.sync_files(&mut watched);
        let id = self.next;
        self.next += 1;
        self.dirs.insert(id, watched);
        Ok(id)
    }

    pub(crate) fn remove(&mut self, watch: WatchId) {
        self.dirs.remove(&watch);
    }

    /// Consume queued vnode events; with `block`, wait for at least one.
    fn collect(&self, block: bool) -> std::io::Result<usize> {
        let mut events: [libc::kevent; 32] =
            // SAFETY: kevent is plain data; zeroed records are valid buffers.
            unsafe { core::mem::zeroed() };
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        loop {
            // SAFETY: the buffer holds `events.len()` records.
            let count = unsafe {
                libc::kevent(
                    self.queue.as_raw_fd(),
                    core::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as i32,
                    if block { core::ptr::null() } else { &zero },
                )
            };
            if count >= 0 {
                return Ok(count as usize);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// Wait until at least one event is available and return what is queued.
    pub(crate) fn wait(&mut self) -> std::io::Result<Vec<DirEvent>> {
        loop {
            // Anything already changed since the last call is reported
            // without waiting for another vnode event.
            let events = self.drain()?;
            if !events.is_empty() {
                return Ok(events);
            }
            self.collect(true)?;
        }
    }

    /// Return whatever is queued without blocking.
    pub(crate) fn drain(&mut self) -> std::io::Result<Vec<DirEvent>> {
        self.collect(false)?;
        let mut events = Vec::new();
        let mut watches = std::mem::take(&mut self.dirs);
        for (&watch, watched) in &mut watches {
            let current = snapshot(&watched.path);
            for (name, stamp) in &current {
                if watched.snapshot.get(name) != Some(stamp) {
                    events.push(DirEvent::Entry {
                        watch,
                        name: name.clone(),
                        removed: false,
                    });
                }
            }
            for name in watched
                .snapshot
                .keys()
                .filter(|name| !current.contains_key(*name))
            {
                events.push(DirEvent::Entry {
                    watch,
                    name: name.clone(),
                    removed: true,
                });
            }
            watched.snapshot = current;
            self.sync_files(watched);
        }
        self.dirs = watches;
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::{DirEvent, DirWatcher};
    use std::io::Write;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vapor-forge-kqueue-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `wait` on another thread, so a missing event fails instead of hanging.
    fn wait_for(mut watcher: DirWatcher) -> (DirWatcher, Vec<(String, bool)>, Duration) {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let events = watcher.wait().unwrap();
            let elapsed = start.elapsed();
            let names = events
                .iter()
                .filter_map(|event| match event {
                    DirEvent::Entry { name, removed, .. } => {
                        Some((name.to_string_lossy().into_owned(), *removed))
                    }
                    DirEvent::Overflow => None,
                })
                .collect::<Vec<_>>();
            sender.send((watcher, names, elapsed)).unwrap();
        });
        receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("the watcher should wake up")
    }

    #[test]
    fn in_place_writes_wake_the_waiter() {
        let dir = temp_dir("write");
        let file = dir.join("config.toml");
        std::fs::write(&file, "a = 1\n").unwrap();
        let mut watcher = DirWatcher::new().unwrap();
        watcher.add(&dir).unwrap();
        assert!(watcher.drain().unwrap().is_empty());

        let writer = std::thread::spawn({
            let file = file.clone();
            move || {
                std::thread::sleep(Duration::from_millis(200));
                let mut handle = std::fs::OpenOptions::new().append(true).open(file).unwrap();
                handle.write_all(b"b = 2\n").unwrap();
            }
        });
        let (_, events, elapsed) = wait_for(watcher);
        writer.join().unwrap();
        assert_eq!(events, vec![("config.toml".to_owned(), false)]);
        // Woken by the write, not by a poll interval.
        assert!(elapsed < Duration::from_millis(450), "{elapsed:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn creation_replacement_and_removal_are_reported() {
        let dir = temp_dir("entries");
        std::fs::write(dir.join("old.lua"), "x").unwrap();
        let mut watcher = DirWatcher::new().unwrap();
        watcher.add(&dir).unwrap();

        std::fs::write(dir.join("new.lua"), "y").unwrap();
        let (watcher, events, _) = wait_for(watcher);
        assert!(events.contains(&("new.lua".to_owned(), false)));

        // An editor-style save: write a temporary file, rename it over.
        std::fs::write(dir.join(".old.lua.tmp"), "xx").unwrap();
        std::fs::rename(dir.join(".old.lua.tmp"), dir.join("old.lua")).unwrap();
        let (watcher, events, _) = wait_for(watcher);
        assert!(events.contains(&("old.lua".to_owned(), false)));

        std::fs::remove_file(dir.join("new.lua")).unwrap();
        let (_, events, _) = wait_for(watcher);
        assert!(events.contains(&("new.lua".to_owned(), true)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_replaced_file_is_watched_again() {
        let dir = temp_dir("rewatch");
        let file = dir.join("config.toml");
        std::fs::write(&file, "a").unwrap();
        let mut watcher = DirWatcher::new().unwrap();
        watcher.add(&dir).unwrap();
        std::fs::write(dir.join("tmp"), "b").unwrap();
        std::fs::rename(dir.join("tmp"), &file).unwrap();
        let (watcher, _, _) = wait_for(watcher);

        // The new inode must carry its own watch for in-place writes.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap()
            .write_all(b"c")
            .unwrap();
        let (_, events, _) = wait_for(watcher);
        assert_eq!(events, vec![("config.toml".to_owned(), false)]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
