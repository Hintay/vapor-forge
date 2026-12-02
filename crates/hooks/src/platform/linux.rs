use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::path::Path;
use std::sync::atomic::AtomicU32;

use inotify::{Inotify, WatchDescriptor, WatchMask};

use super::{DirEvent, WatchId};

pub(super) fn read_memory(address: usize, out: &mut [u8]) -> usize {
    let local = libc::iovec {
        iov_base: out.as_mut_ptr().cast::<c_void>(),
        iov_len: out.len(),
    };
    let remote = libc::iovec {
        iov_base: address as *mut c_void,
        iov_len: out.len(),
    };
    // SAFETY: `out` is writable for its full length; the kernel validates the
    // remote range instead of letting Rust dereference it.
    let read = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
    usize::try_from(read).unwrap_or(0)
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
    // SAFETY: futex reads a process-lifetime aligned 32-bit word.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
            observed,
            std::ptr::null::<libc::timespec>(),
        );
    }
}

/// Wake one thread blocked in [`wait_on`] for `word`.
pub(crate) fn wake_one(word: &'static AtomicU32) {
    // SAFETY: waking a process-lifetime futex with no waiter is allowed.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            1,
        );
    }
}

pub(super) fn open_loaded(name: &CStr) -> *mut c_void {
    // SAFETY: LM_ID_BASE selects Steam's namespace and RTLD_NOLOAD only
    // obtains a reference to an already-loaded module.
    unsafe {
        libc::dlmopen(
            libc::LM_ID_BASE,
            name.as_ptr(),
            libc::RTLD_NOW | libc::RTLD_NOLOAD,
        )
    }
}

/// Directory entry changes delivered by inotify.
pub(crate) struct DirWatcher {
    inotify: Inotify,
    ids: HashMap<WatchDescriptor, WatchId>,
    descriptors: HashMap<WatchId, WatchDescriptor>,
    next: WatchId,
    buf: Box<[u8; 16 * 1024]>,
}

impl DirWatcher {
    pub(crate) fn new() -> std::io::Result<Self> {
        Ok(Self {
            inotify: Inotify::init()?,
            ids: HashMap::new(),
            descriptors: HashMap::new(),
            next: 1,
            buf: Box::new([0; 16 * 1024]),
        })
    }

    pub(crate) fn add(&mut self, dir: &Path) -> std::io::Result<WatchId> {
        let mask = WatchMask::CLOSE_WRITE
            | WatchMask::MOVED_TO
            | WatchMask::MOVED_FROM
            | WatchMask::CREATE
            | WatchMask::DELETE;
        let descriptor = self.inotify.watches().add(dir, mask)?;
        if let Some(&id) = self.ids.get(&descriptor) {
            return Ok(id);
        }
        let id = self.next;
        self.next += 1;
        self.ids.insert(descriptor.clone(), id);
        self.descriptors.insert(id, descriptor);
        Ok(id)
    }

    pub(crate) fn remove(&mut self, watch: WatchId) {
        if let Some(descriptor) = self.descriptors.remove(&watch) {
            self.ids.remove(&descriptor);
            let _ = self.inotify.watches().remove(descriptor);
        }
    }

    /// Wait until at least one event is available and return what is queued.
    pub(crate) fn wait(&mut self) -> std::io::Result<Vec<DirEvent>> {
        loop {
            match self.inotify.read_events_blocking(&mut self.buf[..]) {
                Ok(events) => {
                    let events = events
                        .filter_map(|event| dir_event(&self.ids, event))
                        .collect();
                    return Ok(events);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// Return whatever is queued without blocking.
    pub(crate) fn drain(&mut self) -> std::io::Result<Vec<DirEvent>> {
        let mut out = Vec::new();
        loop {
            match self.inotify.read_events(&mut self.buf[..]) {
                Ok(events) => {
                    // A batch may hold only records this watcher drops, such
                    // as IN_IGNORED, while more records wait behind it.
                    let mut read_any = false;
                    for event in events {
                        read_any = true;
                        out.extend(dir_event(&self.ids, event));
                    }
                    if !read_any {
                        return Ok(out);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(out),
                Err(error) => return Err(error),
            }
        }
    }
}

/// The event for one inotify record. The queue overflow record names no
/// watch; records of removed watches are dropped.
fn dir_event(
    ids: &HashMap<WatchDescriptor, WatchId>,
    event: inotify::Event<&std::ffi::OsStr>,
) -> Option<DirEvent> {
    if event.mask.contains(inotify::EventMask::Q_OVERFLOW) {
        return Some(DirEvent::Overflow);
    }
    Some(DirEvent::Entry {
        watch: *ids.get(&event.wd)?,
        name: event.name?.to_owned(),
        removed: event.mask.contains(inotify::EventMask::DELETE)
            || event.mask.contains(inotify::EventMask::MOVED_FROM),
    })
}

#[cfg(test)]
mod tests {
    use super::{DirEvent, DirWatcher};

    #[test]
    fn reports_a_queue_overflow() {
        let limit: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // A raised limit takes too many files to overflow in a unit test.
        if limit > 1 << 16 {
            return;
        }
        let dir = std::env::temp_dir().join(format!("vf-inotify-overflow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut watcher = DirWatcher::new().unwrap();
        watcher.add(&dir).unwrap();

        // Each new file queues a create and a close-after-write event.
        for index in 0..=limit / 2 {
            std::fs::write(dir.join(index.to_string()), b"").unwrap();
        }
        let events = watcher.drain().unwrap();
        assert!(events
            .iter()
            .any(|event| matches!(event, DirEvent::Overflow)));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
