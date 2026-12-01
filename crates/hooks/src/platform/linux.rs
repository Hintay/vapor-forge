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

pub(super) fn wait_on(word: &'static AtomicU32, observed: u32) {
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

pub(super) fn wake_one(word: &'static AtomicU32) {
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

pub(super) struct DirWatcher {
    inotify: Inotify,
    ids: HashMap<WatchDescriptor, WatchId>,
    descriptors: HashMap<WatchId, WatchDescriptor>,
    next: WatchId,
    buf: Box<[u8; 16 * 1024]>,
}

impl DirWatcher {
    pub(super) fn new() -> std::io::Result<Self> {
        Ok(Self {
            inotify: Inotify::init()?,
            ids: HashMap::new(),
            descriptors: HashMap::new(),
            next: 1,
            buf: Box::new([0; 16 * 1024]),
        })
    }

    pub(super) fn add(&mut self, dir: &Path) -> std::io::Result<WatchId> {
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

    pub(super) fn remove(&mut self, watch: WatchId) {
        if let Some(descriptor) = self.descriptors.remove(&watch) {
            self.ids.remove(&descriptor);
            let _ = self.inotify.watches().remove(descriptor);
        }
    }

    pub(super) fn wait(&mut self) -> std::io::Result<Vec<DirEvent>> {
        loop {
            match self.inotify.read_events_blocking(&mut self.buf[..]) {
                Ok(events) => {
                    let events = events
                        .filter_map(|event| {
                            Some(DirEvent {
                                watch: *self.ids.get(&event.wd)?,
                                name: event.name?.to_owned(),
                                removed: event.mask.contains(inotify::EventMask::DELETE)
                                    || event.mask.contains(inotify::EventMask::MOVED_FROM),
                            })
                        })
                        .collect();
                    return Ok(events);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn drain(&mut self) -> std::io::Result<Vec<DirEvent>> {
        let mut out = Vec::new();
        loop {
            match self.inotify.read_events(&mut self.buf[..]) {
                Ok(events) => {
                    let before = out.len();
                    out.extend(events.filter_map(|event| {
                        Some(DirEvent {
                            watch: *self.ids.get(&event.wd)?,
                            name: event.name?.to_owned(),
                            removed: event.mask.contains(inotify::EventMask::DELETE)
                                || event.mask.contains(inotify::EventMask::MOVED_FROM),
                        })
                    }));
                    if out.len() == before {
                        return Ok(out);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(out),
                Err(error) => return Err(error),
            }
        }
    }
}
