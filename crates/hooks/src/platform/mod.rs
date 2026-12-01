//! Operating-system services the hooks need, behind one interface per
//! platform: reading this process's memory without faulting, waiting on a
//! 32-bit word, finding an already-loaded library, and watching directories.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

use std::ffi::{c_void, CStr, OsString};
use std::path::Path;
use std::sync::atomic::AtomicU32;

/// Copy memory of this process at `address` into `out`, returning how many
/// leading bytes were readable. An unmapped or protected range is reported
/// as a short read instead of a fault.
pub(crate) fn read_memory(address: usize, out: &mut [u8]) -> usize {
    if address == 0 || out.is_empty() {
        return 0;
    }
    imp::read_memory(address, out)
}

/// Real user ID of this process; names the macOS debug socket directory.
#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn user_id() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// Block while `word` still holds `observed`; spurious wakeups are allowed.
pub(crate) fn wait_on(word: &'static AtomicU32, observed: u32) {
    imp::wait_on(word, observed);
}

/// Wake one thread blocked in [`wait_on`] for `word`.
pub(crate) fn wake_one(word: &'static AtomicU32) {
    imp::wake_one(word);
}

/// A reference to a library that is already loaded; never loads one.
pub(crate) struct LoadedModule(*mut c_void);

impl LoadedModule {
    pub(crate) fn open(name: &CStr) -> Option<Self> {
        let handle = imp::open_loaded(name);
        (!handle.is_null()).then_some(Self(handle))
    }

    pub(crate) fn symbol(&self, name: &CStr) -> *mut c_void {
        // SAFETY: self owns a live module reference and name is NUL-terminated.
        unsafe { libc::dlsym(self.0, name.as_ptr()) }
    }
}

impl Drop for LoadedModule {
    fn drop(&mut self) {
        // SAFETY: self.0 is a handle returned by the platform's dlopen.
        unsafe { libc::dlclose(self.0) };
    }
}

/// Identifies one watched directory.
pub(crate) type WatchId = u64;

/// A change to one entry of a watched directory.
#[derive(Debug, Clone)]
pub(crate) struct DirEvent {
    pub(crate) watch: WatchId,
    pub(crate) name: OsString,
    /// The entry disappeared (deleted or renamed away) rather than appearing
    /// or being rewritten.
    pub(crate) removed: bool,
}

/// Watches directories for entries that are written, created, renamed or
/// removed.
pub(crate) struct DirWatcher(imp::DirWatcher);

impl DirWatcher {
    pub(crate) fn new() -> std::io::Result<Self> {
        imp::DirWatcher::new().map(Self)
    }

    pub(crate) fn add(&mut self, dir: &Path) -> std::io::Result<WatchId> {
        self.0.add(dir)
    }

    pub(crate) fn remove(&mut self, watch: WatchId) {
        self.0.remove(watch);
    }

    /// Wait until at least one event is available and return what is queued.
    pub(crate) fn wait(&mut self) -> std::io::Result<Vec<DirEvent>> {
        self.0.wait()
    }

    /// Return whatever is queued without blocking.
    pub(crate) fn drain(&mut self) -> std::io::Result<Vec<DirEvent>> {
        self.0.drain()
    }
}
