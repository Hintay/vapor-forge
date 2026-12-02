//! Operating-system services the hooks need, behind one interface per
//! platform: reading this process's memory without faulting, asking how its
//! memory is mapped, waiting on a 32-bit word, finding an already-loaded
//! library, and watching directories.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as imp;

use std::ffi::{c_void, CStr, OsString};
use std::path::PathBuf;

pub(crate) use imp::{ranges_match, readable_end, wait_on, wake_one, DirWatcher};

/// Copy memory of this process at `address` into `out`, returning how many
/// leading bytes were readable. An unmapped or protected range is reported
/// as a short read instead of a fault.
pub(crate) fn read_memory(address: usize, out: &mut [u8]) -> usize {
    if address == 0 || out.is_empty() {
        return 0;
    }
    imp::read_memory(address, out)
}

/// Plain values for which every bit pattern is valid.
pub(crate) trait PlainValue: Copy {}
impl PlainValue for u8 {}
impl PlainValue for i32 {}
impl PlainValue for u32 {}
impl PlainValue for isize {}
impl PlainValue for usize {}
impl PlainValue for [usize; 2] {}

/// A `T` read from this process at `address`, if all of it is readable.
pub(crate) fn read_value<T: PlainValue>(address: usize) -> Option<T> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    // SAFETY: the storage is exactly size_of::<T>() bytes and only written.
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(value.as_mut_ptr().cast::<u8>(), std::mem::size_of::<T>())
    };
    if read_memory(address, bytes) != bytes.len() {
        return None;
    }
    // SAFETY: an exact read initialized every byte, and any bit pattern is a
    // valid `T`.
    Some(unsafe { value.assume_init() })
}

/// Real user ID of this process; names the macOS debug socket directory.
#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn user_id() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// An identifier for the calling thread, stable for its lifetime.
pub(crate) fn current_thread() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: pthread_self has no preconditions and only reads the current tid.
        unsafe { libc::pthread_self() as usize }
    }
    #[cfg(windows)]
    {
        imp::current_thread()
    }
}

/// Directory holding the vapor-forge module itself.
pub(crate) fn own_library_dir() -> Option<PathBuf> {
    let address = own_library_dir as *const () as *const c_void;
    #[cfg(unix)]
    {
        // SAFETY: Dl_info is a plain C output structure initialized before dladdr.
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        // SAFETY: address names code in this module and info is writable.
        if unsafe { libc::dladdr(address, &mut info) } == 0 || info.dli_fname.is_null() {
            return None;
        }
        // SAFETY: successful dladdr returned a non-null loader-owned C string.
        let path = unsafe { CStr::from_ptr(info.dli_fname) };
        std::path::Path::new(path.to_str().ok()?)
            .parent()
            .map(std::path::Path::to_path_buf)
    }
    #[cfg(windows)]
    {
        imp::own_library_dir(address)
    }
}

/// A reference to a library that is already loaded; never loads one.
pub(crate) struct LoadedModule(*mut c_void);

impl LoadedModule {
    pub(crate) fn open(name: &CStr) -> Option<Self> {
        let handle = imp::open_loaded(name);
        (!handle.is_null()).then_some(Self(handle))
    }

    pub(crate) fn symbol(&self, name: &CStr) -> *mut c_void {
        #[cfg(unix)]
        {
            // SAFETY: self owns a live module reference and name is NUL-terminated.
            unsafe { libc::dlsym(self.0, name.as_ptr()) }
        }
        #[cfg(windows)]
        {
            imp::symbol(self.0, name)
        }
    }

    /// Load address of the module image.
    #[cfg(windows)]
    pub(crate) fn base(&self) -> usize {
        self.0 as usize
    }

    /// The whole mapped image, as long as its headers say it is.
    #[cfg(windows)]
    pub(crate) fn image(&self) -> Option<&'static [u8]> {
        let base = self.base();
        let read = |offset: u32, out: &mut [u8]| {
            // SAFETY: the headers of a loaded module are mapped and readable.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (base + offset as usize) as *const u8,
                    out.as_mut_ptr(),
                    out.len(),
                );
            }
            out.len()
        };
        let pe = vapor_forge_pe::Pe::parse(read, vapor_forge_pe::Layout::Mapped)?;
        let size = usize::try_from(pe.image_size()?).ok()?;
        // SAFETY: SizeOfImage covers the reserved, mapped image, and Steam
        // keeps its modules loaded for the life of the process.
        Some(unsafe { std::slice::from_raw_parts(base as *const u8, size) })
    }
}

#[cfg(unix)]
impl Drop for LoadedModule {
    fn drop(&mut self) {
        // SAFETY: self.0 is a handle returned by the platform's dlopen.
        unsafe { libc::dlclose(self.0) };
    }
}

/// Identifies one watched directory.
pub(crate) type WatchId = u64;

/// A change reported for the watched directories.
#[derive(Debug, Clone)]
pub(crate) enum DirEvent {
    /// A change to one entry of a watched directory.
    Entry {
        watch: WatchId,
        name: OsString,
        /// The entry disappeared (deleted or renamed away) rather than
        /// appearing or being rewritten.
        removed: bool,
    },
    /// Changes came faster than they were read and some were dropped, so the
    /// watched directories must be read again. The macOS watcher compares
    /// directory snapshots and never drops changes.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Overflow,
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn read_memory_copies_from_this_process() {
        let source = [1u8, 2, 3, 4];
        let mut destination = [0u8; 4];
        let read = super::read_memory(source.as_ptr() as usize, &mut destination);
        assert_eq!(read, 4);
        assert_eq!(destination, source);
    }

    #[test]
    fn read_memory_rejects_null() {
        let mut destination = [0u8; 4];
        assert_eq!(super::read_memory(0, &mut destination), 0);
    }

    #[test]
    fn wait_returns_when_the_word_changed() {
        static WORD: AtomicU32 = AtomicU32::new(1);
        WORD.store(2, Ordering::Release);
        super::wait_on(&WORD, 1);
        super::wake_one(&WORD);
    }

    #[test]
    fn dir_watcher_reports_created_and_removed_files() {
        let dir = std::env::temp_dir().join(format!("vf-dirwatch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut watcher = super::DirWatcher::new().unwrap();
        let watch = watcher.add(&dir).unwrap();

        let file = dir.join("a.lua");
        std::fs::write(&file, b"x").unwrap();
        let created = wait_for(&mut watcher, false);
        assert_eq!(created, (watch, "a.lua".into()));

        std::fs::remove_file(&file).unwrap();
        let removed = wait_for(&mut watcher, true);
        assert_eq!(removed, (watch, "a.lua".into()));

        watcher.remove(watch);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The watch and name of the next entry event with `removed`.
    fn wait_for(
        watcher: &mut super::DirWatcher,
        removed: bool,
    ) -> (super::WatchId, std::ffi::OsString) {
        loop {
            for event in watcher.wait().unwrap() {
                match event {
                    super::DirEvent::Entry {
                        watch,
                        name,
                        removed: found,
                    } if found == removed => return (watch, name),
                    _ => {}
                }
            }
        }
    }

    /// Four fresh pages: no access, read-write, read-only, no access.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct GuardedPages(usize, usize);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl GuardedPages {
        fn new() -> Self {
            // SAFETY: sysconf has no preconditions.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            // SAFETY: a fresh anonymous mapping, unmapped in Drop.
            let base = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4 * page,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(base, libc::MAP_FAILED);
            let base = base as usize;
            // SAFETY: both pages belong to the mapping above.
            unsafe {
                let rw = libc::PROT_READ | libc::PROT_WRITE;
                assert_eq!(libc::mprotect((base + page) as *mut _, page, rw), 0);
                assert_eq!(
                    libc::mprotect((base + 2 * page) as *mut _, page, libc::PROT_READ),
                    0
                );
            }
            Self(base, page)
        }

        fn page(&self, index: usize) -> usize {
            self.0 + index * self.1
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Drop for GuardedPages {
        fn drop(&mut self) {
            // SAFETY: unmaps exactly the mapping made in `new`.
            unsafe { libc::munmap(self.0 as *mut _, 4 * self.1) };
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn query(address: usize, len: usize) -> vapor_forge_memory::ProcessRangeQuery {
        vapor_forge_memory::ProcessRangeQuery {
            address,
            len,
            read: None,
            write: None,
            execute: None,
            file_backed: false,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn readable_end_stops_at_an_inaccessible_page() {
        let pages = GuardedPages::new();
        assert_eq!(super::readable_end(pages.page(0)), None);
        assert_eq!(super::readable_end(pages.page(1) + 8), Some(pages.page(3)));
        assert_eq!(super::readable_end(pages.page(2)), Some(pages.page(3)));
        assert_eq!(super::readable_end(pages.page(3)), None);

        let local = [0u8; 16];
        let heap = Box::new([0u8; 64]);
        for address in [local.as_ptr() as usize, heap.as_ptr() as usize] {
            assert!(super::readable_end(address).is_some_and(|end| end > address));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn ranges_match_checks_access_and_bounds() {
        use vapor_forge_memory::ProcessRangeQuery;

        let pages = GuardedPages::new();
        let writable = ProcessRangeQuery {
            read: Some(true),
            write: Some(true),
            execute: Some(false),
            ..query(pages.page(1), pages.1)
        };
        let read_only = ProcessRangeQuery {
            write: Some(false),
            ..query(pages.page(2), 8)
        };
        assert!(super::ranges_match(&[writable, read_only]));
        assert!(!super::ranges_match(&[ProcessRangeQuery {
            file_backed: true,
            ..writable
        }]));
        assert!(!super::ranges_match(&[ProcessRangeQuery {
            write: Some(false),
            ..writable
        }]));
        // One range across two mappings with different access.
        assert!(!super::ranges_match(&[query(pages.page(1), pages.1 + 1)]));
        assert!(!super::ranges_match(&[ProcessRangeQuery {
            read: Some(true),
            ..query(pages.page(3), 1)
        }]));

        let heap = Box::new([0u8; 64]);
        assert!(super::ranges_match(&[ProcessRangeQuery {
            read: Some(true),
            write: Some(true),
            ..query(heap.as_ptr() as usize, heap.len())
        }]));
    }

    #[test]
    fn own_library_dir_exists() {
        let dir = super::own_library_dir().expect("module directory");
        assert!(dir.is_dir());
    }
}
