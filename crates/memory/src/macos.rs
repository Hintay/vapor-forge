//! `/proc/self/maps`-format snapshot of the current macOS process.
//!
//! Regions come from the Mach VM map. Each region overlapping a segment of a
//! loaded image is split at the segment bounds and named with the image path,
//! so a segment's zero-fill tail is reported as part of its image, the way
//! callers expect a module's data to be contiguous with it.
//!
//! Range and readable-end queries ask the VM map at the address instead of
//! building the snapshot, and give the answers the snapshot would.

use core::ffi::{c_char, c_void, CStr};
use std::fmt::Write;

use crate::proc_maps::ProcessRangeQuery;

type KernReturn = i32;
type MachPort = u32;

const KERN_SUCCESS: KernReturn = 0;
const VM_REGION_BASIC_INFO_64: i32 = 9;
const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
const VM_PROT_EXECUTE: i32 = 4;
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const LC_SEGMENT_64: u32 = 0x19;
const MAX_REGIONS: usize = 1 << 16;

#[repr(C, packed(4))]
#[derive(Default)]
struct VmRegionBasicInfo64 {
    protection: i32,
    max_protection: i32,
    inheritance: u32,
    shared: i32,
    reserved: i32,
    offset: u64,
    behavior: i32,
    user_wired_count: u16,
}

#[repr(C)]
struct MachHeader64 {
    magic: u32,
    cputype: i32,
    cpusubtype: i32,
    filetype: u32,
    ncmds: u32,
    sizeofcmds: u32,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
struct SegmentCommand64 {
    cmd: u32,
    cmdsize: u32,
    segname: [u8; 16],
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
    nsects: u32,
    flags: u32,
}

extern "C" {
    static mach_task_self_: MachPort;
    fn mach_vm_region(
        task: MachPort,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut c_void,
        info_count: *mut u32,
        object_name: *mut MachPort,
    ) -> KernReturn;
    fn _dyld_image_count() -> u32;
    fn _dyld_get_image_header(index: u32) -> *const MachHeader64;
    fn _dyld_get_image_vmaddr_slide(index: u32) -> isize;
    fn _dyld_get_image_name(index: u32) -> *const c_char;
    fn _dyld_get_shared_cache_range(length: *mut usize) -> *const c_void;
}

struct Segment {
    start: u64,
    end: u64,
    file_offset: u64,
    path: String,
}

struct Region {
    start: u64,
    end: u64,
    protection: i32,
}

/// Render the current address space in `/proc/self/maps` line format.
pub(crate) fn self_maps() -> String {
    let segments = image_segments();
    let mut out = String::new();
    let mut next = 0usize;
    for region in regions() {
        let mut cursor = region.start;
        while next < segments.len() && segments[next].end <= cursor {
            next += 1;
        }
        let mut index = next;
        while cursor < region.end {
            let segment = segments.get(index).filter(|s| s.start < region.end);
            let Some(segment) = segment else {
                push_line(&mut out, cursor, region.end, region.protection, 0, "");
                break;
            };
            if segment.start > cursor {
                push_line(&mut out, cursor, segment.start, region.protection, 0, "");
                cursor = segment.start;
            }
            let end = segment.end.min(region.end);
            let offset = segment.file_offset + (cursor - segment.start);
            push_line(
                &mut out,
                cursor,
                end,
                region.protection,
                offset,
                &segment.path,
            );
            cursor = end;
            if segment.end <= region.end {
                index += 1;
            }
        }
    }
    out
}

fn push_line(out: &mut String, start: u64, end: u64, protection: i32, offset: u64, path: &str) {
    let flag = |bit: i32, c: char| if protection & bit != 0 { c } else { '-' };
    let _ = writeln!(
        out,
        "{start:x}-{end:x} {}{}{}p {offset:08x} 00:00 0 {path}",
        flag(VM_PROT_READ, 'r'),
        flag(VM_PROT_WRITE, 'w'),
        flag(VM_PROT_EXECUTE, 'x'),
    );
}

fn regions() -> Vec<Region> {
    let mut regions = Vec::new();
    let mut address = 0u64;
    while regions.len() < MAX_REGIONS {
        let Some(region) = region_from(address) else {
            break;
        };
        address = region.end;
        regions.push(region);
    }
    regions
}

/// The VM region containing `address`, or the first one above it.
fn region_from(address: u64) -> Option<Region> {
    // SAFETY: `mach_task_self_` is initialized by libSystem before any image
    // initializer runs and never changes afterwards.
    let task = unsafe { mach_task_self_ };
    let mut start = address;
    let mut size = 0u64;
    let mut info = VmRegionBasicInfo64::default();
    let mut count = (core::mem::size_of::<VmRegionBasicInfo64>() / 4) as u32;
    let mut object = 0;
    // SAFETY: all out-pointers reference live locals of the expected size.
    let rc = unsafe {
        mach_vm_region(
            task,
            &mut start,
            &mut size,
            VM_REGION_BASIC_INFO_64,
            (&mut info as *mut VmRegionBasicInfo64).cast(),
            &mut count,
            &mut object,
        )
    };
    (rc == KERN_SUCCESS && size != 0).then(|| Region {
        start,
        end: start + size,
        protection: info.protection,
    })
}

/// The VM region containing `address`.
fn region_at(address: u64) -> Option<Region> {
    region_from(address).filter(|region| region.start <= address)
}

/// End of the readable memory around `address`, as
/// [`crate::current_process_readable_end`] reports it.
pub(crate) fn readable_end(address: usize) -> Option<usize> {
    let readable = |region: &Region| region.protection & VM_PROT_READ != 0;
    let mut end = region_at(address as u64).filter(readable)?.end;
    while let Some(next) = region_from(end).filter(|next| next.start == end && readable(next)) {
        end = next.end;
    }
    Some(end as usize)
}

/// Whether one snapshot entry holds the whole range with the asked access.
/// Entries are VM regions split at the segments of loaded images, so a range
/// must lie within one region and either within one segment or outside all
/// of them.
pub(crate) fn range_matches(query: &ProcessRangeQuery) -> bool {
    if query.len == 0 {
        return false;
    }
    let Some(end) = (query.address as u64).checked_add(query.len as u64) else {
        return false;
    };
    let Some(region) = region_at(query.address as u64).filter(|region| end <= region.end) else {
        return false;
    };
    let has = |bit: i32| region.protection & bit != 0;
    let access_matches = query
        .read
        .is_none_or(|expected| has(VM_PROT_READ) == expected)
        && query
            .write
            .is_none_or(|expected| has(VM_PROT_WRITE) == expected)
        && query
            .execute
            .is_none_or(|expected| has(VM_PROT_EXECUTE) == expected);
    if !access_matches {
        return false;
    }
    match segment_overlap(query.address as u64, end) {
        SegmentOverlap::None => !query.file_backed,
        SegmentOverlap::Within { absolute_path } => !query.file_backed || absolute_path,
        SegmentOverlap::Across => false,
    }
}

/// How the snapshot's image segments meet a range.
enum SegmentOverlap {
    None,
    Within { absolute_path: bool },
    Across,
}

fn segment_overlap(start: u64, end: u64) -> SegmentOverlap {
    for image in loaded_images() {
        // SAFETY: `header` is the mapped Mach-O header of a loaded image.
        for segment in unsafe { image_segment_ranges(image.header, image.slide) } {
            if segment.end <= start || end <= segment.start {
                continue;
            }
            if segment.start <= start && end <= segment.end {
                // SAFETY: dyld returns a NUL-terminated path owned by the
                // loader, so its first byte is readable.
                let first = unsafe { image.name.cast::<u8>().read() };
                return SegmentOverlap::Within {
                    absolute_path: first == b'/',
                };
            }
            return SegmentOverlap::Across;
        }
    }
    SegmentOverlap::None
}

struct LoadedImage {
    header: *const MachHeader64,
    slide: isize,
    name: *const c_char,
}

/// Loaded images outside the dyld shared cache. Shared-cache images belong
/// to the OS and are never hook targets.
fn loaded_images() -> impl Iterator<Item = LoadedImage> {
    let mut cache_len = 0usize;
    // SAFETY: the out-pointer references a live local.
    let cache_start = unsafe { _dyld_get_shared_cache_range(&mut cache_len) } as usize;
    let in_cache = move |address: usize| {
        cache_start != 0 && address >= cache_start && address < cache_start + cache_len
    };
    // SAFETY: dyld's image list accessors are thread-safe.
    let count = unsafe { _dyld_image_count() };
    (0..count).filter_map(move |index| {
        // SAFETY: `index` is below the image count read above. An image
        // unloaded meanwhile yields null, which is skipped.
        let (header, slide, name) = unsafe {
            (
                _dyld_get_image_header(index),
                _dyld_get_image_vmaddr_slide(index),
                _dyld_get_image_name(index),
            )
        };
        (!header.is_null() && !name.is_null() && !in_cache(header as usize)).then_some(
            LoadedImage {
                header,
                slide,
                name,
            },
        )
    })
}

/// Segments of every loaded image outside the dyld shared cache, sorted by
/// address.
fn image_segments() -> Vec<Segment> {
    let mut segments = Vec::new();
    for image in loaded_images() {
        // SAFETY: dyld returns a NUL-terminated path owned by the loader.
        let path = unsafe { CStr::from_ptr(image.name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: `header` is the mapped Mach-O header of a loaded image.
        let ranges = unsafe { image_segment_ranges(image.header, image.slide) };
        segments.extend(ranges.map(|range| Segment {
            start: range.start,
            end: range.end,
            file_offset: range.file_offset,
            path: path.clone(),
        }));
    }
    segments.sort_by_key(|segment| segment.start);
    segments
}

/// Load commands of a mapped 64-bit image, as each command's `cmd` and
/// address. Empty for any other header.
///
/// # Safety
/// `header` must point to the mapped header of a loaded image, which must
/// stay mapped while the iterator is used.
unsafe fn load_commands(header: *const MachHeader64) -> impl Iterator<Item = (u32, *const u8)> {
    // SAFETY: caller guarantees a mapped header.
    let header_ref = unsafe { &*header };
    let (mut remaining, size) = if header_ref.magic == MH_MAGIC_64 {
        (header_ref.ncmds, header_ref.sizeofcmds as usize)
    } else {
        (0, 0)
    };
    let mut command = header
        .cast::<u8>()
        .wrapping_add(core::mem::size_of::<MachHeader64>());
    let commands_end = command.wrapping_add(size);
    core::iter::from_fn(move || {
        if remaining == 0 || command >= commands_end {
            return None;
        }
        remaining -= 1;
        let current = command;
        // SAFETY: load commands are mapped with the header and stay within
        // `sizeofcmds`; each begins with `cmd` and `cmdsize`.
        let (cmd, cmdsize) = unsafe {
            (
                current.cast::<u32>().read_unaligned(),
                current.cast::<u32>().add(1).read_unaligned(),
            )
        };
        command = if cmdsize == 0 {
            commands_end
        } else {
            current.wrapping_add(cmdsize as usize)
        };
        Some((cmd, current))
    })
}

struct SegmentRange {
    start: u64,
    end: u64,
    file_offset: u64,
}

/// Mapped segments of a loaded image, skipping empty and inaccessible ones.
///
/// # Safety
/// `header` must point to the mapped header of a loaded image, which must
/// stay mapped while the iterator is used.
unsafe fn image_segment_ranges(
    header: *const MachHeader64,
    slide: isize,
) -> impl Iterator<Item = SegmentRange> {
    // SAFETY: caller guarantees a mapped header.
    let commands = unsafe { load_commands(header) };
    commands.filter_map(move |(cmd, command)| {
        if cmd != LC_SEGMENT_64 {
            return None;
        }
        // SAFETY: an LC_SEGMENT_64 command holds a `segment_command_64`.
        let segment = unsafe { command.cast::<SegmentCommand64>().read_unaligned() };
        if segment.vmsize == 0 || segment.initprot == 0 {
            return None;
        }
        let start = segment.vmaddr.wrapping_add_signed(slide as i64);
        Some(SegmentRange {
            start,
            end: start + segment.vmsize,
            file_offset: segment.fileoff,
        })
    })
}

/// The `__TEXT` segment of a loaded image and its function entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedImageText {
    /// Load address of `__TEXT` (the image header).
    pub base: usize,
    pub size: usize,
    /// Mapped address range of the `LC_FUNCTION_STARTS` table in
    /// `__LINKEDIT`, whose entries are relative to `base`.
    pub function_starts: Option<core::ops::Range<usize>>,
    pub path: String,
    /// The image's `LC_UUID`, its build identity.
    pub uuid: Option<[u8; 16]>,
}

const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_UUID: u32 = 0x1b;

/// The header, slide and path of the loaded image whose file name is `name`.
fn find_loaded_image(name: &str) -> Option<(*const MachHeader64, isize, String)> {
    // SAFETY: dyld's image list accessors are thread-safe.
    let count = unsafe { _dyld_image_count() };
    (0..count).find_map(|index| {
        // SAFETY: `index` is below the image count; null results are skipped.
        let (header, slide, image_name) = unsafe {
            (
                _dyld_get_image_header(index),
                _dyld_get_image_vmaddr_slide(index),
                _dyld_get_image_name(index),
            )
        };
        if header.is_null() || image_name.is_null() {
            return None;
        }
        // SAFETY: dyld returns a NUL-terminated path owned by the loader.
        let path = unsafe { CStr::from_ptr(image_name) }
            .to_string_lossy()
            .into_owned();
        (path.rsplit('/').next() == Some(name)).then_some((header, slide, path))
    })
}

/// Find the loaded image whose file name is `name` and describe its code.
pub fn loaded_image_text(name: &str) -> Option<LoadedImageText> {
    let (header, slide, path) = find_loaded_image(name)?;
    // SAFETY: `header` is the mapped header of this loaded image.
    unsafe { image_text(header, slide, path) }
}

/// A loaded image: where dyld mapped its header, how far it moved the image
/// from its file addresses, and the address ranges its segments occupy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedImage {
    pub header: usize,
    pub slide: isize,
    /// Mapped ranges of the segments with any access, from the image's own
    /// load commands.
    pub segments: Vec<core::ops::Range<usize>>,
    pub path: String,
}

/// Find the loaded image whose file name is `name`.
pub fn mapped_image(name: &str) -> Option<MappedImage> {
    let (header, slide, path) = find_loaded_image(name)?;
    // SAFETY: `header` is the mapped header of this loaded image, which
    // stays mapped while the ranges are collected.
    let segments = unsafe { image_segment_ranges(header, slide) }
        .map(|range| range.start as usize..range.end as usize)
        .collect();
    Some(MappedImage {
        header: header as usize,
        slide,
        segments,
        path,
    })
}

/// # Safety
/// `header` must point to the mapped header of a loaded image.
unsafe fn image_text(
    header: *const MachHeader64,
    slide: isize,
    path: String,
) -> Option<LoadedImageText> {
    let mut text = None;
    let mut linkedit = None;
    let mut starts = None;
    let mut uuid = None;
    // SAFETY: caller guarantees a mapped header.
    for (cmd, command) in unsafe { load_commands(header) } {
        if cmd == LC_SEGMENT_64 {
            // SAFETY: an LC_SEGMENT_64 command holds a `segment_command_64`.
            let segment = unsafe { command.cast::<SegmentCommand64>().read_unaligned() };
            let name =
                &segment.segname[..segment.segname.iter().position(|&b| b == 0).unwrap_or(16)];
            match name {
                b"__TEXT" => text = Some(segment),
                b"__LINKEDIT" => linkedit = Some(segment),
                _ => {}
            }
        } else if cmd == LC_UUID {
            // SAFETY: a uuid_command holds 16 bytes after cmd and cmdsize.
            uuid = Some(unsafe { command.add(8).cast::<[u8; 16]>().read_unaligned() });
        } else if cmd == LC_FUNCTION_STARTS {
            // SAFETY: a linkedit_data_command holds dataoff and datasize.
            starts = Some(unsafe {
                (
                    command.cast::<u32>().add(2).read_unaligned(),
                    command.cast::<u32>().add(3).read_unaligned(),
                )
            });
        }
    }
    let text = text?;
    let function_starts = linkedit.zip(starts).map(|(linkedit, (offset, size))| {
        // The table lives in __LINKEDIT, mapped at its vmaddr + slide.
        let start = linkedit
            .vmaddr
            .wrapping_add_signed(slide as i64)
            .wrapping_add(u64::from(offset).wrapping_sub(linkedit.fileoff))
            as usize;
        start..start + size as usize
    });
    Some(LoadedImageText {
        base: text.vmaddr.wrapping_add_signed(slide as i64) as usize,
        size: text.vmsize as usize,
        function_starts,
        path,
        uuid,
    })
}

#[cfg(test)]
mod tests {
    use crate::proc_maps::{
        parse_proc_maps_entry, ranges_match_in_text, readable_end_in_text, ProcessRangeQuery,
    };

    /// Four fresh pages: no access, read-write, read-only, no access.
    struct GuardedPages(usize);

    impl GuardedPages {
        fn new() -> Self {
            let page = page_size();
            // SAFETY: a fresh anonymous mapping, unmapped in Drop.
            let base = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4 * page,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            assert_ne!(base, libc::MAP_FAILED);
            let base = base as usize;
            // SAFETY: both pages belong to the mapping above.
            unsafe {
                assert_eq!(
                    libc::mprotect(
                        (base + page) as *mut _,
                        page,
                        libc::PROT_READ | libc::PROT_WRITE
                    ),
                    0
                );
                assert_eq!(
                    libc::mprotect((base + 2 * page) as *mut _, page, libc::PROT_READ),
                    0
                );
            }
            Self(base)
        }

        fn page(&self, index: usize) -> usize {
            self.0 + index * page_size()
        }
    }

    impl Drop for GuardedPages {
        fn drop(&mut self) {
            // SAFETY: unmaps exactly the mapping made in `new`.
            unsafe { libc::munmap(self.0 as *mut _, 4 * page_size()) };
        }
    }

    fn page_size() -> usize {
        // SAFETY: sysconf has no preconditions.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }

    fn query(address: usize, len: usize) -> ProcessRangeQuery {
        ProcessRangeQuery {
            address,
            len,
            read: None,
            write: None,
            execute: None,
            file_backed: false,
        }
    }

    /// Every access combination of a query over `[address, address + len)`.
    fn queries(address: usize, len: usize) -> Vec<ProcessRangeQuery> {
        let choices = [None, Some(false), Some(true)];
        let mut out = Vec::new();
        for read in choices {
            for write in choices {
                for execute in choices {
                    for file_backed in [false, true] {
                        out.push(ProcessRangeQuery {
                            read,
                            write,
                            execute,
                            file_backed,
                            ..query(address, len)
                        });
                    }
                }
            }
        }
        out
    }

    #[test]
    fn direct_queries_read_fresh_pages() {
        let pages = GuardedPages::new();
        let page = page_size();
        assert_eq!(super::readable_end(pages.page(0)), None);
        assert_eq!(super::readable_end(pages.page(1) + 8), Some(pages.page(3)));
        assert_eq!(super::readable_end(pages.page(2)), Some(pages.page(3)));
        assert_eq!(super::readable_end(pages.page(3)), None);

        let writable = ProcessRangeQuery {
            read: Some(true),
            write: Some(true),
            execute: Some(false),
            ..query(pages.page(1), page)
        };
        assert!(super::range_matches(&writable));
        assert!(!super::range_matches(&ProcessRangeQuery {
            file_backed: true,
            ..writable
        }));
        assert!(!super::range_matches(&ProcessRangeQuery {
            write: Some(false),
            ..writable
        }));
        assert!(!super::range_matches(&query(pages.page(1), page + 1)));
        assert!(!super::range_matches(&query(pages.page(1), 0)));
        assert!(!super::range_matches(&ProcessRangeQuery {
            read: Some(true),
            ..query(pages.page(0), 1)
        }));
        assert!(super::range_matches(&ProcessRangeQuery {
            read: Some(false),
            write: Some(false),
            ..query(pages.page(0), 1)
        }));
    }

    #[test]
    fn direct_queries_read_stack_and_heap() {
        let local = [0u8; 16];
        let heap = Box::new([0u8; 64]);
        for address in [local.as_ptr() as usize, heap.as_ptr() as usize] {
            assert!(super::readable_end(address).is_some_and(|end| end > address));
            assert!(super::range_matches(&ProcessRangeQuery {
                read: Some(true),
                write: Some(true),
                execute: Some(false),
                ..query(address, 16)
            }));
        }
    }

    #[test]
    fn direct_queries_agree_with_the_snapshot() {
        static ZERO: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        static TABLE: [usize; 4] = [1, 2, 3, 4];
        let pages = GuardedPages::new();
        let code = direct_queries_agree_with_the_snapshot as fn() as usize;
        let data = &ZERO as *const _ as usize;
        let constant = TABLE.as_ptr() as usize;
        let maps = super::self_maps();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        // Ranges across the bounds of this executable's segments.
        let bounds = maps
            .lines()
            .filter_map(parse_proc_maps_entry)
            .filter(|entry| entry.path == exe)
            .map(|entry| entry.range.end.0)
            .collect::<Vec<_>>();
        assert!(!bounds.is_empty(), "{maps}");
        assert!(super::range_matches(&ProcessRangeQuery {
            read: Some(true),
            write: Some(false),
            execute: Some(true),
            file_backed: true,
            ..query(code, 1)
        }));

        let mut addresses = vec![
            code,
            data,
            constant,
            pages.page(0),
            pages.page(1),
            pages.page(2) - 8,
            pages.page(3),
        ];
        addresses.extend(bounds.iter().map(|end| end - 8));
        for address in addresses {
            assert_eq!(
                super::readable_end(address),
                readable_end_in_text(&maps, address),
                "{address:#x}\n{maps}"
            );
            for len in [1, 8, 16, page_size()] {
                for query in queries(address, len) {
                    assert_eq!(
                        super::range_matches(&query),
                        ranges_match_in_text(&maps, &[query]),
                        "{query:?}\n{maps}"
                    );
                }
            }
        }
    }

    #[test]
    fn snapshot_names_this_executable_and_its_data() {
        let maps = super::self_maps();
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let entries = maps
            .lines()
            .filter_map(parse_proc_maps_entry)
            .collect::<Vec<_>>();
        let own = entries.iter().filter(|e| e.path == exe).collect::<Vec<_>>();
        assert!(own.iter().any(|e| e.permissions == "r-xp"), "{maps}");

        // A zero-initialised global lives in this image's mapping.
        static ZERO: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let address = &ZERO as *const _ as usize;
        assert!(own.iter().any(|e| e.range.base.0 <= address
            && address < e.range.end.0
            && e.permissions.starts_with("rw")));
    }

    #[test]
    fn describes_a_loaded_system_library() {
        let text = super::loaded_image_text("libSystem.B.dylib").expect("libSystem is loaded");
        assert!(text.size > 0);
        let table = text.function_starts.expect("libSystem has function starts");
        // SAFETY: the table is mapped read-only in libSystem's __LINKEDIT.
        let table = unsafe { std::slice::from_raw_parts(table.start as *const u8, table.len()) };
        let starts = vapor_forge_patterns::macho::decode_function_starts(table, 0);
        assert!(!starts.is_empty());
        assert!(starts.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(starts.iter().all(|&start| start < text.size as u64));
    }

    #[test]
    fn paths_with_spaces_survive_parsing() {
        let line =
            "1000-2000 r-xp 00000000 00:00 0 /Users/u/Library/Application Support/Steam/x.dylib";
        assert_eq!(
            parse_proc_maps_entry(line).unwrap().path,
            "/Users/u/Library/Application Support/Steam/x.dylib"
        );
    }
}
