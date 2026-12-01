//! `/proc/self/maps`-format snapshot of the current macOS process.
//!
//! Regions come from the Mach VM map. Each region overlapping a segment of a
//! loaded image is split at the segment bounds and named with the image path,
//! so a segment's zero-fill tail is reported as part of its image, the way
//! callers expect a module's data to be contiguous with it.

use core::ffi::{c_char, c_void, CStr};
use std::fmt::Write;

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
    // SAFETY: `mach_task_self_` is initialized by libSystem before any image
    // initializer runs and never changes afterwards.
    let task = unsafe { mach_task_self_ };
    let mut regions = Vec::new();
    let mut address = 0u64;
    while regions.len() < MAX_REGIONS {
        let mut size = 0u64;
        let mut info = VmRegionBasicInfo64::default();
        let mut count = (core::mem::size_of::<VmRegionBasicInfo64>() / 4) as u32;
        let mut object = 0;
        // SAFETY: all out-pointers reference live locals of the expected size.
        let rc = unsafe {
            mach_vm_region(
                task,
                &mut address,
                &mut size,
                VM_REGION_BASIC_INFO_64,
                (&mut info as *mut VmRegionBasicInfo64).cast(),
                &mut count,
                &mut object,
            )
        };
        if rc != KERN_SUCCESS || size == 0 {
            break;
        }
        regions.push(Region {
            start: address,
            end: address + size,
            protection: info.protection,
        });
        address += size;
    }
    regions
}

/// Segments of every loaded image outside the dyld shared cache, sorted by
/// address. Shared-cache images belong to the OS and are never hook targets.
fn image_segments() -> Vec<Segment> {
    let mut cache_len = 0usize;
    // SAFETY: the out-pointer references a live local.
    let cache_start = unsafe { _dyld_get_shared_cache_range(&mut cache_len) } as usize;
    let in_cache = |address: usize| {
        cache_start != 0 && address >= cache_start && address < cache_start + cache_len
    };

    let mut segments = Vec::new();
    // SAFETY: dyld's image list accessors are thread-safe.
    let count = unsafe { _dyld_image_count() };
    for index in 0..count {
        // SAFETY: `index` is below the image count read above. An image
        // unloaded meanwhile yields null, which is skipped.
        let (header, slide, name) = unsafe {
            (
                _dyld_get_image_header(index),
                _dyld_get_image_vmaddr_slide(index),
                _dyld_get_image_name(index),
            )
        };
        if header.is_null() || name.is_null() || in_cache(header as usize) {
            continue;
        }
        // SAFETY: dyld returns a NUL-terminated path owned by the loader.
        let path = unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: `header` is the mapped Mach-O header of a loaded image.
        unsafe { collect_segments(header, slide, &path, &mut segments) };
    }
    segments.sort_by_key(|segment| segment.start);
    segments
}

/// # Safety
/// `header` must point to the mapped header of a loaded 64-bit image.
unsafe fn collect_segments(
    header: *const MachHeader64,
    slide: isize,
    path: &str,
    out: &mut Vec<Segment>,
) {
    // SAFETY: caller guarantees a mapped header.
    let header_ref = unsafe { &*header };
    if header_ref.magic != MH_MAGIC_64 {
        return;
    }
    let mut command = header
        .cast::<u8>()
        .wrapping_add(core::mem::size_of::<MachHeader64>());
    let commands_end = command.wrapping_add(header_ref.sizeofcmds as usize);
    for _ in 0..header_ref.ncmds {
        if command >= commands_end {
            break;
        }
        // SAFETY: load commands are mapped with the header and stay within
        // `sizeofcmds`; each begins with `cmd` and `cmdsize`.
        let (cmd, cmdsize) = unsafe {
            (
                command.cast::<u32>().read_unaligned(),
                command.cast::<u32>().add(1).read_unaligned(),
            )
        };
        if cmd == LC_SEGMENT_64 {
            // SAFETY: an LC_SEGMENT_64 command holds a `segment_command_64`.
            let segment = unsafe { command.cast::<SegmentCommand64>().read_unaligned() };
            if segment.vmsize != 0 && segment.initprot != 0 {
                let start = segment.vmaddr.wrapping_add_signed(slide as i64);
                out.push(Segment {
                    start,
                    end: start + segment.vmsize,
                    file_offset: segment.fileoff,
                    path: path.to_owned(),
                });
            }
        }
        if cmdsize == 0 {
            break;
        }
        command = command.wrapping_add(cmdsize as usize);
    }
}

/// The `__TEXT` segment of a loaded image and its function entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedImageText {
    /// Load address of `__TEXT` (the image header).
    pub base: usize,
    pub size: usize,
    /// Function entries from `LC_FUNCTION_STARTS`, as offsets from `base`,
    /// ascending.
    pub function_starts: Vec<usize>,
    pub path: String,
    /// The image's `LC_UUID`, its build identity.
    pub uuid: Option<[u8; 16]>,
}

const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_UUID: u32 = 0x1b;

/// Find the loaded image whose file name is `name` and describe its code.
pub fn loaded_image_text(name: &str) -> Option<LoadedImageText> {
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
        if path.rsplit('/').next() != Some(name) {
            return None;
        }
        // SAFETY: `header` is the mapped header of this loaded image.
        unsafe { image_text(header, slide, path) }
    })
}

/// # Safety
/// `header` must point to the mapped header of a loaded 64-bit image.
unsafe fn image_text(
    header: *const MachHeader64,
    slide: isize,
    path: String,
) -> Option<LoadedImageText> {
    // SAFETY: caller guarantees a mapped header.
    let header_ref = unsafe { &*header };
    if header_ref.magic != MH_MAGIC_64 {
        return None;
    }
    let mut text = None;
    let mut linkedit = None;
    let mut starts = None;
    let mut uuid = None;
    let mut command = header
        .cast::<u8>()
        .wrapping_add(core::mem::size_of::<MachHeader64>());
    for _ in 0..header_ref.ncmds {
        // SAFETY: load commands follow the header within `sizeofcmds`.
        let (cmd, cmdsize) = unsafe {
            (
                command.cast::<u32>().read_unaligned(),
                command.cast::<u32>().add(1).read_unaligned(),
            )
        };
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
        if cmdsize == 0 {
            break;
        }
        command = command.wrapping_add(cmdsize as usize);
    }
    let text = text?;
    let base = text.vmaddr.wrapping_add_signed(slide as i64) as usize;
    let mut function_starts = Vec::new();
    if let (Some(linkedit), Some((offset, size))) = (linkedit, starts) {
        // The table lives in __LINKEDIT, mapped at its vmaddr + slide.
        let table = linkedit
            .vmaddr
            .wrapping_add_signed(slide as i64)
            .wrapping_add(u64::from(offset).wrapping_sub(linkedit.fileoff))
            as usize;
        let mut address = 0u64;
        let mut position = 0usize;
        while position < size as usize {
            let mut delta = 0u64;
            let mut shift = 0u32;
            loop {
                if position >= size as usize {
                    break;
                }
                // SAFETY: the table is mapped read-only within __LINKEDIT and
                // the read stays below `datasize`.
                let byte = unsafe { *((table + position) as *const u8) };
                position += 1;
                if shift < 64 {
                    delta |= u64::from(byte & 0x7F) << shift;
                }
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
            if delta == 0 {
                break;
            }
            address = address.wrapping_add(delta);
            function_starts.push(address as usize);
        }
    }
    Some(LoadedImageText {
        base,
        size: text.vmsize as usize,
        function_starts,
        path,
        uuid,
    })
}

#[cfg(test)]
mod tests {
    use crate::proc_maps::parse_proc_maps_entry;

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
        assert!(!text.function_starts.is_empty());
        assert!(text
            .function_starts
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        assert!(text.function_starts.iter().all(|&start| start < text.size));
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
