//! Images the loader has mapped into the running process, read in place.
//!
//! Addresses stay image-relative, as in a file image: ELF virtual addresses
//! (the load base subtracted) and Mach-O unslid virtual addresses. Only the
//! segments that do not change once the image is loaded are covered: code
//! and read-only data, plus the data the loader relocates and then makes
//! read-only (ELF `PT_GNU_RELRO`, Mach-O `SG_READ_ONLY` segments such as
//! `__DATA_CONST`), which holds the vtables and typeinfos. Pointers there are
//! already relocated, so they read as absolute addresses less the slide.

use super::{Arch, Format, Functions, Image, Pointers, Segment};
use crate::elf::{self, ElfClass, ElfImage};
use crate::function_starts::FunctionStarts;
use crate::macho::{decode_function_starts, MachCpu, MachOImage, MACH_HEADER_64_SIZE};

/// The memory of the running process: the `len` bytes at an absolute
/// address, or `None` unless all of them are mapped readable and stay
/// unchanged while the image is in use.
pub type Memory<'m, 'a> = &'m dyn Fn(u64, usize) -> Option<&'a [u8]>;

/// dyld puts a rebase's high byte in the top byte of the pointer.
const MACHO_POINTER_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

impl<'a> Image<'a> {
    /// The ELF image the loader mapped at `base`, the address of its file
    /// header.
    pub fn mapped_elf(base: u64, memory: Memory<'_, 'a>) -> Result<Self, String> {
        let fixed = memory(base, elf::FILE_HEADER_SIZE).ok_or("the ELF header is not mapped")?;
        let header = memory(base, elf::header_size(fixed)?)
            .ok_or("the ELF program headers are not mapped")?;
        let elf = ElfImage::parse(header)?;
        let read =
            |vaddr: u64, len: u64| memory(base.checked_add(vaddr)?, usize::try_from(len).ok()?);
        let relro = elf.relro();
        let mut segments = Vec::new();
        for load in &elf.loads {
            if !load.is_writable() {
                let bytes = read(load.vaddr, load.filesz)
                    .ok_or_else(|| format!("segment 0x{:x} is not mapped", load.vaddr))?;
                segments.push(Segment {
                    address: load.vaddr,
                    bytes,
                    executable: load.is_executable(),
                    writable: false,
                });
                continue;
            }
            // Only the part the loader protects after relocating it.
            let Some((start, size)) = relro else {
                continue;
            };
            let low = start.max(load.vaddr);
            let high = (start + size).min(load.vaddr + load.filesz);
            if low < high {
                let bytes =
                    read(low, high - low).ok_or("the relocated read-only data is not mapped")?;
                segments.push(Segment {
                    address: low,
                    bytes,
                    executable: false,
                    writable: true,
                });
            }
        }
        let code = *segments
            .iter()
            .filter(|segment| segment.executable)
            .max_by_key(|segment| segment.bytes.len())
            .ok_or("the ELF image has no executable segment")?;
        let functions = match elf.eh_frame_hdr_vaddr() {
            Some(header) => {
                let segment = segments
                    .iter()
                    .find(|segment| segment.contains(header))
                    .ok_or(".eh_frame_hdr is not in a mapped segment")?;
                FunctionStarts::EhFrame {
                    table: crate::elf_module::EhFrameHdr::parse(
                        segment.bytes,
                        segment.address,
                        header,
                    )?,
                    code_vaddr: code.address,
                    code_len: code.bytes.len(),
                }
            }
            None => FunctionStarts::default(),
        };
        let (arch, mask) = match (elf.is_aarch64(), elf.class) {
            (true, _) => (Arch::Arm64, u64::MAX),
            (false, ElfClass::Elf32) => (Arch::X86, u64::from(u32::MAX)),
            (false, ElfClass::Elf64) => (Arch::X86_64, u64::MAX),
        };
        Ok(Self::new(
            Format::Elf,
            arch,
            segments,
            code,
            Functions::Starts(functions),
            Pointers::Loaded { slide: base, mask },
            None,
        ))
    }

    /// The arm64 Mach-O image whose header dyld mapped at `header`, moved by
    /// `slide` from its file addresses.
    pub fn mapped_macho(header: u64, slide: u64, memory: Memory<'_, 'a>) -> Result<Self, String> {
        let fixed = memory(header, MACH_HEADER_64_SIZE).ok_or("the Mach-O header is not mapped")?;
        let commands = u32::from_le_bytes(fixed[20..24].try_into().unwrap_or_default()) as usize;
        let data = memory(header, MACH_HEADER_64_SIZE + commands)
            .ok_or("the Mach-O load commands are not mapped")?;
        let macho = MachOImage::parse_thin(data)?;
        if macho.cpu != MachCpu::Arm64 {
            return Err("only arm64 Mach-O images are analyzed".to_owned());
        }
        let read = |address: u64, len: u64| {
            memory(address.checked_add(slide)?, usize::try_from(len).ok()?)
        };
        let mut segments = Vec::new();
        for segment in &macho.segments {
            if segment.filesize == 0
                || segment.name == "__LINKEDIT"
                || !segment.is_read_only_when_loaded()
            {
                continue;
            }
            segments.push(Segment {
                address: segment.vmaddr,
                bytes: read(segment.vmaddr, segment.filesize)
                    .ok_or_else(|| format!("{} is not mapped", segment.name))?,
                executable: segment.initprot & 4 != 0,
                writable: segment.initprot & 2 != 0,
            });
        }
        let text = macho
            .section("__TEXT", "__text")
            .ok_or("Mach-O image has no __text section")?;
        let code = Segment {
            address: text.addr,
            bytes: read(text.addr, text.size).ok_or("__text is not mapped")?,
            executable: true,
            writable: false,
        };
        let text_segment = macho
            .segment("__TEXT")
            .ok_or("Mach-O image has no __TEXT segment")?;
        let starts = match (macho.function_starts_table(), macho.segment("__LINKEDIT")) {
            (Some((offset, size)), Some(linkedit)) => {
                let address = (offset as u64)
                    .checked_sub(linkedit.fileoff)
                    .map(|within| linkedit.vmaddr + within)
                    .ok_or("the function start table is outside __LINKEDIT")?;
                let table =
                    read(address, size as u64).ok_or("the function start table is not mapped")?;
                decode_function_starts(table, text_segment.vmaddr)
                    .into_iter()
                    .filter_map(|address| code.offset(address))
                    .collect()
            }
            _ => Vec::new(),
        };
        Ok(Self::new(
            Format::MachO,
            Arch::Arm64,
            segments,
            code,
            Functions::Starts(FunctionStarts::from(starts)),
            Pointers::Loaded {
                slide,
                mask: MACHO_POINTER_MASK,
            },
            None,
        ))
    }
}
