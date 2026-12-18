//! A platform-neutral view of one Steam client image: ELF (i686, x86_64,
//! arm64), Mach-O arm64 or PE x86_64, read from its file or from its
//! mapping. Addresses are image-relative: ELF and Mach-O virtual addresses,
//! PE RVAs.
//!
//! What locators build on, the same way on every platform:
//!
//! - strings by content, tail-merged copies included ([`Image::strings`],
//!   [`Image::strings_ending`]);
//! - code references to an address and direct call sites
//!   ([`Image::load_sites`], [`Image::call_sites`]);
//! - function entries and bounds ([`Image::function_containing`],
//!   [`Image::function_bounds`]);
//! - the direct call graph ([`Image::callees`], [`Image::callers`]);
//! - RTTI vtables by class, slots resolved through thunks
//!   ([`Image::vtables_of`], [`Image::thunk_target`]);
//! - IPC interface methods by name ([`Image::interface`],
//!   [`Image::implementation`]).
//!
//! The reference index, the relocation index, the MSVC vtable list and the
//! interface layouts are built on first use and freed with the image.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use crate::elf::{ElfClass, ElfImage, RelativeRelocations};
use crate::function_starts::FunctionStarts;
use crate::macho::{is_macho, MachCpu, MachOImage};
use crate::msvc_vtable::{PeImage, RttiVtable};

mod code;
mod equivalence;
mod functions;
mod ipc;
mod mapped;
mod vtables;

pub use code::{Event, References};
pub use ipc::{Interface, InterfaceMethod};
pub use mapped::Memory;
pub use vtables::Vtable;

/// Instruction set of the image's code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arch {
    X86,
    X86_64,
    Arm64,
}

impl Arch {
    pub fn word_size(self) -> usize {
        match self {
            Self::X86 => 4,
            Self::X86_64 | Self::Arm64 => 8,
        }
    }
}

/// The file format the image was read from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Elf,
    MachO,
    Pe,
}

/// The C++ ABI the image's RTTI and vtables follow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Abi {
    /// GCC and clang: ELF and Mach-O.
    Itanium,
    Msvc,
}

/// One mapped region of the image.
#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    pub address: u64,
    pub bytes: &'a [u8],
    pub executable: bool,
    /// Whether the loader writes to the segment: it holds the pointers it
    /// relocates.
    pub writable: bool,
}

impl Segment<'_> {
    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|offset| offset < self.bytes.len() as u64)
    }

    /// Offset of `address` in the segment's bytes.
    pub fn offset(&self, address: u64) -> Option<usize> {
        self.contains(address)
            .then(|| (address - self.address) as usize)
    }
}

/// How pointer-sized words of the image's data hold addresses.
enum Pointers<'a> {
    /// The word is the address: i686 `REL` relocations keep their addend in
    /// place.
    Stored,
    /// ELF64 `RELATIVE` relocations supply the address; the file word may
    /// be zero.
    Relocated(RelativeRelocations<'a>),
    /// Mach-O chained fixups: a rebase keeps the target in its low 36 bits,
    /// a bind sets bit 63.
    Chained,
    /// PE absolute pointers, relative to this base.
    Based(u64),
    /// Pointers the loader has already relocated, in a mapped image: the
    /// word, cut to `mask`, less the image's `slide`.
    Loaded { slide: u64, mask: u64 },
}

/// The function table of the code.
enum Functions<'a> {
    /// ELF `.eh_frame_hdr` or Mach-O `LC_FUNCTION_STARTS`, as offsets into
    /// the code segment.
    Starts(FunctionStarts<'a>),
    /// PE `.pdata` entries, sorted by start.
    Pdata(Vec<functions::RuntimeFunction>),
}

pub struct Image<'a> {
    format: Format,
    arch: Arch,
    segments: Vec<Segment<'a>>,
    code: Segment<'a>,
    functions: Functions<'a>,
    pointers: Pointers<'a>,
    pe: Option<PeImage<'a>>,
    /// `(slot, target)` of ELF64 `RELATIVE` relocations, sorted by slot.
    /// Eight bytes per relocation.
    relocated: OnceCell<Vec<(u32, u32)>>,
    references: OnceCell<References>,
    msvc_vtables: OnceCell<Vec<RttiVtable>>,
    interfaces: RefCell<HashMap<String, Option<Rc<Interface>>>>,
    /// Itanium vtables by class name.
    vtables: RefCell<HashMap<String, Rc<[Vtable]>>>,
    /// [`Self::strings`] by text.
    strings: RefCell<HashMap<String, Rc<[u64]>>>,
}

impl<'a> Image<'a> {
    /// An ELF or thin Mach-O file, or the arm64 slice of a universal file.
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if is_macho(data) {
            Self::macho(&MachOImage::parse_default(data)?)
        } else if data.starts_with(b"MZ") {
            Self::pe(PeImage::from_file(data)?)
        } else {
            Self::elf(&ElfImage::parse(data)?)
        }
    }

    pub fn elf(elf: &ElfImage<'a>) -> Result<Self, String> {
        let arch = match (elf.is_aarch64(), elf.class) {
            (true, _) => Arch::Arm64,
            (false, ElfClass::Elf32) => Arch::X86,
            (false, ElfClass::Elf64) => Arch::X86_64,
        };
        let segments: Vec<Segment<'a>> = elf
            .loads
            .iter()
            .filter_map(|load| {
                Some(Segment {
                    address: load.vaddr,
                    bytes: elf.load_bytes(load)?,
                    executable: load.is_executable(),
                    writable: load.is_writable(),
                })
            })
            .collect();
        let executable = elf.largest_executable_segment()?;
        let code = Segment {
            address: executable.vaddr,
            bytes: executable.bytes,
            executable: true,
            writable: false,
        };
        let functions = match elf.eh_frame_hdr_vaddr() {
            Some(_) => FunctionStarts::EhFrame {
                table: elf.eh_frame_hdr()?,
                code_vaddr: code.address,
                code_len: code.bytes.len(),
            },
            None => FunctionStarts::default(),
        };
        let pointers = match elf.class {
            ElfClass::Elf32 => Pointers::Stored,
            ElfClass::Elf64 => Pointers::Relocated(elf.relative_relocation_table()?),
        };
        Ok(Self::new(
            Format::Elf,
            arch,
            segments,
            code,
            Functions::Starts(functions),
            pointers,
            None,
        ))
    }

    pub fn macho(macho: &MachOImage<'a>) -> Result<Self, String> {
        let mut segments = Vec::new();
        for segment in &macho.segments {
            if segment.filesize == 0 || segment.name == "__LINKEDIT" {
                continue;
            }
            segments.push(Segment {
                address: segment.vmaddr,
                bytes: macho.segment_bytes(segment)?,
                executable: segment.initprot & 4 != 0,
                writable: segment.initprot & 2 != 0,
            });
        }
        let text = macho
            .section("__TEXT", "__text")
            .ok_or("Mach-O image has no __text section")?;
        let bytes = usize::try_from(text.size)
            .ok()
            .and_then(|size| macho.read_at(text.addr, size))
            .ok_or("__text extends past EOF")?;
        let code = Segment {
            address: text.addr,
            bytes,
            executable: true,
            writable: false,
        };
        let starts: Vec<usize> = macho
            .function_starts()?
            .into_iter()
            .filter_map(|address| code.offset(address))
            .collect();
        Ok(Self::new(
            Format::MachO,
            macho_arch(macho.cpu),
            segments,
            code,
            Functions::Starts(starts.into()),
            Pointers::Chained,
            None,
        ))
    }

    pub fn pe(pe: PeImage<'a>) -> Result<Self, String> {
        const EXECUTE: u32 = 0x2000_0000;
        const WRITE: u32 = 0x8000_0000;
        let segments: Vec<Segment<'a>> = pe
            .sections()
            .iter()
            .filter_map(|section| {
                Some(Segment {
                    address: u64::from(section.rva),
                    bytes: pe.slice(section.rva, section.virtual_size as usize)?,
                    executable: section.characteristics & EXECUTE != 0,
                    writable: section.characteristics & WRITE != 0,
                })
            })
            .collect();
        let text = pe.section(".text").copied().ok_or("no .text section")?;
        let code = Segment {
            address: u64::from(text.rva),
            bytes: pe
                .slice(text.rva, text.virtual_size as usize)
                .ok_or(".text is not readable")?,
            executable: true,
            writable: false,
        };
        let functions = Functions::Pdata(functions::runtime_functions(&pe));
        let pointers = Pointers::Based(pe.base());
        Ok(Self::new(
            Format::Pe,
            Arch::X86_64,
            segments,
            code,
            functions,
            pointers,
            Some(pe),
        ))
    }

    /// An x86-64 image of `code` and read-only `data` segments, whose
    /// functions start at `starts`.
    #[cfg(test)]
    pub(crate) fn x86_64_for_tests(
        code: &'a [u8],
        address: u64,
        data: &[(u64, &'a [u8])],
        starts: &[u64],
    ) -> Self {
        Self::for_tests(Arch::X86_64, code, address, data, starts)
    }

    /// An `arch` image of `code` and read-only `data` segments, whose
    /// functions start at `starts`.
    #[cfg(test)]
    pub(crate) fn for_tests(
        arch: Arch,
        code: &'a [u8],
        address: u64,
        data: &[(u64, &'a [u8])],
        starts: &[u64],
    ) -> Self {
        let code = Segment {
            address,
            bytes: code,
            executable: true,
            writable: false,
        };
        let offsets = starts
            .iter()
            .map(|&start| (start - address) as usize)
            .collect::<Vec<_>>();
        let segments = std::iter::once(code)
            .chain(data.iter().map(|&(address, bytes)| Segment {
                address,
                bytes,
                executable: false,
                writable: false,
            }))
            .collect();
        Self::new(
            Format::Elf,
            arch,
            segments,
            code,
            Functions::Starts(FunctionStarts::from(offsets)),
            Pointers::Stored,
            None,
        )
    }

    fn new(
        format: Format,
        arch: Arch,
        segments: Vec<Segment<'a>>,
        code: Segment<'a>,
        functions: Functions<'a>,
        pointers: Pointers<'a>,
        pe: Option<PeImage<'a>>,
    ) -> Self {
        Self {
            format,
            arch,
            segments,
            code,
            functions,
            pointers,
            pe,
            relocated: OnceCell::new(),
            references: OnceCell::new(),
            msvc_vtables: OnceCell::new(),
            interfaces: RefCell::default(),
            vtables: RefCell::default(),
            strings: RefCell::default(),
        }
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn format(&self) -> Format {
        self.format
    }

    pub fn abi(&self) -> Abi {
        match self.format {
            Format::Elf | Format::MachO => Abi::Itanium,
            Format::Pe => Abi::Msvc,
        }
    }

    /// "ELF32", "ELF64", "Mach-O" or "PE64".
    pub fn format_label(&self) -> &'static str {
        match (self.format, self.arch) {
            (Format::Elf, Arch::X86) => "ELF32",
            (Format::Elf, _) => "ELF64",
            (Format::MachO, _) => "Mach-O",
            (Format::Pe, _) => "PE64",
        }
    }

    pub fn segments(&self) -> &[Segment<'a>] {
        &self.segments
    }

    /// The code the reference index and function table cover: ELF's largest
    /// executable segment, Mach-O's `__text`, PE's `.text`.
    pub fn code(&self) -> Segment<'a> {
        self.code
    }

    /// The lowest address of the image, page aligned: where offsets in its
    /// indexes count from.
    fn origin(&self) -> u64 {
        self.segments
            .iter()
            .map(|segment| segment.address)
            .min()
            .unwrap_or(self.code.address)
            & !0xfff
    }

    fn segment_of(&self, address: u64) -> Option<&Segment<'a>> {
        self.segments
            .iter()
            .find(|segment| segment.contains(address))
    }

    /// Up to `max_len` bytes at `address`, limited to its segment.
    pub fn bytes_from(&self, address: u64, max_len: usize) -> Option<&'a [u8]> {
        let segment = self.segment_of(address)?;
        let start = segment.offset(address)?;
        let end = segment.bytes.len().min(start.saturating_add(max_len));
        segment.bytes.get(start..end)
    }

    /// Exactly `len` bytes at `address`.
    pub fn read(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        self.bytes_from(address, len)
            .filter(|bytes| bytes.len() == len)
    }

    pub fn u32_at(&self, address: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.read(address, 4)?.try_into().ok()?))
    }

    /// The pointer-sized word at `address`, as stored, sign-extended.
    pub fn signed_word_at(&self, address: u64) -> Option<i64> {
        let bytes = self.read(address, self.arch.word_size())?;
        Some(match bytes.len() {
            4 => i64::from(i32::from_le_bytes(bytes.try_into().ok()?)),
            _ => i64::from_le_bytes(bytes.try_into().ok()?),
        })
    }

    /// The pointer-sized word at `address`, as stored, zero-extended.
    pub fn word_at(&self, address: u64) -> Option<u64> {
        let bytes = self.read(address, self.arch.word_size())?;
        Some(match bytes.len() {
            4 => u64::from(u32::from_le_bytes(bytes.try_into().ok()?)),
            _ => u64::from_le_bytes(bytes.try_into().ok()?),
        })
    }

    /// The NUL-terminated UTF-8 string at `address`, at most `max_len`
    /// bytes long.
    pub fn string_at(&self, address: u64, max_len: usize) -> Option<&'a str> {
        let bytes = self.bytes_from(address, max_len + 1)?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }

    /// Addresses whose NUL-terminated string reads `text`: whole strings
    /// and the tails of longer ones a linker merged it into.
    pub fn strings(&self, text: &str) -> Vec<u64> {
        if let Some(found) = self.strings.borrow().get(text) {
            return found.to_vec();
        }
        let mut needle = text.as_bytes().to_vec();
        needle.push(0);
        let found: Rc<[u64]> = self
            .segments
            .iter()
            .flat_map(|segment| {
                memchr::memmem::find_iter(segment.bytes, &needle)
                    .map(|at| segment.address + at as u64)
                    .collect::<Vec<_>>()
            })
            .collect();
        self.strings
            .borrow_mut()
            .insert(text.to_owned(), found.clone());
        found.to_vec()
    }

    /// Starts of the NUL-terminated strings ending in `suffix`.
    pub fn strings_ending(&self, suffix: &str) -> Vec<u64> {
        let mut needle = suffix.as_bytes().to_vec();
        needle.push(0);
        let mut out = Vec::new();
        for segment in &self.segments {
            let bytes = segment.bytes;
            for at in memchr::memmem::find_iter(bytes, &needle) {
                let begin = bytes[..at]
                    .iter()
                    .rposition(|&byte| byte == 0)
                    .map_or(0, |nul| nul + 1);
                out.push(segment.address + begin as u64);
            }
        }
        out
    }

    /// The address the pointer-sized word at `slot` holds once loaded, if
    /// it points into the image.
    pub fn pointer_at(&self, slot: u64) -> Option<u64> {
        let target = match &self.pointers {
            Pointers::Relocated(_) => {
                let slot = u32::try_from(slot).ok()?;
                let relocated = self.relocated();
                let index = relocated
                    .binary_search_by_key(&slot, |&(entry, _)| entry)
                    .ok()?;
                u64::from(relocated[index].1)
            }
            _ => self.stored_pointer(self.read(slot, self.arch.word_size())?)?,
        };
        (target != 0 && self.segment_of(target).is_some()).then_some(target)
    }

    /// The low four bytes every stored pointer to `target` begins with, when
    /// they follow from `target` alone.
    fn stored_low_word(&self, target: u64) -> Option<u32> {
        let raw = match &self.pointers {
            Pointers::Stored | Pointers::Chained => target,
            Pointers::Based(base) => target.wrapping_add(*base),
            Pointers::Loaded { slide, mask } if *mask as u32 == u32::MAX => {
                target.wrapping_add(*slide)
            }
            Pointers::Loaded { .. } | Pointers::Relocated(_) => return None,
        };
        Some(raw as u32)
    }

    /// The address a stored pointer `word` holds, unchecked; `None` for an
    /// image whose pointers are relocation entries, or a Mach-O bind.
    fn stored_pointer(&self, word: &[u8]) -> Option<u64> {
        let (signed, unsigned) = match word.len() {
            4 => {
                let word = word.try_into().ok()?;
                (
                    i64::from(i32::from_le_bytes(word)) as u64,
                    u64::from(u32::from_le_bytes(word)),
                )
            }
            _ => {
                let word = u64::from_le_bytes(word.try_into().ok()?);
                (word, word)
            }
        };
        match &self.pointers {
            Pointers::Stored => Some(signed as u32 as u64),
            Pointers::Relocated(_) => None,
            Pointers::Chained => (signed >> 63 == 0).then_some(signed & 0xF_FFFF_FFFF),
            Pointers::Based(base) => signed.checked_sub(*base),
            Pointers::Loaded { slide, mask } => (unsigned & mask).checked_sub(*slide),
        }
    }

    /// The function a code pointer at `slot` holds.
    pub fn code_pointer_at(&self, slot: u64) -> Option<u64> {
        self.pointer_at(slot)
            .filter(|&target| self.code.contains(target))
    }

    /// Whether the word at `slot` is a pointer the loader fixes up.
    fn is_pointer_slot(&self, slot: u64) -> bool {
        match &self.pointers {
            Pointers::Relocated(_) => u32::try_from(slot).is_ok_and(|slot| {
                self.relocated()
                    .binary_search_by_key(&slot, |&(entry, _)| entry)
                    .is_ok()
            }),
            _ => self.pointer_at(slot).is_some(),
        }
    }

    /// Slots in the image's data holding a pointer to `target`, ascending.
    pub fn pointers_to(&self, target: u64) -> Vec<u64> {
        if let Pointers::Relocated(_) = self.pointers {
            let Ok(target) = u32::try_from(target) else {
                return Vec::new();
            };
            return self
                .relocated()
                .iter()
                .filter(|&&(_, value)| value == target)
                .map(|&(slot, _)| u64::from(slot))
                .collect();
        }
        if target == 0 || self.segment_of(target).is_none() {
            return Vec::new();
        }
        let word = self.arch.word_size();
        let low_word = self.stored_low_word(target);
        // A mapped image holds relocated pointers only in the segments the
        // loader wrote to.
        let loaded = matches!(self.pointers, Pointers::Loaded { .. });
        let mut out = Vec::new();
        for segment in self
            .segments
            .iter()
            .filter(|segment| !segment.executable && (!loaded || segment.writable))
        {
            let first = segment.address.next_multiple_of(word as u64);
            let skip = (first - segment.address) as usize;
            let Some(words) = segment.bytes.get(skip..) else {
                continue;
            };
            let at = |offset: usize| {
                (offset.is_multiple_of(word)
                    && words
                        .get(offset..offset + word)
                        .and_then(|bytes| self.stored_pointer(bytes))
                        == Some(target))
                .then_some(first + offset as u64)
            };
            match low_word {
                Some(low) => {
                    out.extend(memchr::memmem::find_iter(words, &low.to_le_bytes()).filter_map(at))
                }
                None => out.extend((0..words.len()).step_by(word).filter_map(at)),
            }
        }
        out
    }

    fn relocated(&self) -> &[(u32, u32)] {
        self.relocated.get_or_init(|| {
            let Pointers::Relocated(table) = &self.pointers else {
                return Vec::new();
            };
            let mut pairs: Vec<(u32, u32)> = table
                .iter()
                .filter_map(|(slot, target)| {
                    Some((u32::try_from(slot).ok()?, u32::try_from(target).ok()?))
                })
                .collect();
            pairs.sort_unstable();
            pairs.shrink_to_fit();
            pairs
        })
    }
}

/// The one item of `items`; otherwise how many `what` there are.
pub(crate) fn single<T>(items: impl IntoIterator<Item = T>, what: &str) -> Result<T, String> {
    let mut items = items.into_iter();
    match (items.next(), items.next()) {
        (Some(item), None) => Ok(item),
        (None, _) => Err(format!("0 {what}")),
        (Some(_), Some(_)) => Err(format!("{} {what}", 2 + items.count())),
    }
}

#[cfg(test)]
mod tests;

/// The architecture a Mach-O image's CPU type runs.
pub(crate) const fn macho_arch(cpu: MachCpu) -> Arch {
    match cpu {
        MachCpu::Arm64 => Arch::Arm64,
        MachCpu::X86_64 => Arch::X86_64,
    }
}
