const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const R_X86_64_RELATIVE: u32 = 8;
const R_AARCH64_RELATIVE: u32 = 1027;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
/// `e_machine` of AArch64 objects.
pub const EM_AARCH64: u16 = 183;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

impl ElfClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Elf32 => "ELF32",
            Self::Elf64 => "ELF64",
        }
    }

    pub fn word_size(self) -> usize {
        match self {
            Self::Elf32 => 4,
            Self::Elf64 => 8,
        }
    }

    pub fn bits(self) -> u8 {
        self.word_size() as u8 * 8
    }
}

#[derive(Clone, Copy)]
pub struct LoadSegment {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

impl LoadSegment {
    pub fn is_executable(self) -> bool {
        self.flags & PF_X != 0
    }

    pub fn is_writable(self) -> bool {
        self.flags & PF_W != 0
    }
}

pub struct ElfImage<'a> {
    data: &'a [u8],
    pub class: ElfClass,
    pub machine: u16,
    pub loads: Vec<LoadSegment>,
    /// Vaddr of `PT_GNU_EH_FRAME`, when present.
    eh_frame_hdr: Option<u64>,
    /// File offset and size of `PT_DYNAMIC`, when present.
    dynamic: Option<(u64, u64)>,
    /// Vaddr and size of `PT_GNU_RELRO`, when present.
    relro: Option<(u64, u64)>,
}

impl<'a> ElfImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.get(..4) != Some(b"\x7fELF") {
            return Err("input is not an ELF file".to_owned());
        }
        if data.get(5) != Some(&1) {
            return Err("big-endian ELF files are not supported".to_owned());
        }

        let class = match data.get(4) {
            Some(1) => ElfClass::Elf32,
            Some(2) => ElfClass::Elf64,
            _ => return Err("unsupported ELF class".to_owned()),
        };
        let machine = read_u16(data, 18)?;
        let headers = match class {
            ElfClass::Elf32 => parse_headers_elf32(data)?,
            ElfClass::Elf64 => parse_headers_elf64(data)?,
        };
        let loads: Vec<_> = headers
            .iter()
            .filter(|(kind, _)| *kind == PT_LOAD)
            .map(|(_, segment)| *segment)
            .collect();
        if loads.is_empty() {
            return Err("ELF file has no PT_LOAD segments".to_owned());
        }
        let eh_frame_hdr = headers
            .iter()
            .find(|(kind, _)| *kind == PT_GNU_EH_FRAME)
            .map(|(_, segment)| segment.vaddr);
        let dynamic = headers
            .iter()
            .find(|(kind, _)| *kind == PT_DYNAMIC)
            .map(|(_, segment)| (segment.offset, segment.filesz));
        let relro = headers
            .iter()
            .find(|(kind, _)| *kind == PT_GNU_RELRO)
            .map(|(_, segment)| (segment.vaddr, segment.memsz));
        Ok(Self {
            data,
            class,
            machine,
            loads,
            eh_frame_hdr,
            dynamic,
            relro,
        })
    }

    /// Targets of the 64-bit `RELATIVE` relocations: each pointer slot's
    /// vaddr mapped to the vaddr the loader stores there.
    pub fn relative_relocations(&self) -> Result<std::collections::HashMap<u64, u64>, String> {
        Ok(self.relative_relocation_table()?.iter().collect())
    }

    /// The `DT_RELA` table, read in place, filtered to its `RELATIVE`
    /// entries. An image without one has an empty table.
    pub fn relative_relocation_table(&self) -> Result<RelativeRelocations<'a>, String> {
        if self.class != ElfClass::Elf64 {
            return Err("RELATIVE relocations are read from 64-bit images only".to_owned());
        }
        let (offset, size) = self
            .dynamic
            .ok_or_else(|| "ELF file has no PT_DYNAMIC".to_owned())?;
        let (mut rela, mut rela_size) = (None, None);
        for entry in (offset..offset + size).step_by(16) {
            let tag = read_u64(self.data, entry as usize)?;
            let value = read_u64(self.data, entry as usize + 8)?;
            match tag {
                DT_NULL => break,
                DT_RELA => rela = Some(value),
                DT_RELASZ => rela_size = Some(value),
                _ => {}
            }
        }
        let kind = if self.machine == EM_AARCH64 {
            R_AARCH64_RELATIVE
        } else {
            R_X86_64_RELATIVE
        };
        let (Some(rela), Some(rela_size)) = (rela, rela_size) else {
            return Ok(RelativeRelocations { table: &[], kind });
        };
        let start = self
            .va_to_offset(rela)
            .ok_or_else(|| "DT_RELA is outside the file".to_owned())?;
        let table = usize::try_from(rela_size)
            .ok()
            .and_then(|size| self.data.get(start..start.checked_add(size)?))
            .ok_or_else(|| "DT_RELA extends past EOF".to_owned())?;
        Ok(RelativeRelocations { table, kind })
    }

    /// File bytes of a load segment.
    pub fn load_bytes(&self, load: &LoadSegment) -> Option<&'a [u8]> {
        let start = usize::try_from(load.offset).ok()?;
        let end = start.checked_add(usize::try_from(load.filesz).ok()?)?;
        self.data.get(start..end)
    }

    /// Vaddr and size of the data the loader makes read-only once it has
    /// relocated it, from `PT_GNU_RELRO`.
    pub fn relro(&self) -> Option<(u64, u64)> {
        self.relro
    }

    /// Virtual address of `.eh_frame_hdr`, from `PT_GNU_EH_FRAME`.
    pub fn eh_frame_hdr_vaddr(&self) -> Option<u64> {
        self.eh_frame_hdr
    }

    pub fn is_aarch64(&self) -> bool {
        self.class == ElfClass::Elf64 && self.machine == EM_AARCH64
    }

    /// The `.eh_frame_hdr` search table, read in place from the file: every
    /// function with unwind information has an entry.
    pub fn eh_frame_hdr(&self) -> Result<crate::elf_module::EhFrameHdr<'a>, String> {
        let vaddr = self
            .eh_frame_hdr
            .ok_or_else(|| "ELF file has no PT_GNU_EH_FRAME".to_owned())?;
        let load = self
            .loads
            .iter()
            .find(|load| vaddr >= load.vaddr && vaddr - load.vaddr < load.filesz)
            .ok_or_else(|| ".eh_frame_hdr is outside every PT_LOAD segment".to_owned())?;
        let segment = usize::try_from(load.offset)
            .ok()
            .zip(usize::try_from(load.filesz).ok())
            .and_then(|(start, size)| self.data.get(start..start.checked_add(size)?))
            .ok_or_else(|| ".eh_frame_hdr segment extends past EOF".to_owned())?;
        crate::elf_module::EhFrameHdr::parse(segment, load.vaddr, vaddr)
    }

    pub fn word_size(&self) -> usize {
        self.class.word_size()
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        self.loads.iter().find_map(|load| {
            let end = load.vaddr.checked_add(load.filesz)?;
            (va >= load.vaddr && va < end).then(|| (load.offset + (va - load.vaddr)) as usize)
        })
    }

    pub fn in_text(&self, va: u64) -> bool {
        self.loads.iter().any(|load| {
            load.is_executable() && va >= load.vaddr && va < load.vaddr.saturating_add(load.filesz)
        })
    }

    pub fn in_module(&self, va: u64) -> bool {
        self.loads
            .iter()
            .any(|load| va >= load.vaddr && va < load.vaddr.saturating_add(load.memsz))
    }

    pub fn read_word_va(&self, va: u64) -> Option<u64> {
        let offset = self.va_to_offset(va)?;
        match self.class {
            ElfClass::Elf32 => read_u32(self.data, offset).ok().map(u64::from),
            ElfClass::Elf64 => read_u64(self.data, offset).ok(),
        }
    }

    pub fn read_u32_va(&self, va: u64) -> Option<u32> {
        read_u32(self.data, self.va_to_offset(va)?).ok()
    }

    pub fn read_i32_va(&self, va: u64) -> Option<i32> {
        let offset = self.va_to_offset(va)?;
        let bytes = self.data.get(offset..offset + 4)?;
        Some(i32::from_le_bytes(bytes.try_into().ok()?))
    }

    pub fn read_u8_va(&self, va: u64) -> Option<u8> {
        self.data.get(self.va_to_offset(va)?).copied()
    }

    pub fn read_cstring(&self, va: u64, max_len: usize) -> String {
        let Some(offset) = self.va_to_offset(va) else {
            return String::new();
        };
        let mut out = String::new();
        for &byte in self
            .data
            .get(offset..)
            .unwrap_or_default()
            .iter()
            .take(max_len)
        {
            if byte == 0 {
                return out;
            }
            if !(0x20..=0x7e).contains(&byte) {
                return String::new();
            }
            out.push(byte as char);
        }
        String::new()
    }

    pub fn largest_executable_segment(&self) -> Result<ExecutableSegment<'a>, String> {
        let load = self
            .loads
            .iter()
            .filter(|load| load.is_executable())
            .max_by_key(|load| load.filesz)
            .ok_or_else(|| "ELF file has no executable PT_LOAD segment".to_owned())?;
        let start = load.offset as usize;
        let end = start
            .checked_add(load.filesz as usize)
            .ok_or_else(|| "executable segment range overflows usize".to_owned())?;
        let bytes = self
            .data
            .get(start..end)
            .ok_or_else(|| "executable segment extends past EOF".to_owned())?;
        Ok(ExecutableSegment {
            bytes,
            file_offset: load.offset,
            vaddr: load.vaddr,
            elf_class: self.class,
        })
    }
}

/// The `RELATIVE` entries of an ELF64 `DT_RELA` table, read in place.
#[derive(Clone, Copy, Debug)]
pub struct RelativeRelocations<'a> {
    table: &'a [u8],
    kind: u32,
}

impl<'a> RelativeRelocations<'a> {
    /// A table of 24-byte `Elf64_Rela` records whose `RELATIVE` type is
    /// `kind`.
    #[cfg(all(test, any(feature = "runtime-semantic", feature = "tools")))]
    pub(crate) fn from_table(table: &'a [u8], kind: u32) -> Self {
        Self { table, kind }
    }

    /// `(slot, target)` vaddr pairs in table order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.table.chunks_exact(24).filter_map(|record| {
            let word = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap());
            (word(8) as u32 == self.kind).then(|| (word(0), word(16)))
        })
    }
}

pub struct ExecutableSegment<'a> {
    pub bytes: &'a [u8],
    pub file_offset: u64,
    pub vaddr: u64,
    pub elf_class: ElfClass,
}

/// Bytes from the start of an ELF image to the end of its program headers,
/// read from its first `fixed` bytes; `fixed` must hold the file header.
pub fn header_size(fixed: &[u8]) -> Result<usize, String> {
    let (phoff, phentsize, phnum) = match fixed.get(4) {
        Some(1) => (
            read_u32(fixed, 28)? as usize,
            read_u16(fixed, 42)? as usize,
            read_u16(fixed, 44)? as usize,
        ),
        Some(2) => (
            usize::try_from(read_u64(fixed, 32)?).map_err(|_| "ELF header is invalid")?,
            read_u16(fixed, 54)? as usize,
            read_u16(fixed, 56)? as usize,
        ),
        _ => return Err("unsupported ELF class".to_owned()),
    };
    phentsize
        .checked_mul(phnum)
        .and_then(|size| size.checked_add(phoff))
        .ok_or_else(|| "ELF program headers are invalid".to_owned())
}

/// Size of the ELF64 file header, which covers the ELF32 one.
pub const FILE_HEADER_SIZE: usize = 64;

fn parse_headers_elf32(data: &[u8]) -> Result<Vec<(u32, LoadSegment)>, String> {
    let phoff = read_u32(data, 28)? as usize;
    let phentsize = read_u16(data, 42)? as usize;
    let phnum = read_u16(data, 44)? as usize;
    let mut loads = Vec::new();
    for idx in 0..phnum {
        let off = phoff + idx * phentsize;
        let kind = read_u32(data, off)?;
        if matches!(kind, PT_LOAD | PT_GNU_EH_FRAME | PT_DYNAMIC | PT_GNU_RELRO) {
            loads.push((
                kind,
                LoadSegment {
                    offset: read_u32(data, off + 4)? as u64,
                    vaddr: read_u32(data, off + 8)? as u64,
                    filesz: read_u32(data, off + 16)? as u64,
                    memsz: read_u32(data, off + 20)? as u64,
                    flags: read_u32(data, off + 24)?,
                },
            ));
        }
    }
    Ok(loads)
}

fn parse_headers_elf64(data: &[u8]) -> Result<Vec<(u32, LoadSegment)>, String> {
    let phoff = read_u64(data, 32)? as usize;
    let phentsize = read_u16(data, 54)? as usize;
    let phnum = read_u16(data, 56)? as usize;
    let mut loads = Vec::new();
    for idx in 0..phnum {
        let off = phoff + idx * phentsize;
        let kind = read_u32(data, off)?;
        if matches!(kind, PT_LOAD | PT_GNU_EH_FRAME | PT_DYNAMIC | PT_GNU_RELRO) {
            loads.push((
                kind,
                LoadSegment {
                    flags: read_u32(data, off + 4)?,
                    offset: read_u64(data, off + 8)?,
                    vaddr: read_u64(data, off + 16)?,
                    filesz: read_u64(data, off + 32)?,
                    memsz: read_u64(data, off + 40)?,
                },
            ));
        }
    }
    Ok(loads)
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| "ELF header is truncated".to_owned())?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| "ELF header is truncated".to_owned())?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    let bytes = data
        .get(offset..offset + 8)
        .ok_or_else(|| "ELF header is truncated".to_owned())?;
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::ElfImage;

    fn elf64_with_load(flags: u32, file_offset: u64, vaddr: u64, size: u64) -> Vec<u8> {
        let mut data = vec![0u8; (file_offset + size).max(120) as usize];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        data[56..58].copy_from_slice(&1u16.to_le_bytes());
        data[64..68].copy_from_slice(&1u32.to_le_bytes());
        data[68..72].copy_from_slice(&flags.to_le_bytes());
        data[72..80].copy_from_slice(&file_offset.to_le_bytes());
        data[80..88].copy_from_slice(&vaddr.to_le_bytes());
        data[96..104].copy_from_slice(&size.to_le_bytes());
        data[104..112].copy_from_slice(&size.to_le_bytes());
        data
    }

    #[test]
    fn selects_executable_segment() {
        let data = elf64_with_load(1, 120, 0x1000, 8);
        let image = ElfImage::parse(&data).unwrap();
        let segment = image.largest_executable_segment().unwrap();
        assert_eq!(segment.file_offset, 120);
        assert_eq!(segment.vaddr, 0x1000);
        assert_eq!(segment.bytes.len(), 8);
    }

    #[test]
    fn treats_bss_as_module_memory_but_not_file_data() {
        let mut data = elf64_with_load(0, 120, 0x1000, 8);
        data[104..112].copy_from_slice(&0x20u64.to_le_bytes());
        let image = ElfImage::parse(&data).unwrap();

        assert!(image.in_module(0x1010));
        assert_eq!(image.va_to_offset(0x1010), None);
    }

    /// An AArch64 image: one load segment, `.eh_frame_hdr` at 0x200 listing
    /// two functions, and `PT_DYNAMIC` at 0x300 pointing at two relocations
    /// at 0x400, one RELATIVE.
    fn aarch64_image() -> Vec<u8> {
        let mut data = vec![0u8; 0x500];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        data[18..20].copy_from_slice(&super::EM_AARCH64.to_le_bytes());
        data[32..40].copy_from_slice(&0x40u64.to_le_bytes());
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        data[56..58].copy_from_slice(&3u16.to_le_bytes());
        let headers = [
            (1u32, 5u32, 0u64, 0x500u64),
            (0x6474_e550, 4, 0x200, 0x20),
            (2, 6, 0x300, 0x30),
        ];
        for (index, (kind, flags, offset, size)) in headers.into_iter().enumerate() {
            let at = 0x40 + index * 56;
            data[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            data[at + 16..at + 24].copy_from_slice(&offset.to_le_bytes());
            data[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
            data[at + 40..at + 48].copy_from_slice(&size.to_le_bytes());
        }
        // version 1, eh_frame_ptr pcrel sdata4, count udata4, table datarel sdata4
        data[0x200..0x204].copy_from_slice(&[1, 0x1b, 0x03, 0x3b]);
        data[0x208..0x20c].copy_from_slice(&2u32.to_le_bytes());
        for (index, function) in [0x100i32, 0x180].into_iter().enumerate() {
            let at = 0x20c + index * 8;
            data[at..at + 4].copy_from_slice(&(function - 0x200).to_le_bytes());
        }
        for (index, (tag, value)) in [(7u64, 0x400u64), (8, 48), (0, 0)].into_iter().enumerate() {
            let at = 0x300 + index * 16;
            data[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        }
        // R_AARCH64_RELATIVE at 0x480, R_AARCH64_GLOB_DAT at 0x488.
        for (index, (slot, kind, addend)) in [(0x480u64, 1027u64, 0x1234u64), (0x488, 1025, 0)]
            .into_iter()
            .enumerate()
        {
            let at = 0x400 + index * 24;
            data[at..at + 8].copy_from_slice(&slot.to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&kind.to_le_bytes());
            data[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
        }
        data
    }

    #[test]
    fn reads_aarch64_function_starts_and_relative_relocations() {
        let data = aarch64_image();
        let image = ElfImage::parse(&data).unwrap();
        assert!(image.is_aarch64());
        let table = image.eh_frame_hdr().unwrap();
        assert_eq!(
            (0..table.len())
                .map(|index| table.start(index))
                .collect::<Vec<_>>(),
            vec![0x100, 0x180]
        );
        let relocations = image.relative_relocations().unwrap();
        assert_eq!(relocations.len(), 1);
        assert_eq!(relocations.get(&0x480), Some(&0x1234));
    }

    #[test]
    fn rejects_truncated_header() {
        assert!(ElfImage::parse(b"\x7fELF\x02\x01").is_err());
    }
}
