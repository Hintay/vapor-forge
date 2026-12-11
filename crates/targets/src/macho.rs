//! Minimal Mach-O reader for pattern scanning: thin 64-bit images and the
//! matching slice of a universal (fat) file, their segments, and the function
//! start table.

const FAT_MAGIC: u32 = 0xCAFE_BABE;
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;
const FAT_ARCH_SIZE: usize = 20;
const SEGMENT_COMMAND_64_SIZE: usize = 72;
const SECTION_64_SIZE: usize = 80;
pub const MACH_HEADER_64_SIZE: usize = 32;
const MAX_FAT_ARCHES: usize = 16;

/// CPU types a Mach-O slice can carry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MachCpu {
    Arm64,
    X86_64,
}

impl MachCpu {
    const fn cputype(self) -> u32 {
        match self {
            Self::Arm64 => 0x0100_000C,
            Self::X86_64 => 0x0100_0007,
        }
    }

    fn from_cputype(cputype: u32) -> Option<Self> {
        [Self::Arm64, Self::X86_64]
            .into_iter()
            .find(|cpu| cpu.cputype() == cputype)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub initprot: u32,
    pub flags: u32,
}

/// `SG_READ_ONLY`: dyld makes the segment read-only once it has applied its
/// fixups.
pub const SG_READ_ONLY: u32 = 0x10;

impl MachSegment {
    /// Whether the segment's contents stay unchanged once dyld has loaded
    /// the image.
    pub fn is_read_only_when_loaded(&self) -> bool {
        self.initprot & 2 == 0 || self.flags & SG_READ_ONLY != 0
    }
}

/// A section of a segment: its name and where its contents lie.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachSection {
    pub segment: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
}

/// One 64-bit Mach-O image, borrowed from its file or fat slice.
pub struct MachOImage<'a> {
    pub data: &'a [u8],
    pub cpu: MachCpu,
    pub segments: Vec<MachSegment>,
    pub sections: Vec<MachSection>,
    function_starts: Option<(usize, usize)>,
}

/// Whether `data` starts like a Mach-O or universal file.
pub fn is_macho(data: &[u8]) -> bool {
    matches!(read_u32_be(data, 0), Ok(FAT_MAGIC)) || matches!(read_u32(data, 0), Ok(MH_MAGIC_64))
}

impl<'a> MachOImage<'a> {
    /// Parse a thin image, or select the `cpu` slice of a universal file.
    pub fn parse(data: &'a [u8], cpu: MachCpu) -> Result<Self, String> {
        let image = Self::parse_thin(select_slice(data, cpu)?)?;
        if image.cpu != cpu {
            return Err(format!("Mach-O image is {:?}, not {cpu:?}", image.cpu));
        }
        Ok(image)
    }

    /// Parse a thin image of any supported CPU, or the arm64 slice of a
    /// universal file.
    pub fn parse_default(data: &'a [u8]) -> Result<Self, String> {
        if read_u32_be(data, 0)? == FAT_MAGIC {
            Self::parse(data, MachCpu::Arm64)
        } else {
            Self::parse_thin(data)
        }
    }

    /// Parse a thin image from `data`, which must hold its header and load
    /// commands; segment contents are read from `data` by file offset.
    pub(crate) fn parse_thin(data: &'a [u8]) -> Result<Self, String> {
        if read_u32(data, 0)? != MH_MAGIC_64 {
            return Err("not a 64-bit Mach-O image".to_owned());
        }
        let cpu = MachCpu::from_cputype(read_u32(data, 4)?)
            .ok_or_else(|| "unsupported Mach-O CPU type".to_owned())?;
        let ncmds = read_u32(data, 16)? as usize;
        let sizeofcmds = read_u32(data, 20)? as usize;
        let commands_end = MACH_HEADER_64_SIZE
            .checked_add(sizeofcmds)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "Mach-O load commands extend past EOF".to_owned())?;

        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut function_starts = None;
        let mut offset = MACH_HEADER_64_SIZE;
        for _ in 0..ncmds {
            if offset + 8 > commands_end {
                return Err("Mach-O load command is truncated".to_owned());
            }
            let cmd = read_u32(data, offset)?;
            let cmdsize = read_u32(data, offset + 4)? as usize;
            if cmdsize < 8 || offset + cmdsize > commands_end {
                return Err("Mach-O load command has an invalid size".to_owned());
            }
            match cmd {
                LC_SEGMENT_64 => {
                    let segment = MachSegment {
                        name: fixed_name(data.get(offset + 8..offset + 24).unwrap_or_default()),
                        vmaddr: read_u64(data, offset + 24)?,
                        vmsize: read_u64(data, offset + 32)?,
                        fileoff: read_u64(data, offset + 40)?,
                        filesize: read_u64(data, offset + 48)?,
                        initprot: read_u32(data, offset + 60)?,
                        flags: read_u32(data, offset + 68)?,
                    };
                    let count = read_u32(data, offset + 64)? as usize;
                    for index in 0..count {
                        let header = offset + SEGMENT_COMMAND_64_SIZE + index * SECTION_64_SIZE;
                        if header + SECTION_64_SIZE > offset + cmdsize {
                            return Err("Mach-O section header is truncated".to_owned());
                        }
                        sections.push(MachSection {
                            segment: segment.name.clone(),
                            name: fixed_name(&data[header..header + 16]),
                            addr: read_u64(data, header + 32)?,
                            size: read_u64(data, header + 40)?,
                        });
                    }
                    segments.push(segment);
                }
                LC_FUNCTION_STARTS => {
                    function_starts = Some((
                        read_u32(data, offset + 8)? as usize,
                        read_u32(data, offset + 12)? as usize,
                    ));
                }
                _ => {}
            }
            offset += cmdsize;
        }
        Ok(Self {
            data,
            cpu,
            segments,
            sections,
            function_starts,
        })
    }

    pub fn segment(&self, name: &str) -> Option<&MachSegment> {
        self.segments.iter().find(|segment| segment.name == name)
    }

    pub fn section(&self, segment: &str, name: &str) -> Option<&MachSection> {
        self.sections
            .iter()
            .find(|section| section.segment == segment && section.name == name)
    }

    /// File bytes of a segment.
    pub fn segment_bytes(&self, segment: &MachSegment) -> Result<&'a [u8], String> {
        let start = usize::try_from(segment.fileoff).map_err(|_| "segment offset overflow")?;
        let len = usize::try_from(segment.filesize).map_err(|_| "segment size overflow")?;
        self.data
            .get(start..start.saturating_add(len))
            .ok_or_else(|| format!("segment {} extends past EOF", segment.name))
    }

    /// File offset and size of the `LC_FUNCTION_STARTS` table.
    pub fn function_starts_table(&self) -> Option<(usize, usize)> {
        self.function_starts
    }

    /// Function entry addresses from `LC_FUNCTION_STARTS`, ascending.
    pub fn function_starts(&self) -> Result<Vec<u64>, String> {
        let Some((offset, size)) = self.function_starts else {
            return Ok(Vec::new());
        };
        let table = self
            .data
            .get(offset..offset.saturating_add(size))
            .ok_or_else(|| "function start table extends past EOF".to_owned())?;
        let base = self
            .segment("__TEXT")
            .ok_or_else(|| "Mach-O image has no __TEXT segment".to_owned())?
            .vmaddr;
        Ok(decode_function_starts(table, base))
    }

    /// Bytes at a virtual address, if a segment's file contents cover them.
    pub fn read_at(&self, vmaddr: u64, len: usize) -> Option<&'a [u8]> {
        let segment = self.segments.iter().find(|segment| {
            vmaddr >= segment.vmaddr && vmaddr - segment.vmaddr < segment.filesize
        })?;
        let start = usize::try_from(segment.fileoff + (vmaddr - segment.vmaddr)).ok()?;
        let available = usize::try_from(segment.filesize - (vmaddr - segment.vmaddr)).ok()?;
        if len > available {
            return None;
        }
        self.data.get(start..start + len)
    }
}

/// Decode the ULEB128 delta list of `LC_FUNCTION_STARTS`. The first delta is
/// relative to the `__TEXT` segment; a zero delta ends the list.
pub fn decode_function_starts(table: &[u8], text_vmaddr: u64) -> Vec<u64> {
    let mut starts = Vec::new();
    let mut address = text_vmaddr;
    let mut position = 0usize;
    while position < table.len() {
        let mut delta = 0u64;
        let mut shift = 0u32;
        loop {
            let Some(&byte) = table.get(position) else {
                return starts;
            };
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
        starts.push(address);
    }
    starts
}

/// The `cpu` slice of a universal file, or `data` itself when it is thin.
pub fn select_slice(data: &[u8], cpu: MachCpu) -> Result<&[u8], String> {
    if read_u32_be(data, 0)? != FAT_MAGIC {
        return Ok(data);
    }
    let count = read_u32_be(data, 4)? as usize;
    if count > MAX_FAT_ARCHES {
        return Err("universal file lists too many slices".to_owned());
    }
    for index in 0..count {
        let entry = 8 + index * FAT_ARCH_SIZE;
        if read_u32_be(data, entry)? != cpu.cputype() {
            continue;
        }
        let offset = read_u32_be(data, entry + 8)? as usize;
        let size = read_u32_be(data, entry + 12)? as usize;
        return data
            .get(offset..offset.saturating_add(size))
            .ok_or_else(|| "universal slice extends past EOF".to_owned());
    }
    Err(format!("universal file has no {cpu:?} slice"))
}

fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    data.get(offset..offset + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "Mach-O header is truncated".to_owned())
}

fn read_u32_be(data: &[u8], offset: usize) -> Result<u32, String> {
    data.get(offset..offset + 4)
        .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "Mach-O header is truncated".to_owned())
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    data.get(offset..offset + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .ok_or_else(|| "Mach-O header is truncated".to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A synthetic arm64 dylib: `__TEXT` holding `code` after the header,
    /// `__LINKEDIT` holding the function start table for `starts` (offsets
    /// into `__TEXT`).
    pub(crate) fn build_image(code: &[u32], starts: &[u64]) -> Vec<u8> {
        const TEXT_VMADDR: u64 = 0x1000_0000;
        const CODE_OFFSET: usize = 0x1000;
        let mut table = Vec::new();
        let mut previous = 0u64;
        for &start in starts {
            let mut delta = start - previous;
            previous = start;
            loop {
                let byte = (delta & 0x7F) as u8;
                delta >>= 7;
                table.push(if delta == 0 { byte } else { byte | 0x80 });
                if delta == 0 {
                    break;
                }
            }
        }
        table.push(0);

        let text_size = CODE_OFFSET + code.len() * 4;
        let linkedit_offset = text_size.next_multiple_of(0x1000);
        let mut data = vec![0u8; linkedit_offset + table.len()];
        let put32 = |data: &mut Vec<u8>, at: usize, v: u32| {
            data[at..at + 4].copy_from_slice(&v.to_le_bytes())
        };
        let put64 = |data: &mut Vec<u8>, at: usize, v: u64| {
            data[at..at + 8].copy_from_slice(&v.to_le_bytes())
        };

        put32(&mut data, 0, MH_MAGIC_64);
        put32(&mut data, 4, MachCpu::Arm64.cputype());
        put32(&mut data, 16, 3);
        put32(&mut data, 20, 72 * 2 + 16);
        let mut cmd = MACH_HEADER_64_SIZE;
        for (name, vmaddr, fileoff, size) in [
            ("__TEXT", TEXT_VMADDR, 0usize, text_size),
            (
                "__LINKEDIT",
                TEXT_VMADDR + linkedit_offset as u64,
                linkedit_offset,
                table.len(),
            ),
        ] {
            put32(&mut data, cmd, LC_SEGMENT_64);
            put32(&mut data, cmd + 4, 72);
            data[cmd + 8..cmd + 8 + name.len()].copy_from_slice(name.as_bytes());
            put64(&mut data, cmd + 24, vmaddr);
            put64(&mut data, cmd + 32, size as u64);
            put64(&mut data, cmd + 40, fileoff as u64);
            put64(&mut data, cmd + 48, size as u64);
            put32(&mut data, cmd + 60, if name == "__TEXT" { 5 } else { 1 });
            cmd += 72;
        }
        put32(&mut data, cmd, LC_FUNCTION_STARTS);
        put32(&mut data, cmd + 4, 16);
        put32(&mut data, cmd + 8, linkedit_offset as u32);
        put32(&mut data, cmd + 12, table.len() as u32);

        for (i, word) in code.iter().enumerate() {
            put32(&mut data, CODE_OFFSET + i * 4, *word);
        }
        data[linkedit_offset..].copy_from_slice(&table);
        data
    }

    fn wrap_fat(thin: &[u8]) -> Vec<u8> {
        let offset = 0x4000usize;
        let mut fat = vec![0u8; offset];
        fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        // An x86_64 slice entry first, pointing nowhere useful.
        fat[8..12].copy_from_slice(&MachCpu::X86_64.cputype().to_be_bytes());
        fat[28..32].copy_from_slice(&MachCpu::Arm64.cputype().to_be_bytes());
        fat[36..40].copy_from_slice(&(offset as u32).to_be_bytes());
        fat[40..44].copy_from_slice(&(thin.len() as u32).to_be_bytes());
        fat.extend_from_slice(thin);
        fat
    }

    #[test]
    fn reads_segments_and_function_starts_from_a_fat_file() {
        let thin = build_image(&[0xD65F_03C0; 4], &[0x1000, 0x1008, 0x10_0000]);
        let fat = wrap_fat(&thin);
        assert!(is_macho(&fat));
        let image = MachOImage::parse(&fat, MachCpu::Arm64).unwrap();
        let text = image.segment("__TEXT").unwrap();
        assert_eq!(text.vmaddr, 0x1000_0000);
        assert_eq!(
            image.function_starts().unwrap(),
            vec![0x1000_1000, 0x1000_1008, 0x1010_0000]
        );
        assert_eq!(
            image.read_at(0x1000_1004, 4),
            Some(&0xD65F_03C0u32.to_le_bytes()[..])
        );
        assert!(MachOImage::parse(&fat, MachCpu::X86_64).is_err());
    }

    #[test]
    fn rejects_truncated_commands() {
        let mut thin = build_image(&[], &[]);
        thin[20..24].copy_from_slice(&0xFFFFu32.to_le_bytes());
        assert!(MachOImage::parse(&thin, MachCpu::Arm64).is_err());
    }
}
