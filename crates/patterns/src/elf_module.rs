//! An ELF module addressed by virtual address, built from its file or from
//! its mapping in the running process. Function bounds come from
//! `.eh_frame_hdr`'s binary search table and the FDEs it points at.

/// `.eh_frame_hdr` encodings this reader accepts: a PC-relative signed 32-bit
/// `.eh_frame` pointer, an unsigned 32-bit count, and a table of signed 32-bit
/// values relative to the header.
const EH_PE_PCREL_SDATA4: u8 = 0x1b;
const EH_PE_UDATA4: u8 = 0x03;
const EH_PE_DATAREL_SDATA4: u8 = 0x3b;

/// One loaded segment: its virtual address and the bytes it maps.
#[derive(Clone, Copy, Debug)]
pub struct ModuleSegment<'a> {
    pub vaddr: u64,
    pub bytes: &'a [u8],
    pub executable: bool,
    pub writable: bool,
}

pub struct ElfModule<'a> {
    segments: Vec<ModuleSegment<'a>>,
    eh_frame_hdr: Option<u64>,
}

impl<'a> ElfModule<'a> {
    pub fn new(segments: Vec<ModuleSegment<'a>>, eh_frame_hdr: Option<u64>) -> Self {
        Self {
            segments,
            eh_frame_hdr,
        }
    }

    /// The largest executable segment.
    pub fn code(&self) -> Option<ModuleSegment<'a>> {
        self.segments
            .iter()
            .filter(|segment| segment.executable)
            .max_by_key(|segment| segment.bytes.len())
            .copied()
    }

    pub fn bytes_at(&self, vaddr: u64, length: usize) -> Option<&'a [u8]> {
        self.segments.iter().find_map(|segment| {
            let start = usize::try_from(vaddr.checked_sub(segment.vaddr)?).ok()?;
            segment.bytes.get(start..start.checked_add(length)?)
        })
    }

    fn read_u8(&self, vaddr: u64) -> Option<u8> {
        self.bytes_at(vaddr, 1).map(|bytes| bytes[0])
    }

    fn read_u32(&self, vaddr: u64) -> Option<u32> {
        Some(u32::from_le_bytes(
            self.bytes_at(vaddr, 4)?.try_into().ok()?,
        ))
    }

    fn read_i32(&self, vaddr: u64) -> Option<i32> {
        Some(i32::from_le_bytes(
            self.bytes_at(vaddr, 4)?.try_into().ok()?,
        ))
    }

    /// Addresses of `text` stored as a whole NUL-terminated string in the
    /// read-only data. Writable segments are skipped: the running process may
    /// change them while they are read.
    pub fn string_vaddrs(&self, text: &str) -> Vec<u64> {
        let needle = text.as_bytes();
        let mut found = Vec::new();
        for segment in self
            .segments
            .iter()
            .filter(|segment| !segment.executable && !segment.writable)
        {
            let bytes = segment.bytes;
            let mut from = 0;
            while let Some(position) = memchr::memmem::find(&bytes[from..], needle) {
                let at = from + position;
                let starts = at == 0 || bytes[at - 1] == 0;
                let ends = bytes.get(at + needle.len()) == Some(&0);
                if starts && ends {
                    found.push(segment.vaddr + at as u64);
                }
                from = at + 1;
            }
        }
        found
    }

    /// Addresses of x86-64 `lea reg, [rip + disp32]` instructions in the code
    /// that load one of `targets`.
    pub fn rip_lea_references(&self, targets: &[u64]) -> Vec<u64> {
        let Some(code) = self.code() else {
            return Vec::new();
        };
        let bytes = code.bytes;
        (0..(bytes.len() + 1).saturating_sub(7))
            .filter(|&at| {
                matches!(bytes[at], 0x48 | 0x4c)
                    && bytes[at + 1] == 0x8d
                    && bytes[at + 2] & 0xc7 == 0x05
            })
            .filter_map(|at| {
                let displacement = i32::from_le_bytes(bytes[at + 3..at + 7].try_into().ok()?);
                let instruction = code.vaddr + at as u64;
                let target = (instruction + 7).wrapping_add_signed(i64::from(displacement));
                targets.contains(&target).then_some(instruction)
            })
            .collect()
    }

    /// The function table of `.eh_frame_hdr`.
    pub fn functions(&self) -> Result<FunctionTable, String> {
        let header = self.eh_frame_hdr.ok_or("the module has no .eh_frame_hdr")?;
        let read = |offset: u64| self.read_u8(header + offset);
        if read(0) != Some(1) {
            return Err(".eh_frame_hdr version is not 1".to_owned());
        }
        if (read(1), read(2), read(3))
            != (
                Some(EH_PE_PCREL_SDATA4),
                Some(EH_PE_UDATA4),
                Some(EH_PE_DATAREL_SDATA4),
            )
        {
            return Err(".eh_frame_hdr uses unsupported encodings".to_owned());
        }
        let count = self
            .read_u32(header + 8)
            .ok_or(".eh_frame_hdr is truncated")? as usize;
        let table_len = count
            .checked_mul(8)
            .ok_or(".eh_frame_hdr table is too large")?;
        if self.bytes_at(header + 12, table_len).is_none() {
            return Err(".eh_frame_hdr table is truncated".to_owned());
        }
        let mut entries = Vec::with_capacity(count);
        for index in 0..count as u64 {
            let entry = header + 12 + index * 8;
            let (Some(start), Some(fde)) = (self.read_i32(entry), self.read_i32(entry + 4)) else {
                return Err(".eh_frame_hdr table is truncated".to_owned());
            };
            entries.push((
                header.wrapping_add_signed(i64::from(start)),
                header.wrapping_add_signed(i64::from(fde)),
            ));
        }
        if !entries.windows(2).all(|pair| pair[0].0 <= pair[1].0) {
            return Err(".eh_frame_hdr table is not sorted".to_owned());
        }
        Ok(FunctionTable { entries })
    }
}

/// Function starts and their FDEs, sorted by start.
pub struct FunctionTable {
    entries: Vec<(u64, u64)>,
}

impl FunctionTable {
    /// `[start, end)` of the function containing `vaddr`.
    pub fn containing(&self, module: &ElfModule<'_>, vaddr: u64) -> Option<(u64, u64)> {
        let index = self
            .entries
            .partition_point(|&(start, _)| start <= vaddr)
            .checked_sub(1)?;
        let (start, fde) = self.entries[index];
        // FDE: length, CIE pointer, then the PC-relative start and the range.
        let begin_field = fde + 8;
        let begin = begin_field.wrapping_add_signed(i64::from(module.read_i32(begin_field)?));
        if begin != start {
            return None;
        }
        let end = start.checked_add(u64::from(module.read_u32(fde + 12)?))?;
        (vaddr < end).then_some((start, end))
    }
}
