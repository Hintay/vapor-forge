//! An ELF module addressed by virtual address, built from its file or from
//! its mapping in the running process. Function bounds come from
//! `.eh_frame_hdr`'s binary search table and the FDEs it points at.

use crate::code_search::{rip_lea_target, whole_string_offsets};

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

    /// The bytes from `vaddr` to the end of its segment.
    fn bytes_from(&self, vaddr: u64) -> Option<&'a [u8]> {
        self.segments.iter().find_map(|segment| {
            let start = usize::try_from(vaddr.checked_sub(segment.vaddr)?).ok()?;
            (start < segment.bytes.len()).then(|| &segment.bytes[start..])
        })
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
        self.segments
            .iter()
            .filter(|segment| !segment.executable && !segment.writable)
            .flat_map(|segment| {
                whole_string_offsets(segment.bytes, text)
                    .into_iter()
                    .map(|at| segment.vaddr + at as u64)
            })
            .collect()
    }

    /// Addresses of x86-64 `lea reg, [rip + disp32]` instructions in the code
    /// that load one of `targets`.
    pub fn rip_lea_references(&self, targets: &[u64]) -> Vec<u64> {
        let Some(code) = self.code() else {
            return Vec::new();
        };
        (0..code.bytes.len())
            .filter(|&at| {
                rip_lea_target(code.bytes, at, code.vaddr)
                    .is_some_and(|target| targets.contains(&target))
            })
            .map(|at| code.vaddr + at as u64)
            .collect()
    }

    /// The function table of `.eh_frame_hdr`.
    pub fn functions(&self) -> Result<FunctionTable, String> {
        let header = self.eh_frame_hdr.ok_or("the module has no .eh_frame_hdr")?;
        let bytes = self
            .bytes_from(header)
            .ok_or(".eh_frame_hdr is truncated")?;
        let entries = eh_frame_hdr_table(bytes, header)?;
        if !entries.windows(2).all(|pair| pair[0].0 <= pair[1].0) {
            return Err(".eh_frame_hdr table is not sorted".to_owned());
        }
        Ok(FunctionTable { entries })
    }
}

/// The binary search table of the `.eh_frame_hdr` in `header`, mapped at
/// `vaddr`: each function start with the address of its FDE.
pub(crate) fn eh_frame_hdr_table(header: &[u8], vaddr: u64) -> Result<Vec<(u64, u64)>, String> {
    let fixed = header.get(..12).ok_or(".eh_frame_hdr is truncated")?;
    if fixed[..4] != [1, EH_PE_PCREL_SDATA4, EH_PE_UDATA4, EH_PE_DATAREL_SDATA4] {
        return Err(format!(
            "unsupported .eh_frame_hdr encoding {:02x?}",
            &fixed[..4]
        ));
    }
    let count = u32::from_le_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]) as usize;
    let table_len = count
        .checked_mul(8)
        .ok_or(".eh_frame_hdr table is too large")?;
    let table = header[12..]
        .get(..table_len)
        .ok_or(".eh_frame_hdr table is truncated")?;
    let relative = |field: &[u8]| {
        let value = i32::from_le_bytes([field[0], field[1], field[2], field[3]]);
        vaddr.wrapping_add_signed(i64::from(value))
    };
    Ok(table
        .chunks_exact(8)
        .map(|entry| (relative(&entry[..4]), relative(&entry[4..])))
        .collect())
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
