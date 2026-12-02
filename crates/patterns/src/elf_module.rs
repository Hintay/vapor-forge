//! An ELF module addressed by virtual address, built from its file or from
//! its mapping in the running process. Function bounds come from
//! `.eh_frame_hdr`'s binary search table and the FDEs it points at, read in
//! place.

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

    /// The `.eh_frame_hdr` search table, read in place.
    pub fn functions(&self) -> Result<EhFrameHdr<'a>, String> {
        let header = self.eh_frame_hdr.ok_or("the module has no .eh_frame_hdr")?;
        let segment = self
            .segments
            .iter()
            .find(|segment| {
                header
                    .checked_sub(segment.vaddr)
                    .is_some_and(|at| at < segment.bytes.len() as u64)
            })
            .ok_or(".eh_frame_hdr is not in a mapped segment")?;
        EhFrameHdr::parse(segment.bytes, segment.vaddr, header)
    }
}

/// The binary search table of an `.eh_frame_hdr`, read in place from the
/// segment that holds it: each function start with the address of its FDE,
/// sorted by start. The FDEs and their CIEs are read from the same segment,
/// where the linker places `.eh_frame` next to its header.
#[derive(Clone, Copy, Debug)]
pub struct EhFrameHdr<'a> {
    segment: &'a [u8],
    segment_vaddr: u64,
    /// Address of the header; table values are relative to it.
    vaddr: u64,
    /// `len` entries of two signed 32-bit values.
    table: &'a [u8],
}

impl<'a> EhFrameHdr<'a> {
    /// The table of the header at `vaddr`, inside `segment` mapped at
    /// `segment_vaddr`. The version, the encodings, the size and the order
    /// of the table are checked once here.
    pub fn parse(segment: &'a [u8], segment_vaddr: u64, vaddr: u64) -> Result<Self, String> {
        let at = vaddr
            .checked_sub(segment_vaddr)
            .and_then(|at| usize::try_from(at).ok())
            .ok_or(".eh_frame_hdr is outside its segment")?;
        let fixed = segment
            .get(at..)
            .and_then(|header| header.get(..12))
            .ok_or(".eh_frame_hdr is truncated")?;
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
        let table = segment[at + 12..]
            .get(..table_len)
            .ok_or(".eh_frame_hdr table is truncated")?;
        let hdr = Self {
            segment,
            segment_vaddr,
            vaddr,
            table,
        };
        if !(1..hdr.len()).all(|index| hdr.start(index - 1) <= hdr.start(index)) {
            return Err(".eh_frame_hdr table is not sorted".to_owned());
        }
        Ok(hdr)
    }

    pub fn len(&self) -> usize {
        self.table.len() / 8
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    fn value(&self, at: usize) -> u64 {
        let field = &self.table[at..at + 4];
        let value = i32::from_le_bytes([field[0], field[1], field[2], field[3]]);
        self.vaddr.wrapping_add_signed(i64::from(value))
    }

    /// Start of the function of entry `index`.
    pub fn start(&self, index: usize) -> u64 {
        self.value(index * 8)
    }

    /// Address of the FDE of entry `index`.
    pub fn fde(&self, index: usize) -> u64 {
        self.value(index * 8 + 4)
    }

    /// Number of entries whose start is at or below `vaddr`.
    pub fn partition_point(&self, vaddr: u64) -> usize {
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.start(middle) <= vaddr {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    /// `[start, end)` of the function containing `vaddr`, from its FDE.
    pub fn function_bounds(&self, vaddr: u64) -> Option<(u64, u64)> {
        let index = self.partition_point(vaddr).checked_sub(1)?;
        let fde = self.frame(index).ok()?;
        (vaddr < fde.end).then_some((fde.start, fde.end))
    }

    /// The FDE of entry `index`. Its start must be the entry's start.
    pub fn frame(&self, index: usize) -> Result<Frame, String> {
        let start = self.start(index);
        let frame = parse_fde(&FrameReader(self), self.fde(index))?;
        if frame.start != start {
            return Err(format!(
                "the FDE of the function at 0x{start:x} starts at 0x{:x}",
                frame.start
            ));
        }
        Ok(frame)
    }

    fn bytes_at(&self, vaddr: u64, length: usize) -> Option<&'a [u8]> {
        let start = usize::try_from(vaddr.checked_sub(self.segment_vaddr)?).ok()?;
        self.segment.get(start..start.checked_add(length)?)
    }
}

/// What an FDE says about the code it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame {
    pub start: u64,
    pub end: u64,
    /// The FDE changes the unwind rules before its first instruction: the
    /// code is entered with a frame already set up, as a split-off part of a
    /// function (a GCC `.cold` fragment) is, rather than called.
    pub entered_mid_frame: bool,
}

/// Byte reads from the segment of an [`EhFrameHdr`].
struct FrameReader<'r, 'a>(&'r EhFrameHdr<'a>);

impl FrameReader<'_, '_> {
    fn bytes<const N: usize>(&self, vaddr: u64) -> Result<[u8; N], String> {
        self.0
            .bytes_at(vaddr, N)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("unwind data at 0x{vaddr:x} is not mapped"))
    }

    fn u8(&self, vaddr: u64) -> Result<u8, String> {
        self.bytes::<1>(vaddr).map(|[byte]| byte)
    }

    fn u32(&self, vaddr: u64) -> Result<u32, String> {
        self.bytes(vaddr).map(u32::from_le_bytes)
    }

    /// An unsigned LEB128 value and the address past it.
    fn uleb(&self, mut vaddr: u64) -> Result<(u64, u64), String> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.u8(vaddr)?;
            vaddr += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok((value, vaddr));
            }
        }
        Err(format!("overlong LEB128 value before 0x{vaddr:x}"))
    }

    /// A pointer in `encoding` at `vaddr` and the address past it. Only
    /// absolute and PC-relative 4- and 8-byte encodings are read.
    fn pointer(&self, vaddr: u64, encoding: u8) -> Result<(u64, u64), String> {
        let unsupported = || format!("unsupported unwind pointer encoding 0x{encoding:02x}");
        let (value, size) = match encoding & 0x0f {
            0x03 => (u64::from(self.u32(vaddr)?), 4),
            0x0b => (i64::from(self.u32(vaddr)? as i32) as u64, 4),
            0x04 | 0x0c => (u64::from_le_bytes(self.bytes(vaddr)?), 8),
            _ => return Err(unsupported()),
        };
        let value = match encoding & 0x70 {
            0x00 => value,
            0x10 => vaddr.wrapping_add(value),
            _ => return Err(unsupported()),
        };
        Ok((value, vaddr + size))
    }
}

const DW_CFA_NOP: u8 = 0x00;
const DW_CFA_ADVANCE_LOC: u8 = 0x40;
const DW_CFA_ADVANCE_LOC1: u8 = 0x02;
const DW_CFA_ADVANCE_LOC2: u8 = 0x03;
const DW_CFA_ADVANCE_LOC4: u8 = 0x04;
const DW_EH_PE_OMIT: u8 = 0xff;

/// The FDE at `fde`.
fn parse_fde(read: &FrameReader<'_, '_>, fde: u64) -> Result<Frame, String> {
    let length = read.u32(fde)?;
    if length == 0 || length == u32::MAX {
        return Err(format!("unsupported FDE length at 0x{fde:x}"));
    }
    let end_of_entry = fde + 4 + u64::from(length);
    let cie_field = fde + 4;
    let cie = cie_field
        .checked_sub(u64::from(read.u32(cie_field)?))
        .ok_or_else(|| format!("the FDE at 0x{fde:x} has no CIE"))?;
    let cie = parse_cie(read, cie)?;
    let (start, next) = read.pointer(fde + 8, cie.fde_encoding)?;
    // The range has the size of the start, without its application.
    let (range, mut next) = read.pointer(next, cie.fde_encoding & 0x0f)?;
    if cie.augmented {
        let (length, past) = read.uleb(next)?;
        next = past.saturating_add(length);
    }
    let entered_mid_frame = loop {
        if next >= end_of_entry {
            break false;
        }
        match read.u8(next)? {
            DW_CFA_NOP => next += 1,
            DW_CFA_ADVANCE_LOC1 | DW_CFA_ADVANCE_LOC2 | DW_CFA_ADVANCE_LOC4 => break false,
            op if op & 0xc0 == DW_CFA_ADVANCE_LOC => break false,
            _ => break true,
        }
    };
    Ok(Frame {
        start,
        end: start
            .checked_add(range)
            .ok_or_else(|| format!("the FDE at 0x{fde:x} overflows"))?,
        entered_mid_frame,
    })
}

struct Cie {
    fde_encoding: u8,
    /// The augmentation starts with `z`: FDEs carry augmentation data.
    augmented: bool,
}

fn parse_cie(read: &FrameReader<'_, '_>, cie: u64) -> Result<Cie, String> {
    let unsupported = || format!("unsupported CIE at 0x{cie:x}");
    let length = read.u32(cie)?;
    if length == 0 || length == u32::MAX || read.u32(cie + 4)? != 0 {
        return Err(unsupported());
    }
    let version = read.u8(cie + 8)?;
    let mut augmentation = Vec::new();
    let mut next = cie + 9;
    loop {
        let byte = read.u8(next)?;
        next += 1;
        if byte == 0 {
            break;
        }
        if augmentation.len() == 8 {
            return Err(unsupported());
        }
        augmentation.push(byte);
    }
    // Code and data alignment, then the return address register.
    next = read.uleb(next)?.1;
    next = read.uleb(next)?.1;
    next = if version == 1 {
        next + 1
    } else {
        read.uleb(next)?.1
    };
    let augmented = augmentation.first() == Some(&b'z');
    if !augmented && !augmentation.is_empty() {
        return Err(unsupported());
    }
    let mut fde_encoding = 0;
    if augmented {
        next = read.uleb(next)?.1;
        for &kind in &augmentation[1..] {
            match kind {
                b'R' => {
                    fde_encoding = read.u8(next)?;
                    next += 1;
                }
                b'L' => next += 1,
                b'P' => {
                    let encoding = read.u8(next)?;
                    next = if encoding == DW_EH_PE_OMIT {
                        next + 1
                    } else {
                        read.pointer(next + 1, encoding & 0x0f)?.1
                    };
                }
                b'S' | b'B' | b'G' => {}
                _ => return Err(unsupported()),
            }
        }
    }
    Ok(Cie {
        fde_encoding,
        augmented,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An `.eh_frame_hdr` mapped at `vaddr`, then one `zR` CIE and an FDE per
    /// function `(start, end, entered_mid_frame)`.
    pub(crate) fn eh_frame(vaddr: u64, functions: &[(u64, u64, bool)]) -> Vec<u8> {
        let cie = 12 + functions.len() as u64 * 8;
        let fde_at = |index: usize| cie + 20 + index as u64 * 24;
        let relative = |target: u64, field: u64| (target as i64 - field as i64) as i32;
        let mut bytes = vec![1, EH_PE_PCREL_SDATA4, EH_PE_UDATA4, EH_PE_DATAREL_SDATA4];
        bytes.extend_from_slice(&relative(vaddr + cie, vaddr + 4).to_le_bytes());
        bytes.extend_from_slice(&(functions.len() as u32).to_le_bytes());
        for (index, &(start, _, _)) in functions.iter().enumerate() {
            bytes.extend_from_slice(&relative(start, vaddr).to_le_bytes());
            bytes.extend_from_slice(&relative(vaddr + fde_at(index), vaddr).to_le_bytes());
        }
        // CIE: id 0, version 1, "zR", code and data alignment, return
        // address register, augmentation data with the FDE encoding.
        bytes.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[
            1,
            b'z',
            b'R',
            0,
            1,
            0x78,
            16,
            1,
            EH_PE_PCREL_SDATA4,
            0,
            0,
            0,
        ]);
        for (index, &(start, end, mid_frame)) in functions.iter().enumerate() {
            let fde = vaddr + fde_at(index);
            bytes.extend_from_slice(&20u32.to_le_bytes());
            bytes.extend_from_slice(&((fde_at(index) + 4 - cie) as u32).to_le_bytes());
            bytes.extend_from_slice(&relative(start, fde + 8).to_le_bytes());
            bytes.extend_from_slice(&((end - start) as u32).to_le_bytes());
            // No augmentation data, then `def_cfa_offset 16`, after a one-byte
            // `advance_loc` for an entry.
            let instructions: [u8; 4] = if mid_frame {
                [0x0e, 0x10, 0, 0]
            } else {
                [0x41, 0x0e, 0x10, 0]
            };
            bytes.push(0);
            bytes.extend_from_slice(&instructions);
            bytes.extend_from_slice(&[0, 0, 0]);
        }
        bytes
    }

    #[test]
    fn reads_function_bounds_from_the_fdes() {
        const HDR: u64 = 0x8000;
        let bytes = eh_frame(HDR, &[(0x1000, 0x1040, false), (0x1080, 0x10a0, true)]);
        let table = EhFrameHdr::parse(&bytes, HDR, HDR).unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!(table.partition_point(0x0fff), 0);
        assert_eq!(table.partition_point(0x1080), 2);
        assert_eq!(table.function_bounds(0x103f), Some((0x1000, 0x1040)));
        assert_eq!(table.function_bounds(0x1040), None);
        let fragment = table.frame(1).unwrap();
        assert!(fragment.entered_mid_frame);
        assert!(!table.frame(0).unwrap().entered_mid_frame);
    }

    #[test]
    fn rejects_unsorted_and_truncated_tables() {
        const HDR: u64 = 0x8000;
        let mut bytes = eh_frame(HDR, &[(0x1000, 0x1040, false), (0x1080, 0x10a0, false)]);
        assert!(EhFrameHdr::parse(&bytes[..20], HDR, HDR).is_err());
        bytes.swap(12, 20);
        bytes.swap(13, 21);
        assert!(EhFrameHdr::parse(&bytes, HDR, HDR).is_err());
        bytes[1] = 0x1c;
        assert!(EhFrameHdr::parse(&bytes, HDR, HDR).is_err());
    }
}
