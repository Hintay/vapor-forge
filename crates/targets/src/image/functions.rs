//! Function entries and bounds: ELF `.eh_frame_hdr`, Mach-O
//! `LC_FUNCTION_STARTS` and PE `.pdata`, whose chained entries continue a
//! function whose primary entry starts lower.

use super::{Functions, Image};
use crate::msvc_vtable::PeImage;

/// One `.pdata` entry: a function or a chained fragment of one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RuntimeFunction {
    begin: u32,
    end: u32,
    unwind: u32,
}

impl RuntimeFunction {
    #[cfg(test)]
    pub(super) fn new(begin: u32, end: u32, unwind: u32) -> Self {
        Self { begin, end, unwind }
    }
}

/// `UNW_FLAG_CHAININFO`: the entry continues the function of another entry.
const UNWIND_CHAIN_INFO: u8 = 0x4;
/// Longest chain of `.pdata` fragments followed back to a primary entry.
const MAX_CHAIN: usize = 32;

pub(super) fn runtime_functions(pe: &PeImage<'_>) -> Vec<RuntimeFunction> {
    let Some(pdata) = pe.section(".pdata").copied() else {
        return Vec::new();
    };
    let word = |rva: u32| {
        pe.slice(rva, 4)
            .and_then(|bytes| Some(u32::from_le_bytes(bytes.try_into().ok()?)))
    };
    (0..pdata.virtual_size / 12)
        .map_while(|index| {
            let rva = pdata.rva + 12 * index;
            let entry = RuntimeFunction {
                begin: word(rva)?,
                end: word(rva + 4)?,
                unwind: word(rva + 8)?,
            };
            (entry.begin != 0).then_some(entry)
        })
        .collect()
}

impl<'a> Image<'a> {
    /// Entry of the function whose code covers `address`. A `.pdata`
    /// fragment resolves to its primary entry; an ELF split-off fragment
    /// (a GCC `.cold` part) and padding past a function's end resolve to
    /// none.
    pub fn function_containing(&self, address: u64) -> Option<u64> {
        match &self.functions {
            Functions::Starts(starts) => {
                let offset = self.code.offset(address)?;
                let start = starts.function_containing(offset).ok()?;
                Some(self.code.address + start as u64)
            }
            Functions::Pdata(entries) => {
                let rva = u32::try_from(address).ok()?;
                let mut entry = *pdata_entry(entries, rva)?;
                for _ in 0..MAX_CHAIN {
                    let info = self.bytes_from(u64::from(entry.unwind), 4)?;
                    if info.first()? >> 3 & UNWIND_CHAIN_INFO == 0 {
                        return Some(u64::from(entry.begin));
                    }
                    // The parent entry follows the unwind codes, padded to an
                    // even count.
                    let codes = u32::from(*info.get(2)?).next_multiple_of(2);
                    let parent = entry.unwind + 4 + 2 * codes;
                    let begin = self.u32_at(u64::from(parent))?;
                    entry = *pdata_entry(entries, begin)?;
                }
                None
            }
        }
    }

    /// End of the code of the function entered at `entry`: the end of its
    /// FDE for `.eh_frame`, the next entry for a bare start list, or, for
    /// `.pdata`, the end of its entry and the chained entries directly
    /// following it.
    pub fn function_end(&self, entry: u64) -> Option<u64> {
        match &self.functions {
            Functions::Starts(starts) => {
                let offset = self.code.offset(entry)?;
                let (start, end) = starts.bounds(offset)?;
                (start == offset).then(|| self.code.address + end.min(self.code.bytes.len()) as u64)
            }
            Functions::Pdata(entries) => {
                let begin = u32::try_from(entry).ok()?;
                let end_of = |begin: u32| {
                    pdata_entry(entries, begin)
                        .filter(|found| found.begin == begin)
                        .map(|found| found.end)
                };
                let mut end = end_of(begin)?;
                while let Some(next) = end_of(end) {
                    if self.function_containing(u64::from(end)) != Some(entry) {
                        break;
                    }
                    end = next;
                }
                Some(u64::from(end))
            }
        }
    }

    /// Entry and end of the function containing `address`.
    pub fn function_bounds(&self, address: u64) -> Option<(u64, u64)> {
        let entry = self.function_containing(address)?;
        Some((entry, self.function_end(entry)?))
    }

    /// The ELF `.eh_frame_hdr` search table the function table reads, in
    /// place.
    pub fn eh_frame_table(&self) -> Option<crate::elf_module::EhFrameHdr<'a>> {
        match &self.functions {
            Functions::Starts(crate::function_starts::FunctionStarts::EhFrame {
                table, ..
            }) => Some(*table),
            _ => None,
        }
    }

    /// Start of every table entry, split-off fragments and chained entries
    /// included, ascending.
    pub fn function_entries(&self) -> Box<dyn Iterator<Item = u64> + '_> {
        let base = self.code.address;
        match &self.functions {
            Functions::Starts(starts) => Box::new(starts.starts().map(move |at| base + at as u64)),
            Functions::Pdata(entries) => {
                Box::new(entries.iter().map(|entry| u64::from(entry.begin)))
            }
        }
    }

    /// Each table entry's code as `(start, end)` in the code segment.
    pub(super) fn function_spans(&self) -> Vec<(u64, u64)> {
        let starts: Vec<u64> = self.function_entries().collect();
        let code_end = self.code.address + self.code.bytes.len() as u64;
        match &self.functions {
            Functions::Starts(_) => starts
                .iter()
                .filter_map(|&start| Some((start, self.function_end(start)?.min(code_end))))
                .filter(|&(start, end)| start < end && self.code.contains(start))
                .collect(),
            Functions::Pdata(entries) => entries
                .iter()
                .map(|entry| (u64::from(entry.begin), u64::from(entry.end)))
                .collect(),
        }
    }
}

fn pdata_entry(entries: &[RuntimeFunction], rva: u32) -> Option<&RuntimeFunction> {
    let index = entries
        .partition_point(|entry| entry.begin <= rva)
        .checked_sub(1)?;
    let entry = &entries[index];
    (rva < entry.end).then_some(entry)
}
