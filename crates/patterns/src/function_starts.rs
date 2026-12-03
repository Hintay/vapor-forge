//! Function entries of scanned code, as offsets into it: the table a
//! `follow = "function"` pattern resolves through.

use std::borrow::Cow;

use crate::elf_module::EhFrameHdr;

/// The function-start table of one code region.
#[derive(Clone, Debug)]
pub enum FunctionStarts<'a> {
    /// Ascending entry offsets, as Mach-O `LC_FUNCTION_STARTS` lists them.
    Sorted(Cow<'a, [usize]>),
    /// An ELF `.eh_frame_hdr` search table, read in place. `code_vaddr` is
    /// the address of offset 0 in the code, `code_len` its length.
    EhFrame {
        table: EhFrameHdr<'a>,
        code_vaddr: u64,
        code_len: usize,
    },
}

impl Default for FunctionStarts<'_> {
    fn default() -> Self {
        Self::Sorted(Cow::Borrowed(&[]))
    }
}

impl<'a> FunctionStarts<'a> {
    /// Number of entries in the table.
    pub fn len(&self) -> usize {
        match self {
            Self::Sorted(starts) => starts.len(),
            Self::EhFrame { table, .. } => table.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entry of the function containing `offset` and the end of its span. A
    /// sorted list knows only the starts, so a span runs to the next entry,
    /// and the last one to `usize::MAX`. An `.eh_frame_hdr` table's span ends
    /// where its FDE does, and an offset in the padding after it has none.
    pub fn bounds(&self, offset: usize) -> Option<(usize, usize)> {
        match self {
            Self::Sorted(starts) => {
                let next = starts.partition_point(|&start| start <= offset);
                let start = starts[next.checked_sub(1)?];
                Some((start, starts.get(next).copied().unwrap_or(usize::MAX)))
            }
            Self::EhFrame {
                table,
                code_vaddr,
                code_len,
            } => {
                let address = code_vaddr.checked_add(offset as u64)?;
                let next = table.partition_point(address);
                let index = next.checked_sub(1)?;
                let start = self.offset_of(table.start(index))?;
                let next_start = (next < table.len())
                    .then(|| self.offset_of(table.start(next)))
                    .flatten()
                    .unwrap_or(*code_len);
                let end = match table.frame(index) {
                    Ok(frame) if address >= frame.end => return None,
                    Ok(frame) => frame
                        .end
                        .checked_sub(*code_vaddr)
                        .and_then(|end| usize::try_from(end).ok())
                        .map_or(next_start, |end| end.min(next_start)),
                    Err(_) => next_start,
                };
                Some((start, end))
            }
        }
    }

    /// Entry of the function containing `offset`.
    ///
    /// With `.eh_frame_hdr` the match must lie inside the range of that
    /// function's FDE, and the FDE must describe a called entry: a split-off
    /// part of a function (a GCC `.cold` fragment) has an FDE of its own,
    /// but its start is not where the function is called.
    pub fn function_containing(&self, offset: usize) -> Result<usize, String> {
        match self {
            Self::Sorted(starts) if starts.is_empty() => {
                Err("the code has no function-start table".to_owned())
            }
            Self::Sorted(_) => self
                .bounds(offset)
                .map(|(start, _)| start)
                .ok_or_else(|| "the match precedes every function start".to_owned()),
            Self::EhFrame {
                table, code_vaddr, ..
            } => {
                let address = code_vaddr
                    .checked_add(offset as u64)
                    .ok_or("the match address overflows")?;
                let index = table
                    .partition_point(address)
                    .checked_sub(1)
                    .ok_or("the match precedes every function start")?;
                let frame = table.frame(index)?;
                if address >= frame.end {
                    return Err(format!(
                        "the match lies past the end of the function at 0x{:x}",
                        frame.start
                    ));
                }
                if frame.entered_mid_frame {
                    return Err(format!(
                        "the match lies in a split-off function fragment at 0x{:x}",
                        frame.start
                    ));
                }
                self.offset_of(frame.start)
                    .ok_or_else(|| "the function starts outside the code".to_owned())
            }
        }
    }

    /// Every entry, ascending.
    pub fn starts(&self) -> Box<dyn Iterator<Item = usize> + '_> {
        match self {
            Self::Sorted(starts) => Box::new(starts.iter().copied()),
            Self::EhFrame { table, .. } => {
                Box::new((0..table.len()).filter_map(|index| self.offset_of(table.start(index))))
            }
        }
    }

    /// Offset into the code of the table address `address`.
    fn offset_of(&self, address: u64) -> Option<usize> {
        let Self::EhFrame {
            code_vaddr,
            code_len,
            ..
        } = self
        else {
            return None;
        };
        usize::try_from(address.checked_sub(*code_vaddr)?)
            .ok()
            .filter(|offset| offset < code_len)
    }
}

impl From<Vec<usize>> for FunctionStarts<'_> {
    fn from(starts: Vec<usize>) -> Self {
        Self::Sorted(Cow::Owned(starts))
    }
}

impl<'a> From<&'a [usize]> for FunctionStarts<'a> {
    fn from(starts: &'a [usize]) -> Self {
        Self::Sorted(Cow::Borrowed(starts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_module::tests::eh_frame;

    #[test]
    fn sorted_starts_bound_each_function_by_the_next() {
        let starts = FunctionStarts::from(vec![0x10, 0x100]);
        assert_eq!(starts.function_containing(0x10), Ok(0x10));
        assert_eq!(starts.function_containing(0x3c), Ok(0x10));
        assert_eq!(starts.function_containing(0x200), Ok(0x100));
        assert!(starts.function_containing(0x8).is_err());
        assert_eq!(starts.bounds(0x3c), Some((0x10, 0x100)));
        assert!(FunctionStarts::default().function_containing(0x10).is_err());
    }

    #[test]
    fn eh_frame_starts_follow_the_fde_ranges() {
        const HDR: u64 = 0x4000;
        const CODE: u64 = 0x1000;
        // Code at 0x1000: an entry, a split-off fragment, and an entry
        // followed by padding.
        let frames = eh_frame(
            HDR,
            &[
                (0x1000, 0x1040, false),
                (0x1040, 0x1060, true),
                (0x1080, 0x10c0, false),
            ],
        );
        let table = EhFrameHdr::parse(&frames, HDR, HDR).unwrap();
        let starts = FunctionStarts::EhFrame {
            table,
            code_vaddr: CODE,
            code_len: 0x100,
        };
        assert_eq!(starts.len(), 3);
        assert_eq!(starts.function_containing(0x00), Ok(0x00));
        assert_eq!(starts.function_containing(0x3f), Ok(0x00));
        assert_eq!(starts.function_containing(0x90), Ok(0x80));
        let fragment = starts.function_containing(0x48).unwrap_err();
        assert!(fragment.contains("split-off"), "{fragment}");
        let padding = starts.function_containing(0xc8).unwrap_err();
        assert!(padding.contains("past the end"), "{padding}");
        assert_eq!(starts.bounds(0x48), Some((0x40, 0x60)));
        assert_eq!(starts.bounds(0x90), Some((0x80, 0xc0)));
        assert_eq!(starts.bounds(0x68), None);
        assert_eq!(starts.bounds(0xc8), None);
    }
}
