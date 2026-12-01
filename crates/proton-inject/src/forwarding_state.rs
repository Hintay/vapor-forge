// Validation of x64 detours and writable PE forwarding slots.

use std::ops::Range;

use iced_x86::{Decoder, DecoderOptions, FlowControl};

pub struct PeImage<'a> {
    bytes: &'a [u8],
    sections: usize,
    count: usize,
    directories: Vec<Range<usize>>,
    pub size: usize,
}

impl<'a> PeImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..2)? != b"MZ" {
            return None;
        }
        let nt = u32_at(bytes, 0x3c)?;
        if bytes.get(nt..nt.checked_add(4)?)? != b"PE\0\0" || u16_at(bytes, nt + 4)? != 0x8664 {
            return None;
        }
        let optional = nt.checked_add(24)?;
        let optional_size = u16_at(bytes, nt + 20)?;
        if optional_size < 112 || u16_at(bytes, optional)? != 0x20b {
            return None;
        }
        let sections = optional.checked_add(optional_size)?;
        let count = u16_at(bytes, nt + 6)?;
        bytes.get(sections..sections.checked_add(count.checked_mul(40)?)?)?;
        let directory_count = u32_at(bytes, optional + 108)?;
        if directory_count > 16 || 112 + directory_count * 8 > optional_size {
            return None;
        }
        let mut directories = Vec::new();
        for index in 0..directory_count {
            let offset = optional + 112 + index * 8;
            let start = u32_at(bytes, offset)?;
            let size = u32_at(bytes, offset + 4)?;
            if size != 0 {
                directories.push(start..start.checked_add(size)?);
            }
        }
        Some(Self {
            bytes,
            sections,
            count,
            directories,
            size: u32_at(bytes, optional + 56)?,
        })
    }

    pub fn rva_bytes(&self, rva: usize, length: usize) -> Option<&'a [u8]> {
        for index in 0..self.count {
            let section = self.sections + index * 40;
            let start = u32_at(self.bytes, section + 12)?;
            let raw_size = u32_at(self.bytes, section + 16)?;
            let raw = u32_at(self.bytes, section + 20)?;
            if rva >= start && rva.checked_add(length)? <= start.checked_add(raw_size)? {
                let offset = raw.checked_add(rva - start)?;
                return self.bytes.get(offset..offset.checked_add(length)?);
            }
        }
        None
    }

    pub fn writable_data(&self) -> Vec<Range<usize>> {
        (0..self.count)
            .filter_map(|index| {
                let section = self.sections + index * 40;
                let flags = u32_at(self.bytes, section + 36)?;
                // Require initialized, readable, writable, non-executable data.
                if flags & 0xe200_0040 != 0xc000_0040 {
                    return None;
                }
                let start = u32_at(self.bytes, section + 12)?;
                let size = u32_at(self.bytes, section + 8)?;
                let end = start.checked_add(size)?;
                (end <= self.size && size <= 8 * 1024 * 1024).then_some(start..end)
            })
            .collect()
    }

    pub fn is_private_zero_slot(&self, rva: usize) -> bool {
        let Some(end) = rva.checked_add(8) else {
            return false;
        };
        rva % 8 == 0
            && self
                .writable_data()
                .iter()
                .any(|range| range.start <= rva && end <= range.end)
            && self
                .directories
                .iter()
                .all(|range| end <= range.start || rva >= range.end)
            && self.rva_bytes(rva, 8) == Some(&[0; 8])
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?) as usize)
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?) as usize)
}

pub fn relative_jump(address: usize, bytes: &[u8; 5]) -> Option<usize> {
    if bytes[0] != 0xe9 {
        return None;
    }
    address
        .checked_add(5)?
        .checked_add_signed(i32::from_le_bytes(bytes[1..].try_into().ok()?) as isize)
}

pub fn absolute_jump(bytes: &[u8; 14]) -> Option<usize> {
    (bytes[..6] == [0xff, 0x25, 0, 0, 0, 0])
        .then(|| usize::from_le_bytes(bytes[6..].try_into().unwrap()))
}

/// Accept only unchanged instructions followed by the exact original continuation.
pub fn valid_trampoline(target: usize, candidate: usize, bytes: &[u8], original: &[u8]) -> bool {
    let Some(stolen) = bytes.len().checked_sub(14) else {
        return false;
    };
    if !(5..=32).contains(&stolen)
        || original.get(..stolen) != bytes.get(..stolen)
        || absolute_jump(bytes[stolen..].try_into().unwrap()) != target.checked_add(stolen)
    {
        return false;
    }
    let mut decoder =
        Decoder::with_ip(64, &bytes[..stolen], candidate as u64, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || instruction.flow_control() != FlowControl::Next
            || instruction.is_ip_rel_memory_operand()
        {
            return false;
        }
    }
    decoder.position() == stolen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_signed_relative_jumps_without_wrapping() {
        assert_eq!(
            relative_jump(0x1000, &[0xe9, 0xfb, 0xff, 0xff, 0xff]),
            Some(0x1000)
        );
        assert_eq!(relative_jump(0x1000, &[0x90, 0, 0, 0, 0]), None);
        assert_eq!(relative_jump(usize::MAX, &[0xe9, 0, 0, 0, 0]), None);
    }

    #[test]
    fn validates_trampoline_against_original_export() {
        let original = [0x48, 0x55, 0x48, 0x89, 0xe5];
        let mut bytes = original.to_vec();
        bytes.extend_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
        bytes.extend_from_slice(&0x1005usize.to_le_bytes());
        assert!(valid_trampoline(0x1000, 0x2000, &bytes, &original));
        assert!(!valid_trampoline(0x1001, 0x2000, &bytes, &original));
        bytes[0] = 0x90;
        assert!(!valid_trampoline(0x1000, 0x2000, &bytes, &original));
    }

    #[test]
    fn rejects_relocated_operands_and_incomplete_instructions() {
        for prologue in [
            &[0x48, 0x8b, 0x05, 0, 0, 0, 0][..],
            &[0x90, 0x90, 0x90, 0x90, 0x48][..],
        ] {
            let mut bytes = prologue.to_vec();
            bytes.extend_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
            bytes.extend_from_slice(&(0x1000 + prologue.len()).to_le_bytes());
            assert!(!valid_trampoline(0x1000, 0x2000, &bytes, prologue));
        }
    }

    fn image() -> Vec<u8> {
        let mut bytes = vec![0; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[0x104..0x108].copy_from_slice(&16u32.to_le_bytes());
        let section = 0x188;
        for (offset, value) in [
            (8, 0x200u32),
            (12, 0x1000),
            (16, 0x200),
            (20, 0x200),
            (36, 0xc0000040),
        ] {
            bytes[section + offset..section + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn excludes_directories_executable_sections_and_nonzero_slots() {
        let mut bytes = image();
        assert!(PeImage::parse(&bytes).unwrap().is_private_zero_slot(0x1100));
        bytes[0x108 + 12 * 8..0x10c + 12 * 8].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[0x10c + 12 * 8..0x110 + 12 * 8].copy_from_slice(&8u32.to_le_bytes());
        assert!(!PeImage::parse(&bytes).unwrap().is_private_zero_slot(0x1100));
        assert!(PeImage::parse(&bytes).unwrap().is_private_zero_slot(0x1110));
        bytes[0x310] = 1;
        assert!(!PeImage::parse(&bytes).unwrap().is_private_zero_slot(0x1110));
        bytes[0x1ac..0x1b0].copy_from_slice(&0xe0000040u32.to_le_bytes());
        assert!(PeImage::parse(&bytes).unwrap().writable_data().is_empty());
    }
}
