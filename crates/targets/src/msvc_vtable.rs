//! PE32+ images and MSVC x64 RTTI: the vtables tagged with a Complete
//! Object Locator and the class hierarchy that places a base subobject.
//! [`crate::image`] builds its PE queries on these.
//!
//! The same code reads a DLL from disk ([`PeImage::from_file`]) and a module
//! mapped into the current process ([`PeImage::from_mapped`]).

use vapor_forge_pe::{Layout, Pe, PeKind, Section};

/// The `signature` field of an x64 Complete Object Locator.
const COL_SIGNATURE_X64: u32 = 1;
/// More virtual functions than any client interface has.
const MAX_VTABLE_SLOTS: usize = 4096;

/// A 64-bit PE image, read either in file layout or as mapped in memory.
#[derive(Clone)]
pub struct PeImage<'a> {
    bytes: &'a [u8],
    mapped: bool,
    /// The address the image's absolute pointers are relative to: the
    /// preferred base for a file, the load address for a mapped module.
    base: u64,
    sections: Vec<Section>,
}

impl<'a> PeImage<'a> {
    /// Parse a DLL read from disk. Absolute pointers are resolved against the
    /// preferred image base.
    pub fn from_file(bytes: &'a [u8]) -> Result<Self, String> {
        let (preferred_base, sections) = parse_headers(bytes)?;
        Ok(Self {
            bytes,
            mapped: false,
            base: preferred_base,
            sections,
        })
    }

    /// Parse a module mapped at `base`; `bytes` covers its whole image.
    pub fn from_mapped(bytes: &'a [u8], base: u64) -> Result<Self, String> {
        let (_, sections) = parse_headers(bytes)?;
        Ok(Self {
            bytes,
            mapped: true,
            base,
            sections,
        })
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|section| section.name() == name)
    }

    fn section_of(&self, rva: u32) -> Option<&Section> {
        self.sections.iter().find(|section| section.contains(rva))
    }

    /// Bytes at `rva`, limited to the section holding it.
    pub fn slice(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let section = self.section_of(rva)?;
        let within = (rva - section.rva) as usize;
        let available = if self.mapped {
            section.virtual_size as usize - within
        } else {
            (section.raw_size as usize).checked_sub(within)?
        };
        let start = if self.mapped {
            rva as usize
        } else {
            section.raw_offset as usize + within
        };
        let len = len.min(available);
        self.bytes.get(start..start.checked_add(len)?)
    }

    fn u32_at(&self, rva: u32) -> Option<u32> {
        let bytes = self.slice(rva, 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn i32_at(&self, rva: u32) -> Option<i32> {
        self.u32_at(rva).map(|value| value as i32)
    }

    fn u64_at(&self, rva: u32) -> Option<u64> {
        let bytes = self.slice(rva, 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    fn cstring(&self, rva: u32, max: usize) -> Option<&'a str> {
        let bytes = self.slice(rva, max + 1)?;
        let end = bytes.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }
}

fn parse_headers(bytes: &[u8]) -> Result<(u64, Vec<Section>), String> {
    let pe = Pe::parse(bytes, Layout::File).ok_or("missing MZ or PE signature")?;
    if pe.kind() != Some(PeKind::Pe32Plus) {
        return Err("not a PE32+ image".to_owned());
    }
    let image_base = pe.image_base().ok_or("PE header is truncated")?;
    let count = pe.section_count().ok_or("PE header is truncated")?;
    let sections: Vec<Section> = pe.sections().collect();
    if sections.len() != usize::from(count) {
        return Err("section table is truncated".to_owned());
    }
    Ok((image_base, sections))
}

/// A vtable tagged with a Complete Object Locator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RttiVtable {
    pub vtable_rva: u32,
    /// Offset of the subobject this vtable belongs to within the class.
    pub subobject_offset: u32,
    /// Decorated type name, e.g. `.?AVCUser@@`.
    pub type_name: String,
    pub hierarchy_rva: u32,
    pub slots: Vec<u32>,
}

/// Every COL-tagged vtable in `.rdata`.
pub fn rtti_vtables(image: &PeImage<'_>) -> Vec<RttiVtable> {
    let Some(rdata) = image.section(".rdata").copied() else {
        return Vec::new();
    };
    let Some(rdata_bytes) = image.slice(rdata.rva, rdata.virtual_size as usize) else {
        return Vec::new();
    };
    let text = image.section(".text").copied();
    // Words inside `.rdata` come from its bytes; a table running past its
    // end is read through the image.
    let word = |rva: u32| -> Option<u64> {
        let at = rva.checked_sub(rdata.rva)? as usize;
        match rdata_bytes.get(at..at + 8) {
            Some(bytes) => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
            None => image.u64_at(rva),
        }
    };
    let image_rva = |pointer: u64| u32::try_from(pointer.checked_sub(image.base)?).ok();
    let mut out = Vec::new();
    let mut rva = rdata.rva;
    let end = rdata.rva.saturating_add(rdata.virtual_size);
    while rva.checked_add(16).is_some_and(|next| next <= end) {
        let entry = rva;
        rva += 8;
        // The locator reads fail for an RVA outside every section.
        let Some(col) = word(entry).and_then(image_rva) else {
            continue;
        };
        let Some(locator) = complete_object_locator(image, col) else {
            continue;
        };
        let vtable_rva = entry + 8;
        let mut slots = Vec::new();
        while slots.len() < MAX_VTABLE_SLOTS {
            let Some(target) = (8 * slots.len() as u32)
                .checked_add(vtable_rva)
                .and_then(&word)
                .and_then(image_rva)
                .filter(|&target| text.is_some_and(|text| text.contains(target)))
            else {
                break;
            };
            slots.push(target);
        }
        if slots.is_empty() {
            continue;
        }
        out.push(RttiVtable {
            vtable_rva,
            subobject_offset: locator.offset,
            type_name: locator.type_name,
            hierarchy_rva: locator.hierarchy_rva,
            slots,
        });
    }
    out
}

struct CompleteObjectLocator {
    offset: u32,
    type_name: String,
    hierarchy_rva: u32,
}

fn complete_object_locator(image: &PeImage<'_>, col: u32) -> Option<CompleteObjectLocator> {
    if image.u32_at(col)? != COL_SIGNATURE_X64 || image.u32_at(col + 20)? != col {
        return None;
    }
    let offset = image.u32_at(col + 4)?;
    let type_descriptor = image.u32_at(col + 12)?;
    let hierarchy_rva = image.u32_at(col + 16)?;
    let type_name = image.cstring(type_descriptor.checked_add(16)?, 512)?;
    type_name.starts_with(".?A").then(|| CompleteObjectLocator {
        offset,
        type_name: type_name.to_owned(),
        hierarchy_rva,
    })
}

/// Displacement of the base class `base_type_name` within the class whose
/// hierarchy descriptor is at `hierarchy_rva`. Only non-virtual bases are
/// resolved.
pub fn base_class_offset(
    image: &PeImage<'_>,
    hierarchy_rva: u32,
    base_type_name: &str,
) -> Option<u32> {
    let count = image.u32_at(hierarchy_rva + 8)?;
    let array = image.u32_at(hierarchy_rva + 12)?;
    (0..count.min(4096)).find_map(|index| {
        let descriptor = image.u32_at(array + 4 * index)?;
        let type_descriptor = image.u32_at(descriptor)?;
        let name = image.cstring(type_descriptor.checked_add(16)?, 512)?;
        let mdisp = image.i32_at(descriptor + 8)?;
        let pdisp = image.i32_at(descriptor + 12)?;
        (name == base_type_name && pdisp == -1)
            .then_some(u32::try_from(mdisp).ok())
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe_input() {
        assert!(PeImage::from_file(b"not a pe").is_err());
    }
}
