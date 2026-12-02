#![forbid(unsafe_code)]

use std::path::Path;

const EXPORT_DIRECTORY: u32 = 0;
const SECTION_HEADER_SIZE: u32 = 40;
/// Longest export name or forwarder string read.
const EXPORT_NAME_MAX: usize = 512;
const EXPORT_NAME_CHUNK: usize = 64;

/// Known PE section names associated with Denuvo/Themida DRM.
pub const DENUVO_SECTIONS: &[&str] = &[".arch", ".srdata", ".themida"];

/// Known DLL base-name fragments associated with Denuvo.
pub const DENUVO_DLL_NAMES: &[&str] = &["denuvo"];

/// DLL names that arm the Proton helper injection path.
pub const TRIGGER_DLLS: &[&str] = &["steam_api64.dll", "steamclient.dll"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeKind {
    Pe32,
    Pe32Plus,
}

impl PeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pe32 => "PE32",
            Self::Pe32Plus => "PE32+",
        }
    }
}

/// Bytes a PE image is read from.
pub trait Source {
    /// Copy the bytes at `offset` into `out` and return how many were copied;
    /// a short count means the source ends or stops being readable there.
    fn read(&self, offset: u32, out: &mut [u8]) -> usize;
}

impl Source for &[u8] {
    fn read(&self, offset: u32, out: &mut [u8]) -> usize {
        let bytes = self.get(offset as usize..).unwrap_or_default();
        let count = bytes.len().min(out.len());
        out[..count].copy_from_slice(&bytes[..count]);
        count
    }
}

impl<F: Fn(u32, &mut [u8]) -> usize> Source for F {
    fn read(&self, offset: u32, out: &mut [u8]) -> usize {
        self(offset, out)
    }
}

/// How the source lays out the image: as stored on disk, where section data
/// sits at its raw file offset, or as mapped, where offsets are RVAs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    File,
    Mapped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Section {
    pub name: [u8; 8],
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl Section {
    /// The name up to its first NUL, or empty when it is not UTF-8.
    pub fn name(&self) -> &str {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        std::str::from_utf8(&self.name[..end]).unwrap_or("")
    }

    pub fn contains(&self, rva: u32) -> bool {
        rva >= self.rva && rva - self.rva < self.virtual_size
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataDirectory {
    pub rva: u32,
    pub size: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Export {
    Rva(u32),
    /// A forwarder such as `NTDLL.RtlAllocateHeap` or `NTDLL.#12`.
    Forward(String),
}

/// A PE image whose header fields are read from `source` on demand.
pub struct Pe<S> {
    source: S,
    layout: Layout,
    nt: u32,
}

impl<S: Source> Pe<S> {
    /// Check the MZ and PE signatures.
    pub fn parse(source: S, layout: Layout) -> Option<Self> {
        let mut pe = Self {
            source,
            layout,
            nt: 0,
        };
        if pe.header::<2>(0)? != *b"MZ" {
            return None;
        }
        let nt = pe.header_u32(0x3c)?;
        if pe.header::<4>(nt)? != *b"PE\0\0" {
            return None;
        }
        pe.nt = nt;
        Some(pe)
    }

    pub fn machine(&self) -> Option<u16> {
        self.header_u16(self.nt.checked_add(4)?)
    }

    pub fn section_count(&self) -> Option<u16> {
        self.header_u16(self.nt.checked_add(6)?)
    }

    pub fn optional_header_size(&self) -> Option<u16> {
        self.header_u16(self.nt.checked_add(20)?)
    }

    /// The optional-header magic.
    pub fn kind(&self) -> Option<PeKind> {
        match self.header_u16(self.optional()?)? {
            0x10b => Some(PeKind::Pe32),
            0x20b => Some(PeKind::Pe32Plus),
            _ => None,
        }
    }

    /// The preferred load address.
    pub fn image_base(&self) -> Option<u64> {
        let optional = self.optional()?;
        match self.kind()? {
            PeKind::Pe32 => self.header_u32(optional.checked_add(28)?).map(u64::from),
            PeKind::Pe32Plus => Some(u64::from_le_bytes(self.header(optional.checked_add(24)?)?)),
        }
    }

    pub fn image_size(&self) -> Option<u32> {
        self.header_u32(self.optional()?.checked_add(56)?)
    }

    /// NumberOfRvaAndSizes.
    pub fn directory_count(&self) -> Option<u32> {
        self.header_u32(self.directories()?.checked_sub(4)?)
    }

    /// Entry `index` of the data directory, if the header declares it.
    pub fn data_directory(&self, index: u32) -> Option<DataDirectory> {
        if index >= self.directory_count()? {
            return None;
        }
        let entry = self.directories()?.checked_add(index.checked_mul(8)?)?;
        let header_end = self
            .optional()?
            .checked_add(u32::from(self.optional_header_size()?))?;
        if entry.checked_add(8)? > header_end {
            return None;
        }
        Some(DataDirectory {
            rva: self.header_u32(entry)?,
            size: self.header_u32(entry + 4)?,
        })
    }

    /// The section headers, up to the first one the source cannot supply.
    pub fn sections(&self) -> impl Iterator<Item = Section> + '_ {
        let table = self
            .optional()
            .and_then(|optional| optional.checked_add(u32::from(self.optional_header_size()?)));
        let count = self.section_count().unwrap_or(0);
        (0..u32::from(count))
            .map_while(move |index| self.section(table?.checked_add(index * SECTION_HEADER_SIZE)?))
    }

    /// The first section whose virtual extent holds `rva`.
    pub fn section_containing(&self, rva: u32) -> Option<Section> {
        self.sections().find(|section| section.contains(rva))
    }

    /// The file offset of `rva`.
    pub fn rva_to_offset(&self, rva: u32) -> Option<u32> {
        let section = self.section_containing(rva)?;
        section.raw_offset.checked_add(rva - section.rva)
    }

    /// Copy the bytes at `rva` into `out` and return how many were copied.
    /// In file layout a read stops at the end of the section's raw data.
    pub fn read_rva(&self, rva: u32, out: &mut [u8]) -> usize {
        match self.layout {
            Layout::Mapped => self.source.read(rva, out),
            Layout::File => {
                let Some(section) = self.section_containing(rva) else {
                    return 0;
                };
                let within = rva - section.rva;
                let available = section.raw_size.saturating_sub(within) as usize;
                let Some(offset) = section.raw_offset.checked_add(within) else {
                    return 0;
                };
                let count = out.len().min(available);
                self.source.read(offset, &mut out[..count])
            }
        }
    }

    /// Exactly `N` bytes at `rva`.
    pub fn rva_bytes<const N: usize>(&self, rva: u32) -> Option<[u8; N]> {
        let mut bytes = [0u8; N];
        (self.read_rva(rva, &mut bytes) == N).then_some(bytes)
    }

    /// The export named `name`, found by bisecting the sorted name table as
    /// the loader does.
    pub fn export(&self, name: &str) -> Option<Export> {
        let directory = self.data_directory(EXPORT_DIRECTORY)?;
        if directory.rva == 0 || directory.size == 0 {
            return None;
        }
        let field = |offset: u32| self.rva_u32(directory.rva.checked_add(offset)?);
        let names = field(0x18)?;
        let functions = field(0x1c)?;
        let name_table = field(0x20)?;
        let ordinals = field(0x24)?;
        let (mut low, mut high) = (0u32, names);
        let index = loop {
            if low >= high {
                return None;
            }
            let middle = low + (high - low) / 2;
            let entry = self.rva_u32(name_table.checked_add(middle.checked_mul(4)?)?)?;
            match self.cstring(entry)?.as_slice().cmp(name.as_bytes()) {
                std::cmp::Ordering::Equal => break middle,
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
            }
        };
        let ordinal = self.rva_bytes(ordinals.checked_add(index.checked_mul(2)?)?)?;
        let ordinal = u32::from(u16::from_le_bytes(ordinal));
        let rva = self.rva_u32(functions.checked_add(ordinal.checked_mul(4)?)?)?;
        if (directory.rva..directory.rva.saturating_add(directory.size)).contains(&rva) {
            Some(Export::Forward(String::from_utf8(self.cstring(rva)?).ok()?))
        } else {
            Some(Export::Rva(rva))
        }
    }

    fn optional(&self) -> Option<u32> {
        self.nt.checked_add(24)
    }

    fn directories(&self) -> Option<u32> {
        let offset = match self.kind()? {
            PeKind::Pe32 => 96,
            PeKind::Pe32Plus => 112,
        };
        self.optional()?.checked_add(offset)
    }

    fn section(&self, offset: u32) -> Option<Section> {
        let raw: [u8; SECTION_HEADER_SIZE as usize] = self.header(offset)?;
        let field =
            |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let mut name = [0u8; 8];
        name.copy_from_slice(&raw[..8]);
        Some(Section {
            name,
            virtual_size: field(8),
            rva: field(12),
            raw_size: field(16),
            raw_offset: field(20),
            characteristics: field(36),
        })
    }

    /// `N` bytes at a header offset, which is the same in both layouts.
    fn header<const N: usize>(&self, offset: u32) -> Option<[u8; N]> {
        let mut bytes = [0u8; N];
        (self.source.read(offset, &mut bytes) == N).then_some(bytes)
    }

    fn header_u16(&self, offset: u32) -> Option<u16> {
        self.header(offset).map(u16::from_le_bytes)
    }

    fn header_u32(&self, offset: u32) -> Option<u32> {
        self.header(offset).map(u32::from_le_bytes)
    }

    fn rva_u32(&self, rva: u32) -> Option<u32> {
        self.rva_bytes(rva).map(u32::from_le_bytes)
    }

    /// The NUL-terminated string at `rva`. It may end close to the end of the
    /// image, so a short read counts as long as the terminator is in it.
    fn cstring(&self, rva: u32) -> Option<Vec<u8>> {
        let mut text = Vec::new();
        let mut chunk = [0u8; EXPORT_NAME_CHUNK];
        while text.len() < EXPORT_NAME_MAX {
            let at = rva.checked_add(u32::try_from(text.len()).ok()?)?;
            let copied = self.read_rva(at, &mut chunk);
            let chunk = chunk.get(..copied).filter(|chunk| !chunk.is_empty())?;
            match chunk.iter().position(|&byte| byte == 0) {
                Some(end) => {
                    text.extend_from_slice(&chunk[..end]);
                    return Some(text);
                }
                None if copied < EXPORT_NAME_CHUNK => return None,
                None => text.extend_from_slice(chunk),
            }
        }
        None
    }
}

pub fn pe_kind(pe_bytes: &[u8]) -> Option<PeKind> {
    Pe::parse(pe_bytes, Layout::File)?.kind()
}

/// RVA of the export `name` of a PE file; forwarders have none.
pub fn find_export_rva(pe_bytes: &[u8], name: &str) -> Option<u32> {
    match Pe::parse(pe_bytes, Layout::File)?.export(name)? {
        Export::Rva(rva) => Some(rva),
        Export::Forward(_) => None,
    }
}

/// Extract all section names from a PE file on disk.
pub fn section_names(pe_bytes: &[u8]) -> Vec<String> {
    let Some(pe) = Pe::parse(pe_bytes, Layout::File) else {
        return Vec::new();
    };
    pe.sections()
        .map(|section| read_section_name(&section.name))
        .filter(|name| !name.is_empty())
        .collect()
}

pub fn denuvo_section_matches(sections: &[String]) -> Vec<&str> {
    sections
        .iter()
        .filter_map(|section| {
            DENUVO_SECTIONS
                .iter()
                .copied()
                .find(|known| section == known)
        })
        .collect()
}

/// Check if a UTF-16LE DLL name from LdrLoadDll looks like a Denuvo component.
pub fn is_denuvo_dll_name(name: &[u16]) -> bool {
    let lower: Vec<u16> = name
        .iter()
        .map(|&c| {
            if (0x41..=0x5A).contains(&c) {
                c + 32
            } else {
                c
            }
        })
        .collect();

    for pattern in DENUVO_DLL_NAMES {
        let pat_u16: Vec<u16> = pattern.bytes().map(|b| b as u16).collect();
        if lower
            .windows(pat_u16.len())
            .any(|window| window == pat_u16.as_slice())
        {
            return true;
        }
    }
    false
}

pub fn is_denuvo_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| is_denuvo_dll_name(&name.encode_utf16().collect::<Vec<_>>()))
}

pub fn is_trigger_name(name: &[u16]) -> bool {
    TRIGGER_DLLS
        .iter()
        .any(|trigger| u16_ends_with_ascii_ci(name, trigger))
}

pub fn is_trigger_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| is_trigger_name(&name.encode_utf16().collect::<Vec<_>>()))
}

fn read_section_name(raw: &[u8]) -> String {
    let mut s = String::new();
    for &b in raw {
        if b == 0 {
            break;
        }
        s.push(b as char);
    }
    s
}

fn u16_ends_with_ascii_ci(haystack: &[u16], needle: &str) -> bool {
    let n = needle.len();
    if haystack.len() < n {
        return false;
    }
    let start = haystack.len() - n;
    for (i, expected) in needle.bytes().enumerate() {
        let actual = haystack[start + i];
        if !ascii_char_eq_ci(actual, expected) {
            return false;
        }
    }
    true
}

fn ascii_char_eq_ci(wide: u16, ascii: u8) -> bool {
    if wide > 127 {
        return false;
    }
    (wide as u8).eq_ignore_ascii_case(&ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPORTS: u32 = 0x2000;

    fn put(image: &mut [u8], at: u32, bytes: &[u8]) {
        image[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }

    /// A PE32+ DLL in file layout whose `.edata` section at RVA 0x2000 (file
    /// offset 0x400) exports `Alpha`, the forwarder `Fwd` and `Zed`.
    fn file_image() -> Vec<u8> {
        let mut image = vec![0u8; 0x600];
        put(&mut image, 0, b"MZ");
        put(&mut image, 0x3c, &0x80u32.to_le_bytes());
        put(&mut image, 0x80, b"PE\0\0");
        put(&mut image, 0x84, &0x8664u16.to_le_bytes());
        put(&mut image, 0x86, &1u16.to_le_bytes());
        put(&mut image, 0x94, &0xf0u16.to_le_bytes());
        put(&mut image, 0x98, &0x20bu16.to_le_bytes());
        put(&mut image, 0x98 + 24, &0x1_8000_0000u64.to_le_bytes());
        put(&mut image, 0x98 + 56, &0x3000u32.to_le_bytes());
        put(&mut image, 0x98 + 108, &16u32.to_le_bytes());
        put(&mut image, 0x108, &EXPORTS.to_le_bytes());
        put(&mut image, 0x10c, &0x100u32.to_le_bytes());
        let section = 0x98 + 0xf0;
        put(&mut image, section, b".edata\0\0");
        for (offset, value) in [
            (8, 0x100u32),
            (12, EXPORTS),
            (16, 0x200),
            (20, 0x400),
            (36, 0x4000_0040),
        ] {
            put(&mut image, section + offset, &value.to_le_bytes());
        }
        let at = |rva: u32| rva - EXPORTS + 0x400;
        put(&mut image, at(EXPORTS + 0x18), &3u32.to_le_bytes());
        put(&mut image, at(EXPORTS + 0x1c), &0x2040u32.to_le_bytes());
        put(&mut image, at(EXPORTS + 0x20), &0x2050u32.to_le_bytes());
        put(&mut image, at(EXPORTS + 0x24), &0x2060u32.to_le_bytes());
        for (index, (function, name)) in
            [(0x1111u32, 0x2070u32), (0x2080, 0x2078), (0x3333, 0x20f0)]
                .into_iter()
                .enumerate()
        {
            let index = index as u32;
            put(&mut image, at(0x2040 + index * 4), &function.to_le_bytes());
            put(&mut image, at(0x2050 + index * 4), &name.to_le_bytes());
            put(
                &mut image,
                at(0x2060 + index * 2),
                &(index as u16).to_le_bytes(),
            );
        }
        put(&mut image, at(0x2070), b"Alpha\0");
        put(&mut image, at(0x2078), b"Fwd\0");
        put(&mut image, at(0x2080), b"NTDLL.Target\0");
        put(&mut image, at(0x20f0), b"Zed\0");
        image
    }

    /// The same image as mapped, ending right after the name `Zed`.
    fn mapped_image() -> Vec<u8> {
        let file = file_image();
        let mut image = vec![0u8; 0x20f4];
        image[..0x400].copy_from_slice(&file[..0x400]);
        image[EXPORTS as usize..].copy_from_slice(&file[0x400..0x4f4]);
        image
    }

    #[test]
    fn reads_headers_and_sections() {
        let image = file_image();
        let pe = Pe::parse(image.as_slice(), Layout::File).unwrap();
        assert_eq!(pe.machine(), Some(0x8664));
        assert_eq!(pe.kind(), Some(PeKind::Pe32Plus));
        assert_eq!(pe.image_base(), Some(0x1_8000_0000));
        assert_eq!(pe.image_size(), Some(0x3000));
        assert_eq!(
            pe.data_directory(0),
            Some(DataDirectory {
                rva: EXPORTS,
                size: 0x100
            })
        );
        assert_eq!(pe.data_directory(16), None);
        assert_eq!(pe.rva_to_offset(0x2010), Some(0x410));
        assert_eq!(pe.rva_to_offset(0x2100), None);
        assert_eq!(pe_kind(&image), Some(PeKind::Pe32Plus));
        assert_eq!(section_names(&image), [".edata"]);
        assert!(section_names(&image[..0x188 + 39]).is_empty());
    }

    #[test]
    fn finds_exports_by_bisection_in_file_layout() {
        let image = file_image();
        assert_eq!(find_export_rva(&image, "Alpha"), Some(0x1111));
        assert_eq!(find_export_rva(&image, "Zed"), Some(0x3333));
        assert_eq!(find_export_rva(&image, "Fwd"), None);
        assert_eq!(find_export_rva(&image, "Beta"), None);
        assert_eq!(
            Pe::parse(image.as_slice(), Layout::File)
                .unwrap()
                .export("Fwd"),
            Some(Export::Forward("NTDLL.Target".to_owned()))
        );
    }

    #[test]
    fn finds_exports_through_a_mapped_reader() {
        let image = mapped_image();
        let read = |rva: u32, out: &mut [u8]| image.as_slice().read(rva, out);
        let pe = Pe::parse(read, Layout::Mapped).unwrap();
        assert_eq!(pe.export("Alpha"), Some(Export::Rva(0x1111)));
        assert_eq!(
            pe.export("Fwd"),
            Some(Export::Forward("NTDLL.Target".to_owned()))
        );
        // The last name ends with the image, so its read comes back short.
        assert_eq!(pe.export("Zed"), Some(Export::Rva(0x3333)));
        assert_eq!(pe.export("Zee"), None);
        let truncated = &image[..image.len() - 1];
        let pe = Pe::parse(truncated, Layout::Mapped).unwrap();
        assert_eq!(pe.export("Zed"), None);
    }

    #[test]
    fn requires_both_signatures() {
        let mut image = file_image();
        image[0] = 0;
        assert!(Pe::parse(image.as_slice(), Layout::File).is_none());
        let mut image = file_image();
        image[0x80] = 0;
        assert!(Pe::parse(image.as_slice(), Layout::File).is_none());
        assert!(Pe::parse(&image[..0x3e], Layout::File).is_none());
    }

    #[test]
    fn section_names_empty_on_non_pe() {
        assert!(section_names(&[0u8; 64]).is_empty());
    }

    #[test]
    fn denuvo_dll_name_detection() {
        let name: Vec<u16> = "Denuvo64.dll".encode_utf16().collect();
        assert!(is_denuvo_dll_name(&name));

        let name: Vec<u16> = "kernel32.dll".encode_utf16().collect();
        assert!(!is_denuvo_dll_name(&name));
    }

    #[test]
    fn detects_trigger_name() {
        let name: Vec<u16> = "steam_api64.dll".encode_utf16().collect();
        assert!(is_trigger_name(&name));

        let name: Vec<u16> = "C:\\windows\\system32\\Steam_API64.DLL"
            .encode_utf16()
            .collect();
        assert!(is_trigger_name(&name));

        let name: Vec<u16> = "kernel32.dll".encode_utf16().collect();
        assert!(!is_trigger_name(&name));
    }
}
