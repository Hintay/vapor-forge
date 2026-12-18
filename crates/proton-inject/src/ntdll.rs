// Entry points of the PE ntdll mapped in this process.
//
// On x86_64 the exports are read from the ntdll file. On aarch64 Wine maps an
// ARM64X ntdll; in a process that runs x64 code the loader switches the mapped
// image to its ARM64EC view, whose exports point at x64 code: patchable
// fast-forward sequences and syscall stubs. The image's ARM64EC metadata
// redirects each such export to the ARM64EC function that native callers use,
// so on aarch64 exports are read from the mapped image and redirected. In a
// process that runs ARM64 code only, the exports already point at native code.

use crate::maps::MapEntry;

pub struct Ntdll {
    base: usize,
    #[cfg(target_arch = "x86_64")]
    bytes: Vec<u8>,
}

impl Ntdll {
    /// The PE ntdll in `maps`, once it is mapped.
    pub fn locate(maps: &[MapEntry]) -> Option<Self> {
        let suffix = format!("{}/ntdll.dll", crate::arch::PE_DIR);
        let (base, _path) = crate::maps::find_module_with_path(maps, &suffix)?;
        #[cfg(target_arch = "x86_64")]
        {
            let bytes = std::fs::read(_path).ok()?;
            Some(Self { base, bytes })
        }
        #[cfg(target_arch = "aarch64")]
        {
            let ntdll = Self { base };
            ntdll.image()?;
            Some(ntdll)
        }
    }

    pub fn base(&self) -> usize {
        self.base
    }

    /// Address of the export named `name` that native code calls and hooks.
    pub fn export(&self, name: &str) -> Option<usize> {
        #[cfg(target_arch = "x86_64")]
        {
            vapor_forge_pe::find_export_rva(&self.bytes, name).map(|rva| self.base + rva as usize)
        }
        #[cfg(target_arch = "aarch64")]
        {
            let image = self.image()?;
            let vapor_forge_pe::Export::Rva(rva) = image.export(name)? else {
                return None;
            };
            let rva = redirection(&image, self.base, rva).unwrap_or(rva);
            Some(self.base + rva as usize)
        }
    }

    /// The in-memory image, read checked so an unmapped page fails the read.
    #[cfg(target_arch = "aarch64")]
    fn image(&self) -> Option<crate::pe::Pe<impl Fn(u32, &mut [u8]) -> usize + '_>> {
        let base = self.base;
        let source = move |offset: u32, out: &mut [u8]| {
            let Some(address) = base.checked_add(offset as usize) else {
                return 0;
            };
            if crate::loader_fix::read_into(address, out) {
                out.len()
            } else {
                0
            }
        };
        crate::pe::Pe::parse(source, crate::pe::Layout::Mapped)
    }
}

#[cfg(target_arch = "aarch64")]
const LOAD_CONFIG_DIRECTORY: u32 = 10;
#[cfg(target_arch = "aarch64")]
const LOAD_CONFIG_CHPE_METADATA: u32 = 0xc8;
#[cfg(target_arch = "aarch64")]
const METADATA_REDIRECTION: u32 = 0x10;
#[cfg(target_arch = "aarch64")]
const METADATA_REDIRECTION_COUNT: u32 = 0x34;
#[cfg(target_arch = "aarch64")]
const MAX_REDIRECTIONS: u32 = 0x10000;

/// The ARM64EC function an x64-view export at `rva` redirects to, from the
/// sorted `IMAGE_ARM64EC_REDIRECTION_ENTRY` table.
#[cfg(target_arch = "aarch64")]
fn redirection<S: vapor_forge_pe::Source>(
    image: &crate::pe::Pe<S>,
    base: usize,
    rva: u32,
) -> Option<u32> {
    let size = image.image_size()?;
    let u32_at = |rva: u32| image.rva_bytes::<4>(rva).map(u32::from_le_bytes);
    let config = image.data_directory(LOAD_CONFIG_DIRECTORY)?;
    if config.size < LOAD_CONFIG_CHPE_METADATA + 8 {
        return None;
    }
    let metadata = image
        .rva_bytes::<8>(config.rva.checked_add(LOAD_CONFIG_CHPE_METADATA)?)
        .map(u64::from_le_bytes)?;
    let metadata = u32::try_from((metadata as usize).checked_sub(base)?).ok()?;
    let table = u32_at(metadata.checked_add(METADATA_REDIRECTION)?)?;
    let count = u32_at(metadata.checked_add(METADATA_REDIRECTION_COUNT)?)?;
    if count > MAX_REDIRECTIONS || table.checked_add(count.checked_mul(8)?)? > size {
        return None;
    }
    let entry = |index: u32| {
        let bytes = image.rva_bytes::<8>(table + index * 8)?;
        let source = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let destination = u32::from_le_bytes(bytes[4..].try_into().unwrap());
        Some((source, destination))
    };
    let (mut low, mut high) = (0, count);
    while low < high {
        let middle = low + (high - low) / 2;
        let (source, destination) = entry(middle)?;
        match source.cmp(&rva) {
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
            std::cmp::Ordering::Equal => return (destination < size).then_some(destination),
        }
    }
    None
}
