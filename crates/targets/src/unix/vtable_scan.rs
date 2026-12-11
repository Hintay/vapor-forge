//! IPC interface slot layouts of a Steam client library, read offline from
//! its file through [`crate::image`]: ELF (i686, x86_64, arm64) and Mach-O
//! arm64.

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
use std::path::Path;

pub use crate::elf::ElfClass;

pub const DEFAULT_INTERFACES: &[&str] = &[
    "IClientAppManager",
    "IClientApps",
    "IClientConfigStore",
    "IClientRemoteStorage",
    "IClientUser",
    "IClientUserStats",
    "IClientUtils",
];

#[derive(Clone, Debug)]
pub struct VtableScanReport {
    pub path: String,
    /// "ELF32", "ELF64", "Mach-O" or "PE64".
    pub format: &'static str,
    /// Interfaces whose proxy vtable was found.
    pub candidate_count: usize,
    pub interfaces: Vec<Interface>,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub vtable_va: u64,
    /// Primary vtables of the proxy class; one in a well-formed image.
    pub candidate_count: usize,
    /// Every proxy slot; a slot whose wrapper does not name a method has an
    /// empty name.
    pub methods: Vec<Method>,
}

#[derive(Clone, Debug)]
pub struct Method {
    pub slot: usize,
    pub name: String,
    pub func_va: u64,
    pub func_hash: u32,
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigStoreUint64Method {
    Get,
    Set,
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
impl ConfigStoreUint64Method {
    pub fn name(self) -> &'static str {
        match self {
            Self::Get => "GetUint64",
            Self::Set => "SetUint64",
        }
    }

    pub fn slot(self) -> usize {
        match self {
            Self::Get => 3,
            Self::Set => 11,
        }
    }
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigStoreUint64AbiSummary {
    pub get_slot: usize,
    pub set_slot: usize,
    pub get_hash: u32,
    pub set_hash: u32,
}

/// The proxy slot layouts of `interfaces`, or of every `IClient*Map` proxy
/// class the image names.
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn scan_file(path: &Path, interfaces: Option<&[String]>) -> Result<VtableScanReport, String> {
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let image = crate::image::Image::parse(&data)?;
    Ok(scan_image(&image, &path.display().to_string(), interfaces))
}

/// [`scan_file`] for an image already parsed; `path` only labels the report.
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn scan_image(
    image: &crate::image::Image<'_>,
    path: &str,
    interfaces: Option<&[String]>,
) -> VtableScanReport {
    let names = match interfaces {
        Some(names) => names.to_vec(),
        None => proxy_interfaces(image),
    };
    let mut found = Vec::new();
    for name in names {
        let proxies: Vec<_> = image
            .vtables_of(&format!("{name}Map"))
            .into_iter()
            .filter(|vtable| vtable.offset_to_top == 0)
            .collect();
        let Some(proxy) = proxies.first() else {
            continue;
        };
        let layout = image.interface(&name).ok();
        let methods = proxy
            .slots
            .iter()
            .enumerate()
            .map(|(slot, &func_va)| {
                let named = layout
                    .as_ref()
                    .and_then(|layout| layout.methods.iter().find(|method| method.slot == slot));
                Method {
                    slot,
                    name: named.map(|method| method.name.clone()).unwrap_or_default(),
                    func_va,
                    func_hash: named.map_or(0, |method| method.func_hash),
                }
            })
            .collect();
        found.push(Interface {
            name,
            vtable_va: proxy.address,
            candidate_count: proxies.len(),
            methods,
        });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    VtableScanReport {
        path: path.to_owned(),
        format: image.format_label(),
        candidate_count: found.len(),
        interfaces: found,
    }
}

/// Interfaces with an Itanium-named proxy class, `<len>IClient<Name>Map`.
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
fn proxy_interfaces(image: &crate::image::Image<'_>) -> Vec<String> {
    let mut names = Vec::new();
    for segment in image.segments() {
        let bytes = segment.bytes;
        for at in memchr::memmem::find_iter(bytes, b"IClient") {
            let Some(length) = bytes[at..].iter().position(|&byte| byte == 0) else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&bytes[at..at + length]) else {
                continue;
            };
            let digits = bytes[..at]
                .iter()
                .rev()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let declared = std::str::from_utf8(&bytes[at - digits..at])
                .ok()
                .and_then(|digits| digits.parse::<usize>().ok());
            if let (Some(interface), Some(declared)) = (name.strip_suffix("Map"), declared) {
                if declared == name.len() && !names.iter().any(|known| known == interface) {
                    names.push(interface.to_owned());
                }
            }
        }
    }
    names
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn validate_config_store_uint64_abi(
    image: &crate::image::Image<'_>,
    report: &VtableScanReport,
) -> Result<ConfigStoreUint64AbiSummary, String> {
    let interface = report
        .interfaces
        .iter()
        .find(|interface| interface.name == "IClientConfigStore")
        .ok_or_else(|| "IClientConfigStore vtable was not found".to_owned())?;
    if interface.candidate_count != 1 {
        return Err(format!(
            "IClientConfigStore produced {} RTTI vtables",
            interface.candidate_count
        ));
    }

    let mut slots = [0usize; 2];
    let mut hashes = [0u32; 2];
    for (index, method_kind) in [ConfigStoreUint64Method::Get, ConfigStoreUint64Method::Set]
        .into_iter()
        .enumerate()
    {
        let methods = interface
            .methods
            .iter()
            .filter(|method| method.name == method_kind.name())
            .collect::<Vec<_>>();
        if methods.len() != 1 {
            return Err(format!(
                "IClientConfigStore::{} produced {} slots",
                method_kind.name(),
                methods.len()
            ));
        }
        let method = methods[0];
        if method.slot != method_kind.slot() {
            return Err(format!(
                "IClientConfigStore::{} is slot {}, expected {}",
                method_kind.name(),
                method.slot,
                method_kind.slot()
            ));
        }
        if method.func_hash == 0 {
            return Err(format!(
                "IClientConfigStore::{} IPC hash was not decoded",
                method_kind.name()
            ));
        }
        let bytes = image.bytes_from(method.func_va, 0x240).ok_or_else(|| {
            format!(
                "IClientConfigStore::{} wrapper is outside the file image",
                method_kind.name()
            )
        })?;
        let arch = match image.arch() {
            crate::image::Arch::Arm64 => crate::scan::CodeArch::Arm64,
            crate::image::Arch::X86 => crate::scan::CodeArch::X86,
            crate::image::Arch::X86_64 => crate::scan::CodeArch::X86_64,
        };
        crate::checks::config_store_abi(arch, bytes, 0).map_err(|missing| {
            format!(
                "IClientConfigStore::{} ABI validation failed: {missing}",
                method_kind.name()
            )
        })?;
        slots[index] = method.slot;
        hashes[index] = method.func_hash;
    }
    if hashes[0] == hashes[1] {
        return Err("GetUint64 and SetUint64 share an IPC hash".to_owned());
    }

    Ok(ConfigStoreUint64AbiSummary {
        get_slot: slots[0],
        set_slot: slots[1],
        get_hash: hashes[0],
        set_hash: hashes[1],
    })
}
