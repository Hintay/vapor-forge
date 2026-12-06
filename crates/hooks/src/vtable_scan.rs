//! IPC interface layouts and the vtables of the classes implementing them in
//! steamclient, read once from the module as the loader mapped it and kept
//! as plain addresses; the image is freed after the scan.

use std::collections::HashMap;
use std::sync::{Once, OnceLock};

#[cfg(not(windows))]
use tracing::{debug, info, warn};
#[cfg(not(windows))]
use vapor_forge_patterns::vtable_scan::DEFAULT_INTERFACES;

static SCAN_ONCE: Once = Once::new();
static SCAN_RESULT: OnceLock<ScanResult> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct Method {
    pub slot: usize,
    pub name: String,
    pub func_va: usize,
    /// Read only by the Unix IPC wrapper checks.
    #[cfg_attr(windows, allow(dead_code))]
    pub func_hash: u32,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub vtable_va: usize,
    /// Read only by the Unix IPC wrapper checks.
    #[cfg_attr(windows, allow(dead_code))]
    pub candidate_count: usize,
    pub methods: Vec<Method>,
}

struct ScanResult {
    interfaces: Vec<Interface>,
    by_name: HashMap<String, usize>,
    class_vtables: HashMap<String, Vec<ClassVtable>>,
    /// Executable ranges of steamclient. Windows fills the table from PE
    /// metadata and never reads code through it.
    #[cfg_attr(windows, allow(dead_code))]
    text: Vec<(usize, usize)>,
}

#[derive(Clone, Debug)]
struct ClassVtable {
    vtable_va: usize,
    offset_to_top: isize,
    methods: Vec<Method>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MethodCandidate {
    pub vtable_va: usize,
    pub offset_to_top: isize,
    pub slot: usize,
    pub func_va: usize,
}

pub fn warmup() {
    SCAN_ONCE.call_once(do_scan);
}

pub fn slot_of(iface: &str, method: &str) -> Option<usize> {
    let result = SCAN_RESULT.get()?;
    let idx = *result.by_name.get(iface)?;
    let iface_data = &result.interfaces[idx];
    iface_data
        .methods
        .iter()
        .find(|m| m.name == method)
        .map(|m| m.slot)
}

#[allow(dead_code)] // Kept for runtime diagnostics that inspect the decoded interface table.
pub fn find_interface(iface: &str) -> Option<&'static Interface> {
    let result = SCAN_RESULT.get()?;
    let idx = *result.by_name.get(iface)?;
    Some(&result.interfaces[idx])
}

pub fn slots_of(iface: &str, method: &str) -> Vec<usize> {
    let Some(result) = SCAN_RESULT.get() else {
        return Vec::new();
    };
    let Some(&idx) = result.by_name.get(iface) else {
        return Vec::new();
    };
    result.interfaces[idx]
        .methods
        .iter()
        .filter(|method_data| method_data.name == method)
        .map(|method_data| method_data.slot)
        .collect()
}

pub fn method_address(class: &str, slot: usize) -> Option<usize> {
    let result = SCAN_RESULT.get()?;
    let idx = *result.by_name.get(class)?;
    result.interfaces[idx]
        .methods
        .get(slot)
        .map(|method| method.func_va)
}

/// Interfaces located in steamclient64.dll: name and IPC proxy vtable, with
/// the slots of their named methods.
#[cfg(windows)]
pub fn install_windows(interfaces: &[(&str, usize)], methods: &[(&str, Vec<(String, usize)>)]) {
    let interfaces: Vec<Interface> = interfaces
        .iter()
        .map(|&(name, vtable_va)| Interface {
            name: name.to_owned(),
            vtable_va,
            candidate_count: 1,
            methods: methods
                .iter()
                .filter(|(interface, _)| *interface == name)
                .flat_map(|(_, methods)| methods)
                .map(|(method, slot)| Method {
                    slot: *slot,
                    name: method.clone(),
                    func_va: 0,
                    func_hash: 0,
                })
                .collect(),
        })
        .collect();
    let by_name = interfaces
        .iter()
        .enumerate()
        .map(|(index, interface)| (interface.name.clone(), index))
        .collect();
    let _ = SCAN_RESULT.set(ScanResult {
        interfaces,
        by_name,
        class_vtables: HashMap::new(),
        text: Vec::new(),
    });
}

/// `IClientConfigStore` GetUint64 and SetUint64 proxy wrappers, validated by
/// the Windows target resolver.
#[cfg(windows)]
static WINDOWS_CONFIG_STORE_UINT64: OnceLock<(usize, usize)> = OnceLock::new();

#[cfg(windows)]
pub fn set_windows_config_store_uint64(get: usize, set: usize) {
    let _ = WINDOWS_CONFIG_STORE_UINT64.set((get, set));
}

#[cfg(windows)]
pub fn config_store_uint64_method_address(
    method_kind: vapor_forge_patterns::vtable_scan::ConfigStoreUint64Method,
) -> Result<usize, String> {
    use vapor_forge_patterns::vtable_scan::ConfigStoreUint64Method;
    let (get, set) = WINDOWS_CONFIG_STORE_UINT64
        .get()
        .copied()
        .ok_or_else(|| "IClientConfigStore uint64 methods were not located".to_owned())?;
    Ok(match method_kind {
        ConfigStoreUint64Method::Get => get,
        ConfigStoreUint64Method::Set => set,
    })
}

#[cfg(not(windows))]
pub fn config_store_uint64_method_address(
    method_kind: vapor_forge_patterns::vtable_scan::ConfigStoreUint64Method,
) -> Result<usize, String> {
    #[cfg(not(target_arch = "aarch64"))]
    use vapor_forge_patterns::vtable_scan::{config_store_uint64_wrapper_evidence, ElfClass};

    let result = SCAN_RESULT
        .get()
        .ok_or_else(|| "vtable scan is unavailable".to_owned())?;
    let index = *result
        .by_name
        .get("IClientConfigStore")
        .ok_or_else(|| "IClientConfigStore vtable is unavailable".to_owned())?;
    let interface = &result.interfaces[index];
    if interface.candidate_count != 1 {
        return Err(format!(
            "IClientConfigStore produced {} RTTI vtables",
            interface.candidate_count
        ));
    }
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
            "IClientConfigStore::{} IPC hash is unavailable",
            method_kind.name()
        ));
    }
    let bytes = mapped_slice(&result.text, method.func_va, 0x240).ok_or_else(|| {
        format!(
            "IClientConfigStore::{} body is unreadable",
            method_kind.name()
        )
    })?;
    #[cfg(target_arch = "aarch64")]
    let evidence = vapor_forge_patterns::vtable_scan::config_store_uint64_wrapper_evidence_arm64(
        bytes,
        method_kind,
    );
    #[cfg(not(target_arch = "aarch64"))]
    let evidence = {
        let class = if std::mem::size_of::<usize>() == 8 {
            ElfClass::Elf64
        } else {
            ElfClass::Elf32
        };
        config_store_uint64_wrapper_evidence(bytes, class, method_kind)
    };
    if !evidence.is_complete() {
        return Err(format!(
            "IClientConfigStore::{} ABI validation failed: {}",
            method_kind.name(),
            evidence.describe()
        ));
    }
    Ok(method.func_va)
}

pub fn interface_slot_count(iface: &str) -> Option<usize> {
    let result = SCAN_RESULT.get()?;
    let idx = *result.by_name.get(iface)?;
    Some(result.interfaces[idx].methods.len())
}

pub fn class_method_candidates(class: &str) -> Vec<MethodCandidate> {
    let Some(result) = SCAN_RESULT.get() else {
        return Vec::new();
    };
    let Some(vtables) = result.class_vtables.get(class) else {
        return Vec::new();
    };
    vtables
        .iter()
        .flat_map(|vtable| {
            vtable.methods.iter().map(|method| MethodCandidate {
                vtable_va: vtable.vtable_va,
                offset_to_top: vtable.offset_to_top,
                slot: method.slot,
                func_va: method.func_va,
            })
        })
        .collect()
}

/// The function `class` runs for `iface::method`: the method's interface slot
/// in the class's primary vtables, which start with the interface. IPC calls
/// from game processes reach this function, not the `<Interface>Map` proxy.
pub fn implementation_method_address(
    class: &str,
    iface: &str,
    method: &str,
) -> Result<usize, String> {
    let slots = slots_of(iface, method);
    let [slot] = slots[..] else {
        return Err(format!("{iface}::{method} has {} slots", slots.len()));
    };
    let width = interface_slot_count(iface).ok_or_else(|| format!("{iface} width unknown"))?;
    let mut widths: HashMap<usize, usize> = HashMap::new();
    for candidate in class_method_candidates(class) {
        if candidate.offset_to_top == 0 {
            *widths.entry(candidate.vtable_va).or_default() += 1;
        }
    }
    let mut addresses: Vec<usize> = class_method_candidates(class)
        .into_iter()
        .filter(|candidate| {
            candidate.offset_to_top == 0
                && candidate.slot == slot
                && widths
                    .get(&candidate.vtable_va)
                    .is_some_and(|&n| n >= width)
        })
        .map(|candidate| candidate.func_va)
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    match addresses[..] {
        [address] => Ok(address),
        _ => Err(format!(
            "{class} has {} primary implementations of {iface}::{method}",
            addresses.len()
        )),
    }
}

/// Proxy vtables are named `<Interface>Map`; `CUserStats` is read by slot.
#[cfg(not(windows))]
const SLOT_CLASSES: [&str; 1] = ["CUserStats"];
/// Classes whose every vtable, secondary ones included, is kept.
#[cfg(not(windows))]
const IMPLEMENTING_CLASSES: [&str; 3] = ["CUser", "CSteamEngine", "CUserAppManager"];

#[cfg(windows)]
fn do_scan() {}

#[cfg(not(windows))]
fn do_scan() {
    use vapor_forge_patterns::image::Vtable;

    let t0 = std::time::Instant::now();
    let (image, slide) =
        match crate::pattern_resolver::mapped_module(vapor_forge_memory::STEAMCLIENT_MODULE) {
            Ok(mapped) => mapped,
            Err(error) => {
                warn!(%error, "vtable-scan: the steamclient mapping is unreadable");
                return;
            }
        };
    let at = |address: u64| address.wrapping_add(slide) as usize;
    let unnamed = |slots: &[u64]| -> Vec<Method> {
        slots
            .iter()
            .enumerate()
            .map(|(slot, &function)| Method {
                slot,
                name: String::new(),
                func_va: at(function),
                func_hash: 0,
            })
            .collect()
    };
    // The primary vtables of `class`: the largest one, and how many there are.
    let primary = |class: &str| -> Option<(Vtable, usize)> {
        let primaries: Vec<Vtable> = image
            .vtables_of(class)
            .into_iter()
            .filter(|vtable| vtable.offset_to_top == 0)
            .collect();
        let count = primaries.len();
        let largest = primaries
            .into_iter()
            .max_by_key(|vtable| vtable.slots.len())?;
        Some((largest, count))
    };

    let mut interfaces: Vec<Interface> = Vec::new();
    for &name in DEFAULT_INTERFACES {
        let Some((proxy, candidate_count)) = primary(&format!("{name}Map")) else {
            continue;
        };
        let layout = image.interface(name).ok();
        let mut methods = unnamed(&proxy.slots);
        for named in layout.iter().flat_map(|layout| &layout.methods) {
            if let Some(method) = methods.get_mut(named.slot) {
                method.name = named.name.clone();
                method.func_hash = named.func_hash;
            }
        }
        interfaces.push(Interface {
            name: name.to_owned(),
            vtable_va: at(proxy.address),
            candidate_count,
            methods,
        });
    }
    for class in SLOT_CLASSES {
        if let Some((vtable, candidate_count)) = primary(class) {
            interfaces.push(Interface {
                name: class.to_owned(),
                vtable_va: at(vtable.address),
                candidate_count,
                methods: unnamed(&vtable.slots),
            });
        }
    }
    let class_vtables: HashMap<String, Vec<ClassVtable>> = IMPLEMENTING_CLASSES
        .iter()
        .map(|&class| {
            let vtables = image
                .vtables_of(class)
                .into_iter()
                .map(|vtable| ClassVtable {
                    vtable_va: at(vtable.address),
                    offset_to_top: vtable.offset_to_top as isize,
                    methods: unnamed(&vtable.slots),
                })
                .collect();
            (class.to_owned(), vtables)
        })
        .collect();
    let text = image
        .segments()
        .iter()
        .filter(|segment| segment.executable)
        .map(|segment| {
            (
                at(segment.address),
                at(segment.address) + segment.bytes.len(),
            )
        })
        .collect();
    drop(image);

    let by_name = interfaces
        .iter()
        .enumerate()
        .map(|(index, interface)| (interface.name.clone(), index))
        .collect();
    let func_hash_count = interfaces
        .iter()
        .flat_map(|interface| &interface.methods)
        .filter(|method| method.func_hash != 0)
        .count();
    info!(
        found = interfaces.len(),
        expected = DEFAULT_INTERFACES.len() + SLOT_CLASSES.len(),
        class_vtables = class_vtables.values().map(Vec::len).sum::<usize>(),
        func_hashes = func_hash_count,
        elapsed_ms = format_args!("{:.1}", t0.elapsed().as_secs_f64() * 1000.0),
        "vtable-scan complete"
    );
    for interface in &interfaces {
        debug!(
            iface = interface.name.as_str(),
            vtable = format_args!("0x{:x}", interface.vtable_va),
            candidates = interface.candidate_count,
            slots = interface.methods.len(),
            named = interface
                .methods
                .iter()
                .filter(|method| !method.name.is_empty())
                .count(),
            "vtable-scan: interface found"
        );
    }

    let _ = SCAN_RESULT.set(ScanResult {
        interfaces,
        by_name,
        class_vtables,
        text,
    });
}

/// `max_len` bytes at `va`, cut at the end of the range of `ranges` holding
/// it.
#[cfg_attr(windows, allow(dead_code))]
fn mapped_slice(ranges: &[(usize, usize)], va: usize, max_len: usize) -> Option<&'static [u8]> {
    let &(_, end) = ranges
        .iter()
        .find(|&&(start, end)| start <= va && va < end)?;
    let len = max_len.min(end.checked_sub(va)?);
    if len == 0 {
        return None;
    }
    // SAFETY: the range lies in an executable segment of steamclient, which
    // stays mapped while Steam runs.
    Some(unsafe { std::slice::from_raw_parts(va as *const u8, len) })
}
