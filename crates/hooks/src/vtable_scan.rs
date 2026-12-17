//! The IPC interface layouts the runtime reads by name, and the `CUserStats`
//! vtable it reads by slot. Linux and macOS read them once from steamclient
//! as the loader mapped it and keep plain addresses; Windows takes them from
//! its target table.

use std::collections::HashMap;
#[cfg(not(windows))]
use std::sync::Once;
use std::sync::OnceLock;

use vapor_forge_targets::user_stats_abi::GameIdArgument;

#[cfg(not(windows))]
use tracing::{debug, info, warn};

#[cfg(not(windows))]
static SCAN_ONCE: Once = Once::new();
static SCAN_RESULT: OnceLock<ScanResult> = OnceLock::new();
/// How the `IClientUserStats` methods take the game.
static USER_STATS_GAME_ID: OnceLock<GameIdArgument> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct Method {
    pub slot: usize,
    pub name: String,
    #[cfg(not(windows))]
    pub func_va: usize,
    #[cfg(not(windows))]
    pub func_hash: u32,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub vtable_va: usize,
    /// Primary vtables of the proxy class found by the scan.
    #[cfg(not(windows))]
    pub candidate_count: usize,
    pub methods: Vec<Method>,
}

struct ScanResult {
    interfaces: Vec<Interface>,
    by_name: HashMap<String, usize>,
}

#[cfg(not(windows))]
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

pub fn user_stats_game_id() -> Option<GameIdArgument> {
    USER_STATS_GAME_ID.get().copied()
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

#[cfg(not(windows))]
pub fn method_address(class: &str, slot: usize) -> Option<usize> {
    let result = SCAN_RESULT.get()?;
    let idx = *result.by_name.get(class)?;
    result.interfaces[idx]
        .methods
        .get(slot)
        .map(|method| method.func_va)
}

/// Interfaces located in steamclient64.dll: name and IPC proxy vtable, with
/// the slots of their named methods, and how `IClientUserStats` takes the
/// game.
#[cfg(windows)]
pub fn install_windows(
    interfaces: &[(&str, usize)],
    methods: &[(&str, Vec<(String, usize)>)],
    user_stats_game_id: Option<GameIdArgument>,
) {
    if let Some(argument) = user_stats_game_id {
        let _ = USER_STATS_GAME_ID.set(argument);
    }
    let interfaces: Vec<Interface> = interfaces
        .iter()
        .map(|&(name, vtable_va)| Interface {
            name: name.to_owned(),
            vtable_va,
            methods: methods
                .iter()
                .filter(|(interface, _)| *interface == name)
                .flat_map(|(_, methods)| methods)
                .map(|(method, slot)| Method {
                    slot: *slot,
                    name: method.clone(),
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
    });
}

/// `IClientConfigStore` GetUint64 and SetUint64 proxy wrappers, located and
/// validated by the target table.
static CONFIG_STORE_UINT64: OnceLock<(usize, usize)> = OnceLock::new();

pub fn set_config_store_uint64(get: usize, set: usize) {
    let _ = CONFIG_STORE_UINT64.set((get, set));
}

pub fn config_store_uint64_method_address(
    method_kind: vapor_forge_targets::unix::vtable_scan::ConfigStoreUint64Method,
) -> Result<usize, String> {
    use vapor_forge_targets::unix::vtable_scan::ConfigStoreUint64Method;
    let (get, set) = CONFIG_STORE_UINT64
        .get()
        .copied()
        .ok_or_else(|| "IClientConfigStore uint64 methods were not located".to_owned())?;
    Ok(match method_kind {
        ConfigStoreUint64Method::Get => get,
        ConfigStoreUint64Method::Set => set,
    })
}

/// Proxy vtables are named `<Interface>Map`; `CUserStats` is read by slot.
#[cfg(not(windows))]
const SLOT_CLASSES: [&str; 1] = ["CUserStats"];
/// IPC interfaces whose layout the runtime reads by name; the target table
/// locates the other interface methods it hooks.
#[cfg(not(windows))]
const SCANNED_INTERFACES: [&str; 3] = ["IClientUser", "IClientUserStats", "IClientConfigStore"];

#[cfg(not(windows))]
fn do_scan() {
    use vapor_forge_targets::image::Vtable;

    let t0 = std::time::Instant::now();
    let (image, slide) =
        match crate::module_targets::unix::mapped_module(vapor_forge_memory::STEAMCLIENT_MODULE) {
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
    for name in SCANNED_INTERFACES {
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
    match vapor_forge_targets::user_stats_abi::decode(&image) {
        Ok(argument) => {
            let _ = USER_STATS_GAME_ID.set(argument);
        }
        Err(error) => warn!(%error, "vtable-scan: the IClientUserStats game argument is unknown"),
    }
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
        expected = SCANNED_INTERFACES.len() + SLOT_CLASSES.len(),
        func_hashes = func_hash_count,
        user_stats_game = USER_STATS_GAME_ID
            .get()
            .map(|argument| argument.declaration()),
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
    });
}
