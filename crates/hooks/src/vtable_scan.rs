//! The IPC interface layouts the runtime reads by name, how
//! `IClientUserStats` takes the game, and on Itanium builds the `CUserStats`
//! vtable the runtime reads by slot. Read once from steamclient as the loader
//! mapped it.

use std::collections::HashMap;
#[cfg(not(windows))]
use std::sync::Once;
use std::sync::OnceLock;

use tracing::{debug, info, warn};
#[cfg(not(windows))]
use vapor_forge_targets::image::Abi;
use vapor_forge_targets::image::Image;
use vapor_forge_targets::user_stats_abi::GameIdArgument;

#[cfg(not(windows))]
static SCAN_ONCE: Once = Once::new();
static SCAN_RESULT: OnceLock<ScanResult> = OnceLock::new();
/// How the `IClientUserStats` methods take the game.
static USER_STATS_GAME_ID: OnceLock<GameIdArgument> = OnceLock::new();
/// The functions of the primary `CUserStats` vtable, by slot.
#[cfg(not(windows))]
static USER_STATS_SLOTS: OnceLock<Vec<usize>> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct Method {
    pub slot: usize,
    pub name: String,
    pub func_hash: u32,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub vtable_va: usize,
    pub methods: Vec<Method>,
}

struct ScanResult {
    interfaces: Vec<Interface>,
    by_name: HashMap<String, usize>,
}

/// IPC interfaces whose layout the runtime reads by name; the target table
/// locates the other interface methods it hooks.
const SCANNED_INTERFACES: [&str; 3] = ["IClientUser", "IClientUserStats", "IClientConfigStore"];

/// Read the layouts from the mapped steamclient, once.
#[cfg(not(windows))]
pub fn warmup() {
    SCAN_ONCE.call_once(|| {
        match crate::module_targets::unix::mapped_module(vapor_forge_memory::STEAMCLIENT_MODULE) {
            Ok((image, slide)) => install(&image, slide),
            Err(error) => warn!(%error, "vtable-scan: the steamclient mapping is unreadable"),
        }
    });
}

/// Read the layouts from `image`, the mapped steamclient, whose addresses
/// lie `slide` below the loaded ones.
pub fn install(image: &Image<'_>, slide: u64) {
    let t0 = std::time::Instant::now();
    let at = |address: u64| address.wrapping_add(slide) as usize;

    let interfaces: Vec<Interface> = SCANNED_INTERFACES
        .into_iter()
        .filter_map(|name| {
            let layout = image
                .interface(name)
                .inspect_err(|error| warn!(%error, "vtable-scan: interface not found"))
                .ok()?;
            Some(Interface {
                name: name.to_owned(),
                vtable_va: at(layout.proxy_vtable),
                methods: layout
                    .methods
                    .iter()
                    .map(|method| Method {
                        slot: method.slot,
                        name: method.name.clone(),
                        func_hash: method.func_hash,
                    })
                    .collect(),
            })
        })
        .collect();
    #[cfg(not(windows))]
    if image.abi() == Abi::Itanium {
        let largest = image
            .vtables_of("CUserStats")
            .into_iter()
            .filter(|vtable| vtable.offset_to_top == 0)
            .max_by_key(|vtable| vtable.slots.len());
        match largest {
            Some(vtable) => {
                let _ = USER_STATS_SLOTS.set(vtable.slots.iter().map(|&slot| at(slot)).collect());
            }
            None => warn!("vtable-scan: CUserStats vtable not found"),
        }
    }
    match vapor_forge_targets::user_stats_abi::decode(image) {
        Ok(argument) => {
            let _ = USER_STATS_GAME_ID.set(argument);
        }
        Err(error) => warn!(%error, "vtable-scan: the IClientUserStats game argument is unknown"),
    }

    info!(
        found = interfaces.len(),
        func_hashes = interfaces
            .iter()
            .flat_map(|interface| &interface.methods)
            .filter(|method| method.func_hash != 0)
            .count(),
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
            slots = interface.methods.len(),
            "vtable-scan: interface found"
        );
    }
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

pub fn find_interface(iface: &str) -> Option<&'static Interface> {
    let result = SCAN_RESULT.get()?;
    let idx = *result.by_name.get(iface)?;
    Some(&result.interfaces[idx])
}

pub fn user_stats_game_id() -> Option<GameIdArgument> {
    USER_STATS_GAME_ID.get().copied()
}

pub fn slot_of(iface: &str, method: &str) -> Option<usize> {
    find_interface(iface)?
        .methods
        .iter()
        .find(|m| m.name == method)
        .map(|m| m.slot)
}

pub fn slots_of(iface: &str, method: &str) -> Vec<usize> {
    find_interface(iface)
        .map(|interface| {
            interface
                .methods
                .iter()
                .filter(|m| m.name == method)
                .map(|m| m.slot)
                .collect()
        })
        .unwrap_or_default()
}

/// The function in `slot` of the primary `CUserStats` vtable.
#[cfg(not(windows))]
pub fn user_stats_slot(slot: usize) -> Option<usize> {
    USER_STATS_SLOTS.get()?.get(slot).copied()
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
