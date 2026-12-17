//! Calling conventions the runtime assumes for the IPC interfaces it calls,
//! checked on the interfaces' proxy wrappers: a wrapper serializes its
//! arguments as the interface declares them.

use crate::image::Image;
use crate::unix::vtable_scan::{self, VtableScanReport};

/// The `IClientConfigStore` uint64 wrappers keep the slot and serialization
/// the runtime calls them with.
pub fn config_store_uint64(image: &Image<'_>) -> Result<String, String> {
    let report = interfaces(image, "IClientConfigStore");
    let summary = vtable_scan::validate_config_store_uint64_abi(image, &report)?;
    Ok(format!(
        "get_slot={} set_slot={} get_hash=0x{:08x} set_hash=0x{:08x}",
        summary.get_slot, summary.set_slot, summary.get_hash, summary.set_hash
    ))
}

/// Targets named `IClient<Name>::<Method>` that resolved to the public proxy
/// wrapper of that method instead of its implementation, as
/// `(target, interface, slot)`.
pub fn public_wrapper_collisions(
    image: &Image<'_>,
    resolved: &[(&str, u64)],
) -> Vec<(String, String, usize)> {
    let names = vtable_scan::DEFAULT_INTERFACES
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let report = vtable_scan::scan_image(image, "", Some(&names));
    let mut collisions = Vec::new();
    for &(target, address) in resolved {
        let Some((class, method_name)) = target.split_once("::") else {
            continue;
        };
        if !class.starts_with("IClient") || class.ends_with("Map") {
            continue;
        }
        for interface in &report.interfaces {
            for method in &interface.methods {
                if method.name == method_name && method.func_va == address {
                    collisions.push((target.to_owned(), interface.name.clone(), method.slot));
                }
            }
        }
    }
    collisions
}

fn interfaces(image: &Image<'_>, name: &str) -> VtableScanReport {
    vtable_scan::scan_image(image, "", Some(&[name.to_owned()]))
}
