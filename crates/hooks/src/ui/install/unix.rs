//! steamui.so (Linux) and steamui.dylib (macOS) hook batch. Targets come
//! from the target tables through [`RegistryTargets`].

use tracing::info;
use vapor_forge_targets::names;
use vapor_forge_targets::registry::TargetRegistry;

use super::{hook_addresses, install_resolved, RepeatedFieldReserveFn, REPEATED_FIELD_RESERVE};
use crate::module_targets::unix::RegistryTargets;
use crate::module_targets::CodeRegion;

/// Install the steamui.so hooks after the loader reaches a consistent state.
pub(crate) fn install(steamui_code: &CodeRegion, registry: &TargetRegistry) -> bool {
    let targets = RegistryTargets {
        module: "steamui",
        registry,
        code: steamui_code,
    };
    let (addrs, all_found) = hook_addresses(&targets);
    // Resolve RepeatedField<uint32>::Add for BuildComplete protobuf mutation.
    let repeated_field_add = resolve_repeated_field_add(steamui_code, registry);
    let all_found = all_found && repeated_field_add.is_some();
    install_resolved(steamui_code, addrs, repeated_field_add, all_found, || {
        crate::ui::reverse_bridge::install(steamui_code)
    })
}

/// macOS and arm64 Linux inline `RepeatedField<uint32>::Add` into every
/// caller, so the removed IDs are written into the capacity Reserve grows;
/// the Reserve address stands in for the append.
#[cfg(any(target_os = "macos", target_arch = "aarch64"))]
fn resolve_repeated_field_add(
    steamui_code: &CodeRegion,
    registry: &TargetRegistry,
) -> Option<usize> {
    let reserve = resolve_repeated_field_reserve_address(steamui_code, registry)?;
    // SAFETY: reserve passed the runtime check for this ABI.
    let f: RepeatedFieldReserveFn = unsafe { std::mem::transmute(reserve) };
    // SAFETY: single-threaded init writes the resolver slot once.
    unsafe { std::ptr::addr_of_mut!(REPEATED_FIELD_RESERVE).write(Some(f)) };
    info!(
        addr = format_args!("{:#x}", reserve),
        "steamui: RepeatedField<uint32>::Reserve resolved, appending in place"
    );
    Some(reserve)
}

/// Resolve RepeatedField<uint32>::Add from steamui.so.
#[cfg(not(any(target_os = "macos", target_arch = "aarch64")))]
fn resolve_repeated_field_add(
    steamui_code: &CodeRegion,
    registry: &TargetRegistry,
) -> Option<usize> {
    let addr = resolve_repeated_field(steamui_code, registry, names::REPEATED_FIELD_ADD)?;
    // Only the library snapshot needs Reserve; it is gated on this slot.
    if let Some(reserve) = resolve_repeated_field_reserve_address(steamui_code, registry) {
        // SAFETY: reserve passed the runtime check for this ABI.
        let f: RepeatedFieldReserveFn = unsafe { std::mem::transmute(reserve) };
        // SAFETY: single-threaded init writes the resolver slot once.
        unsafe { std::ptr::addr_of_mut!(REPEATED_FIELD_RESERVE).write(Some(f)) };
        info!(
            addr = format_args!("{:#x}", reserve),
            "steamui: RepeatedField<uint32>::Reserve resolved"
        );
    }

    // SAFETY: addr passed the runtime check for this concrete ABI.
    let f: super::RepeatedFieldAddFn = unsafe { std::mem::transmute(addr) };
    // SAFETY: single-threaded init writes the resolver slot once.
    unsafe { std::ptr::addr_of_mut!(super::REPEATED_FIELD_ADD).write(Some(f)) };
    info!(
        addr = format_args!("{:#x}", addr),
        "steamui: RepeatedField<uint32>::Add resolved"
    );
    Some(addr)
}

/// Every 4-byte RepeatedField instantiation shares the Reserve body; the
/// target recipe takes the lowest copy.
fn resolve_repeated_field_reserve_address(
    steamui_code: &CodeRegion,
    registry: &TargetRegistry,
) -> Option<usize> {
    resolve_repeated_field(steamui_code, registry, names::REPEATED_FIELD_RESERVE)
}

/// A RepeatedField helper Vapor Forge calls, located by its hotfix pattern or
/// recipe and passing its check.
fn resolve_repeated_field(
    steamui_code: &CodeRegion,
    registry: &TargetRegistry,
    name: &str,
) -> Option<usize> {
    let address =
        crate::module_targets::unix::resolve_target(registry, steamui_code, "steamui", name)?;
    crate::module_targets::unix::check_resolved_target(
        "steamui",
        steamui_code,
        name,
        address,
        registry,
    )
    .then_some(address)
}

/// Resolve the steamui code region from dyld.
#[cfg(target_os = "macos")]
pub(crate) fn get_steamui_code() -> Option<CodeRegion> {
    crate::module_targets::unix::loaded_image_code(vapor_forge_memory::STEAMUI_MODULE)
}

/// Resolve steamui.so code region from /proc/self/maps.
#[cfg(target_os = "linux")]
pub(crate) fn get_steamui_code() -> Option<CodeRegion> {
    use vapor_forge_memory::find_proc_self_maps_targets;

    // steamclient's patched pages precede steamui in the address space.
    let entries = find_proc_self_maps_targets(crate::client::install::MAX_TARGET_MAPPINGS).ok()?;
    let exec_entry = entries
        .iter()
        .find(|e| e.permissions.starts_with("r-xp") && e.path.ends_with("/steamui.so"))?;

    let base = exec_entry.range.base.0;
    let size = exec_entry.range.size;
    // SAFETY: reading the executable mapping of steamui.so.
    let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
    Some(CodeRegion { base, bytes })
}
