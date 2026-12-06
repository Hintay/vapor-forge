use core::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use tracing::{debug, error, warn};

use crate::module_targets::CodeRegion;
use vapor_forge_hook_engine::detour::{self, PendingDetour};
use vapor_forge_hook_engine::plan::{
    validate_hook_target, AddressRange, HookPlanError, HookTargetInput, ValidatedHookTarget,
};

mod client_hooks;
mod finalize;
mod hotfix;
mod package_info;
mod runtime;
mod steamclient;
mod steamui;

// Each platform locates and installs its hook batches its own way: Linux and
// macOS from ELF or Mach-O images with the Itanium C++ ABI, Windows from PE
// images with the MSVC ABI. Both detour targets through `ModuleTargets`.
#[cfg(not(windows))]
mod itanium;
#[cfg(not(windows))]
use itanium as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;
#[cfg(windows)]
pub(crate) mod windows_hotfix;

pub use runtime::ensure_runtime_initialized;
pub(crate) use runtime::{
    build_runtime, build_script_dirs, config, effective_ticket_mode,
    ensure_runtime_services_for_config, merge_script_apps, package_state, runtime_generation,
    runtime_snapshot, script_state, steam_install_root, warn_ignored_keys, RuntimeSnapshot,
    IPC_SERVER, TICKET_CACHE,
};

// ---------------------------------------------------------------------------
// Static state
// ---------------------------------------------------------------------------

pub(crate) static PKG0_INJECTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn reset_account_state() {
    PKG0_INJECTED.store(false, Ordering::Release);
    package_info::reset_account_state();
    package_state().reset_account_state();
}

#[cfg(test)]
pub(crate) fn seed_account_state_for_test() {
    PKG0_INJECTED.store(true, Ordering::Release);
    package_info::seed_account_state_for_test();
    package_state().set_active();
    package_state().record_injected(&[vapor_forge_config::AppId(5)]);
}

#[cfg(test)]
pub(crate) fn account_state_is_clear_for_test() -> bool {
    !PKG0_INJECTED.load(Ordering::Acquire)
        && package_info::account_state_is_clear_for_test()
        && !package_state().is_active()
        && package_state().injected_count() == 0
}

static CODE_RANGE: OnceLock<(usize, usize)> = OnceLock::new();

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookBatch {
    SteamClient,
    SteamUi,
}

const STEAMCLIENT_CAPABILITIES: &[crate::capability::Capability] = &[
    crate::capability::Capability::CallbackEvents,
    crate::capability::Capability::Ownership,
    crate::capability::Capability::PackageInjection,
    crate::capability::Capability::TicketOverrides,
    crate::capability::Capability::DepotInjection,
    crate::capability::Capability::ShaderCacheControl,
    crate::capability::Capability::FamilyLockBypass,
    crate::capability::Capability::DlcOverrides,
    crate::capability::Capability::CmInterception,
    crate::capability::Capability::NativeResponseDelivery,
    crate::capability::Capability::CloudControl,
    crate::capability::Capability::CloudHttp,
    crate::capability::Capability::LaunchEnvironment,
    crate::capability::Capability::LegacyCdKeyControl,
    crate::capability::Capability::SteamIdOverride,
];

const STEAMUI_CAPABILITIES: &[crate::capability::Capability] = &[
    crate::capability::Capability::LibraryUi,
    crate::capability::Capability::OverviewMetadata,
    crate::capability::Capability::LibrarySnapshot,
    crate::capability::Capability::ConflictUiBridge,
];

pub(crate) fn disable_hook_batch_capabilities(batch: HookBatch, reason: &str) {
    let capabilities = match batch {
        HookBatch::SteamClient => STEAMCLIENT_CAPABILITIES,
        HookBatch::SteamUi => STEAMUI_CAPABILITIES,
    };
    crate::capability::disable_all(capabilities, reason);
}

/// Install one hook batch. Safe to call multiple times.
pub fn install_hook_batch(batch: HookBatch) {
    if !ensure_runtime_initialized() {
        warn!(
            ?batch,
            "hook-install: hook batch rejected because runtime initialization failed"
        );
        disable_hook_batch_capabilities(batch, "runtime initialization failed");
        return;
    }
    if !steam_hook_batch_supported(batch) {
        warn!(
            batch = ?batch,
            os = std::env::consts::OS,
            arch = current_hook_architecture(),
            "hook-install: Steam hook batch skipped on an unsupported platform"
        );
        disable_hook_batch_capabilities(batch, "platform is unsupported");
        return;
    }
    match batch {
        HookBatch::SteamClient => steamclient::install_hook_batch(),
        HookBatch::SteamUi => steamui::install_hook_batch(),
    }
    // Trampolines stay executable but stop being writable; the next detour
    // reopens them before it is built.
    vapor_forge_hook_engine::detour::restore_trampoline_pages_rx();
}

fn steam_hook_batch_supported(batch: HookBatch) -> bool {
    match batch {
        HookBatch::SteamClient => cfg!(any(target_os = "linux", target_os = "macos", windows)),
        HookBatch::SteamUi => steamui_hooks_supported(),
    }
}

fn steamui_hooks_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos", windows))
        && std::env::var_os("VAPOR_FORGE_SKIP_STEAMUI_HOOKS").is_none()
}

fn current_hook_architecture() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_pointer_width = "64") {
        "x86_64"
    } else if cfg!(target_pointer_width = "32") {
        "x86"
    } else {
        "unknown"
    }
}

// ---------------------------------------------------------------------------
// Pattern registry
// ---------------------------------------------------------------------------

/// Upper bound on Steam module mappings read from /proc/self/maps. Every page
/// a detour patches becomes a mapping of its own, so a hooked module spans
/// dozens of them.
pub(crate) const MAX_TARGET_MAPPINGS: usize = 4096;

/// A pending detour of the located function at `addr` to `replacement`,
/// under the hook name `name`.
pub(crate) fn resolve_from_address<F: vapor_forge_hook_engine::detour::HookFn>(
    code: &CodeRegion,
    name: &str,
    addr: usize,
    replacement: F,
) -> Option<PendingDetour<F>> {
    // SAFETY: F is a function pointer type; its bit pattern is the address.
    let replacement_addr: usize = unsafe { std::mem::transmute_copy(&replacement) };

    let plan = match validate_hook_eligibility(name, addr, replacement_addr, code) {
        Ok(plan) => plan,
        Err(error) => {
            error!(hook = name, %error, "hook boundary validation failed");
            return None;
        }
    };

    // SAFETY: the typed replacement and resolved target share signature F.
    unsafe { detour::create_detour(name, plan) }
}

// ---------------------------------------------------------------------------
// Hook boundary validation
// ---------------------------------------------------------------------------

fn validate_hook_eligibility(
    name: &str,
    target_addr: usize,
    replacement_addr: usize,
    code: &CodeRegion,
) -> Result<ValidatedHookTarget, HookPlanError> {
    let target = validate_hook_target(HookTargetInput {
        target_address: target_addr,
        replacement_address: replacement_addr,
        executable_range: AddressRange {
            start: code.base,
            end: code.base + code.bytes.len(),
        },
    })?;
    debug!(
        hook = name,
        target = format_args!("0x{:x}", target_addr),
        replacement = format_args!("0x{:x}", replacement_addr),
        "hook boundary: eligible"
    );
    Ok(target)
}

fn steamclient_code_range() -> Option<(usize, usize)> {
    CODE_RANGE.get().copied()
}

/// Read a vtable slot value without modifying it.
///
/// # Safety
/// `this` must point to a valid C++ object with a vtable pointer as first field.
/// `slot` must be within vtable bounds.
pub(crate) unsafe fn read_vtable_slot(this: *mut c_void, slot: usize) -> Option<usize> {
    if this.is_null() {
        return None;
    }
    // SAFETY: caller guarantees this points to a C++ object.
    let vtable = unsafe { *(this as *const *const usize) };
    if vtable.is_null() {
        return None;
    }
    // SAFETY: caller guarantees slot is within vtable bounds.
    Some(unsafe { *vtable.add(slot) })
}
