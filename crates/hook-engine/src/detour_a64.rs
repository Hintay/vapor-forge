//! Detour installation on AArch64 (macOS and Linux).
//!
//! Mirrors the x86 module's API so hook installers stay backend-neutral.

use tracing::{debug, error, info};

use crate::a64::GenericDetour;
use crate::plan::ValidatedHookTarget;

/// Function-pointer types the active backend can hook.
pub use crate::a64::Function as HookFn;

/// An installed detour owning the patch and its trampoline.
pub type Detour<F> = GenericDetour<F>;

pub struct PendingDetour<F: HookFn> {
    pub detour: Detour<F>,
    pub callee_addr: usize,
}

/// Create a detour without enabling it.
///
/// # Safety
/// The validated target and replacement addresses must both point to functions
/// matching the signature `F`.
pub unsafe fn create_detour<F: HookFn>(
    name: &str,
    target: ValidatedHookTarget,
) -> Option<PendingDetour<F>> {
    let callee_addr = target.target_address;
    // SAFETY: caller guarantees the validated addresses use signature F.
    let target_fn = unsafe { F::from_ptr(target.target_address as *const ()) };
    // SAFETY: caller guarantees the validated addresses use signature F.
    let replacement_fn = unsafe { F::from_ptr(target.replacement_address as *const ()) };
    // SAFETY: caller guarantees both function pointers are valid.
    match unsafe { GenericDetour::new(target_fn, replacement_fn) } {
        Ok(detour) => {
            debug!(hook = name, "detour created");
            Some(PendingDetour {
                detour,
                callee_addr,
            })
        }
        Err(e) => {
            error!(hook = name, error = %e, "detour creation failed");
            None
        }
    }
}

/// Copy `code` into executable memory within branch range of `near` and return
/// its address. The block stays mapped for the process lifetime.
pub fn place_code_near(near: usize, code: &[u32]) -> Option<usize> {
    crate::a64::vm::place_near(near as u64, code).map(|placed| placed.address as usize)
}

/// Trampoline pages are never writable through their executable view, so
/// there is nothing to restore.
pub fn restore_trampoline_pages_rx() {}

/// Store a pending detour into its process-lifetime slot and enable it.
///
/// Returns whether a detour was present and enabled.
///
/// # Safety
/// `storage` must point to a valid `Option<Detour<F>>` slot that lives
/// for the process lifetime.
pub unsafe fn store_and_finalize<F: HookFn>(
    name: &str,
    storage: *mut Option<Detour<F>>,
    pending: Option<PendingDetour<F>>,
) -> bool {
    let Some(p) = pending else { return false };

    // SAFETY: storing detour before enable so hook callbacks can access it.
    unsafe { storage.write(Some(p.detour)) };

    // SAFETY: storage points to the slot we just initialized.
    let Some(detour) = (unsafe { (*storage).as_ref() }) else {
        error!(hook = name, "stored detour missing after initialization");
        return false;
    };
    // SAFETY: the slot is initialized, so hook callbacks can reach the
    // trampoline once the patch is live.
    if let Err(e) = unsafe { detour.enable() } {
        error!(hook = name, error = %e, "detour enable failed");
        return false;
    }
    info!(hook = name, "detour INSTALLED");
    true
}
