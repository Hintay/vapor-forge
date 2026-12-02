//! Detour installation shared by the steamclient hook batches.

use vapor_forge_hook_engine::detour::{self, Detour, HookFn, PendingDetour};

use crate::hook_report::HookResult;

/// A pending detour as a member of a group installed whole or not at all.
pub(super) trait GroupMember {
    fn is_resolved(&self) -> bool;
    fn discard(&mut self);
}

impl<F: HookFn> GroupMember for Option<PendingDetour<F>> {
    fn is_resolved(&self) -> bool {
        self.is_some()
    }

    fn discard(&mut self) {
        *self = None;
    }
}

/// Keep the group only when `ready` holds and every member resolved.
pub(super) fn whole_or_none(ready: bool, group: &mut [&mut dyn GroupMember]) {
    if !ready || group.iter().any(|member| !member.is_resolved()) {
        for member in group {
            member.discard();
        }
    }
}

/// Store `pending` in `slot` and enable it.
///
/// # Safety
/// `slot` is a process-lifetime detour slot for `F` that nothing else writes.
pub(super) unsafe fn install<F: HookFn>(
    name: &'static str,
    slot: *mut Option<Detour<F>>,
    pending: Option<PendingDetour<F>>,
) -> HookResult {
    let addr = pending.as_ref().map_or(0, |pending| pending.callee_addr);
    // SAFETY: guaranteed by the caller.
    let installed = unsafe { detour::store_and_finalize(name, slot, pending) };
    HookResult {
        name,
        installed,
        addr,
    }
}

/// A hook as a capability requirement.
pub(super) fn ready(result: &HookResult) -> (&'static str, bool) {
    (result.name, result.installed)
}
