// AArch64 inline detour built on the hook engine: the first instruction of the
// target becomes a branch to a nearby thunk. Same interface as the x86_64
// detour.

use vapor_forge_hook_engine::detour::{Detour as EngineDetour, HookFn};

type Raw = unsafe extern "C" fn();

pub struct PreparedDetour {
    detour: EngineDetour<Raw>,
}

impl PreparedDetour {
    /// Build the trampoline without changing the target function.
    ///
    /// # Safety
    /// `target` must be the entry of a mapped executable function.
    pub unsafe fn prepare(target: usize, hook: usize) -> Option<Self> {
        crate::maps::executable_span_at(target)?;
        // SAFETY: both addresses are code; the detour only uses them as such.
        let (target, hook) = unsafe {
            (
                Raw::from_ptr(target as *const ()),
                Raw::from_ptr(hook as *const ()),
            )
        };
        // SAFETY: the caller guarantees a function entry.
        let detour = unsafe { EngineDetour::new(target, hook) }.ok()?;
        Some(Self { detour })
    }

    pub fn trampoline(&self) -> usize {
        self.detour.trampoline() as *const () as usize
    }

    /// Activate the prepared branch after the caller has published
    /// `trampoline`.
    ///
    /// # Safety
    /// The hook must be ready to receive calls.
    pub unsafe fn activate(self) -> Option<Detour> {
        // SAFETY: forwarded caller contract.
        unsafe { self.detour.enable() }.ok()?;
        // The trampoline and thunk stay mapped for the process lifetime.
        Some(Detour {
            trampoline: self.trampoline(),
        })
    }
}

pub struct Detour {
    pub trampoline: usize,
}
