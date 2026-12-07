//! A Steam module's hook targets, looked up by the names its target table
//! declares. Linux and macOS locate them in the mapped ELF or Mach-O image
//! ([`unix`]); Windows in the PE image ([`windows`]). Installers on every
//! platform detour a target the same way.

use vapor_forge_hook_engine::detour::{HookFn, PendingDetour};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod unix;
#[cfg(windows)]
pub(crate) mod windows;

/// A loaded module's executable code.
pub(crate) struct CodeRegion {
    pub(crate) base: usize,
    pub(crate) bytes: &'static [u8],
}

pub(crate) trait ModuleTargets {
    /// The module's executable code.
    fn code(&self) -> &CodeRegion;

    /// The address of target `name`, once it is located and has passed its
    /// semantic check.
    fn address(&self, name: &str) -> Option<usize>;

    /// The offset from the class object to the `this` target `name` receives,
    /// when it is an interface implementation.
    fn receiver(&self, name: &str) -> Option<usize>;

    /// A detour of target `name` to `hook`, installed and reported under the
    /// target's name.
    fn detour<F: HookFn>(&self, name: &str, hook: F) -> Option<PendingDetour<F>> {
        crate::client::install::resolve_from_address(self.code(), name, self.address(name)?, hook)
    }
}
