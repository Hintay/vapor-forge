//! A Steam module's hook targets, looked up by the names its target table
//! declares. Linux and macOS locate them in the mapped ELF or Mach-O image
//! through the pattern registry; Windows locates them in the PE image through
//! `win_targets`. Installers on every platform detour a target the same way.

use vapor_forge_hook_engine::detour::{HookFn, PendingDetour};
#[cfg(not(windows))]
use vapor_forge_patterns::registry::PatternRegistry;
#[cfg(windows)]
use vapor_forge_patterns::win_targets::LocatedTargets;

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

    /// A detour of target `name` to `hook`, under the target's own name.
    fn detour<F: HookFn>(&self, name: &str, hook: F) -> Option<PendingDetour<F>> {
        self.detour_as(name, name, hook)
    }

    /// A detour of target `name` to `hook`, under the hook name `hook_name`.
    fn detour_as<F: HookFn>(
        &self,
        name: &str,
        hook_name: &str,
        hook: F,
    ) -> Option<PendingDetour<F>> {
        crate::client::install::resolve_from_address(
            self.code(),
            hook_name,
            self.address(name)?,
            hook,
        )
    }
}

/// Targets of a module the pattern registry's table locates.
#[cfg(not(windows))]
pub(crate) struct RegistryTargets<'a> {
    pub(crate) module: &'static str,
    pub(crate) registry: &'a PatternRegistry,
    pub(crate) code: &'a CodeRegion,
}

#[cfg(not(windows))]
impl ModuleTargets for RegistryTargets<'_> {
    fn code(&self) -> &CodeRegion {
        self.code
    }

    fn address(&self, name: &str) -> Option<usize> {
        let address =
            crate::pattern_resolver::resolve_target(self.registry, self.code, self.module, name)?;
        crate::pattern_resolver::validate_resolved_pattern(self.module, self.code, name, address)
            .then_some(address)
    }

    fn receiver(&self, name: &str) -> Option<usize> {
        crate::pattern_resolver::located_receiver(self.registry, self.module, self.code, name)
    }
}

/// Targets of a PE module `win_targets` located, as RVAs from `base`.
#[cfg(windows)]
pub(crate) struct PeTargets<'a> {
    pub(crate) base: usize,
    pub(crate) code: CodeRegion,
    pub(crate) functions: &'a LocatedTargets,
}

#[cfg(windows)]
impl ModuleTargets for PeTargets<'_> {
    fn code(&self) -> &CodeRegion {
        &self.code
    }

    fn address(&self, name: &str) -> Option<usize> {
        let rva = self.functions.function(name).ok()?;
        Some(self.base + rva as usize)
    }

    fn receiver(&self, name: &str) -> Option<usize> {
        self.functions
            .receiver(name)
            .map(|receiver| receiver as usize)
    }
}
