//! Hook targets of the mapped PE modules of Windows, located by
//! [`vapor_forge_patterns::windows`].

use vapor_forge_patterns::windows::LocatedTargets;

use super::{CodeRegion, ModuleTargets};

/// Targets of a PE module, as RVAs from `base`.
pub(crate) struct PeTargets<'a> {
    pub(crate) base: usize,
    pub(crate) code: CodeRegion,
    pub(crate) functions: &'a LocatedTargets,
}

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
