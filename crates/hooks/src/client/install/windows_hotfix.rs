//! Online hotfixes for Windows, checked by `win_targets` against the running
//! module.

use tracing::debug;
use vapor_forge_patterns::registry::{
    PatternArchitecture, PatternRegistry, PatternTarget, SteamBinaryFamily,
};
use vapor_forge_patterns::win_targets::Analysis;

/// Windows ships one build of each library.
pub(crate) const TARGET: PatternTarget = PatternTarget {
    architecture: PatternArchitecture::Win64,
    binary_family: SteamBinaryFamily::Ordinary,
};

/// The table to resolve `module` ("steamclient" or "steamui") with.
pub(crate) fn registry(module: &str, analysis: &Analysis<'_>) -> PatternRegistry {
    super::hotfix::active_registry(module, TARGET, &|registry| {
        for (name, function) in analysis.check_hotfix(module, registry)? {
            match function {
                Some(rva) => debug!(
                    module,
                    target = name,
                    rva = format_args!("0x{rva:x}"),
                    "patterns: hotfix locates target"
                ),
                None => debug!(module, target = name, "patterns: hotfix decodes target"),
            }
        }
        Ok(())
    })
}
