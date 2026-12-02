//! Online hotfixes for Windows. A hotfix replaces the shipped entries of the
//! targets it names, with patterns or recipes; every target it changes must
//! resolve in the running module and pass its semantic check before the
//! hotfix is used.

use tracing::{debug, info, warn};
use vapor_forge_features::online_patterns::{self, PromotionResult};
use vapor_forge_patterns::registry::{
    PatternArchitecture, PatternRegistry, PatternTarget, SteamBinaryFamily,
};
use vapor_forge_patterns::win_targets::Analysis;

/// Windows ships one build of each library.
const TARGET: PatternTarget = PatternTarget {
    architecture: PatternArchitecture::Win64,
    binary_family: SteamBinaryFamily::Ordinary,
};

/// The table to resolve `module` ("steamclient" or "steamui") with: the
/// active hotfix's, once a newer candidate that validates against the
/// running module has been made active and the active one validates too;
/// otherwise the shipped one.
pub(crate) fn registry(module: &str, analysis: &Analysis<'_>) -> PatternRegistry {
    let target = TARGET;
    let targets_url = super::config().runtime.targets_url.clone();
    if !targets_url.is_empty() {
        promote_candidate(&targets_url, target, module, analysis);
    }
    let Some(path) =
        online_patterns::pattern_cache_path(target, module).filter(|path| path.is_file())
    else {
        return PatternRegistry::embedded_for_target(target);
    };
    let checked = PatternRegistry::with_hotfix(&path, target).and_then(|registry| {
        let changed = analysis.check_hotfix(module, &registry)?;
        Ok((registry, changed))
    });
    match checked {
        Ok((registry, changed)) => {
            info!(
                path = %path.display(),
                module,
                targets = changed.len(),
                "patterns: validated active hotfix"
            );
            for (name, function) in &changed {
                match function {
                    Some(rva) => info!(
                        module,
                        target = name,
                        rva = format_args!("0x{rva:x}"),
                        "patterns: hotfix locates target"
                    ),
                    None => info!(module, target = name, "patterns: hotfix decodes target"),
                }
            }
            registry
        }
        Err(error) => {
            warn!(path = %path.display(), module, %error, "patterns: active hotfix rejected");
            PatternRegistry::embedded_for_target(target)
        }
    }
}

fn promote_candidate(
    targets_url: &str,
    target: PatternTarget,
    module: &str,
    analysis: &Analysis<'_>,
) {
    let result =
        online_patterns::validate_and_promote_candidate(targets_url, target, module, |content| {
            let text = std::str::from_utf8(content)
                .map_err(|error| format!("candidate is not UTF-8: {error}"))?;
            let registry = PatternRegistry::from_hotfix_text(text, target)
                .map_err(|error| format!("candidate rejected: {error}"))?;
            analysis
                .check_hotfix(module, &registry)
                .map(drop)
                .map_err(|error| format!("semantic validation failed: {error}"))
        });
    match result {
        Ok(PromotionResult::NoCandidate) => {}
        Ok(PromotionResult::AlreadyActive(path)) => {
            debug!(path = %path.display(), module, "patterns: candidate is already active");
        }
        Ok(PromotionResult::Published(path)) => {
            info!(path = %path.display(), module, "patterns: candidate validated and published");
        }
        Err(error) => warn!(%error, module, "patterns: candidate promotion rejected"),
    }
}

/// Fetch the published hotfix in the background, for the next start.
pub(crate) fn spawn_fetch() {
    let targets_url = super::config().runtime.targets_url.clone();
    if targets_url.is_empty() {
        return;
    }
    online_patterns::spawn_fetch(targets_url, TARGET);
}
