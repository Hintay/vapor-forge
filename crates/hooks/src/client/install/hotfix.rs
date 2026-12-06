//! Online hotfixes, on every platform. A hotfix replaces the shipped entries
//! of the targets it names; it is used only once every target it changes
//! resolves in the running module and passes its semantic check, which each
//! platform supplies as `check`.

use tracing::{debug, info, warn};
use vapor_forge_features::online_patterns::{self, PromotionResult};
use vapor_forge_patterns::registry::{PatternRegistry, PatternTarget};

/// Checks a hotfix's table against the running module.
pub(crate) type HotfixCheck<'a> = &'a dyn Fn(&PatternRegistry) -> Result<(), String>;

/// The table to resolve `module` with: the active hotfix's, after a newer
/// candidate that passes `check` has been made active, when the active one
/// passes `check` too; otherwise the shipped one.
pub(crate) fn active_registry(
    module: &str,
    target: PatternTarget,
    check: HotfixCheck<'_>,
) -> PatternRegistry {
    let targets_url = super::config().runtime.targets_url.clone();
    if !targets_url.is_empty() {
        promote_candidate(&targets_url, target, module, check);
    }
    let Some(path) =
        online_patterns::pattern_cache_path(target, module).filter(|path| path.is_file())
    else {
        return PatternRegistry::embedded_for_target(target);
    };
    match PatternRegistry::with_hotfix(&path, target)
        .and_then(|registry| check(&registry).map(|()| registry))
    {
        Ok(registry) => {
            info!(
                path = %path.display(),
                module,
                architecture = target.architecture.as_str(),
                binary_family = target.binary_family.as_str(),
                "patterns: validated active hotfix"
            );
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
    check: HotfixCheck<'_>,
) {
    let result =
        online_patterns::validate_and_promote_candidate(targets_url, target, module, |content| {
            check_candidate(content, target, check)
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

/// Whether a downloaded candidate parses as a hotfix for `target` and passes
/// `check`.
pub(crate) fn check_candidate(
    content: &[u8],
    target: PatternTarget,
    check: HotfixCheck<'_>,
) -> Result<(), String> {
    let text =
        std::str::from_utf8(content).map_err(|error| format!("candidate is not UTF-8: {error}"))?;
    let registry = PatternRegistry::from_hotfix_text(text, target)
        .map_err(|error| format!("candidate rejected: {error}"))?;
    check(&registry).map_err(|error| format!("semantic validation failed: {error}"))
}

/// Fetch the published hotfix for `target` in the background, for the next
/// start.
pub(crate) fn spawn_fetch(target: PatternTarget) {
    let targets_url = super::config().runtime.targets_url.clone();
    if !targets_url.is_empty() {
        online_patterns::spawn_fetch(targets_url, target);
    }
}
