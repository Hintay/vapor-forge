//! Online pattern hotfixes for Windows. A hotfix names targets and the
//! patterns that locate them; each located address must pass the target's
//! semantic check, and then replaces the resolver's result for that target.

use tracing::{debug, info, warn};
use vapor_forge_features::online_patterns::{self, PromotionResult};
use vapor_forge_patterns::msvc_vtable::PeImage;
use vapor_forge_patterns::registry::{
    PatternArchitecture, PatternRegistry, PatternTarget, SteamBinaryFamily,
};
use vapor_forge_patterns::win_targets::{self, Overrides};

fn target() -> Option<PatternTarget> {
    Some(PatternTarget {
        architecture: PatternArchitecture::current()?,
        binary_family: SteamBinaryFamily::Ordinary,
    })
}

/// The addresses the active hotfix locates in `module` ("steamclient" or
/// "steamui"), after a newer candidate that validates against the running
/// module has been made active.
pub(crate) fn overrides(module: &str, image: &PeImage<'_>) -> Overrides {
    let Some(target) = target() else {
        return Overrides::default();
    };
    let patterns_url = super::config().runtime.patterns_url.clone();
    if !patterns_url.is_empty() {
        promote_candidate(&patterns_url, target, module, image);
    }
    let Some(path) =
        online_patterns::pattern_cache_path(target, module).filter(|path| path.is_file())
    else {
        return Overrides::default();
    };
    match PatternRegistry::with_hotfix(&path, target)
        .and_then(|registry| win_targets::locate_patterns(image, module, &registry))
    {
        Ok(located) => {
            info!(
                path = %path.display(),
                module,
                targets = located.iter().count(),
                "patterns: validated active hotfix"
            );
            for (name, rva) in located.iter() {
                info!(
                    module,
                    target = name,
                    rva = format_args!("0x{rva:x}"),
                    "patterns: hotfix locates target"
                );
            }
            located
        }
        Err(error) => {
            warn!(path = %path.display(), module, %error, "patterns: active hotfix rejected");
            Overrides::default()
        }
    }
}

fn promote_candidate(patterns_url: &str, target: PatternTarget, module: &str, image: &PeImage<'_>) {
    let result =
        online_patterns::validate_and_promote_candidate(patterns_url, target, module, |content| {
            let text = std::str::from_utf8(content)
                .map_err(|error| format!("candidate is not UTF-8: {error}"))?;
            let registry = PatternRegistry::from_hotfix_text(text, target)
                .map_err(|error| format!("candidate rejected: {error}"))?;
            win_targets::locate_patterns(image, module, &registry)
                .map(|_| ())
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
    let patterns_url = super::config().runtime.patterns_url.clone();
    if patterns_url.is_empty() {
        return;
    }
    if let Some(target) = target() {
        online_patterns::spawn_fetch(patterns_url, target);
    }
}
