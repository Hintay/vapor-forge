//! Online hotfixes, on every platform. A hotfix replaces the shipped entries
//! of the targets it names; it is used only once every target it changes
//! resolves in the running module and passes its semantic check, which each
//! platform supplies as `check`.

use std::time::Duration;

use tracing::{debug, info, warn};
use vapor_forge_features::online_targets::{self, Pending, PromotionResult, Trial};
use vapor_forge_targets::registry::{TableTarget, TargetRegistry};

/// Checks a hotfix's table against the running module.
pub(crate) type HotfixCheck<'a> = &'a dyn Fn(&TargetRegistry) -> Result<(), String>;

/// How long a start runs with a hotfix on trial before it confirms it.
const TRIAL_PERIOD: Duration = Duration::from_secs(60);

/// The table to resolve `module` with: the active hotfix's, after a newer
/// candidate that passes `check` has been made active, when the active one
/// passes `check` too and its trial has not withdrawn it; otherwise the
/// shipped one.
pub(crate) fn active_registry(
    module: &str,
    target: TableTarget,
    check: HotfixCheck<'_>,
) -> TargetRegistry {
    let targets_url = super::config().runtime.targets_url.clone();
    if !targets_url.is_empty() {
        promote_candidate(&targets_url, target, module, check);
    }
    let Some(path) = online_targets::cache_path(target, module).filter(|path| path.is_file())
    else {
        return TargetRegistry::embedded_for_target(target);
    };
    let content = match std::fs::read(&path) {
        Ok(content) => content,
        Err(error) => {
            warn!(path = %path.display(), module, %error, "targets: active hotfix unreadable");
            return TargetRegistry::embedded_for_target(target);
        }
    };
    let checked = online_targets::check_active(target, module, &content, || {
        let text = std::str::from_utf8(&content).map_err(|error| format!("not UTF-8: {error}"))?;
        let registry = TargetRegistry::from_hotfix_text(text, target)?;
        check(&registry)?;
        Ok::<_, String>(registry)
    });
    let registry = match checked {
        Ok(Some(Ok(registry))) => registry,
        Ok(Some(Err(error))) => {
            warn!(path = %path.display(), module, %error, "targets: active hotfix rejected");
            return TargetRegistry::embedded_for_target(target);
        }
        Ok(None) => {
            warn!(
                path = %path.display(),
                module,
                "targets: active hotfix withdrawn, earlier starts did not finish checking it"
            );
            return TargetRegistry::embedded_for_target(target);
        }
        Err(error) => {
            warn!(path = %path.display(), module, %error, "targets: active hotfix check failed");
            return TargetRegistry::embedded_for_target(target);
        }
    };
    let on_trial = match online_targets::begin_trial(target, module, &content) {
        Ok(Trial::Confirmed) => false,
        Ok(Trial::Started(pending)) => {
            confirm_later(module, pending);
            true
        }
        Ok(Trial::Withdrawn) => {
            warn!(
                path = %path.display(),
                module,
                "targets: active hotfix withdrawn, earlier starts did not run their course with it"
            );
            return TargetRegistry::embedded_for_target(target);
        }
        Err(error) => {
            warn!(path = %path.display(), module, %error, "targets: active hotfix trial failed");
            return TargetRegistry::embedded_for_target(target);
        }
    };
    info!(
        path = %path.display(),
        module,
        architecture = target.architecture.as_str(),
        binary_family = target.binary_family.as_str(),
        on_trial,
        "targets: validated active hotfix"
    );
    registry
}

/// Confirm the hotfix on trial once this start has run for [`TRIAL_PERIOD`].
fn confirm_later(module: &str, pending: Pending) {
    let owned = module.to_owned();
    let result = std::thread::Builder::new()
        .name("hotfix-trial".into())
        .spawn(move || {
            std::thread::sleep(TRIAL_PERIOD);
            match pending.confirm() {
                Ok(()) => info!(module = owned, "targets: active hotfix confirmed"),
                Err(error) => {
                    warn!(module = owned, %error, "targets: active hotfix not confirmed")
                }
            }
        });
    if let Err(error) = result {
        warn!(module, %error, "targets: trial thread could not be started");
    }
}

fn promote_candidate(targets_url: &str, target: TableTarget, module: &str, check: HotfixCheck<'_>) {
    let result =
        online_targets::validate_and_promote_candidate(targets_url, target, module, |content| {
            check_candidate(content, target, check)
        });
    match result {
        Ok(PromotionResult::NoCandidate) => {}
        Ok(PromotionResult::AlreadyActive(path)) => {
            debug!(path = %path.display(), module, "targets: candidate is already active");
        }
        Ok(PromotionResult::Published(path)) => {
            info!(path = %path.display(), module, "targets: candidate validated and published");
        }
        Ok(PromotionResult::Withdrawn) => {
            debug!(module, "targets: candidate is withdrawn");
        }
        Err(error) => warn!(%error, module, "targets: candidate promotion rejected"),
    }
}

/// Whether a downloaded candidate parses as a hotfix for `target` and passes
/// `check`.
pub(crate) fn check_candidate(
    content: &[u8],
    target: TableTarget,
    check: HotfixCheck<'_>,
) -> Result<(), String> {
    let text =
        std::str::from_utf8(content).map_err(|error| format!("candidate is not UTF-8: {error}"))?;
    let registry = TargetRegistry::from_hotfix_text(text, target)
        .map_err(|error| format!("candidate rejected: {error}"))?;
    check(&registry).map_err(|error| format!("check failed: {error}"))
}

/// Fetch the published hotfix for `target` in the background, for the next
/// start.
pub(crate) fn spawn_fetch(target: TableTarget) {
    let targets_url = super::config().runtime.targets_url.clone();
    if !targets_url.is_empty() {
        online_targets::spawn_fetch(targets_url, target);
    }
}
