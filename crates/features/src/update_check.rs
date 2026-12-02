//! Startup check for a newer published Vapor Forge release.
//!
//! The latest GitHub release counts as newer when its tag is ahead of the
//! commit this build was made from. A build without a known commit, or one made
//! from a commit GitHub does not have, is never told to update.

use std::sync::Once;

use tracing::{debug, info, warn};
use vapor_forge_config::RuntimeConfig;
use vapor_forge_patterns::registry::EMBEDDED_COMMIT;

use crate::github::{self, Ancestry, Release};

static CHECK: Once = Once::new();

/// Run the check once per process in the background, if toasts allow it.
pub fn spawn(config: &RuntimeConfig) {
    if !(config.toast.enabled && config.toast.update) {
        return;
    }
    let Some(commit) = EMBEDDED_COMMIT else {
        debug!("update-check: this build's commit is unknown");
        return;
    };
    CHECK.call_once(|| {
        let result = std::thread::Builder::new()
            .name("update-check".into())
            .spawn(move || {
                match newer_release(commit, github::latest_release, |base, head| {
                    github::compare(github::OWNER, github::REPO, base, head)
                }) {
                    Ok(Some(release)) => {
                        info!(
                            version = %release.tag_name,
                            commit,
                            "update-check: a newer release is available"
                        );
                        crate::toast::show_update_toast(&release.tag_name, &release.html_url);
                    }
                    Ok(None) => debug!(commit, "update-check: no newer release"),
                    Err(error) => warn!(%error, "update-check: failed"),
                }
            });
        if let Err(error) = result {
            warn!(%error, "update-check: thread could not be started");
        }
    });
}

/// The latest release when its tag is ahead of `commit`.
fn newer_release(
    commit: &str,
    latest: impl FnOnce(&str, &str) -> Result<Option<Release>, String>,
    compare: impl FnOnce(&str, &str) -> Result<Ancestry, String>,
) -> Result<Option<Release>, String> {
    let Some(release) = latest(github::OWNER, github::REPO)? else {
        return Ok(None);
    };
    Ok(match compare(commit, &release.tag_name)? {
        Ancestry::Ahead => Some(release),
        Ancestry::NotAhead(_) | Ancestry::Unknown => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release() -> Result<Option<Release>, String> {
        Ok(Some(Release {
            tag_name: "v9.9.9".to_owned(),
            html_url: "https://github.com/o/r/releases/tag/v9.9.9".to_owned(),
        }))
    }

    #[test]
    fn a_release_ahead_of_the_build_is_announced() {
        let found = newer_release(
            "abc",
            |_, _| release(),
            |base, head| {
                assert_eq!((base, head), ("abc", "v9.9.9"));
                Ok(Ancestry::Ahead)
            },
        );
        assert_eq!(found.unwrap().unwrap().tag_name, "v9.9.9");
    }

    #[test]
    fn a_release_not_ahead_of_the_build_is_not_announced() {
        for status in ["behind", "identical", "diverged"] {
            let found = newer_release(
                "abc",
                |_, _| release(),
                |_, _| Ok(Ancestry::NotAhead(status.to_owned())),
            );
            assert!(found.unwrap().is_none(), "{status}");
        }
        let unknown = newer_release("abc", |_, _| release(), |_, _| Ok(Ancestry::Unknown));
        assert!(unknown.unwrap().is_none());
    }

    #[test]
    fn no_release_needs_no_comparison() {
        let found = newer_release("abc", |_, _| Ok(None), |_, _| panic!("compared"));
        assert!(found.unwrap().is_none());
    }
}
