//! Startup check for a newer published Vapor Forge release, and the in-client
//! update it offers.
//!
//! The latest GitHub release counts as newer when its tag is ahead of the
//! commit this build was made from. A build without a known commit, or one made
//! from a commit GitHub does not have, is never told to update. The offer is a
//! toast carrying a random token; activating it hands the token back through
//! the SteamUI bridge, and only the current token starts the update.

use std::path::PathBuf;
use std::sync::{Mutex, Once};

use ring::rand::SecureRandom;
use tracing::{debug, info, warn};
use vapor_forge_config::RuntimeConfig;
use vapor_forge_patterns::registry::EMBEDDED_COMMIT;

use crate::github::{self, Ancestry, Release};
use crate::updater::{self, Prepared};

static CHECK: Once = Once::new();
static OFFER: Mutex<Option<Offer>> = Mutex::new(None);

struct Offer {
    release: Release,
    library_dir: Option<PathBuf>,
    token: String,
}

/// Run the check once per process in the background, if toasts allow it.
/// `library_dir` holds the running Vapor Forge library.
pub fn spawn(config: &RuntimeConfig, library_dir: Option<PathBuf>) {
    CHECK.call_once(|| {
        if let Some(dir) = &library_dir {
            updater::clean_leftovers(dir);
        }
        if !(config.toast.enabled && config.toast.update) {
            return;
        }
        let Some(commit) = EMBEDDED_COMMIT else {
            debug!("update-check: this build's commit is unknown");
            return;
        };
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
                        publish_offer(release, library_dir, crate::toast::show_update_offer);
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

/// Offer the update to release `tag` without checking that it is newer.
pub fn offer_release(tag: &str, library_dir: Option<PathBuf>) {
    let release = Release {
        tag_name: tag.to_owned(),
        html_url: format!(
            "https://github.com/{}/{}/releases/tag/{tag}",
            github::OWNER,
            github::REPO
        ),
    };
    publish_offer(release, library_dir, crate::toast::show_update_offer);
}

/// Start the offered update if `token` is the current offer's.
pub fn accept(token: &str) {
    let offer = {
        let mut current = OFFER.lock().unwrap_or_else(|error| error.into_inner());
        if current.as_ref().is_none_or(|offer| offer.token != token) {
            debug!("update-check: stale update token ignored");
            return;
        }
        current.take()
    };
    let Some(offer) = offer else {
        return;
    };
    let result = std::thread::Builder::new()
        .name("update".into())
        .spawn(move || install(offer));
    if let Err(error) = result {
        warn!(%error, "update: thread could not be started");
    }
}

fn install(offer: Offer) {
    let version = offer.release.tag_name.clone();
    let Some(library_dir) = offer.library_dir.clone() else {
        crate::toast::show_update_manual(&version, &offer.release.html_url);
        return;
    };
    info!(%version, dir = %library_dir.display(), "update: downloading");
    let result = updater::prepare(&version, &library_dir).and_then(|prepared| match prepared {
        Prepared::Staged(staged) => updater::apply(staged).map(|()| true),
        Prepared::NeedsInstaller(reason) => {
            info!(%version, reason, "update: the installer is needed");
            Ok(false)
        }
    });
    match result {
        Ok(true) => {
            info!(%version, "update: installed, effective after a Steam restart");
            crate::toast::show_update_installed(&version);
        }
        Ok(false) => crate::toast::show_update_manual(&version, &offer.release.html_url),
        Err(error) => {
            warn!(%version, %error, "update: failed");
            publish_offer(
                offer.release,
                offer.library_dir,
                crate::toast::show_update_failed,
            );
        }
    }
}

/// Publish `release` under a fresh token and announce it with `show`.
fn publish_offer(release: Release, library_dir: Option<PathBuf>, show: fn(&str, &str)) {
    let Some(token) = new_token() else {
        warn!("update-check: no random token available");
        return;
    };
    show(&release.tag_name, &token);
    *OFFER.lock().unwrap_or_else(|error| error.into_inner()) = Some(Offer {
        release,
        library_dir,
        token,
    });
}

fn new_token() -> Option<String> {
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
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

    #[test]
    fn only_the_current_token_is_taken() {
        static SHOWN: Mutex<Option<String>> = Mutex::new(None);
        fn show(_: &str, token: &str) {
            *SHOWN.lock().unwrap() = Some(token.to_owned());
        }
        publish_offer(release().unwrap().unwrap(), None, show);
        let token = SHOWN.lock().unwrap().clone().unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));

        accept(&"0".repeat(64));
        assert!(OFFER.lock().unwrap().is_some());
        let current = OFFER.lock().unwrap().take().unwrap();
        assert_eq!(current.token, token);
    }
}
