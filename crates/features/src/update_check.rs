//! Startup check for a newer published Vapor Forge release, and the in-client
//! update it offers.
//!
//! The latest GitHub release, or with the pre-release channel the newest one,
//! counts as newer when its tag is ahead of the commit this build was made
//! from. A build without a known commit, or one made
//! from a commit GitHub does not have, is never told to update. The offer is
//! announced with a toast that opens the update dialog; the dialog starts the
//! update by handing a random token back through the SteamUI bridge, and only
//! the current token is accepted. Every change of the update's state is
//! published to the dialog.

use std::path::PathBuf;
use std::sync::{Mutex, Once};

use ring::rand::SecureRandom;
use tracing::{debug, info, warn};
use vapor_forge_config::{RuntimeConfig, UpdateChannel};
use vapor_forge_targets::registry::EMBEDDED_COMMIT;

use crate::github::{self, Ancestry, Release};
use crate::updater::{self, Prepared};

/// The release version a CI build is stamped with.
const BUILD_VERSION: Option<&str> = option_env!("VAPOR_FORGE_BUILD_VERSION");
/// Longer release notes are cut to keep the dialog's payload small.
const MAX_NOTES_CHARS: usize = 8000;

static CHECK: Once = Once::new();
static OFFER: Mutex<Option<Offer>> = Mutex::new(None);
/// The latest state not yet delivered to the dialog, as JSON.
static UI_STATE: Mutex<Option<String>> = Mutex::new(None);

struct Offer {
    release: Release,
    library_dir: Option<PathBuf>,
    token: String,
}

/// Where the update stands, as the dialog shows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Phase {
    /// The release can be installed with the offer's token.
    Offer,
    /// Downloading and checking.
    Working,
    /// Installed; effective after a Steam restart.
    Installed,
    /// The update failed; the offer's token retries it.
    Failed,
    /// The release needs the installer.
    Manual,
}

#[derive(serde::Serialize)]
struct UiState<'a> {
    phase: Phase,
    version: &'a str,
    current: &'a str,
    notes: &'a str,
    url: &'a str,
    token: &'a str,
    detail: &'a str,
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
        let channel = config.toast.update_channel;
        let result = std::thread::Builder::new()
            .name("update-check".into())
            .spawn(move || {
                let candidates = match channel {
                    UpdateChannel::Release => github::latest_release(github::OWNER, github::REPO)
                        .map(|release| release.into_iter().collect()),
                    UpdateChannel::Prerelease => {
                        github::newest_releases(github::OWNER, github::REPO)
                    }
                };
                let found = candidates.and_then(|candidates| {
                    newer_release(commit, BUILD_VERSION, candidates, |base, head| {
                        github::compare(github::OWNER, github::REPO, base, head)
                    })
                });
                match found {
                    Ok(Some(release)) => {
                        info!(
                            version = %release.tag_name,
                            commit,
                            "update-check: a newer release is available"
                        );
                        publish_offer(release, library_dir, Phase::Offer, "");
                    }
                    Ok(None) => debug!(commit, ?channel, "update-check: no newer release"),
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
    let release = match github::release_by_tag(github::OWNER, github::REPO, tag) {
        Ok(Some(release)) => release,
        Ok(None) | Err(_) => Release {
            tag_name: tag.to_owned(),
            html_url: format!(
                "https://github.com/{}/{}/releases/tag/{tag}",
                github::OWNER,
                github::REPO
            ),
            body: None,
            prerelease: tag.contains('-'),
        },
    };
    publish_offer(release, library_dir, Phase::Offer, "");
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
    publish_state(&offer.release, Phase::Working, "", "");
    let (release, library_dir) = (offer.release.clone(), offer.library_dir.clone());
    let result = std::thread::Builder::new()
        .name("update".into())
        .spawn(move || install(offer));
    if let Err(error) = result {
        warn!(%error, "update: thread could not be started");
        publish_offer(release, library_dir, Phase::Failed, &error.to_string());
    }
}

/// The update state not yet delivered to the dialog.
pub fn take_ui_state() -> Option<String> {
    UI_STATE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take()
}

/// Keep `state` for the next delivery unless a newer one arrived meanwhile.
pub fn restore_ui_state(state: String) {
    UI_STATE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get_or_insert(state);
}

fn install(offer: Offer) {
    let version = offer.release.tag_name.clone();
    let Some(library_dir) = offer.library_dir.clone() else {
        publish_manual(&offer.release, "this installation's directory is unknown");
        return;
    };
    info!(%version, dir = %library_dir.display(), "update: downloading");
    let result = updater::prepare(&version, &library_dir).and_then(|prepared| match prepared {
        Prepared::Staged(staged) => updater::apply(staged).map(|()| None),
        Prepared::NeedsInstaller(reason) => Ok(Some(reason)),
    });
    match result {
        Ok(None) => {
            info!(%version, "update: installed, effective after a Steam restart");
            publish_state(&offer.release, Phase::Installed, "", "");
            crate::toast::show_update_installed(&version);
        }
        Ok(Some(reason)) => {
            info!(%version, reason, "update: the installer is needed");
            publish_manual(&offer.release, &reason);
        }
        Err(error) => {
            warn!(%version, %error, "update: failed");
            publish_offer(offer.release, offer.library_dir, Phase::Failed, &error);
        }
    }
}

fn publish_manual(release: &Release, reason: &str) {
    publish_state(release, Phase::Manual, "", reason);
    crate::toast::show_update_manual(&release.tag_name);
}

/// Publish `release` under a fresh token in `phase`, and announce it.
fn publish_offer(release: Release, library_dir: Option<PathBuf>, phase: Phase, detail: &str) {
    let Some(token) = new_token() else {
        warn!("update-check: no random token available");
        return;
    };
    let mut current = OFFER.lock().unwrap_or_else(|error| error.into_inner());
    // The token is accepted only once the offer holding it is in place.
    let offer = current.insert(Offer {
        release,
        library_dir,
        token,
    });
    publish_state(&offer.release, phase, &offer.token, detail);
    if phase == Phase::Failed {
        crate::toast::show_update_failed(&offer.release.tag_name);
    } else {
        crate::toast::show_update_offer(&offer.release.tag_name);
    }
}

fn publish_state(release: &Release, phase: Phase, token: &str, detail: &str) {
    let notes = release.body.as_deref().unwrap_or_default();
    let notes = match notes.char_indices().nth(MAX_NOTES_CHARS) {
        Some((end, _)) => &notes[..end],
        None => notes,
    };
    let state = UiState {
        phase,
        version: &release.tag_name,
        current: &current_version(),
        notes,
        url: &release_page(release),
        token,
        detail,
    };
    match serde_json::to_string(&state) {
        Ok(json) => {
            *UI_STATE.lock().unwrap_or_else(|error| error.into_inner()) = Some(json);
            crate::toast::request_ui_work();
        }
        Err(error) => warn!(%error, "update: state could not be serialized"),
    }
}

/// The release's page, kept to the repository it was published from.
fn release_page(release: &Release) -> String {
    let repository = format!("https://github.com/{}/{}/", github::OWNER, github::REPO);
    if release.html_url.starts_with(&repository) {
        release.html_url.clone()
    } else {
        format!("{repository}releases")
    }
}

/// This build's version, or its commit for a local build.
fn current_version() -> String {
    match (BUILD_VERSION, EMBEDDED_COMMIT) {
        (Some(version), _) => version.to_owned(),
        (None, Some(commit)) => format!("dev {}", &commit[..commit.len().min(7)]),
        (None, None) => "dev".to_owned(),
    }
}

fn new_token() -> Option<String> {
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The first of `candidates`, newest first, that is ahead of `commit`, or
/// that makes a full release of the pre-release `version` on the same commit.
/// A release on another branch is passed over; one at or behind `commit`
/// ends the search, since the rest are older.
fn newer_release(
    commit: &str,
    version: Option<&str>,
    candidates: Vec<Release>,
    mut compare: impl FnMut(&str, &str) -> Result<Ancestry, String>,
) -> Result<Option<Release>, String> {
    let build_is_prerelease = version.is_some_and(|version| version.contains('-'));
    for release in candidates {
        match compare(commit, &release.tag_name)? {
            Ancestry::Ahead => return Ok(Some(release)),
            Ancestry::NotAhead(status) if status == "diverged" => {}
            Ancestry::NotAhead(status) => {
                let promoted = status == "identical"
                    && build_is_prerelease
                    && !release.prerelease
                    && version != Some(release.tag_name.as_str());
                return Ok(promoted.then_some(release));
            }
            Ancestry::Unknown => return Ok(None),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release() -> Result<Option<Release>, String> {
        Ok(Some(tagged("v9.9.9", false)))
    }

    fn tagged(tag: &str, prerelease: bool) -> Release {
        Release {
            tag_name: tag.to_owned(),
            html_url: format!("https://github.com/o/r/releases/tag/{tag}"),
            body: Some("notes".to_owned()),
            prerelease,
        }
    }

    #[test]
    fn a_release_ahead_of_the_build_is_announced() {
        let found = newer_release("abc", None, vec![tagged("v9.9.9", false)], |base, head| {
            assert_eq!((base, head), ("abc", "v9.9.9"));
            Ok(Ancestry::Ahead)
        });
        assert_eq!(found.unwrap().unwrap().tag_name, "v9.9.9");
    }

    #[test]
    fn a_release_not_ahead_of_the_build_is_not_announced() {
        for status in ["behind", "identical", "diverged"] {
            let found = newer_release(
                "abc",
                Some("v9.9.9"),
                vec![tagged("v9.9.9", false)],
                |_, _| Ok(Ancestry::NotAhead(status.to_owned())),
            );
            assert!(found.unwrap().is_none(), "{status}");
        }
        let unknown = newer_release("abc", None, vec![tagged("v9.9.9", false)], |_, _| {
            Ok(Ancestry::Unknown)
        });
        assert!(unknown.unwrap().is_none());
    }

    #[test]
    fn a_release_on_another_branch_is_passed_over() {
        let candidates = vec![tagged("v0.2.1", false), tagged("v0.3.0-beta.2", true)];
        let found = newer_release("abc", Some("v0.3.0-beta.1"), candidates, |_, head| {
            Ok(match head {
                "v0.2.1" => Ancestry::NotAhead("diverged".to_owned()),
                _ => Ancestry::Ahead,
            })
        });
        assert_eq!(found.unwrap().unwrap().tag_name, "v0.3.0-beta.2");
    }

    #[test]
    fn a_full_release_of_the_same_commit_is_announced_to_a_pre_release() {
        let identical = |_: &str, _: &str| Ok(Ancestry::NotAhead("identical".to_owned()));
        let candidates = || vec![tagged("v0.3.0", false), tagged("v0.3.0-beta.1", true)];
        let found = newer_release("abc", Some("v0.3.0-beta.1"), candidates(), identical);
        assert_eq!(found.unwrap().unwrap().tag_name, "v0.3.0");
        let found = newer_release("abc", Some("v0.3.0"), candidates(), identical);
        assert!(found.unwrap().is_none());
    }

    #[test]
    fn a_release_at_or_behind_the_build_ends_the_search() {
        let candidates = vec![tagged("v0.3.0", false), tagged("v0.4.0", false)];
        let found = newer_release("abc", None, candidates, |_, head| {
            assert_eq!(head, "v0.3.0");
            Ok(Ancestry::NotAhead("behind".to_owned()))
        });
        assert!(found.unwrap().is_none());
    }

    #[test]
    fn release_pages_stay_in_the_repository() {
        let mut release = release().unwrap().unwrap();
        release.html_url = format!(
            "https://github.com/{}/{}/releases/tag/v9.9.9",
            github::OWNER,
            github::REPO
        );
        assert_eq!(release_page(&release), release.html_url);
        release.html_url = "https://example.com/".to_owned();
        assert!(release_page(&release).ends_with("/releases"));
    }

    #[test]
    fn no_release_needs_no_comparison() {
        let found = newer_release("abc", None, Vec::new(), |_, _| panic!("compared"));
        assert!(found.unwrap().is_none());
    }

    #[test]
    fn only_the_current_token_is_taken_and_states_reach_the_dialog() {
        publish_offer(release().unwrap().unwrap(), None, Phase::Offer, "");
        let offered: serde_json::Value = serde_json::from_str(&take_ui_state().unwrap()).unwrap();
        assert_eq!(offered["phase"], "offer");
        assert_eq!(offered["version"], "v9.9.9");
        assert_eq!(offered["notes"], "notes");
        let token = offered["token"].as_str().unwrap().to_owned();
        assert_eq!(token.len(), 64);

        accept(&"0".repeat(64));
        assert!(take_ui_state().is_none());
        assert!(OFFER.lock().unwrap().is_some());

        restore_ui_state("old".to_owned());
        *UI_STATE.lock().unwrap() = Some("new".to_owned());
        restore_ui_state("old".to_owned());
        assert_eq!(take_ui_state().as_deref(), Some("new"));

        let current = OFFER.lock().unwrap().take().unwrap();
        assert_eq!(current.token, token);
    }
}
