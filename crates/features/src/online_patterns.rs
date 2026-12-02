//! Background fetch of online target hotfixes.
//!
//! A hotfix is a target file whose entries replace the shipped entries of the
//! targets they name: a byte `pattern` or a `locate` recipe for a target that
//! is a function address, the same decoder with other inputs for a decoder's
//! target. A download is stored as a target candidate once it parses and the
//! shipped table with its entries in place checks. Each hook module publishes
//! its own active cache only after every target the candidate changes in that
//! module resolves in the live module and passes its semantic check.
//! Removing `targets_url` stops downloads and candidate promotion but does not
//! deactivate a validated target-specific cache.
//!
//! A download is cached only when it is newer than the target set compiled into
//! this build. For a file served from GitHub that is decided by commit: GitHub
//! has to report the served branch ahead of the commit this build was made
//! from. Any other source is trusted, and an optional `revision` in its
//! `[hotfix]` block orders its own copies. A source with nothing newer drops the
//! hotfixes cached for the target, so the build's own set is used again.

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fs2::FileExt;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use vapor_forge_patterns::registry::{
    PatternRegistry, PatternTarget, EMBEDDED_COMMIT, EMBEDDED_SOURCE,
};

const CONNECT_TIMEOUT_MS: u64 = 3000;
const TOTAL_TIMEOUT_MS: u64 = 8000;
const MAX_HOTFIX_BYTES: u64 = 1024 * 1024;
/// A comparison lists the changed files with their patches, so it can run to a
/// few megabytes when the branch is far ahead.
const MAX_COMPARE_BYTES: u64 = 16 * 1024 * 1024;
const GITHUB_RAW_HOST: &str = "https://raw.githubusercontent.com/";
const GITHUB_API: &str = "https://api.github.com";
const MODULES: [&str; 2] = ["steamclient", "steamui"];
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Result of an online hotfix fetch attempt.
#[derive(Debug)]
pub enum FetchResult {
    Updated(PathBuf),
    AlreadyCurrent,
    /// The source has nothing newer than this build, for the given reason; the
    /// hotfixes cached for the target were dropped.
    NotNewer(String),
    Failed(String),
}

#[derive(Debug, Eq, PartialEq)]
pub enum PromotionResult {
    NoCandidate,
    AlreadyActive(PathBuf),
    Published(PathBuf),
}

/// Fetch and atomically cache one target-specific candidate.
pub fn fetch_and_cache(url: &str, target: PatternTarget) -> FetchResult {
    let candidate_path = match pattern_candidate_path(target, url) {
        Some(path) => path,
        None => {
            return FetchResult::Failed(
                "candidate path is unavailable or the expanded source URL is not HTTPS".to_owned(),
            )
        }
    };
    let body = match do_fetch(url) {
        Ok(b) => b,
        Err(e) => return FetchResult::Failed(e),
    };
    if let Err(error) = hotfix_revision(body.as_bytes(), target, "downloaded candidate") {
        return FetchResult::Failed(error);
    }
    let this_build = Build {
        source: EMBEDDED_SOURCE,
        commit: EMBEDDED_COMMIT,
    };
    match freshness(url, body.as_bytes(), this_build, compare_on_github) {
        Ok(Freshness::Newer) => {}
        Ok(Freshness::NotNewer(reason)) => {
            return match discard_cached_hotfixes(target, url) {
                Ok(()) => FetchResult::NotNewer(reason),
                Err(error) => FetchResult::Failed(error),
            };
        }
        Err(error) => return FetchResult::Failed(format!("freshness check failed: {error}")),
    }

    match cache_candidate(&candidate_path, body.as_bytes(), target) {
        Ok(false) => {
            debug!("online-patterns: cached hotfix is current");
            FetchResult::AlreadyCurrent
        }
        Ok(true) => {
            info!(
                path = %candidate_path.display(),
                "online-patterns: updated candidate file"
            );
            FetchResult::Updated(candidate_path)
        }
        Err(e) => FetchResult::Failed(format!("write failed: {e}")),
    }
}

/// Spawn a background thread that fetches and caches the online hotfix.
pub fn spawn_fetch(url_template: String, target: PatternTarget) {
    let result = std::thread::Builder::new()
        .name("online-patterns".into())
        .spawn(move || {
            let url = match expand_source_url(&url_template, target) {
                Ok(url) => url,
                Err(error) => {
                    warn!(%error, "online-patterns: invalid URL template");
                    return;
                }
            };
            match fetch_and_cache(&url, target) {
                FetchResult::Updated(p) => {
                    info!(path = %p.display(), "online-patterns: candidate cached for live validation");
                }
                FetchResult::AlreadyCurrent => {
                    debug!("online-patterns: candidate is current");
                }
                FetchResult::NotNewer(reason) => {
                    info!(
                        reason,
                        commit = EMBEDDED_COMMIT.unwrap_or("unknown"),
                        "online-patterns: nothing newer than this build, cached hotfixes dropped"
                    );
                }
                FetchResult::Failed(e) => {
                    warn!(error = %e, "online-patterns: fetch failed");
                }
            }
        });
    if let Err(error) = result {
        warn!(%error, "online-patterns: fetch thread could not be started");
    }
}

/// The target set compiled into a build.
#[derive(Clone, Copy)]
struct Build {
    source: &'static str,
    commit: Option<&'static str>,
}

#[derive(Debug, Eq, PartialEq)]
enum Freshness {
    Newer,
    /// The build already carries this set or a newer one.
    NotNewer(String),
}

/// A file served from a GitHub repository.
#[derive(Debug, Eq, PartialEq)]
struct GithubSource {
    owner: String,
    repo: String,
    /// The branch, tag or commit the file is served from.
    reference: String,
}

/// Where the served branch stands relative to a build's commit.
#[derive(Debug, Eq, PartialEq)]
enum Ancestry {
    Ahead,
    /// `behind`, `identical` or `diverged`.
    NotAhead(String),
    /// The repository does not have the build's commit.
    UnknownCommit,
}

/// Decide whether `body`, downloaded from `url`, is newer than `build`.
fn freshness(
    url: &str,
    body: &[u8],
    build: Build,
    compare: impl FnOnce(&GithubSource, &str) -> Result<Ancestry, String>,
) -> Result<Freshness, String> {
    if body == build.source.as_bytes() {
        return Ok(Freshness::NotNewer(
            "the source serves this build's patterns".to_owned(),
        ));
    }
    let Some(source) = github_source(url) else {
        return Ok(Freshness::Newer);
    };
    // A build that cannot name its commit is a development build, which is at
    // least as new as anything published.
    let Some(commit) = build.commit else {
        return Ok(Freshness::NotNewer(
            "this build's commit is unknown".to_owned(),
        ));
    };
    Ok(match compare(&source, commit)? {
        Ancestry::Ahead => Freshness::Newer,
        Ancestry::NotAhead(status) => Freshness::NotNewer(format!(
            "{} is {status} relative to this build",
            source.reference
        )),
        Ancestry::UnknownCommit => {
            Freshness::NotNewer("this build's commit is not in the repository".to_owned())
        }
    })
}

/// `https://raw.githubusercontent.com/{owner}/{repo}/{reference}/{path}`, where
/// the reference is one segment or `refs/heads/...` / `refs/tags/...`.
fn github_source(url: &str) -> Option<GithubSource> {
    let path = url.strip_prefix(GITHUB_RAW_HOST)?;
    let segments: Vec<&str> = path.split('/').collect();
    let (reference, rest) = match segments.get(2..)? {
        ["refs", kind @ ("heads" | "tags"), name, rest @ ..] => {
            (format!("refs/{kind}/{name}"), rest)
        }
        [reference, rest @ ..] => ((*reference).to_owned(), rest),
        [] => return None,
    };
    let valid = |segment: &str| !segment.is_empty();
    (valid(segments[0]) && valid(segments[1]) && valid(&reference) && !rest.is_empty()).then(|| {
        GithubSource {
            owner: segments[0].to_owned(),
            repo: segments[1].to_owned(),
            reference,
        }
    })
}

/// Ask GitHub where `source`'s reference stands relative to `commit`.
fn compare_on_github(source: &GithubSource, commit: &str) -> Result<Ancestry, String> {
    #[derive(serde::Deserialize)]
    struct Comparison {
        status: String,
    }

    let url = format!(
        "{GITHUB_API}/repos/{}/{}/compare/{commit}...{}?per_page=1",
        source.owner, source.repo, source.reference
    );
    let response = fetch_agent()
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "vapor-forge")
        .call();
    let mut response = match response {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(404)) => return Ok(Ancestry::UnknownCommit),
        Err(error) => return Err(format!("GitHub comparison failed: {error}")),
    };
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_COMPARE_BYTES)
        .read_to_string()
        .map_err(|error| format!("GitHub comparison read failed: {error}"))?;
    let comparison: Comparison = serde_json::from_str(&body)
        .map_err(|error| format!("GitHub comparison is malformed: {error}"))?;
    Ok(match comparison.status.as_str() {
        "ahead" => Ancestry::Ahead,
        _ => Ancestry::NotAhead(comparison.status),
    })
}

/// Remove the candidate cached from `expanded_url` and every active hotfix for
/// `target`.
fn discard_cached_hotfixes(target: PatternTarget, expanded_url: &str) -> Result<(), String> {
    let candidate = pattern_candidate_path(target, expanded_url)
        .ok_or_else(|| "candidate path is unavailable".to_owned())?;
    let actives = MODULES
        .iter()
        .filter_map(|module| pattern_cache_path(target, module));
    for path in std::iter::once(candidate).chain(actives) {
        remove_cached(&path)?;
    }
    Ok(())
}

fn remove_cached(path: &std::path::Path) -> Result<(), String> {
    with_path_lock(path, || match std::fs::remove_file(path) {
        Ok(()) => {
            info!(path = %path.display(), "online-patterns: dropped cached hotfix");
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{} could not be removed: {error}", path.display())),
    })
}

fn do_fetch(url: &str) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err("hotfix URL must use HTTPS".to_owned());
    }
    let agent = fetch_agent();

    let body = agent
        .get(url)
        .call()
        .map_err(|e| format!("HTTP request failed: {e}"))?
        .body_mut()
        .with_config()
        .limit(MAX_HOTFIX_BYTES)
        .read_to_string()
        .map_err(|e| format!("read body failed: {e}"))?;

    if body.is_empty() {
        return Err("empty response".into());
    }

    Ok(body)
}

fn fetch_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(std::time::Duration::from_millis(CONNECT_TIMEOUT_MS)))
        .timeout_global(Some(std::time::Duration::from_millis(TOTAL_TIMEOUT_MS)))
        .build()
        .new_agent()
}

pub fn pattern_cache_path(target: PatternTarget, module: &str) -> Option<PathBuf> {
    if !matches!(module, "steamclient" | "steamui") {
        return None;
    }
    vapor_forge_core::paths::config_dir()
        .map(|dir| dir.join(active_pattern_file_name(target, module)))
}

pub fn pattern_candidate_path(target: PatternTarget, expanded_url: &str) -> Option<PathBuf> {
    if !expanded_url.starts_with("https://") {
        return None;
    }
    vapor_forge_core::paths::config_dir()
        .map(|dir| dir.join(candidate_pattern_file_name(target, expanded_url)))
}

pub fn validate_and_promote_candidate(
    url_template: &str,
    target: PatternTarget,
    module: &str,
    validate: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<PromotionResult, String> {
    let expanded_url = expand_source_url(url_template, target)?;
    let candidate_path = pattern_candidate_path(target, &expanded_url).ok_or_else(|| {
        "the configuration directory is unavailable; candidate path cannot be resolved".to_owned()
    })?;
    let active_path = pattern_cache_path(target, module)
        .ok_or_else(|| format!("unsupported pattern module {module:?}"))?;
    validate_and_promote_candidate_at(&candidate_path, &active_path, target, validate)
}

fn active_pattern_file_name(target: PatternTarget, module: &str) -> String {
    format!(
        "targets.{}.{}.{}.toml",
        target.architecture.as_str(),
        target.binary_family.as_str(),
        module,
    )
}

fn candidate_pattern_file_name(target: PatternTarget, expanded_url: &str) -> String {
    format!(
        "targets.{}.{}.{}.candidate.toml",
        target.architecture.as_str(),
        target.binary_family.as_str(),
        source_sha256(expanded_url),
    )
}

fn expand_source_url(template: &str, target: PatternTarget) -> Result<String, String> {
    for placeholder in ["{platform}", "{arch}"] {
        if !template.contains(placeholder) {
            return Err(format!("targets_url must contain {placeholder}"));
        }
    }
    // `{family}` is optional: a target file tags family-specific shapes and
    // they are picked at match time, so one file per platform and arch already
    // serves both. A template may still split by family.
    let expanded = template
        .replace("{platform}", target.architecture.platform())
        .replace("{arch}", target.architecture.arch())
        .replace("{family}", target.binary_family.as_str());
    if !expanded.starts_with("https://") {
        return Err("hotfix URL must use HTTPS".to_owned());
    }
    Ok(expanded)
}

fn source_sha256(source: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(source.as_bytes());
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn cache_candidate(
    path: &std::path::Path,
    content: &[u8],
    target: PatternTarget,
) -> Result<bool, String> {
    with_path_lock(path, || {
        let incoming_revision = hotfix_revision(content, target, "downloaded candidate")?;
        let current = match std::fs::read(path) {
            Ok(current) => Some(current),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(format!(
                    "candidate {} could not be read: {error}",
                    path.display()
                ))
            }
        };
        if let Some(current) = current {
            if current == content {
                return Ok(false);
            }
            match hotfix_revision(&current, target, "cached candidate") {
                Ok(current_revision) => check_order(incoming_revision, current_revision, "cached")?,
                Err(error) => {
                    warn!(path = %path.display(), %error, "online-patterns: replacing invalid candidate");
                }
            }
        }
        publish_atomically(path, content)?;
        Ok(true)
    })
}

fn validate_and_promote_candidate_at(
    candidate_path: &std::path::Path,
    active_path: &std::path::Path,
    target: PatternTarget,
    validate: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<PromotionResult, String> {
    with_path_lock(candidate_path, move || {
        let content = match std::fs::read(candidate_path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PromotionResult::NoCandidate);
            }
            Err(error) => {
                return Err(format!(
                    "candidate {} could not be read: {error}",
                    candidate_path.display()
                ));
            }
        };
        let candidate_revision = hotfix_revision(&content, target, "candidate")?;
        with_path_lock(active_path, move || {
            let active = match std::fs::read(active_path) {
                Ok(active) => Some(active),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(format!(
                        "active cache {} could not be read: {error}",
                        active_path.display()
                    ));
                }
            };
            if let Some(active) = active {
                if active == content {
                    return Ok(PromotionResult::AlreadyActive(active_path.to_path_buf()));
                }
                match hotfix_revision(&active, target, "active cache") {
                    Ok(active_revision) => {
                        check_order(candidate_revision, active_revision, "active")?
                    }
                    Err(error) => {
                        warn!(path = %active_path.display(), %error, "online-patterns: replacing invalid active cache");
                    }
                }
            }
            validate(&content)?;
            publish_atomically(active_path, &content)?;
            Ok(PromotionResult::Published(active_path.to_path_buf()))
        })
    })
}

/// Refuse to replace a different copy unless the incoming one is newer. Copies
/// without a revision are not ordered: the latest download is the newest.
fn check_order(incoming: Option<u64>, existing: Option<u64>, kind: &str) -> Result<(), String> {
    match (incoming, existing) {
        (Some(incoming), Some(existing)) if incoming < existing => Err(format!(
            "candidate revision {incoming} is older than {kind} revision {existing}"
        )),
        (Some(incoming), Some(existing)) if incoming == existing => Err(format!(
            "candidate revision {incoming} has different {kind} content"
        )),
        _ => Ok(()),
    }
}

/// Validate `content` as a hotfix for `target` and return its revision, if it
/// declares one.
fn hotfix_revision(
    content: &[u8],
    target: PatternTarget,
    description: &str,
) -> Result<Option<u64>, String> {
    let text = std::str::from_utf8(content)
        .map_err(|error| format!("{description} is not UTF-8: {error}"))?;
    Ok(PatternRegistry::from_hotfix_text(text, target)
        .map_err(|error| format!("invalid {description}: {error}"))?
        .hotfix_revision())
}

fn with_path_lock<T>(
    path: &std::path::Path,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "cache path has no parent directory".to_owned())?;
    std::fs::create_dir_all(parent).map_err(|error| format!("mkdir failed: {error}"))?;
    let lock_path = path_lock_path(path)?;
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| format!("lock {} could not be opened: {error}", lock_path.display()))?;
    lock_file
        .lock_exclusive()
        .map_err(|error| format!("lock {} failed: {error}", lock_path.display()))?;
    let _guard = PathLockGuard(&lock_file);
    operation()
}

fn path_lock_path(path: &std::path::Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "cache path has no parent directory".to_owned())?;
    let file_name = path
        .file_name()
        .ok_or_else(|| "cache path has no file name".to_owned())?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    Ok(parent.join(lock_name))
}

struct PathLockGuard<'a>(&'a std::fs::File);

impl Drop for PathLockGuard<'_> {
    fn drop(&mut self) {
        let _ = FileExt::unlock(self.0);
    }
}

fn publish_atomically(path: &std::path::Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "cache path has no parent directory".to_owned())?;
    std::fs::create_dir_all(parent).map_err(|error| format!("mkdir failed: {error}"))?;

    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "cache path has an invalid file name".to_owned())?;
    let temporary = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        sequence
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| format!("temporary file create failed: {error}"))?;
        file.write_all(content)
            .map_err(|error| format!("temporary file write failed: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("temporary file sync failed: {error}"))?;
        std::fs::rename(&temporary, path)
            .map_err(|error| format!("cache publish failed: {error}"))?;
        // NTFS journals the rename itself; Windows cannot open a directory
        // as a file to flush it.
        #[cfg(unix)]
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("cache directory sync failed: {error}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};
    use vapor_forge_patterns::registry::{PatternArchitecture, PatternTarget, SteamBinaryFamily};

    /// The hotfix architecture of this build, whose shipped table decides
    /// which targets a hotfix may name.
    #[cfg(not(windows))]
    const ARCHITECTURE: PatternArchitecture = PatternArchitecture::X86_64;
    #[cfg(windows)]
    const ARCHITECTURE: PatternArchitecture = PatternArchitecture::Win64;

    const TARGET: PatternTarget = PatternTarget {
        architecture: ARCHITECTURE,
        binary_family: SteamBinaryFamily::SteamRt,
    };

    /// A fixed target for naming URLs and cache files.
    const NAMED: PatternTarget = PatternTarget {
        architecture: PatternArchitecture::X86_64,
        binary_family: SteamBinaryFamily::SteamRt,
    };

    const SOURCE_A: &str = "https://patterns-a.example/x86_64/steamrt.toml";
    const SOURCE_B: &str = "https://patterns-b.example/x86_64/steamrt.toml";

    /// A hotfix without a revision, as the official repository serves them.
    fn unrevisioned(pattern: &str) -> Vec<u8> {
        format!(
            r#"[hotfix]
format = 1
platform = "{platform}"
arch = "{arch}"

[steamclient."CUser::CheckAppOwnership"]
pattern = "{pattern}"
"#,
            platform = ARCHITECTURE.platform(),
            arch = ARCHITECTURE.arch(),
        )
        .into_bytes()
    }

    const OFFICIAL: &str =
        "https://raw.githubusercontent.com/Hintay/vapor-forge/main/res/targets/linux-x86_64.toml";
    const BUILD_COMMIT: &str = "652c8078575296823da813ccac1ca9d7cd60aae2";

    fn build(source: &'static str) -> Build {
        Build {
            source,
            commit: Some(BUILD_COMMIT),
        }
    }

    fn no_comparison(_: &GithubSource, _: &str) -> Result<Ancestry, String> {
        panic!("no comparison expected")
    }

    #[test]
    fn github_raw_urls_name_their_repository_and_reference() {
        assert_eq!(
            github_source(OFFICIAL),
            Some(GithubSource {
                owner: "Hintay".to_owned(),
                repo: "vapor-forge".to_owned(),
                reference: "main".to_owned(),
            })
        );
        assert_eq!(
            github_source(
                "https://raw.githubusercontent.com/a/b/refs/heads/next/res/targets/linux-x86.toml"
            )
            .map(|source| source.reference),
            Some("refs/heads/next".to_owned())
        );
        assert_eq!(
            github_source("https://raw.githubusercontent.com/a/b/main"),
            None
        );
        assert_eq!(
            github_source("https://targets.example/linux-x86_64.toml"),
            None
        );
    }

    #[test]
    fn the_shipped_default_is_judged_by_commit() {
        let default_url = vapor_forge_config::RuntimeConfig::default()
            .runtime
            .targets_url;
        let expanded = expand_source_url(&default_url, TARGET).unwrap();
        assert!(github_source(&expanded).is_some(), "{expanded}");
    }

    #[test]
    fn a_copy_of_the_build_own_patterns_is_not_newer() {
        for url in [OFFICIAL, SOURCE_A] {
            let freshness = freshness(url, b"same", build("same"), no_comparison).unwrap();
            assert!(matches!(freshness, Freshness::NotNewer(_)), "{url}");
        }
    }

    #[test]
    fn other_sources_are_trusted_without_a_comparison() {
        assert_eq!(
            freshness(SOURCE_A, b"published", build("built"), no_comparison),
            Ok(Freshness::Newer)
        );
    }

    #[test]
    fn the_official_copy_is_taken_only_when_its_branch_is_ahead() {
        let judge = |ancestry: fn() -> Result<Ancestry, String>| {
            freshness(OFFICIAL, b"published", build("built"), |source, commit| {
                assert_eq!(source.reference, "main");
                assert_eq!(commit, BUILD_COMMIT);
                ancestry()
            })
        };
        assert_eq!(judge(|| Ok(Ancestry::Ahead)), Ok(Freshness::Newer));
        for ancestry in [
            || Ok(Ancestry::NotAhead("behind".to_owned())),
            || Ok(Ancestry::NotAhead("diverged".to_owned())),
            || Ok(Ancestry::UnknownCommit),
        ] {
            assert!(matches!(judge(ancestry), Ok(Freshness::NotNewer(_))));
        }
        // An unanswered comparison decides nothing, so caches stay as they are.
        assert!(judge(|| Err("rate limited".to_owned())).is_err());
    }

    #[test]
    fn a_build_without_a_commit_takes_no_official_copy() {
        let development = Build {
            source: "built",
            commit: None,
        };
        assert!(matches!(
            freshness(OFFICIAL, b"published", development, no_comparison),
            Ok(Freshness::NotNewer(_))
        ));
    }

    #[test]
    fn unrevisioned_copies_follow_the_latest_download() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let active = directory.path().join("active.toml");
        let first = unrevisioned("AA BB CC");
        let second = unrevisioned("11 22 33");

        assert!(cache_candidate(&candidate, &first, TARGET).unwrap());
        assert!(!cache_candidate(&candidate, &first, TARGET).unwrap());
        validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| Ok(())).unwrap();

        assert!(cache_candidate(&candidate, &second, TARGET).unwrap());
        assert_eq!(
            validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| Ok(())).unwrap(),
            PromotionResult::Published(active.clone())
        );
        assert_eq!(std::fs::read(active).unwrap(), second);
    }

    #[test]
    fn removing_cached_hotfixes_tolerates_missing_files() {
        let directory = tempfile::tempdir().unwrap();
        let cached = directory.path().join("patterns.toml");
        std::fs::write(&cached, unrevisioned("AA BB CC")).unwrap();

        remove_cached(&cached).unwrap();
        assert!(!cached.exists());
        remove_cached(&cached).unwrap();
    }

    fn hotfix(revision: u64, pattern: &str) -> Vec<u8> {
        format!(
            r#"[hotfix]
format = 1
revision = {revision}
platform = "{platform}"
arch = "{arch}"
binary_family = "steamrt"

[steamclient."CUser::CheckAppOwnership"]
pattern = "{pattern}"
"#,
            platform = ARCHITECTURE.platform(),
            arch = ARCHITECTURE.arch(),
        )
        .into_bytes()
    }

    #[test]
    fn url_template_selects_platform_arch_and_family() {
        let url = expand_source_url(
            "https://targets.example/{platform}/{arch}/{family}.toml",
            NAMED,
        )
        .unwrap();
        assert_eq!(url, "https://targets.example/linux/x86_64/steamrt.toml");
    }

    #[test]
    fn url_template_requires_platform_arch_and_https() {
        // A hard-coded target would feed 64-bit offsets to a 32-bit client, or
        // Linux patterns to a Windows client.
        assert!(expand_source_url("https://targets.example/linux-x86_64.toml", TARGET).is_err());
        assert!(expand_source_url("https://targets.example/linux-{arch}.toml", TARGET).is_err());
        assert!(
            expand_source_url("https://targets.example/{platform}-x86_64.toml", TARGET).is_err()
        );
        assert!(
            expand_source_url("http://targets.example/{platform}-{arch}.toml", TARGET).is_err()
        );
    }

    #[test]
    fn url_template_may_omit_family() {
        // One file per platform and arch is the normal layout: family-specific
        // shapes are tagged inside it, so demanding {family} would force two
        // byte-identical files.
        let expanded = expand_source_url(
            "https://targets.example/targets/{platform}-{arch}.toml",
            NAMED,
        )
        .unwrap();
        assert_eq!(
            expanded,
            "https://targets.example/targets/linux-x86_64.toml"
        );
    }

    #[test]
    fn shipped_default_url_satisfies_its_own_contract() {
        let default_url = vapor_forge_config::RuntimeConfig::default()
            .runtime
            .targets_url;
        assert!(
            !default_url.is_empty(),
            "online pattern hotfixes ship enabled"
        );

        for (architecture, expected) in [
            (PatternArchitecture::X86, "res/targets/linux-x86.toml"),
            (PatternArchitecture::X86_64, "res/targets/linux-x86_64.toml"),
            (
                PatternArchitecture::LinuxArm64,
                "res/targets/linux-arm64.toml",
            ),
            (
                PatternArchitecture::MacosArm64,
                "res/targets/macos-arm64.toml",
            ),
            (
                PatternArchitecture::Win64,
                "res/targets/windows-x86_64.toml",
            ),
        ] {
            let target = PatternTarget {
                architecture,
                binary_family: SteamBinaryFamily::SteamRt,
            };
            let expanded = expand_source_url(&default_url, target)
                .expect("the default we ship must pass our own validation");
            assert!(expanded.starts_with("https://"));
            assert!(
                expanded.ends_with(expected),
                "{expanded} should end with {expected}"
            );
        }
    }

    #[test]
    fn fetch_transport_rejects_non_https_redirects() {
        assert!(fetch_agent().config().https_only());
    }

    #[test]
    fn atomic_publish_replaces_the_complete_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("targets.linux-x86_64.steamrt.toml");
        std::fs::write(&path, b"old").unwrap();

        publish_atomically(&path, b"new content").unwrap();

        assert_eq!(std::fs::read(path).unwrap(), b"new content");
    }

    #[test]
    fn candidate_isolated_by_source_while_active_is_source_independent() {
        let candidate_a = candidate_pattern_file_name(NAMED, SOURCE_A);
        let candidate_b = candidate_pattern_file_name(NAMED, SOURCE_B);
        assert_ne!(candidate_a, candidate_b);
        assert!(candidate_a.starts_with("targets.linux-x86_64.steamrt."));
        assert!(candidate_a.ends_with(".candidate.toml"));
        assert_eq!(
            candidate_a.len(),
            "targets.linux-x86_64.steamrt.".len() + 64 + ".candidate.toml".len()
        );
        assert_eq!(
            active_pattern_file_name(NAMED, "steamui"),
            "targets.linux-x86_64.steamrt.steamui.toml"
        );
    }

    #[test]
    fn active_cache_is_isolated_by_module() {
        assert_ne!(
            active_pattern_file_name(TARGET, "steamclient"),
            active_pattern_file_name(TARGET, "steamui")
        );
    }

    #[test]
    fn cache_namespaces_cover_every_architecture_and_family() {
        let targets = [
            PatternTarget {
                architecture: PatternArchitecture::X86,
                binary_family: SteamBinaryFamily::Ordinary,
            },
            PatternTarget {
                architecture: PatternArchitecture::X86,
                binary_family: SteamBinaryFamily::SteamRt,
            },
            PatternTarget {
                architecture: PatternArchitecture::X86_64,
                binary_family: SteamBinaryFamily::Ordinary,
            },
            PatternTarget {
                architecture: PatternArchitecture::X86_64,
                binary_family: SteamBinaryFamily::SteamRt,
            },
        ];
        let active_names = targets
            .iter()
            .map(|target| active_pattern_file_name(*target, "steamclient"))
            .collect::<BTreeSet<_>>();
        let candidate_names = targets
            .iter()
            .map(|target| candidate_pattern_file_name(*target, SOURCE_A))
            .collect::<BTreeSet<_>>();

        assert_eq!(active_names.len(), targets.len());
        assert_eq!(candidate_names.len(), targets.len());
    }

    #[test]
    fn rejected_candidate_does_not_replace_active() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let active = directory.path().join("active.toml");
        let candidate_content = hotfix(2, "AA BB CC");
        let active_content = hotfix(1, "11 22 33");
        std::fs::write(&candidate, &candidate_content).unwrap();
        std::fs::write(&active, &active_content).unwrap();

        let result = validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| {
            Err("semantic rejection".to_owned())
        });

        assert_eq!(result.unwrap_err(), "semantic rejection");
        assert_eq!(std::fs::read(active).unwrap(), active_content);
    }

    #[test]
    fn unchanged_active_is_validated_only_by_the_active_loader() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let active = directory.path().join("active.toml");
        let content = hotfix(1, "AA BB CC");
        std::fs::write(&candidate, &content).unwrap();
        std::fs::write(&active, &content).unwrap();

        let result = validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| {
            panic!("unchanged candidate must not be revalidated before active loading")
        })
        .unwrap();

        assert_eq!(result, PromotionResult::AlreadyActive(active));
    }

    #[test]
    fn module_active_files_are_promoted_independently() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let steamclient = directory.path().join("steamclient.toml");
        let steamui = directory.path().join("steamui.toml");
        let content = hotfix(1, "AA BB CC");
        std::fs::write(&candidate, &content).unwrap();

        validate_and_promote_candidate_at(&candidate, &steamclient, TARGET, |_| Ok(())).unwrap();

        assert_eq!(std::fs::read(steamclient).unwrap(), content);
        assert!(!steamui.exists());
    }

    #[test]
    fn candidate_revision_is_monotonic() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let revision_two = hotfix(2, "AA BB CC");

        assert!(cache_candidate(&candidate, &revision_two, TARGET).unwrap());
        assert!(!cache_candidate(&candidate, &revision_two, TARGET).unwrap());

        let same_revision =
            cache_candidate(&candidate, &hotfix(2, "11 22 33"), TARGET).unwrap_err();
        assert!(same_revision.contains("different cached content"));

        let older = cache_candidate(&candidate, &hotfix(1, "44 55 66"), TARGET).unwrap_err();
        assert!(older.contains("older than cached revision 2"));

        let revision_three = hotfix(3, "77 88 99");
        assert!(cache_candidate(&candidate, &revision_three, TARGET).unwrap());
        assert_eq!(std::fs::read(candidate).unwrap(), revision_three);
    }

    #[test]
    fn promotion_revision_is_monotonic() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let active = directory.path().join("active.toml");
        let active_content = hotfix(2, "AA BB CC");
        std::fs::write(&active, &active_content).unwrap();

        std::fs::write(&candidate, hotfix(1, "11 22 33")).unwrap();
        let older =
            validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| Ok(())).unwrap_err();
        assert!(older.contains("older than active revision 2"));

        std::fs::write(&candidate, hotfix(2, "44 55 66")).unwrap();
        let same_revision =
            validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| Ok(())).unwrap_err();
        assert!(same_revision.contains("different active content"));

        let newer_content = hotfix(3, "77 88 99");
        std::fs::write(&candidate, &newer_content).unwrap();
        let result =
            validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| Ok(())).unwrap();
        assert_eq!(result, PromotionResult::Published(active.clone()));
        assert_eq!(std::fs::read(active).unwrap(), newer_content);
    }

    #[test]
    fn source_switch_reads_only_the_selected_candidate() {
        let directory = tempfile::tempdir().unwrap();
        let source_a = directory
            .path()
            .join(candidate_pattern_file_name(TARGET, SOURCE_A));
        let source_b = directory
            .path()
            .join(candidate_pattern_file_name(TARGET, SOURCE_B));
        let active = directory.path().join("active.toml");
        std::fs::write(&source_a, hotfix(1, "AA BB CC")).unwrap();

        let result =
            validate_and_promote_candidate_at(&source_b, &active, TARGET, |_| Ok(())).unwrap();
        assert_eq!(result, PromotionResult::NoCandidate);
        assert!(!active.exists());

        let source_b_content = hotfix(2, "11 22 33");
        std::fs::write(&source_b, &source_b_content).unwrap();
        validate_and_promote_candidate_at(&source_b, &active, TARGET, |_| Ok(())).unwrap();
        assert_eq!(std::fs::read(active).unwrap(), source_b_content);
    }

    #[test]
    fn missing_selected_candidate_keeps_existing_active_cache() {
        let directory = tempfile::tempdir().unwrap();
        let selected = directory
            .path()
            .join(candidate_pattern_file_name(TARGET, SOURCE_B));
        let active = directory.path().join("active.toml");
        let active_content = hotfix(4, "AA BB CC");
        std::fs::write(&active, &active_content).unwrap();

        let result =
            validate_and_promote_candidate_at(&selected, &active, TARGET, |_| Ok(())).unwrap();

        assert_eq!(result, PromotionResult::NoCandidate);
        assert_eq!(std::fs::read(active).unwrap(), active_content);
    }

    #[test]
    fn wrong_architecture_candidate_does_not_replace_active_cache() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let active = directory.path().join("active.toml");
        let active_content = hotfix(1, "AA BB CC");
        let wrong_architecture = String::from_utf8(hotfix(2, "11 22 33")).unwrap().replace(
            &format!(
                "platform = \"{}\"\narch = \"{}\"",
                ARCHITECTURE.platform(),
                ARCHITECTURE.arch()
            ),
            "platform = \"linux\"\narch = \"x86\"",
        );
        std::fs::write(&candidate, wrong_architecture).unwrap();
        std::fs::write(&active, &active_content).unwrap();

        let error = validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| {
            panic!("wrong target must be rejected before semantic validation")
        })
        .unwrap_err();

        assert!(error.contains("hotfix target is linux-x86/steamrt"));
        assert_eq!(std::fs::read(active).unwrap(), active_content);
    }

    #[test]
    fn candidate_update_waits_for_validation_and_publication() {
        let directory = tempfile::tempdir().unwrap();
        let candidate = directory.path().join("candidate.toml");
        let active = directory.path().join("active.toml");
        let first = hotfix(1, "AA BB CC");
        let second = hotfix(2, "11 22 33");
        std::fs::write(&candidate, &first).unwrap();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        std::thread::scope(|scope| {
            let entered_for_validation = Arc::clone(&entered);
            let release_validation = Arc::clone(&release);
            let validation_candidate = candidate.clone();
            let validation_active = active.clone();
            let validation_content = first.clone();
            let validation = scope.spawn(move || {
                validate_and_promote_candidate_at(
                    &validation_candidate,
                    &validation_active,
                    TARGET,
                    |content| {
                        assert_eq!(content, validation_content);
                        entered_for_validation.wait();
                        release_validation.wait();
                        Ok(())
                    },
                )
                .unwrap();
            });
            entered.wait();

            let update_candidate = candidate.clone();
            let update_content = second.clone();
            let update = scope.spawn(move || {
                cache_candidate(&update_candidate, &update_content, TARGET).unwrap()
            });
            release.wait();
            validation.join().unwrap();
            assert!(update.join().unwrap());
        });

        assert_eq!(std::fs::read(&active).unwrap(), first);
        assert_eq!(std::fs::read(&candidate).unwrap(), second);
        validate_and_promote_candidate_at(&candidate, &active, TARGET, |_| Ok(())).unwrap();
        assert_eq!(std::fs::read(active).unwrap(), second);
    }

    #[test]
    fn different_sources_share_the_active_revision_lock() {
        let directory = tempfile::tempdir().unwrap();
        let high_candidate = directory.path().join("high.candidate.toml");
        let low_candidate = directory.path().join("low.candidate.toml");
        let active = directory.path().join("active.toml");
        let initial = hotfix(1, "AA BB CC");
        let low = hotfix(2, "11 22 33");
        let high = hotfix(3, "44 55 66");
        std::fs::write(&active, initial).unwrap();
        std::fs::write(&low_candidate, low).unwrap();
        std::fs::write(&high_candidate, &high).unwrap();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        std::thread::scope(|scope| {
            let high_active = active.clone();
            let entered_high = Arc::clone(&entered);
            let release_high = Arc::clone(&release);
            let high_promotion = scope.spawn(move || {
                validate_and_promote_candidate_at(&high_candidate, &high_active, TARGET, |_| {
                    entered_high.wait();
                    release_high.wait();
                    Ok(())
                })
                .unwrap()
            });
            entered.wait();

            let low_active = active.clone();
            let low_promotion = scope.spawn(move || {
                validate_and_promote_candidate_at(&low_candidate, &low_active, TARGET, |_| {
                    panic!("older candidate must be rejected before semantic validation")
                })
            });
            release.wait();

            assert_eq!(
                high_promotion.join().unwrap(),
                PromotionResult::Published(active.clone())
            );
            let error = low_promotion.join().unwrap().unwrap_err();
            assert!(error.contains("older than active revision 3"));
        });

        assert_eq!(std::fs::read(active).unwrap(), high);
    }
}
