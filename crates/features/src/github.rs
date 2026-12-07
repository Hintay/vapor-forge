//! Minimal GitHub access shared by the online hotfix fetch and the update check.

use std::time::Duration;

const API: &str = "https://api.github.com";
const CONNECT_TIMEOUT: Duration = Duration::from_millis(3000);
const TOTAL_TIMEOUT: Duration = Duration::from_millis(8000);
/// A release file is several megabytes, so its download gets its own budget.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
/// A comparison lists the changed files with their patches, so it can run to a
/// few megabytes when the head is far ahead.
const MAX_COMPARE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RELEASE_BYTES: u64 = 1024 * 1024;
/// Releases listed when pre-releases count; the newest comes first.
const RELEASE_PAGE: usize = 10;
const MAX_RELEASE_LIST_BYTES: u64 = RELEASE_PAGE as u64 * MAX_RELEASE_BYTES;

/// The repository Vapor Forge is published from.
pub(crate) const OWNER: &str = "Hintay";
pub(crate) const REPO: &str = "vapor-forge";

/// HTTPS-only agent with short timeouts.
pub(crate) fn agent() -> ureq::Agent {
    agent_with(TOTAL_TIMEOUT)
}

fn agent_with(total: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(total))
        .build()
        .new_agent()
}

/// Where a head reference stands relative to a base commit.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Ancestry {
    Ahead,
    /// `behind`, `identical` or `diverged`.
    NotAhead(String),
    /// The repository does not have one of the two references.
    Unknown,
}

/// A published release.
#[derive(Clone, Debug, serde::Deserialize)]
pub(crate) struct Release {
    pub tag_name: String,
    pub html_url: String,
    /// The release notes, in Markdown.
    #[serde(default)]
    pub body: Option<String>,
}

/// This build's release tag, when it was built for one.
pub(crate) const BUILD_VERSION: Option<&str> = option_env!("VAPOR_FORGE_BUILD_VERSION");

/// Whether release `tag`, whose commit stands at `ancestry` from this
/// build's, updates the build tagged `version`: its commit is ahead, or it
/// is a full release made from the commit of this pre-release build.
pub(crate) fn updates(ancestry: &Ancestry, version: Option<&str>, tag: &str) -> bool {
    match ancestry {
        Ancestry::Ahead => true,
        Ancestry::NotAhead(status) => {
            status == "identical"
                && !tag.contains('-')
                && version.is_some_and(|version| version.contains('-'))
        }
        Ancestry::Unknown => false,
    }
}

/// Ask GitHub where `head` stands relative to `base`.
pub(crate) fn compare(owner: &str, repo: &str, base: &str, head: &str) -> Result<Ancestry, String> {
    #[derive(serde::Deserialize)]
    struct Comparison {
        status: String,
    }

    let url = format!("{API}/repos/{owner}/{repo}/compare/{base}...{head}?per_page=1");
    let Some(comparison) = get_json::<Comparison>(&url, MAX_COMPARE_BYTES)
        .map_err(|error| format!("GitHub comparison failed: {error}"))?
    else {
        return Ok(Ancestry::Unknown);
    };
    Ok(match comparison.status.as_str() {
        "ahead" => Ancestry::Ahead,
        _ => Ancestry::NotAhead(comparison.status),
    })
}

/// The repository's latest release, excluding drafts and pre-releases, or
/// `None` when it has none.
pub(crate) fn latest_release(owner: &str, repo: &str) -> Result<Option<Release>, String> {
    let url = format!("{API}/repos/{owner}/{repo}/releases/latest");
    get_json(&url, MAX_RELEASE_BYTES)
        .map_err(|error| format!("GitHub release query failed: {error}"))
}

/// The repository's newest releases, newest first, pre-releases included
/// and drafts excluded.
pub(crate) fn newest_releases(owner: &str, repo: &str) -> Result<Vec<Release>, String> {
    let url = format!("{API}/repos/{owner}/{repo}/releases?per_page={RELEASE_PAGE}");
    let listed: Option<Vec<ListedRelease>> = get_json(&url, MAX_RELEASE_LIST_BYTES)
        .map_err(|error| format!("GitHub release query failed: {error}"))?;
    Ok(published(listed.unwrap_or_default()))
}

/// A release as the release list gives it.
#[derive(serde::Deserialize)]
struct ListedRelease {
    #[serde(flatten)]
    release: Release,
    #[serde(default)]
    draft: bool,
}

/// The releases of a list that are not drafts, in list order.
fn published(listed: Vec<ListedRelease>) -> Vec<Release> {
    listed
        .into_iter()
        .filter(|listed| !listed.draft)
        .map(|listed| listed.release)
        .collect()
}

/// Download a file of at most `limit` bytes.
pub(crate) fn download(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut response = agent_with(DOWNLOAD_TIMEOUT)
        .get(url)
        .header("User-Agent", "vapor-forge")
        .call()
        .map_err(|error| error.to_string())?;
    read_at_most(response.body_mut(), limit)
}

/// Files at least this large are fetched in concurrent ranges.
const SEGMENT_BYTES: u64 = 1024 * 1024;
const MAX_SEGMENTS: u64 = 8;
const SEGMENT_ATTEMPTS: usize = 3;

/// Download a file of exactly `size` bytes, in concurrent ranges when it is
/// large. The first range follows the redirect to the storage host, and the
/// rest go there directly; a server that ignores ranges sends the whole file
/// in that first response.
pub(crate) fn download_sized(url: &str, size: u64) -> Result<Vec<u8>, String> {
    let segments = size.div_ceil(SEGMENT_BYTES).clamp(1, MAX_SEGMENTS);
    if segments == 1 {
        return download(url, size);
    }
    let ranges = split(size, segments);
    let agent = agent_with(DOWNLOAD_TIMEOUT);
    let (first, location) = match fetch_first(&agent, url, ranges[0], size)? {
        First::Whole(data) => return Ok(data),
        First::Range(data, location) => (data, location),
    };
    let rest: Vec<Result<Vec<u8>, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = ranges[1..]
            .iter()
            .map(|&range| {
                let (agent, location) = (&agent, location.as_str());
                scope.spawn(move || fetch_range_retrying(agent, location, range, size))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("a download thread panicked".to_owned()))
            })
            .collect()
    });
    let mut data = Vec::with_capacity(size as usize);
    data.extend_from_slice(&first);
    drop(first);
    for part in rest {
        data.extend_from_slice(&part?);
    }
    Ok(data)
}

enum First {
    Whole(Vec<u8>),
    Range(Vec<u8>, String),
}

/// `segments` contiguous inclusive ranges covering `size` bytes.
fn split(size: u64, segments: u64) -> Vec<(u64, u64)> {
    let step = size.div_ceil(segments);
    (0..segments)
        .map(|index| index * step)
        .take_while(|&start| start < size)
        .map(|start| (start, (start + step).min(size) - 1))
        .collect()
}

fn fetch_first(
    agent: &ureq::Agent,
    url: &str,
    range: (u64, u64),
    size: u64,
) -> Result<First, String> {
    let mut response = agent
        .get(url)
        .header("User-Agent", "vapor-forge")
        .header("Range", format!("bytes={}-{}", range.0, range.1))
        .call()
        .map_err(|error| error.to_string())?;
    if response.status() == 200 {
        return read_exact(response.body_mut(), size).map(First::Whole);
    }
    use ureq::ResponseExt;
    let location = response.get_uri().to_string();
    let data = read_range(&mut response, range, size)?;
    Ok(First::Range(data, location))
}

fn fetch_range_retrying(
    agent: &ureq::Agent,
    url: &str,
    range: (u64, u64),
    size: u64,
) -> Result<Vec<u8>, String> {
    let mut last = String::new();
    for _ in 0..SEGMENT_ATTEMPTS {
        let result = agent
            .get(url)
            .header("User-Agent", "vapor-forge")
            .header("Range", format!("bytes={}-{}", range.0, range.1))
            .call()
            .map_err(|error| error.to_string())
            .and_then(|mut response| read_range(&mut response, range, size));
        match result {
            Ok(data) => return Ok(data),
            Err(error) => last = error,
        }
    }
    Err(format!("bytes {}-{}: {last}", range.0, range.1))
}

/// The body of a 206 response for exactly `range` of a `size`-byte file.
fn read_range(
    response: &mut ureq::http::Response<ureq::Body>,
    range: (u64, u64),
    size: u64,
) -> Result<Vec<u8>, String> {
    let expected = format!("bytes {}-{}/{size}", range.0, range.1);
    let content_range = response
        .headers()
        .get("Content-Range")
        .and_then(|value| value.to_str().ok());
    if response.status() != 206 || content_range != Some(expected.as_str()) {
        return Err(format!(
            "unexpected range response {} {:?}",
            response.status(),
            content_range
        ));
    }
    read_exact(response.body_mut(), range.1 - range.0 + 1)
}

fn read_exact(body: &mut ureq::Body, length: u64) -> Result<Vec<u8>, String> {
    let data = read_at_most(body, length)?;
    if data.len() as u64 != length {
        return Err(format!("expected {length} bytes, got {}", data.len()));
    }
    Ok(data)
}

fn read_at_most(body: &mut ureq::Body, limit: u64) -> Result<Vec<u8>, String> {
    // The reader's limit rejects a body that ends exactly at it, so it is set
    // one byte higher and the length checked here.
    let data = body
        .with_config()
        .limit(limit.saturating_add(1))
        .read_to_vec()
        .map_err(|error| format!("read failed: {error}"))?;
    if data.len() as u64 > limit {
        return Err(format!("larger than {limit} bytes"));
    }
    Ok(data)
}

/// The release tagged `tag`, or `None` when there is none.
pub(crate) fn release_by_tag(
    owner: &str,
    repo: &str,
    tag: &str,
) -> Result<Option<Release>, String> {
    let url = format!("{API}/repos/{owner}/{repo}/releases/tags/{tag}");
    get_json(&url, MAX_RELEASE_BYTES)
        .map_err(|error| format!("GitHub release query failed: {error}"))
}

/// GET a JSON document; a 404 is `None`.
fn get_json<T: serde::de::DeserializeOwned>(url: &str, limit: u64) -> Result<Option<T>, String> {
    let response = agent()
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "vapor-forge")
        .call();
    let mut response = match response {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(404)) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let body = response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_string()
        .map_err(|error| format!("read failed: {error}"))?;
    serde_json::from_str(&body)
        .map(Some)
        .map_err(|error| format!("malformed response: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_release_of_a_pre_release_commit_updates_it() {
        let identical = Ancestry::NotAhead("identical".to_owned());
        assert!(updates(&Ancestry::Ahead, None, "v0.3.0-beta.2"));
        assert!(updates(&identical, Some("v0.3.0-beta.1"), "v0.3.0"));
        assert!(!updates(&identical, Some("v0.3.0"), "v0.3.0"));
        assert!(!updates(&identical, Some("v0.3.0-beta.1"), "v0.3.0-beta.2"));
        assert!(!updates(&identical, None, "v0.3.0"));
        let behind = Ancestry::NotAhead("behind".to_owned());
        assert!(!updates(&behind, Some("v0.3.0-beta.1"), "v0.3.0"));
        assert!(!updates(&Ancestry::Unknown, None, "v0.3.0"));
    }

    #[test]
    fn non_draft_releases_count_with_pre_releases() {
        let listed: Vec<ListedRelease> = serde_json::from_str(
            r#"[
                {"tag_name": "v0.4.0", "html_url": "u4", "draft": true, "prerelease": false},
                {"tag_name": "v0.3.0-beta.1", "html_url": "u3", "body": "notes", "draft": false, "prerelease": true},
                {"tag_name": "v0.2.0", "html_url": "u2", "draft": false, "prerelease": false}
            ]"#,
        )
        .unwrap();
        let releases = published(listed);
        let tags: Vec<&str> = releases
            .iter()
            .map(|release| release.tag_name.as_str())
            .collect();
        assert_eq!(tags, ["v0.3.0-beta.1", "v0.2.0"]);
        assert_eq!(releases[0].body.as_deref(), Some("notes"));
        assert!(published(Vec::new()).is_empty());
    }

    #[test]
    fn ranges_cover_the_file_without_gaps() {
        for (size, segments) in [(10, 3), (8 * SEGMENT_BYTES + 1, 8), (9, 8), (2, 2)] {
            let ranges = split(size, segments);
            assert_eq!(ranges[0].0, 0);
            assert_eq!(ranges.last().unwrap().1, size - 1);
            for pair in ranges.windows(2) {
                assert_eq!(pair[0].1 + 1, pair[1].0, "{size}/{segments}");
            }
            assert!(ranges.len() as u64 <= segments);
        }
    }
}
