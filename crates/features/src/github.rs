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

/// The latest published release, excluding drafts and prereleases.
#[derive(Clone, Debug, serde::Deserialize)]
pub(crate) struct Release {
    pub tag_name: String,
    pub html_url: String,
    /// The release notes, in Markdown.
    #[serde(default)]
    pub body: Option<String>,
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

/// The repository's latest release, or `None` when it has none.
pub(crate) fn latest_release(owner: &str, repo: &str) -> Result<Option<Release>, String> {
    let url = format!("{API}/repos/{owner}/{repo}/releases/latest");
    get_json(&url, MAX_RELEASE_BYTES)
        .map_err(|error| format!("GitHub release query failed: {error}"))
}

/// Download a file of at most `limit` bytes.
pub(crate) fn download(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    // The reader's limit rejects a body that ends exactly at it, so it is set
    // one byte higher and the length checked here.
    let data = agent_with(DOWNLOAD_TIMEOUT)
        .get(url)
        .header("User-Agent", "vapor-forge")
        .call()
        .map_err(|error| error.to_string())?
        .body_mut()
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
