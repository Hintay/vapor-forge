//! Per-user directories vapor-forge reads and writes.
//!
//! On Unix the configuration lives in `~/.config/vapor-forge` and durable data
//! in `$XDG_DATA_HOME/vapor-forge` (`~/.local/share/vapor-forge`). On Windows
//! they are `%APPDATA%\vapor-forge` and `%LOCALAPPDATA%\vapor-forge`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The user's home directory: `HOME` on Unix, `USERPROFILE` on Windows.
pub fn home_dir() -> Option<PathBuf> {
    home_env().map(PathBuf::from)
}

/// The vapor-forge configuration directory.
pub fn config_dir() -> Option<PathBuf> {
    config_base().map(|base| config_dir_in(&base))
}

/// The configuration directory under `base`, which is the home directory on
/// Unix and `%APPDATA%` on Windows (see [`config_base`]).
pub fn config_dir_in(base: &Path) -> PathBuf {
    if cfg!(windows) {
        base.join("vapor-forge")
    } else {
        base.join(".config").join("vapor-forge")
    }
}

/// The directory [`config_dir`] is resolved under.
pub fn config_base() -> Option<PathBuf> {
    if cfg!(windows) {
        non_empty_env("APPDATA").map(PathBuf::from)
    } else {
        home_dir()
    }
}

/// The vapor-forge directory for durable data such as the sync journal.
pub fn data_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        return non_empty_env("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join("vapor-forge"));
    }
    if let Some(root) = non_empty_env("XDG_DATA_HOME") {
        return Some(PathBuf::from(root).join("vapor-forge"));
    }
    home_dir().map(|home| home.join(".local").join("share").join("vapor-forge"))
}

/// Expand a leading `~/` (or `~\` on Windows) to the home directory.
pub fn expand_home(path: &str) -> PathBuf {
    let rest = path
        .strip_prefix("~/")
        .or_else(|| cfg!(windows).then(|| path.strip_prefix("~\\")).flatten());
    match (rest, home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

fn home_env() -> Option<OsString> {
    if cfg!(windows) {
        non_empty_env("USERPROFILE")
    } else {
        non_empty_env("HOME")
    }
}

fn non_empty_env(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_dir_in_follows_the_platform_layout() {
        let base = Path::new("base");
        let expected = if cfg!(windows) {
            base.join("vapor-forge")
        } else {
            base.join(".config").join("vapor-forge")
        };
        assert_eq!(config_dir_in(base), expected);
    }

    #[test]
    fn expand_home_leaves_other_paths_alone() {
        assert_eq!(expand_home("relative/dir"), PathBuf::from("relative/dir"));
        assert_eq!(expand_home("~other"), PathBuf::from("~other"));
    }

    #[test]
    fn expand_home_uses_the_home_directory() {
        if let Some(home) = home_dir() {
            assert_eq!(expand_home("~/scripts"), home.join("scripts"));
        }
    }
}
