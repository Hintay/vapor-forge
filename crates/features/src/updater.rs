//! In-client update from a signed release manifest.
//!
//! A release publishes every installed file as its own asset next to
//! `vapor-forge-manifest.toml`, which lists each file's install path, size and
//! SHA-256, and an ML-DSA-87 signature over that manifest. The manifest is taken
//! only when the signature verifies against the key compiled into this build,
//! it names the release being installed, and its signed commit is ahead of the
//! commit this build was made from, so an older release cannot be passed off
//! under a newer tag. Files are downloaded beside their
//! targets and checked before anything is replaced; the running process keeps
//! its mapping, so the update takes effect when Steam next starts.

use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use vapor_forge_targets::registry::EMBEDDED_COMMIT;

use crate::github;

/// The install layout this build can update in place. A release with another
/// layout needs the installer.
pub const LAYOUT: u32 = 1;
const MANIFEST: &str = "vapor-forge-manifest.toml";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 8 * 1024;
const STAGED_SUFFIX: &str = ".vf-new";
const REPLACED_SUFFIX: &str = ".vf-old";
/// The per-architecture library directories of a Linux installation.
const LINUX_ARCHES: [&str; 3] = ["i686", "x86_64", "aarch64"];
/// The raw ML-DSA-87 public key that release manifests are signed against.
const PUBLIC_KEY_HEX: &str = include_str!("../../../res/release-signing.pub");
const PUBLIC_KEY_LEN: usize = 2592;

/// The manifest key for the files this build installs.
#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
const PLATFORM: &str = "linux";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const PLATFORM: &str = "linux-arm64";
#[cfg(target_os = "macos")]
const PLATFORM: &str = "macos";
#[cfg(windows)]
const PLATFORM: &str = "windows-x86_64";

#[derive(Debug, serde::Deserialize)]
struct Manifest {
    format: u32,
    version: String,
    commit: String,
    layout: u32,
    #[serde(default)]
    files: Vec<ManifestFile>,
}

#[derive(Debug, serde::Deserialize)]
struct ManifestFile {
    platform: String,
    path: String,
    asset: String,
    size: u64,
    sha256: String,
}

/// What a release offers this installation.
#[derive(Debug)]
pub enum Prepared {
    /// Every file is downloaded and checked beside its target.
    Staged(Staged),
    /// The release cannot be applied in place; the reason says why.
    NeedsInstaller(String),
}

/// Downloaded files waiting to replace their targets.
#[derive(Debug)]
pub struct Staged {
    version: String,
    root: PathBuf,
    files: Vec<PathBuf>,
}

impl Staged {
    pub fn version(&self) -> &str {
        &self.version
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        for target in &self.files {
            let _ = std::fs::remove_file(with_suffix(target, STAGED_SUFFIX));
        }
    }
}

/// Download and check release `tag` for the installation whose library lives
/// in `library_dir`.
pub fn prepare(tag: &str, library_dir: &Path) -> Result<Prepared, String> {
    if !plain_tag(tag) {
        return Err(format!("release tag {tag:?} is not a plain name"));
    }
    let base = EMBEDDED_COMMIT.ok_or_else(|| "this build's commit is unknown".to_owned())?;
    prepare_with(
        tag,
        library_dir,
        &public_key()?,
        |asset, size| download(tag, asset, size),
        |commit| {
            github::compare(github::OWNER, github::REPO, base, commit)
                .map(|ancestry| github::updates(&ancestry, github::BUILD_VERSION, tag))
        },
    )
}

/// Download and check release `tag` like [`prepare`], whether or not it
/// updates this build. Debug builds use it to exercise an update in place.
#[cfg(debug_assertions)]
pub fn prepare_any(tag: &str, library_dir: &Path) -> Result<Prepared, String> {
    if !plain_tag(tag) {
        return Err(format!("release tag {tag:?} is not a plain name"));
    }
    prepare_with(
        tag,
        library_dir,
        &public_key()?,
        |asset, size| download(tag, asset, size),
        |_| Ok(true),
    )
}

/// Replace the installed files with the staged ones.
pub fn apply(mut staged: Staged) -> Result<(), String> {
    let files = std::mem::take(&mut staged.files);
    for (index, target) in files.iter().enumerate() {
        if let Err(error) = replace(target) {
            // Leave the files not yet replaced staged for removal.
            staged.files = files[index..].to_vec();
            return Err(format!("{}: {error}", target.display()));
        }
    }
    seal(&staged.root)
}

/// Remove files a previous update left behind.
pub fn clean_leftovers(library_dir: &Path) {
    clean_directory(library_dir);
    // A Linux update also stages files in the other architecture's directory.
    if !cfg!(target_os = "linux") {
        return;
    }
    let Some(root) = install_root(library_dir) else {
        return;
    };
    for arch in LINUX_ARCHES {
        let directory = root.join(arch);
        if directory != library_dir {
            clean_directory(&directory);
        }
    }
}

fn clean_directory(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(STAGED_SUFFIX) || name.ends_with(REPLACED_SUFFIX) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn prepare_with(
    tag: &str,
    library_dir: &Path,
    key: &[u8],
    fetch: impl Fn(&str, Size) -> Result<Vec<u8>, String>,
    is_newer: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<Prepared, String> {
    let manifest = fetch(MANIFEST, Size::AtMost(MAX_MANIFEST_BYTES))?;
    let signature = fetch(
        &format!("{MANIFEST}.sig"),
        Size::AtMost(MAX_SIGNATURE_BYTES),
    )?;
    verify(key, &manifest, &signature)?;
    let manifest: Manifest = std::str::from_utf8(&manifest)
        .map_err(|_| "the manifest is not UTF-8".to_owned())
        .and_then(|text| toml::from_str(text).map_err(|error| error.to_string()))?;
    if manifest.format != 1 {
        return Err(format!(
            "manifest format {} is unsupported",
            manifest.format
        ));
    }
    if manifest.version != tag {
        return Err(format!(
            "the manifest is for {}, not {tag}",
            manifest.version
        ));
    }
    if !(manifest.commit.len() == 40
        && manifest.commit.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(format!(
            "the manifest commit {:?} is malformed",
            manifest.commit
        ));
    }
    if !is_newer(&manifest.commit)? {
        return Err(format!(
            "{tag} was built from {}, which does not update this build",
            manifest.commit
        ));
    }
    if manifest.layout != LAYOUT {
        return Ok(Prepared::NeedsInstaller(format!(
            "{tag} uses install layout {}, this installation has {LAYOUT}",
            manifest.layout
        )));
    }
    let files: Vec<&ManifestFile> = manifest
        .files
        .iter()
        .filter(|file| file.platform == PLATFORM)
        .collect();
    if files.is_empty() {
        return Ok(Prepared::NeedsInstaller(format!(
            "{tag} has no files for {PLATFORM}"
        )));
    }
    let Some(root) = install_root(library_dir) else {
        return Ok(Prepared::NeedsInstaller(format!(
            "{} is not a release installation",
            library_dir.display()
        )));
    };

    let mut staged = Staged {
        version: tag.to_owned(),
        root: root.clone(),
        files: Vec::with_capacity(files.len()),
    };
    for file in files {
        let target = root.join(relative_path(&file.path)?);
        if !target.is_file() {
            return Ok(Prepared::NeedsInstaller(format!(
                "{} is not installed",
                target.display()
            )));
        }
        let data = fetch(&file.asset, Size::Exactly(file.size))?;
        if data.len() as u64 != file.size || hex(&Sha256::digest(&data)) != file.sha256 {
            return Err(format!("{} does not match the manifest", file.asset));
        }
        let path = with_suffix(&target, STAGED_SUFFIX);
        staged.files.push(target.clone());
        write_executable(&path, &data).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(Prepared::Staged(staged))
}

fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_87, key)
        .verify(message, signature)
        .map_err(|_| "the manifest signature does not verify".to_owned())
}

fn public_key() -> Result<Vec<u8>, String> {
    parse_key(PUBLIC_KEY_HEX).ok_or_else(|| "the release signing key is malformed".to_owned())
}

fn parse_key(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() != PUBLIC_KEY_LEN * 2 {
        return None;
    }
    (0..PUBLIC_KEY_LEN)
        .map(|index| u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok())
        .collect()
}

/// A tag that can stand in a URL path segment as it is.
fn plain_tag(tag: &str) -> bool {
    !tag.is_empty()
        && !tag.starts_with('.')
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
}

/// How long a downloaded asset may or must be.
#[derive(Clone, Copy, Debug)]
enum Size {
    AtMost(u64),
    Exactly(u64),
}

fn download(tag: &str, asset: &str, size: Size) -> Result<Vec<u8>, String> {
    let url = format!(
        "https://github.com/{}/{}/releases/download/{tag}/{asset}",
        github::OWNER,
        github::REPO,
    );
    match size {
        Size::AtMost(limit) => github::download(&url, limit),
        Size::Exactly(size) => github::download_sized(&url, size),
    }
    .map_err(|error| format!("{asset}: {error}"))
}

/// The directory the manifest's paths are relative to.
fn install_root(library_dir: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        return Some(library_dir.to_path_buf());
    }
    if cfg!(target_os = "macos") {
        // Vapor Forge Steam.app/Contents/Resources
        let contents = library_dir.parent()?;
        return (library_dir.file_name()? == "Resources" && contents.file_name()? == "Contents")
            .then(|| contents.parent().map(Path::to_path_buf))
            .flatten();
    }
    // vapor-forge/{i686,x86_64,aarch64}
    let arch = library_dir.file_name()?.to_str()?;
    LINUX_ARCHES
        .contains(&arch)
        .then(|| library_dir.parent().map(Path::to_path_buf))
        .flatten()
}

/// A manifest path made only of plain components.
fn relative_path(path: &str) -> Result<&Path, String> {
    let relative = Path::new(path);
    let plain = !path.is_empty()
        && relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
    plain
        .then_some(relative)
        .ok_or_else(|| format!("manifest path {path:?} is not a plain relative path"))
}

fn replace(target: &Path) -> std::io::Result<()> {
    let staged = with_suffix(target, STAGED_SUFFIX);
    if cfg!(windows) {
        // A loaded DLL cannot be overwritten but can be renamed.
        let replaced = with_suffix(target, REPLACED_SUFFIX);
        let _ = std::fs::remove_file(&replaced);
        std::fs::rename(target, &replaced)?;
        if let Err(error) = std::fs::rename(&staged, target) {
            let _ = std::fs::rename(&replaced, target);
            return Err(error);
        }
        Ok(())
    } else {
        std::fs::rename(&staged, target)
    }
}

/// Re-seal the app bundle after its library changed.
fn seal(root: &Path) -> Result<(), String> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let status = std::process::Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(root)
        .status()
        .map_err(|error| format!("codesign could not run: {error}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("codesign failed: {status}"))
}

fn write_executable(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_87_SIGNING};
    use std::collections::HashMap;

    struct Release {
        key: Vec<u8>,
        assets: HashMap<String, Vec<u8>>,
    }

    impl Release {
        fn new(manifest: &str, files: &[(&str, &[u8])]) -> Self {
            let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
            let mut signature = vec![0; ML_DSA_87_SIGNING.signature_len()];
            let length = pair.sign(manifest.as_bytes(), &mut signature).unwrap();
            signature.truncate(length);
            let mut assets: HashMap<String, Vec<u8>> = files
                .iter()
                .map(|(name, data)| ((*name).to_owned(), data.to_vec()))
                .collect();
            assets.insert(MANIFEST.to_owned(), manifest.as_bytes().to_vec());
            assets.insert(format!("{MANIFEST}.sig"), signature);
            Self {
                key: pair.public_key().as_ref().to_vec(),
                assets,
            }
        }

        fn prepare(&self, tag: &str, library_dir: &Path) -> Result<Prepared, String> {
            self.prepare_from(tag, library_dir, true)
        }

        fn prepare_from(
            &self,
            tag: &str,
            library_dir: &Path,
            newer: bool,
        ) -> Result<Prepared, String> {
            prepare_with(
                tag,
                library_dir,
                &self.key,
                |asset, size| {
                    let data = self.assets.get(asset).ok_or(format!("{asset}: 404"))?;
                    let limit = match size {
                        Size::AtMost(limit) | Size::Exactly(limit) => limit,
                    };
                    (data.len() as u64 <= limit)
                        .then(|| data.clone())
                        .ok_or(format!("{asset}: too large"))
                },
                |commit| {
                    assert_eq!(commit, COMMIT);
                    Ok(newer)
                },
            )
        }
    }

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn manifest(version: &str, layout: u32, path: &str, data: &[u8]) -> String {
        format!(
            "format = 1\nversion = \"{version}\"\ncommit = \"{COMMIT}\"\nlayout = {layout}\n\n\
             [[files]]\nplatform = \"{PLATFORM}\"\npath = \"{path}\"\nasset = \"a\"\n\
             size = {}\nsha256 = \"{}\"\n",
            data.len(),
            hex(&Sha256::digest(data))
        )
    }

    /// An installation laid out the way this platform's release installs it.
    fn installation() -> (tempfile::TempDir, PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let (library_dir, path) = if cfg!(windows) {
            (dir.path().to_path_buf(), "version.dll".to_owned())
        } else if cfg!(target_os = "macos") {
            (
                dir.path().join("VF.app/Contents/Resources"),
                "Contents/Resources/libvapor_forge.dylib".to_owned(),
            )
        } else {
            (
                dir.path().join("x86_64"),
                "x86_64/libvapor_forge.so".to_owned(),
            )
        };
        let root = install_root(&library_dir).unwrap();
        std::fs::create_dir_all(&library_dir).unwrap();
        std::fs::write(root.join(&path), b"old").unwrap();
        (dir, library_dir, path)
    }

    #[test]
    fn a_signed_release_is_staged_beside_its_targets() {
        let (_dir, library_dir, path) = installation();
        let release = Release::new(&manifest("v2", LAYOUT, &path, b"new"), &[("a", b"new")]);
        let Prepared::Staged(staged) = release.prepare("v2", &library_dir).unwrap() else {
            panic!("not staged");
        };
        let target = install_root(&library_dir).unwrap().join(&path);
        assert_eq!(
            std::fs::read(with_suffix(&target, STAGED_SUFFIX)).unwrap(),
            b"new"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert_eq!(staged.version(), "v2");
        drop(staged);
        assert!(!with_suffix(&target, STAGED_SUFFIX).exists());
    }

    #[test]
    fn replacing_swaps_the_staged_file_in() {
        let (_dir, library_dir, path) = installation();
        let target = install_root(&library_dir).unwrap().join(&path);
        std::fs::write(with_suffix(&target, STAGED_SUFFIX), b"new").unwrap();
        replace(&target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!with_suffix(&target, STAGED_SUFFIX).exists());
        clean_leftovers(target.parent().unwrap());
        assert!(!with_suffix(&target, REPLACED_SUFFIX).exists());
    }

    #[test]
    fn a_tampered_manifest_is_rejected() {
        let (_dir, library_dir, path) = installation();
        let mut release = Release::new(&manifest("v2", LAYOUT, &path, b"new"), &[("a", b"new")]);
        release.assets.get_mut(MANIFEST).unwrap()[0] ^= 1;
        let error = release.prepare("v2", &library_dir).unwrap_err();
        assert!(error.contains("signature"), "{error}");
    }

    #[test]
    fn a_file_that_does_not_match_its_hash_is_rejected() {
        let (_dir, library_dir, path) = installation();
        let release = Release::new(&manifest("v2", LAYOUT, &path, b"new"), &[("a", b"bad")]);
        let error = release.prepare("v2", &library_dir).unwrap_err();
        assert!(error.contains("does not match"), "{error}");
    }

    #[test]
    fn a_manifest_for_another_release_is_rejected() {
        let (_dir, library_dir, path) = installation();
        let release = Release::new(&manifest("v1", LAYOUT, &path, b"new"), &[("a", b"new")]);
        let error = release.prepare("v2", &library_dir).unwrap_err();
        assert!(error.contains("for v1"), "{error}");
    }

    #[test]
    fn a_release_built_from_an_older_commit_is_rejected() {
        let (_dir, library_dir, path) = installation();
        let release = Release::new(&manifest("v2", LAYOUT, &path, b"new"), &[("a", b"new")]);
        let error = release.prepare_from("v2", &library_dir, false).unwrap_err();
        assert!(error.contains("does not update"), "{error}");
    }

    #[test]
    fn release_tags_must_be_plain_names() {
        assert!(plain_tag("v0.2.0"));
        for tag in ["", "..", "v1/../x", "v1?x", "v1#x", ".hidden"] {
            assert!(!plain_tag(tag), "{tag}");
        }
    }

    #[test]
    fn another_layout_needs_the_installer() {
        let (_dir, library_dir, path) = installation();
        let release = Release::new(&manifest("v2", LAYOUT + 1, &path, b"new"), &[("a", b"new")]);
        assert!(matches!(
            release.prepare("v2", &library_dir).unwrap(),
            Prepared::NeedsInstaller(_)
        ));
    }

    #[test]
    fn a_development_library_needs_the_installer() {
        let dir = tempfile::tempdir().unwrap();
        let library_dir = dir.path().join("target/release");
        let release = Release::new(&manifest("v2", LAYOUT, "x", b"new"), &[("a", b"new")]);
        if cfg!(windows) {
            return;
        }
        assert!(matches!(
            release.prepare("v2", &library_dir).unwrap(),
            Prepared::NeedsInstaller(_)
        ));
    }

    #[test]
    fn manifest_paths_must_stay_inside_the_installation() {
        for path in ["../escape", "/abs", "", "a/../../b"] {
            assert!(relative_path(path).is_err(), "{path}");
        }
        assert!(relative_path("x86_64/libvapor_forge.so").is_ok());
    }

    #[test]
    fn the_shipped_public_key_parses() {
        assert!(public_key().is_ok());
        assert!(parse_key("00").is_none());
    }
}
