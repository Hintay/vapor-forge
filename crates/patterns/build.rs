use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Every shipped target file, named `{platform}-{arch}.toml`: platform, arch,
/// generated table.
const TARGET_FILES: [(&str, &str, &str); 5] = [
    ("linux", "x86", "EMBEDDED_X86"),
    ("linux", "x86_64", "EMBEDDED_X86_64"),
    ("macos", "arm64", "EMBEDDED_MACOS_ARM64"),
    ("linux", "arm64", "EMBEDDED_LINUX_ARM64"),
    ("windows", "x86_64", "EMBEDDED_WIN64"),
];

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let res_dir = Path::new(&manifest_dir).join("../../res");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let compiled_target = match (target_os.as_str(), target_arch.as_str()) {
        ("macos", "aarch64") => ("macos", "arm64"),
        ("linux", "aarch64") => ("linux", "arm64"),
        ("linux", "x86_64") => ("linux", "x86_64"),
        ("windows", _) => ("windows", "x86_64"),
        _ => ("linux", "x86"),
    };

    let mut code = String::new();
    code.push_str("// Auto-generated from res/targets. Do not edit.\n\n");

    // Every target's table is generated so hotfixes and target files for any
    // platform and architecture validate on any host.
    for (platform, arch, table) in TARGET_FILES {
        let toml_path = res_dir
            .join("targets")
            .join(format!("{platform}-{arch}.toml"));
        println!("cargo:rerun-if-changed={}", toml_path.display());
        let entries = load_entries(&toml_path, platform, arch);
        code.push_str(&format!(
            "pub const {table}: &[crate::registry::PatternDef; {}] = &[\n",
            entries.len()
        ));
        for entry in &entries {
            code.push_str(&generated_entry(entry));
        }
        code.push_str("];\n\n");

        if (platform, arch) == compiled_target {
            code.push_str("/// The target file compiled into this build, byte for byte.\n");
            code.push_str(&format!(
                "pub const EMBEDDED_SOURCE: &str = include_str!({:?});\n\n",
                toml_path.canonicalize().unwrap().display().to_string()
            ));
            code.push_str("/// Patterns for the architecture this build targets.\n");
            code.push_str(&format!(
                "pub const EMBEDDED_PATTERNS: &[crate::registry::PatternDef] = {table};\n\n"
            ));
        }
    }

    code.push_str(
        "/// The commit this build was made from, when it is known. A published hotfix\n\
         /// from the official repository is taken only if it is newer than this.\n",
    );
    code.push_str(&format!(
        "pub const EMBEDDED_COMMIT: Option<&str> = {:?};\n",
        build_commit(&res_dir.join(".."))
    ));

    let out_dir = env::var("OUT_DIR").unwrap();
    let out_path = Path::new(&out_dir).join("patterns_generated.rs");
    fs::write(&out_path, code)
        .unwrap_or_else(|e| panic!("failed to write {}: {}", out_path.display(), e));
}

fn load_entries(toml_path: &Path, platform: &str, arch: &str) -> Vec<GeneratedEntry> {
    let toml_str = fs::read_to_string(toml_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", toml_path.display(), e));
    let root: TomlRoot = toml::from_str(&toml_str)
        .unwrap_or_else(|e| panic!("failed to parse {}: {}", toml_path.display(), e));

    // The file is also served as the online hotfix, so it must carry the
    // `[hotfix]` block and name the platform and arch it is compiled for.
    let hotfix = root
        .hotfix
        .as_ref()
        .unwrap_or_else(|| panic!("{} has no [hotfix] block", toml_path.display()));
    assert_eq!(
        hotfix.platform,
        platform,
        "{} declares the wrong platform",
        toml_path.display()
    );
    assert_eq!(
        hotfix.arch,
        arch,
        "{} declares the wrong arch",
        toml_path.display()
    );

    let mut entries: Vec<GeneratedEntry> = Vec::new();
    for (name, entry) in root.steamclient.as_ref().into_iter().flatten() {
        push_generated_entries(&mut entries, name, "steamclient", entry);
    }
    for (name, entry) in root.steamui.as_ref().into_iter().flatten() {
        push_generated_entries(&mut entries, name, "steamui", entry);
    }
    entries.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.ordinal.cmp(&b.ordinal))
    });
    entries
}

fn generated_entry(entry: &GeneratedEntry) -> String {
    let follow = match entry.follow.as_deref().unwrap_or("none") {
        "none" => "None",
        "branch" => "Branch",
        "function" => "Function",
        "call" => "Call",
        other => panic!(
            "unknown follow mode {:?} for pattern {:?}",
            other, entry.name
        ),
    };
    let callee_pattern = match &entry.callee_pattern {
        Some(_) if follow != "Call" => panic!(
            "callee_pattern for pattern {:?} needs follow = \"call\"",
            entry.name
        ),
        Some(p) => format!("Some({:?})", p),
        None => "None".to_owned(),
    };
    let family = match entry.family.as_deref() {
        None => "None",
        Some("ordinary") => "Some(crate::registry::SteamBinaryFamily::Ordinary)",
        Some("steamrt") => "Some(crate::registry::SteamBinaryFamily::SteamRt)",
        Some(other) => panic!("unknown family {:?} for pattern {:?}", other, entry.name),
    };
    format!(
        "    crate::registry::PatternDef {{ name: {:?}, pattern: {:?}, follow: crate::registry::FollowMode::{}, callee_pattern: {}, family: {}, module: {:?} }},\n",
        entry.name, entry.pattern, follow, callee_pattern, family, entry.module
    )
}

/// The commit this build is made from, if it can be told.
///
/// A `git archive` export carries it in `res/build-commit` through the
/// `export-subst` attribute, and a checkout asks git. A copy of the working tree
/// without `.git` has none.
fn build_commit(repo_root: &Path) -> Option<String> {
    let stamped = repo_root.join("res/build-commit");
    println!("cargo:rerun-if-changed={}", stamped.display());
    if let Ok(text) = fs::read_to_string(&stamped) {
        let text = text.trim();
        if is_commit(text) {
            return Some(text.to_owned());
        }
    }

    let git_dir = repo_root.join(".git");
    if !git_dir.exists() {
        return None;
    }
    // Rebuild when HEAD moves: the file itself on a detached HEAD, the branch
    // ref otherwise, which may live loose or in packed-refs.
    let head = git_dir.join("HEAD");
    println!("cargo:rerun-if-changed={}", head.display());
    if let Some(branch) = fs::read_to_string(&head)
        .ok()
        .and_then(|head| head.trim().strip_prefix("ref: ").map(str::to_owned))
    {
        println!("cargo:rerun-if-changed={}", git_dir.join(branch).display());
        println!(
            "cargo:rerun-if-changed={}",
            git_dir.join("packed-refs").display()
        );
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    let commit = String::from_utf8(output.stdout).ok()?;
    let commit = commit.trim();
    (output.status.success() && is_commit(commit)).then(|| commit.to_owned())
}

fn is_commit(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

// Minimal TOML structures for build.rs (no dependency on the crate's own types)
#[derive(serde::Deserialize)]
struct TomlRoot {
    hotfix: Option<TomlHotfix>,
    steamclient: Option<HashMap<String, TomlEntry>>,
    steamui: Option<HashMap<String, TomlEntry>>,
}

/// The parts of the `[hotfix]` block the build needs; the registry's own parser
/// validates the whole block when the file is loaded as a hotfix.
#[derive(serde::Deserialize)]
struct TomlHotfix {
    platform: String,
    arch: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlEntry {
    pattern: String,
    follow: Option<String>,
    callee_pattern: Option<String>,
    variants: Option<Vec<TomlVariant>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlVariant {
    pattern: String,
    follow: Option<String>,
    callee_pattern: Option<String>,
    /// The family this shape is for; untagged shapes serve every family
    /// without one of its own.
    family: Option<String>,
}

struct GeneratedEntry {
    name: String,
    module: String,
    ordinal: usize,
    pattern: String,
    follow: Option<String>,
    callee_pattern: Option<String>,
    family: Option<String>,
}

fn push_generated_entries(
    out: &mut Vec<GeneratedEntry>,
    name: &str,
    module: &str,
    entry: &TomlEntry,
) {
    out.push(GeneratedEntry {
        name: name.to_owned(),
        module: module.to_owned(),
        ordinal: 0,
        pattern: entry.pattern.clone(),
        follow: entry.follow.clone(),
        callee_pattern: entry.callee_pattern.clone(),
        family: None,
    });

    for (idx, variant) in entry.variants.as_deref().unwrap_or(&[]).iter().enumerate() {
        out.push(GeneratedEntry {
            name: name.to_owned(),
            module: module.to_owned(),
            ordinal: idx + 1,
            pattern: variant.pattern.clone(),
            follow: variant.follow.clone().or_else(|| entry.follow.clone()),
            callee_pattern: variant
                .callee_pattern
                .clone()
                .or_else(|| entry.callee_pattern.clone()),
            family: variant.family.clone(),
        });
    }
}
