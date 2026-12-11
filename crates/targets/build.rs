use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

/// The runtime's recipe parser, so a shipped recipe the runtime would reject
/// fails the build.
#[allow(dead_code)]
#[path = "src/recipe/syntax.rs"]
mod syntax;

/// Every shipped target file, named `{platform}-{arch}.toml`: platform, arch,
/// generated table.
const TARGET_FILES: [(&str, &str, &str); 6] = [
    ("linux", "x86", "EMBEDDED_X86"),
    ("linux", "x86_64", "EMBEDDED_X86_64"),
    ("macos", "arm64", "EMBEDDED_MACOS_ARM64"),
    ("macos", "x86_64", "EMBEDDED_MACOS_X86_64"),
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
        ("macos", "x86_64") => ("macos", "x86_64"),
        ("linux", "aarch64") => ("linux", "arm64"),
        ("linux", "x86_64") => ("linux", "x86_64"),
        ("windows", _) => ("windows", "x86_64"),
        _ => ("linux", "x86"),
    };

    println!("cargo:rerun-if-changed=src/recipe/syntax.rs");
    let mut code = String::new();
    code.push_str("// Auto-generated from res/targets. Do not edit.\n\n");

    // Every target's table is generated so hotfixes and target files for any
    // platform and architecture validate on any host.
    for (platform, arch, table) in TARGET_FILES {
        let toml_path = res_dir
            .join("targets")
            .join(format!("{platform}-{arch}.toml"));
        println!("cargo:rerun-if-changed={}", toml_path.display());
        let (entries, recipes, checks) = load_entries(&toml_path, platform, arch);
        code.push_str(&format!(
            "pub const {table}: &[crate::registry::PatternDef; {}] = &[\n",
            entries.len()
        ));
        for entry in &entries {
            code.push_str(&generated_entry(entry));
        }
        code.push_str("];\n\n");
        code.push_str(&format!(
            "pub const {table}_RECIPES: &[crate::registry::RecipeDef; {}] = &[\n",
            recipes.len()
        ));
        for recipe in &recipes {
            code.push_str(&format!(
                "    crate::registry::RecipeDef {{ module: {:?}, name: {:?}, locate: {:?} }},\n",
                recipe.module, recipe.name, recipe.text
            ));
        }
        code.push_str("];\n\n");
        code.push_str(&format!(
            "pub const {table}_CHECKS: &[crate::registry::CheckDef; {}] = &[\n",
            checks.len()
        ));
        for check in &checks {
            code.push_str(&format!(
                "    crate::registry::CheckDef {{ module: {:?}, name: {:?}, check: {:?} }},\n",
                check.module, check.name, check.text
            ));
        }
        code.push_str("];\n\n");

        if (platform, arch) == compiled_target {
            code.push_str("/// The target file compiled into this build, byte for byte.\n");
            code.push_str(&format!(
                "pub const EMBEDDED_SOURCE: &str = include_str!({:?});\n\n",
                toml_path.canonicalize().unwrap().display().to_string()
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
    let out_path = Path::new(&out_dir).join("targets_generated.rs");
    fs::write(&out_path, code)
        .unwrap_or_else(|e| panic!("failed to write {}: {}", out_path.display(), e));
}

fn load_entries(
    toml_path: &Path,
    platform: &str,
    arch: &str,
) -> (Vec<GeneratedEntry>, Vec<GeneratedKey>, Vec<GeneratedKey>) {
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
    let mut located: Vec<(String, String)> = Vec::new();
    let mut checked: Vec<(String, String)> = Vec::new();
    for (module, table) in [
        ("steamclient", &root.steamclient),
        ("steamui", &root.steamui),
    ] {
        for (name, entry) in table.iter().flatten() {
            if entry.check.is_some() {
                checked.push((module.to_owned(), name.clone()));
            }
            match (&entry.pattern, &entry.locate) {
                (Some(_), None) => push_generated_entries(&mut entries, name, module, entry),
                (None, Some(_)) => {
                    assert!(
                        entry.follow.is_none()
                            && entry.callee_pattern.is_none()
                            && entry.variants.is_none(),
                        "{}: {name:?} has a recipe and pattern keys",
                        toml_path.display()
                    );
                    located.push((module.to_owned(), name.clone()));
                }
                _ => panic!(
                    "{}: {name:?} needs exactly one of pattern and locate",
                    toml_path.display()
                ),
            }
        }
    }
    entries.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.ordinal.cmp(&b.ordinal))
    });

    let recipes = key_lines(toml_path, &toml_str, "locate", |value| {
        syntax::parse_locate(value).map(drop)
    });
    let checks = key_lines(toml_path, &toml_str, "check", |value| {
        syntax::parse_check(value).map(drop)
    });
    let mut listed_checks: Vec<(String, String)> = checks
        .iter()
        .map(|check| (check.module.clone(), check.name.clone()))
        .collect();
    listed_checks.sort();
    checked.sort();
    assert_eq!(
        listed_checks,
        checked,
        "{}: check keys must sit in their target's section",
        toml_path.display()
    );
    let mut listed: Vec<(String, String)> = recipes
        .iter()
        .map(|recipe| (recipe.module.clone(), recipe.name.clone()))
        .collect();
    listed.sort();
    located.sort();
    assert_eq!(
        listed,
        located,
        "{}: locate keys must sit in their target's section",
        toml_path.display()
    );
    (entries, recipes, checks)
}

/// The text of every `key` value, in file order, checked with the runtime's
/// parser.
fn key_lines(
    toml_path: &Path,
    text: &str,
    key: &str,
    parse: impl Fn(&str) -> Result<(), String>,
) -> Vec<GeneratedKey> {
    let mut recipes = Vec::new();
    let mut section: Option<(String, String)> = None;
    for (index, line) in text.lines().enumerate() {
        let line = syntax::strip_inline_comment(line).trim();
        let at = || format!("{}:{}", toml_path.display(), index + 1);
        if let Some(header) = line.strip_prefix('[') {
            section = header
                .strip_suffix(']')
                .filter(|_| !header.starts_with('['))
                .and_then(|inner| inner.split_once('.'))
                .and_then(|(module, name)| match syntax::parse_value(name.trim()) {
                    Ok(syntax::Value::String(name)) => Some((module.to_owned(), name)),
                    _ => None,
                });
            continue;
        }
        let Some((written, value)) = line.split_once('=') else {
            continue;
        };
        if written.trim() != key {
            continue;
        }
        let (module, name) = section
            .clone()
            .unwrap_or_else(|| panic!("{}: {key} outside a target section", at()));
        let value = value.trim();
        if let Err(error) = parse(value) {
            panic!("{}: {name:?}: {key}: {error}", at());
        }
        recipes.push(GeneratedKey {
            module,
            name,
            text: value.to_owned(),
        });
    }
    recipes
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
    pattern: Option<String>,
    /// A recipe; its text is read and checked by [`key_lines`].
    locate: Option<toml::Value>,
    /// Check parameters; their text is read and checked by [`key_lines`].
    check: Option<toml::Value>,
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

/// The text of one key of a target's section.
struct GeneratedKey {
    module: String,
    name: String,
    text: String,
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
        pattern: entry.pattern.clone().unwrap_or_default(),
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
