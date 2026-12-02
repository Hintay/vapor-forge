//! Pattern registry with compiled-in defaults and validated runtime hotfixes.

use std::collections::HashMap;
use std::path::Path;

use crate::recipe::{self, syntax};
use crate::Pattern;

const HOTFIX_FORMAT: u32 = 1;
/// Shapes one family may choose between: two covers a calling-convention
/// change, where old and new builds need different shapes.
const MAX_SHAPES_PER_FAMILY: usize = 2;
const MAX_HOTFIX_SELECTED_SHAPES: usize = 64;
const MAX_HOTFIX_PATTERN_TOKENS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PatternArchitecture {
    X86,
    X86_64,
    /// The arm64 slice of the macOS client (Apple clang).
    MacosArm64,
    /// The Linux steamrtarm64 client (GCC).
    LinuxArm64,
    /// 64-bit Windows `steamclient64.dll` and `SteamUI.dll`.
    Win64,
}

impl PatternArchitecture {
    pub const fn current() -> Option<Self> {
        if cfg!(all(windows, target_arch = "x86_64")) {
            Some(Self::Win64)
        } else if cfg!(windows) {
            None
        } else if cfg!(target_arch = "x86") {
            Some(Self::X86)
        } else if cfg!(target_arch = "x86_64") {
            Some(Self::X86_64)
        } else if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
            Some(Self::MacosArm64)
        } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
            Some(Self::LinuxArm64)
        } else {
            None
        }
    }

    /// The operating system the target files are for.
    pub const fn platform(self) -> &'static str {
        match self {
            Self::X86 | Self::X86_64 | Self::LinuxArm64 => "linux",
            Self::MacosArm64 => "macos",
            Self::Win64 => "windows",
        }
    }

    /// The CPU architecture the target files are for.
    pub const fn arch(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 | Self::Win64 => "x86_64",
            Self::MacosArm64 | Self::LinuxArm64 => "arm64",
        }
    }

    /// `{platform}-{arch}`, the stem of the target file name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "linux-x86",
            Self::X86_64 => "linux-x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::LinuxArm64 => "linux-arm64",
            Self::Win64 => "windows-x86_64",
        }
    }

    /// Every supported platform and architecture.
    pub const ALL: [Self; 5] = [
        Self::X86,
        Self::X86_64,
        Self::MacosArm64,
        Self::LinuxArm64,
        Self::Win64,
    ];

    /// The target for a `platform` and `arch` pair, as a target file header
    /// names them.
    pub fn from_parts(platform: &str, arch: &str) -> Result<Self, String> {
        if !matches!(platform, "linux" | "macos" | "windows") {
            return Err(format!("unsupported hotfix platform {platform:?}"));
        }
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.platform() == platform && candidate.arch() == arch)
            .ok_or_else(|| format!("unsupported hotfix platform {platform:?} with arch {arch:?}"))
    }

    /// The target for a combined `{platform}-{arch}` name.
    pub fn from_name(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == name)
            .ok_or_else(|| format!("unsupported hotfix platform {name:?}"))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SteamBinaryFamily {
    Ordinary,
    SteamRt,
}

impl SteamBinaryFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::SteamRt => "steamrt",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "ordinary" => Ok(Self::Ordinary),
            "steamrt" => Ok(Self::SteamRt),
            _ => Err(format!("unsupported Steam binary family {value:?}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PatternTarget {
    pub architecture: PatternArchitecture,
    pub binary_family: SteamBinaryFamily,
}

/// How a pattern match leads to its target. Each mode means the same on
/// every architecture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FollowMode {
    /// The match is the function entry.
    None,
    /// The match is a direct branch or call (x86 `E8`/`E9` rel32, arm64
    /// `B`/`BL`); the target is its destination.
    Branch,
    /// The match lies inside the target; the target is the function that
    /// contains it, from the image's function-start table (`.eh_frame_hdr`
    /// in ELF images, `LC_FUNCTION_STARTS` in Mach-O images).
    Function,
    /// The match identifies a code region; the target is the last direct
    /// call before the next return, optionally checked against
    /// `callee_pattern`. Used when the target is called from a unique
    /// context but its own body is not unique.
    Call,
}

impl FollowMode {
    /// The mode a pattern file names `name`.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "none" => Ok(Self::None),
            "branch" => Ok(Self::Branch),
            "function" => Ok(Self::Function),
            "call" => Ok(Self::Call),
            other => Err(format!("unknown follow mode {other:?}")),
        }
    }
}

/// A single pattern definition (compile-time or runtime).
#[derive(Clone, Debug)]
pub struct PatternDef {
    pub name: &'static str,
    pub pattern: &'static str,
    pub follow: FollowMode,
    /// Checks the callee a `call` follow reaches.
    pub callee_pattern: Option<&'static str>,
    /// The binary family this shape is for; `None` serves every family that
    /// has no shape of its own.
    pub family: Option<SteamBinaryFamily>,
    /// Which shared library this pattern targets ("steamclient" or "steamui").
    pub module: &'static str,
}

/// A target a shipped file locates with a recipe or a decoder; `locate` is
/// the text of its `locate` value, checked by the build.
#[derive(Clone, Copy, Debug)]
pub struct RecipeDef {
    pub module: &'static str,
    pub name: &'static str,
    pub locate: &'static str,
}

// Generated at compile time from res/targets
include!(concat!(env!("OUT_DIR"), "/patterns_generated.rs"));

/// The shipped pattern table for one architecture.
pub fn embedded_patterns(architecture: PatternArchitecture) -> &'static [PatternDef] {
    match architecture {
        PatternArchitecture::X86 => EMBEDDED_X86,
        PatternArchitecture::X86_64 => EMBEDDED_X86_64,
        PatternArchitecture::MacosArm64 => EMBEDDED_MACOS_ARM64,
        PatternArchitecture::LinuxArm64 => EMBEDDED_LINUX_ARM64,
        PatternArchitecture::Win64 => EMBEDDED_WIN64,
    }
}

/// The recipe entries of the shipped file for one architecture.
pub fn embedded_recipes(architecture: PatternArchitecture) -> &'static [RecipeDef] {
    match architecture {
        PatternArchitecture::X86 => EMBEDDED_X86_RECIPES,
        PatternArchitecture::X86_64 => EMBEDDED_X86_64_RECIPES,
        PatternArchitecture::MacosArm64 => EMBEDDED_MACOS_ARM64_RECIPES,
        PatternArchitecture::LinuxArm64 => EMBEDDED_LINUX_ARM64_RECIPES,
        PatternArchitecture::Win64 => EMBEDDED_WIN64_RECIPES,
    }
}

/// Runtime pattern entry (loaded from external TOML file).
#[derive(Clone, Debug)]
pub struct RuntimePatternEntry {
    pub pattern: String,
    pub follow: FollowMode,
    pub callee_pattern: Option<String>,
    /// See [`PatternDef::family`].
    pub family: Option<SteamBinaryFamily>,
    pub module: String,
}

/// Pattern registry with embedded defaults and validated runtime hotfixes.
pub struct PatternRegistry {
    overrides: HashMap<String, Vec<RuntimePatternEntry>>,
    target: Option<PatternTarget>,
    hotfix_revision: Option<u64>,
}

impl PatternRegistry {
    /// Create a registry with embedded patterns only (no runtime overrides).
    pub fn embedded() -> Self {
        Self {
            overrides: HashMap::new(),
            target: None,
            hotfix_revision: None,
        }
    }

    pub fn embedded_for_target(target: PatternTarget) -> Self {
        Self {
            overrides: HashMap::new(),
            target: Some(target),
            hotfix_revision: None,
        }
    }

    /// Load a hotfix file for one exact runtime target.
    pub fn with_hotfix(path: &Path, expected: PatternTarget) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Self::from_hotfix_text(&text, expected)
    }

    /// Load a hotfix for `expected`. A hotfix that declares no binary family
    /// carries both families as in-file variants and serves either one.
    pub fn from_hotfix_text(text: &str, expected: PatternTarget) -> Result<Self, String> {
        let parsed = parse_hotfix(text)?;
        let family_matches = parsed
            .binary_family
            .is_none_or(|family| family == expected.binary_family);
        if parsed.architecture != expected.architecture || !family_matches {
            let declared = match parsed.binary_family {
                Some(family) => format!("{}/{}", parsed.architecture.as_str(), family.as_str()),
                None => parsed.architecture.as_str().to_owned(),
            };
            return Err(format!(
                "hotfix target is {declared}, expected {}/{}",
                expected.architecture.as_str(),
                expected.binary_family.as_str()
            ));
        }
        validate_hotfix_entries(&parsed.overrides, expected, parsed.binary_family)?;
        validate_hotfix_recipes(&parsed.recipes, expected.architecture)?;
        Ok(Self {
            overrides: parsed.overrides,
            target: Some(expected),
            hotfix_revision: parsed.revision,
        })
    }

    pub fn hotfix_revision(&self) -> Option<u64> {
        self.hotfix_revision
    }

    /// The runtime target this registry was loaded for.
    pub fn target(&self) -> Option<PatternTarget> {
        self.target
    }

    /// Embedded table for the registry's target, or for this build's own
    /// architecture when no target was given.
    fn embedded_table(&self) -> &'static [PatternDef] {
        self.target
            .map(|target| embedded_patterns(target.architecture))
            .unwrap_or(EMBEDDED_PATTERNS)
    }

    /// Look up a pattern by function name. Runtime override wins over embedded.
    pub fn get(&self, name: &str) -> Option<PatternLookup<'_>> {
        if let Some(rt) = self.overrides.get(name) {
            let selected = select_runtime_variants(rt, self.target);
            return Some(PatternLookup {
                variants: selected
                    .into_iter()
                    .map(PatternVariantLookup::Runtime)
                    .collect(),
            });
        }
        let candidates = self
            .embedded_table()
            .iter()
            .filter(|p| p.name == name)
            .collect::<Vec<_>>();
        let variants = select_embedded_variants(&candidates, self.target)
            .into_iter()
            .map(PatternVariantLookup::Embedded)
            .collect::<Vec<_>>();
        (!variants.is_empty()).then_some(PatternLookup { variants })
    }

    /// Number of unique patterns (embedded + overrides).
    pub fn len(&self) -> usize {
        let mut names: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for p in self.embedded_table() {
            names.insert(p.name);
        }
        for k in self.overrides.keys() {
            names.insert(k);
        }
        names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.embedded_table().is_empty() && self.overrides.is_empty()
    }

    pub fn override_names_for_module(&self, module: &str) -> Vec<&str> {
        let mut names = self
            .overrides
            .iter()
            .filter_map(|(name, entries)| {
                entries
                    .first()
                    .is_some_and(|entry| entry.module == module)
                    .then_some(name.as_str())
            })
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    }

    pub fn override_modules(&self) -> Vec<&str> {
        let mut modules = self
            .overrides
            .values()
            .filter_map(|entries| entries.first().map(|entry| entry.module.as_str()))
            .collect::<Vec<_>>();
        modules.sort_unstable();
        modules.dedup();
        modules
    }
}

/// Parse a complete TOML target file (same format as res/targets/linux-x86.toml).
/// A leading `[hotfix]` block is read past; only the patterns are returned.
pub fn parse_toml_patterns(text: &str) -> Result<Vec<(String, RuntimePatternEntry)>, String> {
    let (_, patterns) = split_hotfix(text)?;
    parse_toml_entries(&patterns).map(|entries| entries.patterns)
}

/// The `locate` entries of a complete target file.
pub fn parse_toml_recipes(text: &str) -> Result<Vec<recipe::Entry>, String> {
    let (_, patterns) = split_hotfix(text)?;
    parse_toml_entries(&patterns).map(|entries| entries.recipes)
}

/// A looked-up pattern group from either embedded or runtime data.
pub struct PatternLookup<'a> {
    variants: Vec<PatternVariantLookup<'a>>,
}

impl<'a> PatternLookup<'a> {
    pub fn variants(&self) -> impl Iterator<Item = PatternVariantLookup<'a>> + '_ {
        self.variants.iter().copied()
    }

    fn primary(&self) -> &PatternVariantLookup<'a> {
        &self.variants[0]
    }

    pub fn pattern(&self) -> &str {
        self.primary().pattern()
    }

    pub fn follow(&self) -> FollowMode {
        self.primary().follow()
    }

    pub fn callee_pattern(&self) -> Option<&str> {
        self.primary().callee_pattern()
    }

    pub fn module(&self) -> &str {
        self.primary().module()
    }
}

/// A single candidate in a looked-up pattern group.
#[derive(Clone, Copy)]
pub enum PatternVariantLookup<'a> {
    Embedded(&'a PatternDef),
    Runtime(&'a RuntimePatternEntry),
}

impl<'a> PatternVariantLookup<'a> {
    pub fn pattern(&self) -> &str {
        match self {
            Self::Embedded(p) => p.pattern,
            Self::Runtime(p) => &p.pattern,
        }
    }

    pub fn follow(&self) -> FollowMode {
        match self {
            Self::Embedded(p) => p.follow,
            Self::Runtime(p) => p.follow,
        }
    }

    pub fn callee_pattern(&self) -> Option<&str> {
        match self {
            Self::Embedded(p) => p.callee_pattern,
            Self::Runtime(p) => p.callee_pattern.as_deref(),
        }
    }

    pub fn module(&self) -> &str {
        match self {
            Self::Embedded(p) => p.module,
            Self::Runtime(p) => &p.module,
        }
    }
}

/// Parse TOML overrides (same format as res/targets/linux-x86.toml).
#[cfg(test)]
fn parse_toml_overrides(text: &str) -> Result<HashMap<String, Vec<RuntimePatternEntry>>, String> {
    Ok(group_patterns(parse_toml_entries(text)?.patterns))
}

fn group_patterns(
    patterns: Vec<(String, RuntimePatternEntry)>,
) -> HashMap<String, Vec<RuntimePatternEntry>> {
    let mut result = HashMap::new();
    for (name, entry) in patterns {
        result.entry(name).or_insert_with(Vec::new).push(entry);
    }
    result
}

struct ParsedHotfix {
    architecture: PatternArchitecture,
    /// `None` for a file that serves both families through its variants.
    binary_family: Option<SteamBinaryFamily>,
    /// Orders copies from a source that publishes one; optional.
    revision: Option<u64>,
    overrides: HashMap<String, Vec<RuntimePatternEntry>>,
    recipes: Vec<recipe::Entry>,
}

/// The `[hotfix]` block that heads a target file served as a hotfix.
#[derive(Default)]
struct HotfixEnvelope {
    format: Option<u32>,
    revision: Option<u64>,
    platform: Option<String>,
    arch: Option<String>,
    binary_family: Option<SteamBinaryFamily>,
}

/// Split a target file into its `[hotfix]` block, if it has one, and the
/// pattern text. Envelope lines become blank lines in the pattern text so line
/// numbers in later errors still point into the file.
fn split_hotfix(text: &str) -> Result<(Option<HotfixEnvelope>, String), String> {
    let mut envelope: Option<HotfixEnvelope> = None;
    let mut in_metadata = false;
    let mut patterns_started = false;
    let mut patterns = String::new();

    for (line_index, original_line) in text.lines().enumerate() {
        let line_no = line_index + 1;
        let line = strip_inline_comment(original_line).trim();
        if line.starts_with('[') {
            if line == "[hotfix]" {
                if envelope.is_some() || patterns_started {
                    return Err(format!(
                        "line {line_no}: hotfix metadata must be the first and only metadata section"
                    ));
                }
                envelope = Some(HotfixEnvelope::default());
                in_metadata = true;
                patterns.push('\n');
                continue;
            }
            in_metadata = false;
            patterns_started = true;
        }

        if let Some(envelope) = envelope.as_mut().filter(|_| in_metadata) {
            patterns.push('\n');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("line {line_no}: expected hotfix key/value"))?;
            let key = key.trim();
            let value = value.trim();
            match key {
                "format" => {
                    let parsed = value
                        .parse::<u32>()
                        .map_err(|_| format!("line {line_no}: format must be an integer"))?;
                    if envelope.format.replace(parsed).is_some() {
                        return Err(format!("line {line_no}: duplicate format"));
                    }
                }
                "revision" => {
                    let parsed = value
                        .parse::<u64>()
                        .map_err(|_| format!("line {line_no}: revision must be an integer"))?;
                    if parsed == 0 {
                        return Err(format!("line {line_no}: revision must be non-zero"));
                    }
                    if envelope.revision.replace(parsed).is_some() {
                        return Err(format!("line {line_no}: duplicate revision"));
                    }
                }
                "platform" => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    if envelope.platform.replace(value).is_some() {
                        return Err(format!("line {line_no}: duplicate platform"));
                    }
                }
                "arch" => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    if envelope.arch.replace(value).is_some() {
                        return Err(format!("line {line_no}: duplicate arch"));
                    }
                }
                "binary_family" => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    let parsed = SteamBinaryFamily::parse(&value)?;
                    if envelope.binary_family.replace(parsed).is_some() {
                        return Err(format!("line {line_no}: duplicate binary_family"));
                    }
                }
                _ => return Err(format!("line {line_no}: unknown hotfix key {key:?}")),
            }
            continue;
        }

        patterns.push_str(original_line);
        patterns.push('\n');
    }
    Ok((envelope, patterns))
}

fn parse_hotfix(text: &str) -> Result<ParsedHotfix, String> {
    let (envelope, patterns) = split_hotfix(text)?;
    let envelope = envelope.ok_or_else(|| "missing [hotfix] metadata".to_owned())?;
    let format = envelope
        .format
        .ok_or_else(|| "missing hotfix format".to_owned())?;
    if format != HOTFIX_FORMAT {
        return Err(format!("unsupported hotfix format {format}"));
    }
    let platform = envelope
        .platform
        .ok_or_else(|| "missing hotfix platform".to_owned())?;
    let arch = envelope
        .arch
        .ok_or_else(|| "missing hotfix arch".to_owned())?;
    let entries = parse_toml_entries(&patterns)?;
    Ok(ParsedHotfix {
        architecture: PatternArchitecture::from_parts(&platform, &arch)?,
        binary_family: envelope.binary_family,
        revision: envelope.revision,
        overrides: group_patterns(entries.patterns),
        recipes: entries.recipes,
    })
}

/// Check the family tags of one pattern's shapes and add the shapes each of
/// `families` selects to `selected`. Every shape must serve some family, and
/// no family may choose between more than [`MAX_SHAPES_PER_FAMILY`].
pub fn check_shape_families<T>(
    name: &str,
    shapes: &[T],
    families: &[SteamBinaryFamily],
    selected: &mut [usize; 2],
    family_of: impl Fn(&T) -> Option<SteamBinaryFamily>,
) -> Result<(), String> {
    if families.is_empty() {
        if shapes.iter().any(|shape| family_of(shape).is_some()) {
            return Err(format!(
                "pattern {name:?} tags a family on an architecture with one family"
            ));
        }
        if shapes.len() > MAX_SHAPES_PER_FAMILY {
            return Err(format!(
                "pattern {name:?} has more than {MAX_SHAPES_PER_FAMILY} shapes"
            ));
        }
        selected[0] = selected[0].saturating_add(shapes.len());
        return check_selected_total(selected);
    }
    let mut served = vec![false; shapes.len()];
    for &family in families {
        let chosen = select_variants(shapes, Some(family), &family_of);
        if chosen.len() > MAX_SHAPES_PER_FAMILY {
            return Err(format!(
                "pattern {name:?} has more than {MAX_SHAPES_PER_FAMILY} {} shapes",
                family.as_str()
            ));
        }
        for shape in &chosen {
            if let Some(index) = shapes
                .iter()
                .position(|candidate| std::ptr::eq(candidate, *shape))
            {
                served[index] = true;
            }
        }
        let slot = &mut selected[family as usize];
        *slot = slot.saturating_add(chosen.len());
    }
    if served.contains(&false) {
        return Err(format!("pattern {name:?} has a shape no family selects"));
    }
    check_selected_total(selected)
}

fn check_selected_total(selected: &[usize; 2]) -> Result<(), String> {
    if selected
        .iter()
        .any(|&count| count > MAX_HOTFIX_SELECTED_SHAPES)
    {
        return Err(format!(
            "patterns select more than {MAX_HOTFIX_SELECTED_SHAPES} shapes"
        ));
    }
    Ok(())
}

fn validate_hotfix_entries(
    overrides: &HashMap<String, Vec<RuntimePatternEntry>>,
    target: PatternTarget,
    declared_family: Option<SteamBinaryFamily>,
) -> Result<(), String> {
    // Windows targets are located without patterns, so an empty Windows
    // hotfix overrides nothing and withdraws an earlier one.
    if overrides.is_empty() && target.architecture != PatternArchitecture::Win64 {
        return Err("hotfix contains no pattern entries".to_owned());
    }
    // Only x86 ships two families; elsewhere every shape is untagged.
    let families: &[SteamBinaryFamily] = match (target.architecture, declared_family) {
        (PatternArchitecture::X86, Some(family)) => &[family],
        (PatternArchitecture::X86, None) => {
            &[SteamBinaryFamily::Ordinary, SteamBinaryFamily::SteamRt]
        }
        _ => &[],
    };
    let mut selected = [0usize; 2];
    for (name, entries) in overrides {
        let Some(first) = entries.first() else {
            return Err(format!("hotfix pattern {name:?} has no variants"));
        };
        if !is_registered(target.architecture, name, &first.module) {
            return Err(format!(
                "hotfix pattern {name:?} is not registered for module {:?}",
                first.module
            ));
        }
        check_shape_families(name, entries, families, &mut selected, |entry| entry.family)?;
        for entry in entries {
            if entry.module != first.module {
                return Err(format!(
                    "hotfix pattern {name:?} spans more than one module"
                ));
            }
            let pattern = Pattern::parse(&entry.pattern)
                .map_err(|error| format!("invalid pattern for {name:?}: {error}"))?;
            if pattern.tokens().len() > MAX_HOTFIX_PATTERN_TOKENS {
                return Err(format!(
                    "hotfix pattern {name:?} exceeds {MAX_HOTFIX_PATTERN_TOKENS} tokens"
                ));
            }
            if let Some(callee) = entry.callee_pattern.as_deref() {
                let callee = Pattern::parse(callee)
                    .map_err(|error| format!("invalid callee pattern for {name:?}: {error}"))?;
                if callee.tokens().len() > MAX_HOTFIX_PATTERN_TOKENS {
                    return Err(format!(
                        "hotfix callee pattern {name:?} exceeds {MAX_HOTFIX_PATTERN_TOKENS} tokens"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// A hotfix's `locate` entries must each name a target the shipped file of
/// its architecture locates with a recipe or decoder. Only pattern entries
/// override located addresses.
fn validate_hotfix_recipes(
    recipes: &[recipe::Entry],
    architecture: PatternArchitecture,
) -> Result<(), String> {
    for entry in recipes {
        let declared = embedded_recipes(architecture)
            .iter()
            .any(|definition| definition.module == entry.module && definition.name == entry.name);
        if !declared {
            return Err(format!(
                "hotfix recipe {:?} is not registered for module {:?}",
                entry.name, entry.module
            ));
        }
    }
    Ok(())
}

/// Windows targets a hotfix may locate, by module and name. Each has a semantic
/// check in `win_targets` that a located address must pass. Names follow the
/// Linux pattern names where the function is the same.
pub const WINDOWS_OVERRIDABLE: &[(&str, &str)] = &[
    ("steamclient", "BuildDepotDependency"),
    ("steamclient", "CCMConnection::RecvPkt"),
    ("steamclient", "CConfigStore::WriteVdfFile"),
    ("steamclient", "CFamilySharing::GetLockingAccount"),
    ("steamclient", "CHTTPRequestJob::Start"),
    ("steamclient", "CIPCServer::ProcessMessage"),
    ("steamclient", "CNetPacket::Init"),
    ("steamclient", "CPackageInfo::GetPackageInfo"),
    ("steamclient", "CShaderCacheManager::GetShaderCacheDepot"),
    ("steamclient", "CSteamEngine::RegisterInternalCallback"),
    ("steamclient", "CSteamEngine::SetAPICallResult"),
    ("steamclient", "CUser::CheckAppOwnership"),
    ("steamclient", "CUser::GetSubscribedApps"),
    ("steamclient", "CUser::MarkLicenseAsChanged"),
    ("steamclient", "CUser::RemoveSiteLicenses"),
    ("steamclient", "CUser::RunFrame"),
    ("steamclient", "CUser::SpawnProcess"),
    ("steamclient", "CUserInterface::Init"),
    ("steamclient", "CUserInterface::~CUserInterface"),
    ("steamclient", "CUtlVector<uint32>::GrowVector"),
    (
        "steamclient",
        "CWebSocketConnection::BBuildAndAsyncSendFrame",
    ),
    ("steamclient", "LoadDepotDecryptionKey"),
    ("steamui", "CSteamApp::IsVisibleInGamesList"),
    (
        "steamui",
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
    ),
    ("steamui", "CSteamUIAppController::FillInAppOverview"),
    ("steamui", "CSteamUIAppController::GetAppByID"),
    ("steamui", "CSteamUIAppController::RunFrame"),
    ("steamui", "CUpdateManager::MarkAppChange"),
    ("steamui", "google::protobuf::RepeatedField<uint32>::Add"),
];

/// Whether a hotfix may carry `name` for `module`. Windows targets are found
/// without patterns, so a Windows hotfix may name any target that accepts a
/// located address. Elsewhere a hotfix pattern replaces a shipped pattern or
/// the address a shipped recipe locates; either way the target's semantic
/// validator checks it.
fn is_registered(architecture: PatternArchitecture, name: &str, module: &str) -> bool {
    match architecture {
        PatternArchitecture::Win64 => WINDOWS_OVERRIDABLE
            .iter()
            .any(|&(target_module, target)| target_module == module && target == name),
        PatternArchitecture::X86
        | PatternArchitecture::X86_64
        | PatternArchitecture::MacosArm64
        | PatternArchitecture::LinuxArm64 => {
            embedded_patterns(architecture)
                .iter()
                .any(|entry| entry.name == name && entry.module == module)
                || embedded_recipes(architecture).iter().any(|entry| {
                    entry.name == name
                        && entry.module == module
                        && matches!(
                            syntax::parse_locate(entry.locate),
                            Ok(recipe::Locate::Recipe(_))
                        )
                })
        }
    }
}

fn select_runtime_variants(
    entries: &[RuntimePatternEntry],
    target: Option<PatternTarget>,
) -> Vec<&RuntimePatternEntry> {
    select_variants(
        entries,
        target.map(|target| target.binary_family),
        |entry| entry.family,
    )
}

fn select_embedded_variants<'a>(
    entries: &[&'a PatternDef],
    target: Option<PatternTarget>,
) -> Vec<&'a PatternDef> {
    select_variants(
        entries,
        target.map(|target| target.binary_family),
        |entry| entry.family,
    )
    .into_iter()
    .copied()
    .collect()
}

/// The shapes of one pattern that serve `family`: those tagged with it, or
/// the untagged ones when it has none. Without a family every shape is kept.
pub fn select_variants<T>(
    entries: &[T],
    family: Option<SteamBinaryFamily>,
    family_of: impl Fn(&T) -> Option<SteamBinaryFamily>,
) -> Vec<&T> {
    let Some(family) = family else {
        return entries.iter().collect();
    };
    let wanted = if entries.iter().any(|entry| family_of(entry) == Some(family)) {
        Some(family)
    } else {
        None
    };
    entries
        .iter()
        .filter(|entry| family_of(entry) == wanted)
        .collect()
}

/// Pattern and recipe entries of a target file, in file order.
struct ParsedEntries {
    patterns: Vec<(String, RuntimePatternEntry)>,
    recipes: Vec<recipe::Entry>,
}

/// The keys of one section, before it is turned into an entry.
#[derive(Default)]
struct Section {
    name: String,
    module: String,
    is_variant: bool,
    start_line: usize,
    pattern: Option<String>,
    follow: Option<FollowMode>,
    callee_pattern: Option<String>,
    family: Option<SteamBinaryFamily>,
    locate: Option<recipe::Locate>,
}

fn parse_toml_entries(text: &str) -> Result<ParsedEntries, String> {
    // A line parser for the subset of TOML target files use, so the runtime
    // needs no TOML dependency. Sections are [module."Name"] and
    // [[module."Name".variants]].
    let mut parsed = ParsedEntries {
        patterns: Vec::new(),
        recipes: Vec::new(),
    };
    let mut primaries: HashMap<(String, String), RuntimePatternEntry> = HashMap::new();
    let mut section: Option<Section> = None;

    for (line_idx, line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_inline_comment(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line.starts_with('[') {
            let (module, name, is_variant) = parse_section_header(line, line_no)?;
            if let Some(done) = section.take() {
                finish_section(done, &mut parsed, &mut primaries)?;
            }
            section = Some(Section {
                name,
                module,
                is_variant,
                start_line: line_no,
                ..Section::default()
            });
        } else if let Some((key, value)) = line.split_once('=') {
            let Some(current) = section.as_mut() else {
                return Err(format!("line {line_no}: key outside a pattern section"));
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "pattern" => current.pattern = Some(parse_quoted_string(value, line_no, key)?),
                "follow" => {
                    current.follow = Some(
                        FollowMode::parse(&parse_quoted_string(value, line_no, key)?)
                            .map_err(|error| format!("line {line_no}: {error}"))?,
                    );
                }
                "callee_pattern" => {
                    current.callee_pattern = Some(parse_quoted_string(value, line_no, key)?)
                }
                "family" if current.is_variant => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    current.family = Some(
                        SteamBinaryFamily::parse(&value)
                            .map_err(|error| format!("line {line_no}: {error}"))?,
                    );
                }
                "family" => {
                    return Err(format!("line {line_no}: family applies only to a variant"));
                }
                "locate" if current.is_variant => {
                    return Err(format!("line {line_no}: a variant cannot carry a recipe"));
                }
                "locate" => {
                    current.locate = Some(
                        syntax::parse_locate(value)
                            .map_err(|error| format!("line {line_no}: locate: {error}"))?,
                    );
                }
                _ => return Err(format!("line {line_no}: unknown key {key:?}")),
            }
        } else {
            return Err(format!(
                "line {line_no}: expected section header or key/value"
            ));
        }
    }
    if let Some(done) = section {
        finish_section(done, &mut parsed, &mut primaries)?;
    }
    Ok(parsed)
}

fn finish_section(
    section: Section,
    parsed: &mut ParsedEntries,
    primaries: &mut HashMap<(String, String), RuntimePatternEntry>,
) -> Result<(), String> {
    let Section {
        name,
        module,
        is_variant,
        start_line,
        pattern,
        follow,
        callee_pattern,
        family,
        locate,
    } = section;
    let key = (module.clone(), name.clone());
    let declared = primaries.contains_key(&key)
        || parsed
            .recipes
            .iter()
            .any(|entry| entry.module == module && entry.name == name);

    if let Some(locate) = locate {
        if pattern.is_some() || follow.is_some() || callee_pattern.is_some() {
            return Err(format!(
                "line {start_line}: {name:?} has both a recipe and a pattern"
            ));
        }
        if declared {
            return Err(format!(
                "line {start_line}: duplicate primary pattern section for {name:?}"
            ));
        }
        parsed.recipes.push(recipe::Entry {
            module,
            name,
            locate,
        });
        return Ok(());
    }

    let Some(pattern) = pattern else {
        return Err(format!(
            "line {start_line}: missing required pattern for {name:?}"
        ));
    };
    if is_variant
        && parsed
            .recipes
            .iter()
            .any(|entry| entry.module == module && entry.name == name)
    {
        return Err(format!(
            "line {start_line}: {name:?} is located by a recipe and has no variants"
        ));
    }
    let inherited = is_variant.then(|| primaries.get(&key)).flatten();
    let entry = RuntimePatternEntry {
        pattern,
        follow: follow.unwrap_or_else(|| inherited.map_or(FollowMode::None, |entry| entry.follow)),
        callee_pattern: callee_pattern
            .or_else(|| inherited.and_then(|entry| entry.callee_pattern.clone())),
        family,
        module,
    };
    if entry.callee_pattern.is_some() && entry.follow != FollowMode::Call {
        return Err(format!(
            "line {start_line}: callee_pattern for {name:?} needs follow = \"call\""
        ));
    }
    if !is_variant {
        if declared {
            return Err(format!(
                "line {start_line}: duplicate primary pattern section for {name:?}"
            ));
        }
        primaries.insert(key, entry.clone());
    }
    parsed.patterns.push((name, entry));
    Ok(())
}

fn strip_inline_comment(line: &str) -> &str {
    syntax::strip_inline_comment(line)
}

fn parse_section_header(line: &str, line_no: usize) -> Result<(String, String, bool), String> {
    let (inner, is_variant) = if line.starts_with("[[") {
        if !line.ends_with("]]") {
            return Err(format!("line {line_no}: malformed section header"));
        }
        (&line[2..line.len() - 2], true)
    } else {
        if !line.ends_with(']') {
            return Err(format!("line {line_no}: malformed section header"));
        }
        (&line[1..line.len() - 1], false)
    };

    if is_variant && !inner.ends_with(".variants") {
        return Err(format!("line {line_no}: malformed section header"));
    }
    let inner = inner.strip_suffix(".variants").unwrap_or(inner);
    let (module, quoted_name) = inner
        .split_once('.')
        .ok_or_else(|| format!("line {line_no}: malformed section header"))?;
    if module != "steamclient" && module != "steamui" {
        return Err(format!(
            "line {line_no}: unsupported pattern module {module:?}"
        ));
    }
    let name = parse_quoted_string(quoted_name.trim(), line_no, "section name")?;
    if name.is_empty() {
        return Err(format!("line {line_no}: empty pattern section name"));
    }
    Ok((module.to_owned(), name, is_variant))
}

/// A TOML string value: basic (with escapes) or literal.
fn parse_quoted_string(value: &str, line_no: usize, key: &str) -> Result<String, String> {
    match syntax::parse_value(value) {
        Ok(syntax::Value::String(text)) => Ok(text),
        _ => Err(format!("line {line_no}: {key} must be a quoted string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_targets_loaded() {
        assert!(EMBEDDED_X86.len() + EMBEDDED_X86_RECIPES.len() >= 16);
        assert!(EMBEDDED_X86_64.len() + EMBEDDED_X86_64_RECIPES.len() >= 16);
    }

    #[test]
    fn feature_patterns_exist_in_both_architectures() {
        const REQUIRED: [&str; 5] = [
            "CHTTPRequestJob::Start",
            "CConfigStore::WriteVdfFile",
            "CUser::SpawnProcess",
            "CUser::BuildSpawnEnvBlock",
            "SetEnvString",
        ];
        for (architecture, source) in [
            (
                "linux-x86",
                include_str!("../../../res/targets/linux-x86.toml"),
            ),
            (
                "linux-x86_64",
                include_str!("../../../res/targets/linux-x86_64.toml"),
            ),
        ] {
            let entries = parse_toml_patterns(source).unwrap();
            let recipes = parse_toml_recipes(source).unwrap();
            for name in REQUIRED {
                let shape = entries
                    .iter()
                    .any(|(entry_name, entry)| entry_name == name && entry.family.is_none());
                let recipe = recipes.iter().any(|entry| entry.name == name);
                assert!(
                    shape || recipe,
                    "{architecture} has neither an untagged shape nor a recipe for {name}"
                );
            }
        }
    }

    #[test]
    fn registry_finds_embedded() {
        for (architecture, name, follow) in [
            (
                PatternArchitecture::X86,
                "CUtlMemory::Grow",
                FollowMode::Branch,
            ),
            (
                PatternArchitecture::X86_64,
                "CWebSocketConnection::PostDelayedCloseWorkItem",
                FollowMode::None,
            ),
        ] {
            let reg = PatternRegistry::embedded_for_target(PatternTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            });
            let lookup = reg.get(name).expect("should find");
            assert_eq!(lookup.follow(), follow);
            assert!(!lookup.pattern().is_empty());
        }
    }

    #[test]
    fn registry_omits_vtable_resolved_ticket_adapters() {
        let reg = PatternRegistry::embedded();
        for name in [
            "IClientUser::GetAppOwnershipTicketExtendedData",
            "IClientUser::BUpdateAppOwnershipTicket",
            "IClientUser::IsUserSubscribedAppInTicket",
            "IClientUser::RequiresLegacyCDKey",
        ] {
            assert!(reg.get(name).is_none(), "{name} should use vtable scanning");
        }
    }

    #[test]
    fn runtime_override_wins() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "call"
pattern = "AA BB CC"
callee_pattern = "55 89 E5"
"#;
        let overrides = parse_toml_overrides(toml).unwrap();
        let reg = PatternRegistry {
            overrides,
            target: None,
            hotfix_revision: None,
        };
        let lookup = reg.get("CUser::CheckAppOwnership").expect("should find");
        assert_eq!(lookup.pattern(), "AA BB CC");
        assert_eq!(lookup.callee_pattern(), Some("55 89 E5"));
        assert_eq!(lookup.follow(), FollowMode::Call);
    }

    #[test]
    fn runtime_override_rejects_unknown_follow() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "sideways"
pattern = "AA BB CC"
"#;
        let err = parse_toml_overrides(toml).unwrap_err();
        assert!(err.contains("unknown follow mode"));
    }

    #[test]
    fn runtime_override_rejects_retired_follow_vocabulary() {
        for follow in ["relative", "upward", "entry"] {
            let toml = format!(
                "[steamclient.\"CUser::CheckAppOwnership\"]\nfollow = \"{follow}\"\npattern = \"AA\"\n"
            );
            let err = parse_toml_overrides(&toml).unwrap_err();
            assert!(err.contains("unknown follow mode"), "{follow}: {err}");
        }
        for key in ["prologue = \"55\"", "pic_entry = true"] {
            let toml = format!(
                "[steamclient.\"CUser::CheckAppOwnership\"]\nfollow = \"function\"\n{key}\npattern = \"AA\"\n"
            );
            let err = parse_toml_overrides(&toml).unwrap_err();
            assert!(err.contains("unknown key"), "{key}: {err}");
        }
    }

    #[test]
    fn runtime_override_rejects_a_callee_pattern_without_a_call() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "function"
pattern = "AA BB CC"
callee_pattern = "55 89 E5"
"#;
        let err = parse_toml_overrides(toml).unwrap_err();
        assert!(err.contains("needs follow = \"call\""), "{err}");
    }

    #[test]
    fn runtime_override_rejects_missing_pattern() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "none"
"#;
        let err = parse_toml_overrides(toml).unwrap_err();
        assert!(err.contains("missing required pattern"));
    }

    #[test]
    fn runtime_override_rejects_unknown_key() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "none"
pattern = "AA BB CC"
offset = "0"
"#;
        let err = parse_toml_overrides(toml).unwrap_err();
        assert!(err.contains("unknown key"));
    }

    #[test]
    fn runtime_override_allows_inline_comments() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"] # replacement pattern
follow = "none"
pattern = "AA BB CC" # bytes
"#;
        let overrides = parse_toml_overrides(toml).unwrap();
        let entry = &overrides.get("CUser::CheckAppOwnership").unwrap()[0];
        assert_eq!(entry.pattern, "AA BB CC");
    }

    #[test]
    fn runtime_override_allows_variants() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "branch"
pattern = "E8 ? ? ? ?"

[[steamclient."CUser::CheckAppOwnership".variants]]
pattern = "E9 ? ? ? ?"
"#;
        let overrides = parse_toml_overrides(toml).unwrap();
        let entries = overrides.get("CUser::CheckAppOwnership").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].pattern, "E9 ? ? ? ?");
        assert_eq!(entries[1].follow, FollowMode::Branch);
    }

    #[test]
    fn family_shapes_replace_the_untagged_ones() {
        let toml = r#"
[steamclient."SetEnvString"]
pattern = "AA ? CC"

[[steamclient."SetEnvString".variants]]
pattern = "DD ? FF"

[[steamclient."SetEnvString".variants]]
family = "ordinary"
follow = "function"
pattern = "11 ? 33"
"#;
        let entries: Vec<RuntimePatternEntry> = parse_toml_patterns(toml)
            .unwrap()
            .into_iter()
            .map(|(_, entry)| entry)
            .collect();
        assert_eq!(entries[2].follow, FollowMode::Function);
        assert_eq!(entries[2].family, Some(SteamBinaryFamily::Ordinary));
        let target = |binary_family| {
            Some(PatternTarget {
                architecture: PatternArchitecture::X86,
                binary_family,
            })
        };
        let patterns = |selected: Vec<&RuntimePatternEntry>| {
            selected
                .into_iter()
                .map(|entry| entry.pattern.clone())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            patterns(select_runtime_variants(
                &entries,
                target(SteamBinaryFamily::Ordinary)
            )),
            ["11 ? 33"]
        );
        assert_eq!(
            patterns(select_runtime_variants(
                &entries,
                target(SteamBinaryFamily::SteamRt)
            )),
            ["AA ? CC", "DD ? FF"]
        );
        assert_eq!(patterns(select_runtime_variants(&entries, None)).len(), 3);
    }

    #[test]
    fn family_key_is_rejected_on_a_primary() {
        let toml = r#"
[steamclient."SetEnvString"]
family = "ordinary"
pattern = "AA ? CC"
"#;
        let error = parse_toml_patterns(toml).err().unwrap();
        assert!(
            error.contains("family applies only to a variant"),
            "{error}"
        );
    }

    const WIN64: PatternTarget = PatternTarget {
        architecture: PatternArchitecture::Win64,
        binary_family: SteamBinaryFamily::Ordinary,
    };

    #[test]
    fn windows_hotfix_may_name_overridable_targets_only() {
        let named = |name: &str| {
            format!(
                "[hotfix]\nformat = 1\nplatform = \"windows\"\narch = \"x86_64\"\n\n\
                 [steamclient.\"{name}\"]\npattern = \"48 8B ? 24\"\n"
            )
        };
        let registry =
            PatternRegistry::from_hotfix_text(&named("CUser::RemoveSiteLicenses"), WIN64).unwrap();
        assert_eq!(
            registry.override_names_for_module("steamclient"),
            ["CUser::RemoveSiteLicenses"]
        );
        let error = PatternRegistry::from_hotfix_text(&named("CUser::BuildSpawnEnvBlock"), WIN64)
            .err()
            .unwrap();
        assert!(error.contains("is not registered"), "{error}");
    }

    #[test]
    fn windows_hotfix_is_not_served_to_linux_targets() {
        let text = "[hotfix]\nformat = 1\nplatform = \"windows\"\narch = \"x86_64\"\n\n\
                    [steamclient.\"CUser::RemoveSiteLicenses\"]\npattern = \"48 8B ? 24\"\n";
        for architecture in [PatternArchitecture::X86, PatternArchitecture::X86_64] {
            let target = PatternTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            };
            let error = PatternRegistry::from_hotfix_text(text, target)
                .err()
                .unwrap();
            assert!(error.contains("hotfix target is windows-x86_64"), "{error}");
        }
    }

    #[test]
    fn shipped_windows_file_is_a_win64_hotfix() {
        let text = include_str!("../../../res/targets/windows-x86_64.toml");
        let parsed = parse_hotfix(text).unwrap();
        assert_eq!(parsed.architecture, PatternArchitecture::Win64);
        // The runtime parser reads the same recipes the build embedded.
        let embedded = embedded_recipes(PatternArchitecture::Win64);
        assert_eq!(parsed.recipes.len(), embedded.len());
        for (entry, definition) in parsed.recipes.iter().zip(embedded) {
            assert_eq!(
                (entry.module.as_str(), entry.name.as_str()),
                (definition.module, definition.name)
            );
            assert_eq!(
                entry.locate,
                syntax::parse_locate(definition.locate).unwrap()
            );
        }
        assert!(parsed.overrides.keys().all(|name| WINDOWS_OVERRIDABLE
            .iter()
            .any(|&(_, target)| target == name)));
        PatternRegistry::from_hotfix_text(text, WIN64).unwrap();
    }

    #[test]
    fn only_windows_hotfixes_may_be_empty() {
        let empty = |architecture: PatternArchitecture| {
            format!(
                "[hotfix]\nformat = 1\nplatform = \"{}\"\narch = \"{}\"\n",
                architecture.platform(),
                architecture.arch()
            )
        };
        let registry =
            PatternRegistry::from_hotfix_text(&empty(PatternArchitecture::Win64), WIN64).unwrap();
        assert!(registry.override_names_for_module("steamclient").is_empty());
        let x86_64 = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let error = PatternRegistry::from_hotfix_text(&empty(PatternArchitecture::X86_64), x86_64)
            .err()
            .unwrap();
        assert!(error.contains("no pattern entries"), "{error}");
    }

    #[test]
    fn recipe_entries_parse_beside_patterns() {
        let toml = r#"
[steamclient."A"]
locate = { scope = "A # not a comment", reads_args = [1] } # comment

[steamclient."B"]
pattern = "AA BB"

[steamui."C"]
locate = { decoder = "layout", inputs = [] }
"#;
        let entries = parse_toml_entries(toml).unwrap();
        assert_eq!(entries.patterns.len(), 1);
        let names: Vec<(&str, &str)> = entries
            .recipes
            .iter()
            .map(|entry| (entry.module.as_str(), entry.name.as_str()))
            .collect();
        assert_eq!(names, [("steamclient", "A"), ("steamui", "C")]);
        assert_eq!(
            entries.recipes[0].locate,
            syntax::parse_locate(r#"{ scope = "A # not a comment", reads_args = [1] }"#).unwrap()
        );
    }

    #[test]
    fn a_target_has_either_a_recipe_or_patterns() {
        for (toml, expected) in [
            (
                "[steamclient.\"A\"]\nlocate = { scope = \"A\" }\npattern = \"AA\"\n",
                "both a recipe and a pattern",
            ),
            (
                "[steamclient.\"A\"]\nlocate = { scope = \"A\" }\nfollow = \"branch\"\n",
                "both a recipe and a pattern",
            ),
            (
                "[steamclient.\"A\"]\nlocate = { scope = \"A\" }\n\n[[steamclient.\"A\".variants]]\npattern = \"AA\"\n",
                "has no variants",
            ),
            (
                "[steamclient.\"A\"]\npattern = \"AA\"\n\n[[steamclient.\"A\".variants]]\nlocate = { scope = \"A\" }\n",
                "a variant cannot carry a recipe",
            ),
            (
                "[steamclient.\"A\"]\nlocate = { scope = \"A\" }\n\n[steamclient.\"A\"]\npattern = \"AA\"\n",
                "duplicate primary",
            ),
            (
                "[steamclient.\"A\"]\nlocate = { scope = 1 }\n",
                "line 2: locate: scope must be a string",
            ),
        ] {
            let error = parse_toml_entries(toml).err().unwrap();
            assert!(error.contains(expected), "{toml}: {error}");
        }
    }

    #[test]
    fn hotfix_recipes_must_name_a_shipped_recipe_target() {
        let hotfix = |architecture: PatternArchitecture, body: &str| {
            format!(
                "[hotfix]\nformat = 1\nplatform = \"{}\"\narch = \"{}\"\n\n{body}",
                architecture.platform(),
                architecture.arch()
            )
        };
        let shipped =
            "[steamclient.\"CUser::RunFrame\"]\nlocate = { scope = \"User().RunFrame()\" }\n";
        PatternRegistry::from_hotfix_text(&hotfix(PatternArchitecture::Win64, shipped), WIN64)
            .unwrap();
        let unknown = "[steamclient.\"CUser::Unknown\"]\nlocate = { scope = \"X\" }\n";
        let error =
            PatternRegistry::from_hotfix_text(&hotfix(PatternArchitecture::Win64, unknown), WIN64)
                .err()
                .unwrap();
        assert!(error.contains("hotfix recipe"), "{error}");
        let x86_64 = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let linux =
            format!("{shipped}\n[steamclient.\"CUser::CheckAppOwnership\"]\npattern = \"AA\"\n");
        let error =
            PatternRegistry::from_hotfix_text(&hotfix(PatternArchitecture::X86_64, &linux), x86_64)
                .err()
                .unwrap();
        assert!(error.contains("is not registered"), "{error}");
    }

    #[test]
    fn hotfix_header_names_platform_and_arch() {
        for architecture in PatternArchitecture::ALL {
            assert_eq!(
                PatternArchitecture::from_parts(architecture.platform(), architecture.arch()),
                Ok(architecture)
            );
            assert_eq!(
                PatternArchitecture::from_name(architecture.as_str()),
                Ok(architecture)
            );
            assert_eq!(
                architecture.as_str(),
                format!("{}-{}", architecture.platform(), architecture.arch())
            );
        }
        let error = |header: &str| {
            parse_hotfix(&format!("[hotfix]\nformat = 1\n{header}"))
                .err()
                .unwrap()
        };
        assert!(error("arch = \"x86_64\"\n").contains("missing hotfix platform"));
        assert!(error("platform = \"linux\"\n").contains("missing hotfix arch"));
        let unsupported = error("platform = \"freebsd\"\narch = \"x86_64\"\n");
        assert!(
            unsupported.contains("unsupported hotfix platform"),
            "{unsupported}"
        );
        let unsupported = error("platform = \"macos\"\narch = \"x86\"\n");
        assert!(
            unsupported.contains("unsupported hotfix platform"),
            "{unsupported}"
        );
        assert!(error("architecture = \"x86_64\"\n").contains("unknown hotfix key"));
    }

    #[test]
    fn windows_overridable_targets_are_unique() {
        let mut names: Vec<_> = WINDOWS_OVERRIDABLE.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), WINDOWS_OVERRIDABLE.len());
        assert!(names
            .iter()
            .all(|(module, _)| matches!(*module, "steamclient" | "steamui")));
    }

    /// The default `targets_url` serves these files as they are, so each must
    /// load as a hotfix for every family of its architecture.
    #[test]
    fn shipped_pattern_files_load_as_hotfixes() {
        let shipped = [
            (
                PatternArchitecture::X86,
                include_str!("../../../res/targets/linux-x86.toml"),
            ),
            (
                PatternArchitecture::X86_64,
                include_str!("../../../res/targets/linux-x86_64.toml"),
            ),
            (
                PatternArchitecture::MacosArm64,
                include_str!("../../../res/targets/macos-arm64.toml"),
            ),
            (
                PatternArchitecture::LinuxArm64,
                include_str!("../../../res/targets/linux-arm64.toml"),
            ),
        ];
        for (architecture, text) in shipped {
            for binary_family in [SteamBinaryFamily::Ordinary, SteamBinaryFamily::SteamRt] {
                let target = PatternTarget {
                    architecture,
                    binary_family,
                };
                if let Err(error) = PatternRegistry::from_hotfix_text(text, target) {
                    panic!(
                        "{}/{}: {error}",
                        architecture.as_str(),
                        binary_family.as_str()
                    );
                }
            }
        }
    }

    #[test]
    fn family_neutral_hotfix_serves_both_families_of_its_architecture() {
        // No binary_family: a full pattern file serves every family.
        let text = r#"
[hotfix]
format = 1
platform = "linux"
arch = "x86_64"

[steamclient."CUser::CheckAppOwnership"]
pattern = "AA BB CC"

[[steamclient."CUser::CheckAppOwnership".variants]]
pattern = "DD ? FF"
"#;
        for binary_family in [SteamBinaryFamily::Ordinary, SteamBinaryFamily::SteamRt] {
            let target = PatternTarget {
                architecture: PatternArchitecture::X86_64,
                binary_family,
            };
            let registry = PatternRegistry::from_hotfix_text(text, target).unwrap();
            assert_eq!(registry.hotfix_revision(), None);
        }
        let other_architecture = PatternTarget {
            architecture: PatternArchitecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let error = PatternRegistry::from_hotfix_text(text, other_architecture)
            .err()
            .unwrap();
        assert!(
            error.contains("hotfix target is linux-x86_64, expected linux-x86/ordinary"),
            "{error}"
        );
    }

    #[test]
    fn hotfix_requires_an_exact_target() {
        let text = r#"
[hotfix]
format = 1
revision = 1
platform = "linux"
arch = "x86_64"
binary_family = "ordinary"

[steamclient."CUser::CheckAppOwnership"]
follow = "none"
pattern = "AA ? CC"
"#;
        let expected = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let registry = PatternRegistry::from_hotfix_text(text, expected).unwrap();
        assert_eq!(registry.hotfix_revision(), Some(1));
        assert_eq!(
            registry.override_names_for_module("steamclient").as_slice(),
            ["CUser::CheckAppOwnership"]
        );

        let wrong_family = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::SteamRt,
        };
        assert!(PatternRegistry::from_hotfix_text(text, wrong_family).is_err());

        let wrong_architecture = PatternTarget {
            architecture: PatternArchitecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        assert!(PatternRegistry::from_hotfix_text(text, wrong_architecture).is_err());
    }

    #[test]
    fn hotfix_revision_when_present_is_a_nonzero_integer() {
        let target = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        for (revision, expected) in [
            ("revision = 0", "revision must be non-zero"),
            ("revision = invalid", "revision must be an integer"),
        ] {
            let text = format!(
                r#"
[hotfix]
format = 1
{revision}
platform = "linux"
arch = "x86_64"
binary_family = "ordinary"

[steamclient."CUser::CheckAppOwnership"]
pattern = "AA ? CC"
"#
            );

            let error = PatternRegistry::from_hotfix_text(&text, target)
                .err()
                .unwrap();
            assert!(error.contains(expected), "unexpected error: {error}");
        }
    }

    #[test]
    fn hotfix_rejects_duplicate_revision() {
        let text = r#"
[hotfix]
format = 1
revision = 1
revision = 2
platform = "linux"
arch = "x86_64"
binary_family = "ordinary"

[steamclient."CUser::CheckAppOwnership"]
pattern = "AA ? CC"
"#;
        let target = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };

        let error = PatternRegistry::from_hotfix_text(text, target)
            .err()
            .unwrap();

        assert!(error.contains("duplicate revision"));
    }

    #[test]
    fn hotfix_rejects_unregistered_patterns() {
        let text = r#"
[hotfix]
format = 1
revision = 1
platform = "linux"
arch = "x86"
binary_family = "steamrt"

[steamclient."Unknown::Function"]
pattern = "AA BB CC"
"#;
        let expected = PatternTarget {
            architecture: PatternArchitecture::X86,
            binary_family: SteamBinaryFamily::SteamRt,
        };
        let error = PatternRegistry::from_hotfix_text(text, expected)
            .err()
            .unwrap();
        assert!(error.contains("is not registered"));
    }

    #[test]
    fn hotfix_rejects_duplicate_primary_sections() {
        let text = r#"
[hotfix]
format = 1
revision = 1
platform = "linux"
arch = "x86"
binary_family = "ordinary"

[steamclient."CUser::CheckAppOwnership"]
pattern = "AA BB CC"

[steamclient."CUser::CheckAppOwnership"]
pattern = "DD EE FF"
"#;
        let expected = PatternTarget {
            architecture: PatternArchitecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let error = PatternRegistry::from_hotfix_text(text, expected)
            .err()
            .unwrap();
        assert!(error.contains("duplicate primary"));
    }

    #[test]
    fn runtime_target_separates_ordinary_and_steamrt_shapes() {
        let ordinary = PatternRegistry::embedded_for_target(PatternTarget {
            architecture: PatternArchitecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        });
        let steamrt = PatternRegistry::embedded_for_target(PatternTarget {
            architecture: PatternArchitecture::X86,
            binary_family: SteamBinaryFamily::SteamRt,
        });
        let ordinary_entry = ordinary.get("CUtlMemory::Grow").unwrap();
        let steamrt_entry = steamrt.get("CUtlMemory::Grow").unwrap();

        assert_eq!(ordinary_entry.variants().count(), 1);
        assert_eq!(steamrt_entry.variants().count(), 1);
        assert_ne!(ordinary_entry.pattern(), steamrt_entry.pattern());
    }

    fn hotfix_error(architecture: &str, family: Option<&str>, body: &str) -> String {
        let declared = family
            .map(|family| format!("binary_family = \"{family}\"\n"))
            .unwrap_or_default();
        let architecture = PatternArchitecture::from_name(architecture).unwrap();
        let text = format!(
            "[hotfix]\nformat = 1\nplatform = \"{}\"\narch = \"{}\"\n{declared}\n{body}",
            architecture.platform(),
            architecture.arch()
        );
        let target = PatternTarget {
            architecture,
            binary_family: family
                .map(|family| SteamBinaryFamily::parse(family).unwrap())
                .unwrap_or(SteamBinaryFamily::SteamRt),
        };
        PatternRegistry::from_hotfix_text(&text, target)
            .err()
            .unwrap()
    }

    #[test]
    fn hotfix_family_tags_are_x86_only() {
        let error = hotfix_error(
            "linux-x86_64",
            None,
            r#"
[steamclient."CUser::CheckAppOwnership"]
pattern = "AA ? CC"

[[steamclient."CUser::CheckAppOwnership".variants]]
family = "ordinary"
pattern = "DD ? FF"
"#,
        );
        assert!(error.contains("architecture with one family"), "{error}");
    }

    #[test]
    fn hotfix_shapes_must_serve_a_declared_family() {
        // An ordinary hotfix never selects the untagged shape here.
        let error = hotfix_error(
            "linux-x86",
            Some("ordinary"),
            r#"
[steamclient."CUser::CheckAppOwnership"]
pattern = "AA ? CC"

[[steamclient."CUser::CheckAppOwnership".variants]]
family = "ordinary"
pattern = "DD ? FF"
"#,
        );
        assert!(error.contains("a shape no family selects"), "{error}");
    }

    #[test]
    fn hotfix_limits_the_shapes_of_each_family() {
        // Tagged shapes count against their family, untagged ones against
        // every family without its own.
        let shape = |family: &str| {
            format!(
                "\n[[steamclient.\"CUser::CheckAppOwnership\".variants]]\n{family}pattern = \"DD ? FF\"\n"
            )
        };
        let primary = "[steamclient.\"CUser::CheckAppOwnership\"]\npattern = \"AA ? CC\"\n";
        let ordinary = "family = \"ordinary\"\n";
        let error = hotfix_error(
            "linux-x86",
            None,
            &format!(
                "{primary}{}{}{}",
                shape(ordinary),
                shape(ordinary),
                shape(ordinary)
            ),
        );
        assert!(error.contains("more than 2 ordinary shapes"), "{error}");
        let error = hotfix_error(
            "linux-x86_64",
            None,
            &format!("{primary}{}{}", shape(""), shape("")),
        );
        assert!(error.contains("more than 2 shapes"), "{error}");

        let text = format!(
            "[hotfix]\nformat = 1\nplatform = \"linux\"\narch = \"x86\"\n\n{primary}{}{}{}",
            shape(""),
            shape(ordinary),
            shape(ordinary)
        );
        for binary_family in [SteamBinaryFamily::Ordinary, SteamBinaryFamily::SteamRt] {
            let target = PatternTarget {
                architecture: PatternArchitecture::X86,
                binary_family,
            };
            PatternRegistry::from_hotfix_text(&text, target).unwrap();
        }
    }

    #[test]
    fn hotfix_rejects_oversized_scan_patterns() {
        let pattern = std::iter::once("AA")
            .chain(std::iter::repeat_n("?", MAX_HOTFIX_PATTERN_TOKENS))
            .collect::<Vec<_>>()
            .join(" ");
        let text = format!(
            r#"
[hotfix]
format = 1
revision = 1
platform = "linux"
arch = "x86_64"
binary_family = "steamrt"

[steamclient."CUser::CheckAppOwnership"]
pattern = "{pattern}"
"#
        );
        let target = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::SteamRt,
        };

        let error = PatternRegistry::from_hotfix_text(&text, target)
            .err()
            .unwrap();

        assert!(error.contains("exceeds 256 tokens"));
    }

    #[test]
    fn runtime_override_rejects_optional() {
        for toml in [
            r#"
[steamclient."CUser::CheckAppOwnership"]
pattern = "E8 ? ? ? ?"
optional = true
"#,
            r#"
[steamclient."CUser::CheckAppOwnership"]
pattern = "E8 ? ? ? ?"

[[steamclient."CUser::CheckAppOwnership".variants]]
pattern = "E9 ? ? ? ?"
optional = true
"#,
        ] {
            let err = parse_toml_overrides(toml).unwrap_err();
            assert!(err.contains("unknown key \"optional\""));
        }
    }
}
