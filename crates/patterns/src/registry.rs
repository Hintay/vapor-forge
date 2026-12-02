//! Pattern registry with compiled-in defaults and validated runtime hotfixes.

use std::collections::HashMap;
use std::path::Path;

use crate::Pattern;

const HOTFIX_FORMAT: u32 = 1;
/// Shapes one family may choose between: two covers a calling-convention
/// change, where old and new builds need different shapes.
const MAX_SHAPES_PER_FAMILY: usize = 2;
const MAX_HOTFIX_SELECTED_SHAPES: usize = 64;
const MAX_HOTFIX_PATTERN_TOKENS: usize = 256;
const MAX_HOTFIX_PROLOGUE_BYTES: usize = 64;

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

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::LinuxArm64 => "linux-arm64",
            Self::Win64 => "win64",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "x86" => Ok(Self::X86),
            "x86_64" => Ok(Self::X86_64),
            "macos-arm64" => Ok(Self::MacosArm64),
            "linux-arm64" => Ok(Self::LinuxArm64),
            "win64" => Ok(Self::Win64),
            _ => Err(format!("unsupported hotfix architecture {value:?}")),
        }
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

/// Follow mode for pattern resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FollowMode {
    /// Pattern matches the function prologue directly.
    None,
    /// Pattern matches a call site; follow E8/E9 rel32 to callee.
    Relative,
    /// Pattern matches function body; scan upward for prologue bytes.
    Upward,
    /// Pattern identifies a code region; scan forward for the last E8 CALL
    /// before a RET (C3) and follow it. Used when the target function is
    /// called from a unique context but its own body is not unique.
    Call,
    /// Pattern matches the first byte after the entry's register saves; scan
    /// back over those pushes for the entry. Use where builds differ in how
    /// many registers the entry saves.
    Entry,
}

/// A single pattern definition (compile-time or runtime).
#[derive(Clone, Debug)]
pub struct PatternDef {
    pub name: &'static str,
    pub pattern: &'static str,
    pub follow: FollowMode,
    pub prologue: Option<&'static [u8]>,
    pub callee_pattern: Option<&'static str>,
    pub pic_entry: bool,
    /// The binary family this shape is for; `None` serves every family that
    /// has no shape of its own.
    pub family: Option<SteamBinaryFamily>,
    /// Which shared library this pattern targets ("steamclient" or "steamui").
    pub module: &'static str,
}

// Generated at compile time from res/patterns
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

/// Runtime pattern entry (loaded from external TOML file).
#[derive(Clone, Debug)]
pub struct RuntimePatternEntry {
    pub pattern: String,
    pub follow: FollowMode,
    pub prologue: Option<Vec<u8>>,
    pub callee_pattern: Option<String>,
    pub pic_entry: bool,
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

/// Parse a complete TOML pattern file (same format as res/patterns/x86.toml).
/// A leading `[hotfix]` block is read past; only the patterns are returned.
pub fn parse_toml_patterns(text: &str) -> Result<Vec<(String, RuntimePatternEntry)>, String> {
    let (_, patterns) = split_hotfix(text)?;
    parse_toml_entries(&patterns)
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

    pub fn prologue_bytes(&self) -> Option<&[u8]> {
        self.primary().prologue_bytes()
    }

    pub fn callee_pattern(&self) -> Option<&str> {
        self.primary().callee_pattern()
    }

    pub fn pic_entry(&self) -> bool {
        self.primary().pic_entry()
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

    pub fn prologue_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Embedded(p) => p.prologue,
            Self::Runtime(p) => p.prologue.as_deref(),
        }
    }

    pub fn callee_pattern(&self) -> Option<&str> {
        match self {
            Self::Embedded(p) => p.callee_pattern,
            Self::Runtime(p) => p.callee_pattern.as_deref(),
        }
    }

    pub fn pic_entry(&self) -> bool {
        match self {
            Self::Embedded(p) => p.pic_entry,
            Self::Runtime(p) => p.pic_entry,
        }
    }

    pub fn module(&self) -> &str {
        match self {
            Self::Embedded(p) => p.module,
            Self::Runtime(p) => &p.module,
        }
    }
}

/// Parse TOML overrides (same format as res/patterns/x86.toml).
fn parse_toml_overrides(text: &str) -> Result<HashMap<String, Vec<RuntimePatternEntry>>, String> {
    let mut result = HashMap::new();
    for (name, entry) in parse_toml_entries(text)? {
        result.entry(name).or_insert_with(Vec::new).push(entry);
    }
    Ok(result)
}

struct ParsedHotfix {
    architecture: PatternArchitecture,
    /// `None` for a file that serves both families through its variants.
    binary_family: Option<SteamBinaryFamily>,
    /// Orders copies from a source that publishes one; optional.
    revision: Option<u64>,
    overrides: HashMap<String, Vec<RuntimePatternEntry>>,
}

/// The `[hotfix]` block that heads a pattern file served as a hotfix.
#[derive(Default)]
struct HotfixEnvelope {
    format: Option<u32>,
    revision: Option<u64>,
    architecture: Option<PatternArchitecture>,
    binary_family: Option<SteamBinaryFamily>,
}

/// Split a pattern file into its `[hotfix]` block, if it has one, and the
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
                "architecture" => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    let parsed = PatternArchitecture::parse(&value)?;
                    if envelope.architecture.replace(parsed).is_some() {
                        return Err(format!("line {line_no}: duplicate architecture"));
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
    Ok(ParsedHotfix {
        architecture: envelope
            .architecture
            .ok_or_else(|| "missing hotfix architecture".to_owned())?,
        binary_family: envelope.binary_family,
        revision: envelope.revision,
        overrides: parse_toml_overrides(&patterns)?,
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
            if entry
                .prologue
                .as_ref()
                .is_some_and(|bytes| bytes.len() > MAX_HOTFIX_PROLOGUE_BYTES)
            {
                return Err(format!(
                    "hotfix prologue {name:?} exceeds {MAX_HOTFIX_PROLOGUE_BYTES} bytes"
                ));
            }
            if entry.follow == FollowMode::Upward && entry.prologue.is_none() {
                return Err(format!(
                    "hotfix pattern {name:?} uses upward follow without a prologue"
                ));
            }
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
/// located address.
fn is_registered(architecture: PatternArchitecture, name: &str, module: &str) -> bool {
    match architecture {
        PatternArchitecture::Win64 => WINDOWS_OVERRIDABLE
            .iter()
            .any(|&(target_module, target)| target_module == module && target == name),
        PatternArchitecture::X86
        | PatternArchitecture::X86_64
        | PatternArchitecture::MacosArm64
        | PatternArchitecture::LinuxArm64 => embedded_patterns(architecture)
            .iter()
            .any(|entry| entry.name == name && entry.module == module),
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

fn parse_toml_entries(text: &str) -> Result<Vec<(String, RuntimePatternEntry)>, String> {
    // Minimal manual TOML parsing to avoid serde at runtime.
    // Format: [steamclient."FunctionName"] or [steamui."FunctionName"]
    let mut result = Vec::new();
    let mut defaults: HashMap<(String, String), RuntimePatternEntry> = HashMap::new();
    let mut current_name: Option<String> = None;
    let mut current_module: Option<String> = None;
    let mut current_is_variant = false;
    let mut current_family: Option<SteamBinaryFamily> = None;
    let mut current_start_line = 0usize;
    let mut current_pattern: Option<String> = None;
    let mut current_follow: Option<FollowMode> = None;
    let mut current_prologue: Option<Vec<u8>> = None;
    let mut current_callee_pattern: Option<String> = None;
    let mut current_pic_entry: Option<bool> = None;

    let flush = |result: &mut Vec<(String, RuntimePatternEntry)>,
                 defaults: &mut HashMap<(String, String), RuntimePatternEntry>,
                 name: Option<String>,
                 module: Option<String>,
                 is_variant: bool,
                 start_line: usize,
                 pattern: Option<String>,
                 follow: Option<FollowMode>,
                 prologue: Option<Vec<u8>>,
                 callee_pattern: Option<String>,
                 pic_entry: Option<bool>,
                 family: Option<SteamBinaryFamily>|
     -> Result<(), String> {
        let Some(name) = name else {
            return Ok(());
        };
        let Some(module) = module else {
            return Err(format!(
                "line {start_line}: missing module for section {name:?}"
            ));
        };
        let Some(pattern) = pattern else {
            return Err(format!(
                "line {start_line}: missing required pattern for {name:?}"
            ));
        };
        let inherited = is_variant
            .then(|| defaults.get(&(module.clone(), name.clone())))
            .flatten();
        let entry = RuntimePatternEntry {
            pattern,
            follow: follow
                .unwrap_or_else(|| inherited.map_or(FollowMode::None, |entry| entry.follow)),
            prologue: prologue.or_else(|| inherited.and_then(|entry| entry.prologue.clone())),
            callee_pattern: callee_pattern
                .or_else(|| inherited.and_then(|entry| entry.callee_pattern.clone())),
            pic_entry: pic_entry.unwrap_or_else(|| inherited.is_some_and(|entry| entry.pic_entry)),
            family,
            module: module.clone(),
        };
        if !is_variant
            && defaults
                .insert((module, name.clone()), entry.clone())
                .is_some()
        {
            return Err(format!(
                "line {start_line}: duplicate primary pattern section for {name:?}"
            ));
        }
        result.push((name, entry));

        Ok(())
    };

    for (line_idx, line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_inline_comment(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line.starts_with('[') {
            let (module, name, is_variant) = parse_section_header(line, line_no)?;
            flush(
                &mut result,
                &mut defaults,
                current_name.take(),
                current_module.take(),
                current_is_variant,
                current_start_line,
                current_pattern.take(),
                current_follow,
                current_prologue.take(),
                current_callee_pattern.take(),
                current_pic_entry,
                current_family,
            )?;
            current_follow = None;
            current_prologue = None;
            current_callee_pattern = None;
            current_pic_entry = None;
            current_family = None;
            current_module = Some(module);
            current_name = Some(name);
            current_is_variant = is_variant;
            current_start_line = line_no;
        } else if let Some((key, value)) = line.split_once('=') {
            if current_name.is_none() {
                return Err(format!("line {line_no}: key outside a pattern section"));
            }
            let key = key.trim();
            let value = value.trim();
            match key {
                "pattern" => current_pattern = Some(parse_quoted_string(value, line_no, key)?),
                "follow" => {
                    current_follow =
                        Some(match parse_quoted_string(value, line_no, key)?.as_str() {
                            "none" => FollowMode::None,
                            "relative" => FollowMode::Relative,
                            "upward" => FollowMode::Upward,
                            "call" => FollowMode::Call,
                            "entry" => FollowMode::Entry,
                            other => {
                                return Err(format!(
                                    "line {line_no}: unknown follow mode {other:?}"
                                ));
                            }
                        });
                }
                "prologue" => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    current_prologue = Some(parse_hex_bytes(&value, line_no, key)?);
                }
                "callee_pattern" => {
                    current_callee_pattern = Some(parse_quoted_string(value, line_no, key)?)
                }
                "pic_entry" => current_pic_entry = Some(parse_bool(value, line_no, key)?),
                "family" if current_is_variant => {
                    let value = parse_quoted_string(value, line_no, key)?;
                    current_family = Some(
                        SteamBinaryFamily::parse(&value)
                            .map_err(|error| format!("line {line_no}: {error}"))?,
                    );
                }
                "family" => {
                    return Err(format!("line {line_no}: family applies only to a variant"));
                }
                _ => return Err(format!("line {line_no}: unknown key {key:?}")),
            }
        } else {
            return Err(format!(
                "line {line_no}: expected section header or key/value"
            ));
        }
    }

    // Flush last entry
    flush(
        &mut result,
        &mut defaults,
        current_name,
        current_module,
        current_is_variant,
        current_start_line,
        current_pattern,
        current_follow,
        current_prologue,
        current_callee_pattern,
        current_pic_entry,
        current_family,
    )?;

    Ok(result)
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_string = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_string = !in_string;
        } else if ch == '#' && !in_string {
            return &line[..idx];
        }
    }
    line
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

fn parse_quoted_string(value: &str, line_no: usize, key: &str) -> Result<String, String> {
    if !value.starts_with('"') || !value.ends_with('"') || value.len() < 2 {
        return Err(format!("line {line_no}: {key} must be a quoted string"));
    }
    Ok(value[1..value.len() - 1].to_owned())
}

fn parse_hex_bytes(value: &str, line_no: usize, key: &str) -> Result<Vec<u8>, String> {
    if value.trim().is_empty() {
        return Err(format!("line {line_no}: {key} must not be empty"));
    }
    let mut bytes = Vec::new();
    for token in value.split_whitespace() {
        if token.len() != 2 {
            return Err(format!(
                "line {line_no}: invalid hex byte {token:?} in {key}"
            ));
        }
        let byte = u8::from_str_radix(token, 16)
            .map_err(|_| format!("line {line_no}: invalid hex byte {token:?} in {key}"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn parse_bool(value: &str, line_no: usize, key: &str) -> Result<bool, String> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("line {line_no}: {key} must be true or false")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_patterns_loaded() {
        assert!(EMBEDDED_X86.len() >= 16);
        assert!(EMBEDDED_X86_64.len() >= 16);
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
            ("x86", include_str!("../../../res/patterns/x86.toml")),
            ("x86_64", include_str!("../../../res/patterns/x86_64.toml")),
        ] {
            let entries = parse_toml_patterns(source).unwrap();
            for name in REQUIRED {
                entries
                    .iter()
                    .find(|(entry_name, entry)| entry_name == name && entry.family.is_none())
                    .unwrap_or_else(|| panic!("{architecture} has no untagged shape for {name}"));
            }
        }
    }

    #[test]
    fn registry_finds_embedded() {
        for (architecture, follow) in [
            (PatternArchitecture::X86, FollowMode::Relative),
            (PatternArchitecture::X86_64, FollowMode::None),
        ] {
            let reg = PatternRegistry::embedded_for_target(PatternTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            });
            let lookup = reg.get("CUser::CheckAppOwnership").expect("should find");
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
follow = "none"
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
        assert_eq!(lookup.follow(), FollowMode::None);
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
    fn runtime_override_rejects_invalid_prologue_hex() {
        let toml = r#"
[steamclient."CUser::CheckAppOwnership"]
follow = "upward"
prologue = "55 GG"
pattern = "AA BB CC"
"#;
        let err = parse_toml_overrides(toml).unwrap_err();
        assert!(err.contains("invalid hex byte"));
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
follow = "relative"
pattern = "E8 ? ? ? ?"

[[steamclient."CUser::CheckAppOwnership".variants]]
pattern = "E9 ? ? ? ?"
"#;
        let overrides = parse_toml_overrides(toml).unwrap();
        let entries = overrides.get("CUser::CheckAppOwnership").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].pattern, "E9 ? ? ? ?");
        assert_eq!(entries[1].follow, FollowMode::Relative);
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
follow = "entry"
pattern = "11 ? 33"
"#;
        let entries: Vec<RuntimePatternEntry> = parse_toml_patterns(toml)
            .unwrap()
            .into_iter()
            .map(|(_, entry)| entry)
            .collect();
        assert_eq!(entries[2].follow, FollowMode::Entry);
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
                "[hotfix]\nformat = 1\narchitecture = \"win64\"\n\n\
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
        let text = "[hotfix]\nformat = 1\narchitecture = \"win64\"\n\n\
                    [steamclient.\"CUser::RemoveSiteLicenses\"]\npattern = \"48 8B ? 24\"\n";
        for architecture in [PatternArchitecture::X86, PatternArchitecture::X86_64] {
            let target = PatternTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            };
            let error = PatternRegistry::from_hotfix_text(text, target)
                .err()
                .unwrap();
            assert!(error.contains("hotfix target is win64"), "{error}");
        }
    }

    #[test]
    fn shipped_windows_file_is_a_win64_hotfix() {
        let text = include_str!("../../../res/patterns/win64.toml");
        let parsed = parse_hotfix(text).unwrap();
        assert_eq!(parsed.architecture, PatternArchitecture::Win64);
        assert!(parsed.overrides.keys().all(|name| WINDOWS_OVERRIDABLE
            .iter()
            .any(|&(_, target)| target == name)));
        PatternRegistry::from_hotfix_text(text, WIN64).unwrap();
    }

    #[test]
    fn only_windows_hotfixes_may_be_empty() {
        let empty = |architecture: &str| {
            format!("[hotfix]\nformat = 1\narchitecture = \"{architecture}\"\n")
        };
        let registry = PatternRegistry::from_hotfix_text(&empty("win64"), WIN64).unwrap();
        assert!(registry.override_names_for_module("steamclient").is_empty());
        let x86_64 = PatternTarget {
            architecture: PatternArchitecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let error = PatternRegistry::from_hotfix_text(&empty("x86_64"), x86_64)
            .err()
            .unwrap();
        assert!(error.contains("no pattern entries"), "{error}");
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

    /// The default `patterns_url` serves these files as they are, so each must
    /// load as a hotfix for every family of its architecture.
    #[test]
    fn shipped_pattern_files_load_as_hotfixes() {
        let shipped = [
            (
                PatternArchitecture::X86,
                include_str!("../../../res/patterns/x86.toml"),
            ),
            (
                PatternArchitecture::X86_64,
                include_str!("../../../res/patterns/x86_64.toml"),
            ),
            (
                PatternArchitecture::MacosArm64,
                include_str!("../../../res/patterns/macos-arm64.toml"),
            ),
            (
                PatternArchitecture::LinuxArm64,
                include_str!("../../../res/patterns/linux-arm64.toml"),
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
architecture = "x86_64"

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
            error.contains("hotfix target is x86_64, expected x86/ordinary"),
            "{error}"
        );
    }

    #[test]
    fn hotfix_requires_an_exact_target() {
        let text = r#"
[hotfix]
format = 1
revision = 1
architecture = "x86_64"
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
architecture = "x86_64"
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
architecture = "x86_64"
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
architecture = "x86"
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
architecture = "x86"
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
        let ordinary_entry = ordinary
            .get("CSteamEngine::RegisterInternalCallback")
            .unwrap();
        let steamrt_entry = steamrt
            .get("CSteamEngine::RegisterInternalCallback")
            .unwrap();

        assert_eq!(ordinary_entry.variants().count(), 1);
        assert_eq!(steamrt_entry.variants().count(), 1);
        assert_ne!(ordinary_entry.pattern(), steamrt_entry.pattern());
    }

    fn hotfix_error(architecture: &str, family: Option<&str>, body: &str) -> String {
        let declared = family
            .map(|family| format!("binary_family = \"{family}\"\n"))
            .unwrap_or_default();
        let text =
            format!("[hotfix]\nformat = 1\narchitecture = \"{architecture}\"\n{declared}\n{body}");
        let target = PatternTarget {
            architecture: PatternArchitecture::parse(architecture).unwrap(),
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
            "x86_64",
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
            "x86",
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
            "x86",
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
            "x86_64",
            None,
            &format!("{primary}{}{}", shape(""), shape("")),
        );
        assert!(error.contains("more than 2 shapes"), "{error}");

        let text = format!(
            "[hotfix]\nformat = 1\narchitecture = \"x86\"\n\n{primary}{}{}{}",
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
architecture = "x86_64"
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
