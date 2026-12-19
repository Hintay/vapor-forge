//! Target registry with compiled-in defaults and validated runtime hotfixes.

use std::collections::HashMap;
use std::path::Path;

use crate::check_params::{CheckParams, CheckSource, NO_PARAMS};
use crate::recipe::{self, syntax, Locate, Table, Vocabulary};
use crate::Pattern;

const HOTFIX_FORMAT: u32 = 1;
/// Shapes one family may choose between: two covers a calling-convention
/// change, where old and new builds need different shapes.
const MAX_SHAPES_PER_FAMILY: usize = 2;
const MAX_HOTFIX_SELECTED_SHAPES: usize = 64;
const MAX_HOTFIX_PATTERN_TOKENS: usize = 256;
/// Sections a target file may hold.
const MAX_SECTIONS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Architecture {
    X86,
    X86_64,
    /// The arm64 slice of the macOS client (Apple clang).
    MacosArm64,
    /// The x86_64 slice of the macOS client (Apple clang).
    MacosX86_64,
    /// The Linux steamrtarm64 client (GCC).
    LinuxArm64,
    /// 64-bit Windows `steamclient64.dll` and `SteamUI.dll`.
    Win64,
}

impl Architecture {
    pub const fn current() -> Option<Self> {
        if cfg!(all(windows, target_arch = "x86_64")) {
            Some(Self::Win64)
        } else if cfg!(windows) {
            None
        } else if cfg!(target_arch = "x86") {
            Some(Self::X86)
        } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
            Some(Self::MacosX86_64)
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
            Self::MacosArm64 | Self::MacosX86_64 => "macos",
            Self::Win64 => "windows",
        }
    }

    /// The CPU architecture the target files are for.
    pub const fn arch(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 | Self::MacosX86_64 | Self::Win64 => "x86_64",
            Self::MacosArm64 | Self::LinuxArm64 => "arm64",
        }
    }

    /// `{platform}-{arch}`, the stem of the target file name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "linux-x86",
            Self::X86_64 => "linux-x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX86_64 => "macos-x86_64",
            Self::LinuxArm64 => "linux-arm64",
            Self::Win64 => "windows-x86_64",
        }
    }

    /// Every supported platform and architecture.
    pub const ALL: [Self; 6] = [
        Self::X86,
        Self::X86_64,
        Self::MacosArm64,
        Self::MacosX86_64,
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
pub struct TableTarget {
    pub architecture: Architecture,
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

/// The check parameters a shipped file sets for a target; `check` is the
/// text of its `check` value, checked by the build.
#[derive(Clone, Copy, Debug)]
pub struct CheckDef {
    pub module: &'static str,
    pub name: &'static str,
    pub check: &'static str,
}

// Generated at compile time from res/targets
include!(concat!(env!("OUT_DIR"), "/targets_generated.rs"));

/// The shipped pattern table for one architecture.
pub fn embedded_patterns(architecture: Architecture) -> &'static [PatternDef] {
    match architecture {
        Architecture::X86 => EMBEDDED_X86,
        Architecture::X86_64 => EMBEDDED_X86_64,
        Architecture::MacosArm64 => EMBEDDED_MACOS_ARM64,
        Architecture::MacosX86_64 => EMBEDDED_MACOS_X86_64,
        Architecture::LinuxArm64 => EMBEDDED_LINUX_ARM64,
        Architecture::Win64 => EMBEDDED_WIN64,
    }
}

/// The recipe entries of the shipped file for one architecture.
pub fn embedded_recipes(architecture: Architecture) -> &'static [RecipeDef] {
    match architecture {
        Architecture::X86 => EMBEDDED_X86_RECIPES,
        Architecture::X86_64 => EMBEDDED_X86_64_RECIPES,
        Architecture::MacosArm64 => EMBEDDED_MACOS_ARM64_RECIPES,
        Architecture::MacosX86_64 => EMBEDDED_MACOS_X86_64_RECIPES,
        Architecture::LinuxArm64 => EMBEDDED_LINUX_ARM64_RECIPES,
        Architecture::Win64 => EMBEDDED_WIN64_RECIPES,
    }
}

/// The check parameter entries of the shipped file for one architecture.
pub fn embedded_checks(architecture: Architecture) -> &'static [CheckDef] {
    match architecture {
        Architecture::X86 => EMBEDDED_X86_CHECKS,
        Architecture::X86_64 => EMBEDDED_X86_64_CHECKS,
        Architecture::MacosArm64 => EMBEDDED_MACOS_ARM64_CHECKS,
        Architecture::MacosX86_64 => EMBEDDED_MACOS_X86_64_CHECKS,
        Architecture::LinuxArm64 => EMBEDDED_LINUX_ARM64_CHECKS,
        Architecture::Win64 => EMBEDDED_WIN64_CHECKS,
    }
}

/// Parameters of a target's check, by module and name.
type CheckEntry = (String, String, CheckParams);

/// The shipped check parameters of `architecture`, parsed once.
fn shipped_checks(architecture: Architecture) -> &'static [CheckEntry] {
    use std::sync::OnceLock;
    static PARSED: [OnceLock<Vec<CheckEntry>>; 6] = [const { OnceLock::new() }; 6];
    let index = match architecture {
        Architecture::X86 => 0,
        Architecture::X86_64 => 1,
        Architecture::MacosArm64 => 2,
        Architecture::MacosX86_64 => 3,
        Architecture::LinuxArm64 => 4,
        Architecture::Win64 => 5,
    };
    PARSED[index].get_or_init(|| {
        embedded_checks(architecture)
            .iter()
            .map(|definition| {
                // The build parsed every shipped value with the same parser.
                let params = CheckParams::parse(definition.check).unwrap_or_default();
                (
                    definition.module.to_owned(),
                    definition.name.to_owned(),
                    params,
                )
            })
            .collect()
    })
}

/// The parameters the shipped file of `architecture` sets for one target.
fn shipped_check(architecture: Architecture, module: &str, name: &str) -> &'static CheckParams {
    find_check(shipped_checks(architecture), module, name).unwrap_or(&NO_PARAMS)
}

/// The parameters `checks` sets for one target.
fn find_check<'a>(checks: &'a [CheckEntry], module: &str, name: &str) -> Option<&'a CheckParams> {
    checks
        .iter()
        .find(|(entry_module, entry_name, _)| entry_module == module && entry_name == name)
        .map(|(.., params)| params)
}

/// Check the parameters of every entry against the check of its target on
/// `architecture`. A target whose check reads no parameters accepts none.
fn validate_checks<'a>(
    architecture: Architecture,
    checks: impl IntoIterator<Item = (&'a str, &'a str, &'a CheckParams)>,
) -> Result<(), String> {
    for (module, name, params) in checks {
        let Some(specs) = check_specs(architecture, module, name) else {
            continue;
        };
        crate::check_params::validate(specs, params)
            .map_err(|error| format!("{module} {name:?}: {error}"))?;
    }
    Ok(())
}

/// The parameters the check of target `name` reads on `architecture`.
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
fn check_specs(
    architecture: Architecture,
    module: &str,
    name: &str,
) -> Option<&'static [crate::check_params::ParamSpec]> {
    Some(crate::checks::find(module, architecture, name).map_or(&[], |check| check.params()))
}

/// Without the checks compiled in, only the values' syntax is checked here;
/// a build that runs the checks checks the rest.
#[cfg(not(any(feature = "runtime-semantic", feature = "tools")))]
fn check_specs(
    _architecture: Architecture,
    _module: &str,
    _name: &str,
) -> Option<&'static [crate::check_params::ParamSpec]> {
    None
}

/// Runtime pattern entry (loaded from external TOML file).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimePatternEntry {
    pub pattern: String,
    pub follow: FollowMode,
    pub callee_pattern: Option<String>,
    /// See [`PatternDef::family`].
    pub family: Option<SteamBinaryFamily>,
    pub module: String,
}

impl RuntimePatternEntry {
    fn is_shipped_as(&self, shipped: &PatternDef) -> bool {
        self.pattern == shipped.pattern
            && self.follow == shipped.follow
            && self.callee_pattern.as_deref() == shipped.callee_pattern
            && self.family == shipped.family
            && self.module == shipped.module
    }
}

/// The targets of one architecture: the shipped table, with the entries of a
/// validated hotfix in place of the shipped entries they name.
///
/// A hotfix entry is a `pattern` or a `locate` recipe for a target the
/// shipped file locates by an address, or the same decoder with other inputs
/// for a decoder's target. Whatever locates a target, the address must pass
/// the target's semantic check.
pub struct TargetRegistry {
    architecture: Architecture,
    /// The family whose shapes [`Self::get`] selects; `None` selects every
    /// shape.
    family: Option<SteamBinaryFamily>,
    patterns: HotfixPatterns,
    /// Hotfix recipes and decoders.
    recipes: Vec<recipe::Entry>,
    /// Hotfix check parameters.
    checks: Vec<CheckEntry>,
    hotfix_revision: Option<u64>,
    /// A complete target file read in place of the shipped table.
    file: Option<Vec<recipe::Entry>>,
}

impl TargetRegistry {
    /// The shipped table for `target`.
    pub fn embedded_for_target(target: TableTarget) -> Self {
        Self {
            architecture: target.architecture,
            family: Some(target.binary_family),
            patterns: HashMap::new(),
            recipes: Vec::new(),
            checks: Vec::new(),
            hotfix_revision: None,
            file: None,
        }
    }

    /// The shipped table of `architecture`, selecting the shapes of every
    /// family, as the offline scanners read it.
    pub fn embedded_any_family(architecture: Architecture) -> Self {
        Self {
            architecture,
            family: None,
            patterns: HashMap::new(),
            recipes: Vec::new(),
            checks: Vec::new(),
            hotfix_revision: None,
            file: None,
        }
    }

    /// Load a hotfix file for one exact runtime target.
    pub fn with_hotfix(path: &Path, expected: TableTarget) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Self::from_hotfix_text(&text, expected)
    }

    /// Load a hotfix for `expected`. A hotfix that declares no binary family
    /// carries both families as in-file variants and serves either one.
    pub fn from_hotfix_text(text: &str, expected: TableTarget) -> Result<Self, String> {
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
        Self::from_parsed(parsed, Some(expected.binary_family))
    }

    /// The complete target file `text` of `architecture` in place of the
    /// shipped table, selecting the shapes of every family, as the offline
    /// scanners read a file under edit.
    pub fn from_table_text(text: &str, architecture: Architecture) -> Result<Self, String> {
        let table = parse_toml_table(text, architecture)?;
        let mut patterns: HotfixPatterns = HashMap::new();
        for (name, entry) in parse_toml_patterns(text)? {
            patterns.entry(name).or_default().push(entry);
        }
        Ok(Self {
            architecture,
            family: None,
            patterns,
            recipes: Vec::new(),
            checks: Vec::new(),
            hotfix_revision: None,
            file: Some(table.entries().to_vec()),
        })
    }

    /// Load a hotfix for the architecture it declares, selecting the shapes
    /// of every family, as the offline scanners read it.
    pub fn from_hotfix_text_any_family(text: &str) -> Result<Self, String> {
        Self::from_parsed(parse_hotfix(text)?, None)
    }

    /// Check a parsed hotfix and the table it makes.
    fn from_parsed(
        parsed: ParsedHotfix,
        family: Option<SteamBinaryFamily>,
    ) -> Result<Self, String> {
        validate_hotfix_entries(&parsed.patterns, parsed.architecture, parsed.binary_family)?;
        validate_checks(
            parsed.architecture,
            parsed
                .checks
                .iter()
                .map(|(module, name, params)| (module.as_str(), name.as_str(), params)),
        )?;
        let HotfixChanges {
            patterns,
            recipes,
            checks,
        } = hotfix_changes(
            parsed.architecture,
            parsed.patterns,
            parsed.recipes,
            parsed.checks,
        )?;
        let registry = Self {
            architecture: parsed.architecture,
            family,
            patterns,
            recipes,
            checks,
            hotfix_revision: parsed.revision,
            file: None,
        };
        registry
            .table()
            .map_err(|error| format!("hotfix table: {error}"))?;
        Ok(registry)
    }

    pub fn hotfix_revision(&self) -> Option<u64> {
        self.hotfix_revision
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    /// The runtime target this registry was loaded for, when it selects one
    /// family's shapes.
    pub fn target(&self) -> Option<TableTarget> {
        self.family.map(|binary_family| TableTarget {
            architecture: self.architecture,
            binary_family,
        })
    }

    /// The hotfix's pattern shapes by target. A table marks these targets
    /// only as pattern-located, so what it locates also depends on them.
    pub fn hotfix_patterns(&self) -> &HashMap<String, Vec<RuntimePatternEntry>> {
        &self.patterns
    }

    /// The pattern shapes that locate target `name` for the registry's
    /// family: the hotfix's, or the shipped ones unless a hotfix recipe
    /// replaces them. `None` when the target is not located by a pattern.
    pub fn get(&self, name: &str) -> Option<PatternLookup<'_>> {
        if let Some(rt) = self.patterns.get(name) {
            let selected = select_variants(rt, self.family, |entry| entry.family);
            return (!selected.is_empty()).then(|| PatternLookup {
                variants: selected
                    .into_iter()
                    .map(PatternVariantLookup::Runtime)
                    .collect(),
            });
        }
        if self.recipes.iter().any(|entry| entry.name == name) {
            return None;
        }
        let candidates = embedded_patterns(self.architecture)
            .iter()
            .filter(|p| p.name == name)
            .collect::<Vec<_>>();
        let variants = select_variants(&candidates, self.family, |entry| entry.family)
            .into_iter()
            .map(|entry| PatternVariantLookup::Embedded(entry))
            .collect::<Vec<_>>();
        (!variants.is_empty()).then_some(PatternLookup { variants })
    }

    /// The effective table: the shipped entries with the hotfix's in their
    /// place, checked against the architecture's vocabulary and in
    /// dependency order.
    pub fn table(&self) -> Result<Table, String> {
        let mut entries = match &self.file {
            Some(entries) => entries.clone(),
            None => shipped_entries(self.architecture)?,
        };
        for entry in &mut entries {
            if self
                .patterns
                .get(&entry.name)
                .is_some_and(|shapes| shapes[0].module == entry.module)
            {
                entry.locate = Locate::Pattern;
            } else if let Some(hotfix) = self
                .recipes
                .iter()
                .find(|hotfix| hotfix.module == entry.module && hotfix.name == entry.name)
            {
                entry.locate = hotfix.locate.clone();
            }
            if let Some(params) = find_check(&self.checks, &entry.module, &entry.name) {
                entry.check = params.clone();
            }
        }
        Table::new(entries, Vocabulary::of(self.architecture))
    }

    /// The targets of `module` the hotfix changes, by name.
    pub fn hotfix_names(&self, module: &str) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .patterns
            .iter()
            .filter(|(_, shapes)| shapes[0].module == module)
            .map(|(name, _)| name.as_str())
            .chain(
                self.recipes
                    .iter()
                    .filter(|entry| entry.module == module)
                    .map(|entry| entry.name.as_str()),
            )
            .chain(
                self.checks
                    .iter()
                    .filter(|(entry_module, ..)| entry_module == module)
                    .map(|(_, name, _)| name.as_str()),
            )
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Number of targets in the table.
    pub fn len(&self) -> usize {
        let mut names: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
        for p in embedded_patterns(self.architecture) {
            names.insert((p.module, p.name));
        }
        for r in embedded_recipes(self.architecture) {
            names.insert((r.module, r.name));
        }
        names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The shipped entries of `architecture`, a target located by patterns once
/// with [`Locate::Pattern`].
fn shipped_entries(architecture: Architecture) -> Result<Vec<recipe::Entry>, String> {
    let mut entries = embedded_recipes(architecture)
        .iter()
        .map(|definition| {
            Ok(recipe::Entry {
                module: definition.module.to_owned(),
                name: definition.name.to_owned(),
                locate: syntax::parse_locate(definition.locate)
                    .map_err(|error| format!("{}: {error}", definition.name))?,
                check: shipped_check(architecture, definition.module, definition.name).clone(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    for definition in embedded_patterns(architecture) {
        if !entries
            .iter()
            .any(|entry| entry.module == definition.module && entry.name == definition.name)
        {
            entries.push(recipe::Entry {
                module: definition.module.to_owned(),
                name: definition.name.to_owned(),
                locate: Locate::Pattern,
                check: shipped_check(architecture, definition.module, definition.name).clone(),
            });
        }
    }
    Ok(entries)
}

/// Hotfix pattern shapes, by target name.
type HotfixPatterns = HashMap<String, Vec<RuntimePatternEntry>>;

/// What a hotfix changes in a shipped table: pattern shapes, recipes and
/// decoders, and check parameters.
struct HotfixChanges {
    patterns: HotfixPatterns,
    recipes: Vec<recipe::Entry>,
    checks: Vec<CheckEntry>,
}

/// The hotfix entries that change the shipped table of `architecture`;
/// entries equal to the shipped ones are dropped. Each must name a target
/// the shipped file declares, in a form the target accepts: a pattern or a
/// recipe where the target is a function address, the same decoder where a
/// decoder yields the target. A target the hotfix declares takes the check
/// parameters of its hotfix entry, none when the entry sets none.
fn hotfix_changes(
    architecture: Architecture,
    mut patterns: HotfixPatterns,
    mut recipes: Vec<recipe::Entry>,
    mut checks: Vec<CheckEntry>,
) -> Result<HotfixChanges, String> {
    let shipped = shipped_entries(architecture)?;
    let declared = |module: &str, name: &str| {
        shipped
            .iter()
            .find(|entry| entry.module == module && entry.name == name)
            .ok_or_else(|| {
                format!(
                    "hotfix entry {name:?} names no {module} target of {}",
                    architecture.as_str()
                )
            })
    };
    let mut unchanged = Vec::new();
    for (name, shapes) in &patterns {
        let module = &shapes[0].module;
        if let Locate::Decoder { name: decoder, .. } = &declared(module, name)?.locate {
            return Err(decoder_target(name, decoder));
        }
        let embedded: Vec<&PatternDef> = embedded_patterns(architecture)
            .iter()
            .filter(|entry| entry.module == module && entry.name == name)
            .collect();
        if embedded.len() == shapes.len()
            && shapes
                .iter()
                .zip(&embedded)
                .all(|(shape, shipped)| shape.is_shipped_as(shipped))
        {
            unchanged.push(name.clone());
        }
    }
    for name in unchanged {
        patterns.remove(&name);
    }
    for entry in &recipes {
        let shipped = declared(&entry.module, &entry.name)?;
        match (&shipped.locate, &entry.locate) {
            (Locate::Decoder { name: decoder, .. }, Locate::Decoder { name, .. })
                if name == decoder => {}
            (Locate::Decoder { name: decoder, .. }, _) => {
                return Err(decoder_target(&entry.name, decoder));
            }
            (_, Locate::Decoder { name: decoder, .. }) => {
                return Err(format!(
                    "hotfix entry {:?}: decoder {decoder:?} yields a structure, not the \
                     function address the target is",
                    entry.name
                ));
            }
            _ => {}
        }
    }
    recipes.retain(|entry| {
        shipped.iter().all(|shipped| {
            shipped.module != entry.module
                || shipped.name != entry.name
                || shipped.locate != entry.locate
        })
    });
    checks.retain(|(module, name, params)| params != shipped_check(architecture, module, name));
    Ok(HotfixChanges {
        patterns,
        recipes,
        checks,
    })
}

fn decoder_target(name: &str, decoder: &str) -> String {
    format!(
        "hotfix entry {name:?}: decoder {decoder:?} yields the target, a structure rather than \
         an address; only a {decoder:?} entry can locate it"
    )
}

/// Parse a complete TOML target file (same format as res/targets/linux-x86.toml).
/// A leading `[hotfix]` block is read past; only the patterns are returned.
pub fn parse_toml_patterns(text: &str) -> Result<Vec<(String, RuntimePatternEntry)>, String> {
    let (_, patterns) = split_hotfix(text)?;
    parse_toml_entries(&patterns).map(|entries| entries.patterns)
}

/// The table of a complete target file, checked against the vocabulary of
/// `architecture`; a target located by patterns is [`Locate::Pattern`].
pub fn parse_toml_table(text: &str, architecture: Architecture) -> Result<Table, String> {
    let (_, body) = split_hotfix(text)?;
    let ParsedEntries {
        patterns,
        mut recipes,
        checks,
    } = parse_toml_entries(&body)?;
    validate_checks(
        architecture,
        checks
            .iter()
            .map(|(module, name, params)| (module.as_str(), name.as_str(), params)),
    )?;
    for (name, entry) in patterns {
        if !recipes
            .iter()
            .any(|target| target.module == entry.module && target.name == name)
        {
            let check = find_check(&checks, &entry.module, &name)
                .cloned()
                .unwrap_or_default();
            recipes.push(recipe::Entry {
                module: entry.module,
                name,
                locate: Locate::Pattern,
                check,
            });
        }
    }
    Table::new(recipes, Vocabulary::of(architecture))
}

impl CheckSource for TargetRegistry {
    /// The hotfix's parameters for a target it declares, otherwise those of
    /// the file read in place of the shipped table, or the shipped ones.
    fn check_params(&self, module: &str, name: &str) -> &CheckParams {
        if let Some(params) = find_check(&self.checks, module, name) {
            return params;
        }
        match &self.file {
            Some(entries) => entries
                .iter()
                .find(|entry| entry.module == module && entry.name == name)
                .map_or(&NO_PARAMS, |entry| &entry.check),
            None => shipped_check(self.architecture, module, name),
        }
    }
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
    architecture: Architecture,
    /// `None` for a file that serves both families through its variants.
    binary_family: Option<SteamBinaryFamily>,
    /// Orders copies from a source that publishes one; optional.
    revision: Option<u64>,
    patterns: HashMap<String, Vec<RuntimePatternEntry>>,
    recipes: Vec<recipe::Entry>,
    checks: Vec<CheckEntry>,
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
        architecture: Architecture::from_parts(&platform, &arch)?,
        binary_family: envelope.binary_family,
        revision: envelope.revision,
        patterns: group_patterns(entries.patterns),
        recipes: entries.recipes,
        checks: entries.checks,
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
    patterns: &HashMap<String, Vec<RuntimePatternEntry>>,
    architecture: Architecture,
    declared_family: Option<SteamBinaryFamily>,
) -> Result<(), String> {
    // Only x86 ships two families; elsewhere every shape is untagged.
    let families: &[SteamBinaryFamily] = match (architecture, declared_family) {
        (Architecture::X86, Some(family)) => &[family],
        (Architecture::X86, None) => &[SteamBinaryFamily::Ordinary, SteamBinaryFamily::SteamRt],
        _ => &[],
    };
    let mut selected = [0usize; 2];
    for (name, entries) in patterns {
        let Some(first) = entries.first() else {
            return Err(format!("hotfix pattern {name:?} has no variants"));
        };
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
            // Without one the search has no anchor and tries every offset.
            if pattern.longest_literal_len() == 0 {
                return Err(format!(
                    "hotfix pattern {name:?} has no fully specified byte"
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
                if callee.longest_literal_len() == 0 {
                    return Err(format!(
                        "hotfix callee pattern {name:?} has no fully specified byte"
                    ));
                }
            }
        }
    }
    Ok(())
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

/// Pattern and recipe entries of a target file, in file order, with the
/// check parameters of every target the file declares.
struct ParsedEntries {
    patterns: Vec<(String, RuntimePatternEntry)>,
    recipes: Vec<recipe::Entry>,
    checks: Vec<CheckEntry>,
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
    check: Option<CheckParams>,
}

fn parse_toml_entries(text: &str) -> Result<ParsedEntries, String> {
    // A line parser for the subset of TOML target files use, so the runtime
    // needs no TOML dependency. Sections are [module."Name"] and
    // [[module."Name".variants]].
    let mut parsed = ParsedEntries {
        patterns: Vec::new(),
        recipes: Vec::new(),
        checks: Vec::new(),
    };
    let mut primaries: HashMap<(String, String), RuntimePatternEntry> = HashMap::new();
    let mut section: Option<Section> = None;
    let mut sections = 0usize;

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
            sections += 1;
            if sections > MAX_SECTIONS {
                return Err(format!("line {line_no}: more than {MAX_SECTIONS} sections"));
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
                "check" if current.is_variant => {
                    return Err(format!(
                        "line {line_no}: check applies to the target, not a variant"
                    ));
                }
                "check" => {
                    current.check = Some(
                        CheckParams::parse(value)
                            .map_err(|error| format!("line {line_no}: check: {error}"))?,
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
        check,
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
        let check = check.unwrap_or_default();
        parsed
            .checks
            .push((module.clone(), name.clone(), check.clone()));
        parsed.recipes.push(recipe::Entry {
            module,
            name,
            locate,
            check,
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
    if is_variant && !primaries.contains_key(&key) {
        return Err(format!(
            "line {start_line}: variant of {name:?} comes before its pattern section"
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
        parsed.checks.push((
            entry.module.clone(),
            name.clone(),
            check.unwrap_or_default(),
        ));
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
                Architecture::X86,
                include_str!("../../../res/targets/linux-x86.toml"),
            ),
            (
                Architecture::X86_64,
                include_str!("../../../res/targets/linux-x86_64.toml"),
            ),
        ] {
            let entries = parse_toml_patterns(source).unwrap();
            let table = parse_toml_table(source, architecture).unwrap();
            for name in REQUIRED {
                let shape = entries
                    .iter()
                    .any(|(entry_name, entry)| entry_name == name && entry.family.is_none());
                let recipe = table
                    .get("steamclient", name)
                    .is_some_and(|entry| matches!(entry.locate, Locate::Recipe(_)));
                assert!(
                    shape || recipe,
                    "{} has neither an untagged shape nor a recipe for {name}",
                    architecture.as_str()
                );
            }
        }
    }

    #[test]
    fn shipped_tables_locate_by_recipe() {
        for architecture in Architecture::ALL {
            let reg = TargetRegistry::embedded_any_family(architecture);
            let table = reg.table().expect("shipped table parses");
            assert!(!table.entries().is_empty(), "{}", architecture.as_str());
            for entry in table.entries() {
                assert!(
                    reg.get(&entry.name).is_none() && !matches!(entry.locate, Locate::Pattern),
                    "{} {} ships a byte pattern",
                    architecture.as_str(),
                    entry.name
                );
            }
        }
    }

    #[test]
    fn registry_omits_vtable_resolved_ticket_adapters() {
        let reg = TargetRegistry::embedded_any_family(Architecture::X86_64);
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
        let patterns = parse_toml_overrides(toml).unwrap();
        let reg = TargetRegistry {
            architecture: Architecture::X86,
            family: None,
            patterns,
            recipes: Vec::new(),
            checks: Vec::new(),
            hotfix_revision: None,
            file: None,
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
        let patterns = |family: Option<SteamBinaryFamily>| {
            select_variants(&entries, family, |entry| entry.family)
                .into_iter()
                .map(|entry| entry.pattern.clone())
                .collect::<Vec<_>>()
        };

        assert_eq!(patterns(Some(SteamBinaryFamily::Ordinary)), ["11 ? 33"]);
        assert_eq!(
            patterns(Some(SteamBinaryFamily::SteamRt)),
            ["AA ? CC", "DD ? FF"]
        );
        assert_eq!(patterns(None).len(), 3);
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

    const WIN64: TableTarget = TableTarget {
        architecture: Architecture::Win64,
        binary_family: SteamBinaryFamily::Ordinary,
    };

    #[test]
    fn hotfixes_may_name_any_shipped_target() {
        let named = |name: &str| {
            format!(
                "[hotfix]\nformat = 1\nplatform = \"windows\"\narch = \"x86_64\"\n\n\
                 [steamclient.\"{name}\"]\npattern = \"48 8B ? 24\"\n"
            )
        };
        // A target located by a recipe is named like any other.
        for name in ["CUser::RemoveSiteLicenses", "IClientUserMap::GetSteamID"] {
            let registry = TargetRegistry::from_hotfix_text(&named(name), WIN64).unwrap();
            assert_eq!(registry.hotfix_names("steamclient"), [name]);
            assert!(registry.get(name).is_some());
        }
        let error = TargetRegistry::from_hotfix_text(&named("CUser::BuildSpawnEnvBlock"), WIN64)
            .err()
            .unwrap();
        assert!(
            error.contains("names no steamclient target of windows-x86_64"),
            "{error}"
        );
    }

    #[test]
    fn windows_hotfix_is_not_served_to_linux_targets() {
        let text = "[hotfix]\nformat = 1\nplatform = \"windows\"\narch = \"x86_64\"\n\n\
                    [steamclient.\"CUser::RemoveSiteLicenses\"]\npattern = \"48 8B ? 24\"\n";
        for architecture in [Architecture::X86, Architecture::X86_64] {
            let target = TableTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            };
            let error = TargetRegistry::from_hotfix_text(text, target)
                .err()
                .unwrap();
            assert!(error.contains("hotfix target is windows-x86_64"), "{error}");
        }
    }

    #[test]
    fn a_target_file_read_in_place_matches_the_shipped_table() {
        for (architecture, text) in [
            (
                Architecture::Win64,
                include_str!("../../../res/targets/windows-x86_64.toml"),
            ),
            (
                Architecture::X86_64,
                include_str!("../../../res/targets/linux-x86_64.toml"),
            ),
        ] {
            let file = TargetRegistry::from_table_text(text, architecture).unwrap();
            let shipped = TargetRegistry::embedded_any_family(architecture);
            assert_eq!(
                file.table().unwrap().entries(),
                shipped.table().unwrap().entries()
            );
        }
        let mut edited = include_str!("../../../res/targets/windows-x86_64.toml").to_owned();
        edited.push_str("\n[steamclient.\"Probe::Target\"]\nlocate = { string_ref = \"probe\" }\n");
        let file = TargetRegistry::from_table_text(&edited, Architecture::Win64).unwrap();
        assert!(file
            .table()
            .unwrap()
            .entries()
            .iter()
            .any(|entry| entry.name == "Probe::Target"));
    }

    #[test]
    fn shipped_windows_file_is_a_win64_hotfix() {
        let text = include_str!("../../../res/targets/windows-x86_64.toml");
        let parsed = parse_hotfix(text).unwrap();
        assert_eq!(parsed.architecture, Architecture::Win64);
        // The runtime parser reads the same recipes the build embedded.
        let embedded = embedded_recipes(Architecture::Win64);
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
        assert!(parsed.patterns.is_empty());
        // The file restates the shipped table and so changes nothing.
        let registry = TargetRegistry::from_hotfix_text(text, WIN64).unwrap();
        for module in ["steamclient", "steamui"] {
            assert!(registry.hotfix_names(module).is_empty());
        }
    }

    /// A hotfix without entries changes nothing and withdraws an earlier one,
    /// on every platform.
    #[test]
    fn hotfixes_may_be_empty() {
        let empty = |architecture: Architecture| {
            format!(
                "[hotfix]\nformat = 1\nplatform = \"{}\"\narch = \"{}\"\n",
                architecture.platform(),
                architecture.arch()
            )
        };
        for architecture in [Architecture::Win64, Architecture::X86_64] {
            let target = TableTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            };
            let registry = TargetRegistry::from_hotfix_text(&empty(architecture), target).unwrap();
            assert!(registry.hotfix_names("steamclient").is_empty());
            assert_eq!(
                registry.table().unwrap(),
                TargetRegistry::embedded_for_target(target).table().unwrap()
            );
        }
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
                "[[steamclient.\"A\".variants]]\npattern = \"AA\"\nfamily = \"ordinary\"\n",
                "comes before its pattern section",
            ),
            (
                "[[steamclient.\"A\".variants]]\npattern = \"AA\"\n\n[steamclient.\"A\"]\nlocate = { scope = \"A\" }\n",
                "comes before its pattern section",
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
    fn hotfix_header_names_platform_and_arch() {
        for architecture in Architecture::ALL {
            assert_eq!(
                Architecture::from_parts(architecture.platform(), architecture.arch()),
                Ok(architecture)
            );
            assert_eq!(
                Architecture::from_name(architecture.as_str()),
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

    /// The default `targets_url` serves these files as they are, so each must
    /// load as a hotfix for every family of its architecture.
    #[test]
    fn shipped_pattern_files_load_as_hotfixes() {
        let shipped = [
            (
                Architecture::X86,
                include_str!("../../../res/targets/linux-x86.toml"),
            ),
            (
                Architecture::X86_64,
                include_str!("../../../res/targets/linux-x86_64.toml"),
            ),
            (
                Architecture::MacosArm64,
                include_str!("../../../res/targets/macos-arm64.toml"),
            ),
            (
                Architecture::LinuxArm64,
                include_str!("../../../res/targets/linux-arm64.toml"),
            ),
        ];
        for (architecture, text) in shipped {
            for binary_family in [SteamBinaryFamily::Ordinary, SteamBinaryFamily::SteamRt] {
                let target = TableTarget {
                    architecture,
                    binary_family,
                };
                let registry =
                    TargetRegistry::from_hotfix_text(text, target).unwrap_or_else(|error| {
                        panic!(
                            "{}/{}: {error}",
                            architecture.as_str(),
                            binary_family.as_str()
                        )
                    });
                // Each restates the shipped table, so it changes nothing.
                for module in ["steamclient", "steamui"] {
                    assert!(registry.hotfix_names(module).is_empty());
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
            let target = TableTarget {
                architecture: Architecture::X86_64,
                binary_family,
            };
            let registry = TargetRegistry::from_hotfix_text(text, target).unwrap();
            assert_eq!(registry.hotfix_revision(), None);
        }
        let other_architecture = TableTarget {
            architecture: Architecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let error = TargetRegistry::from_hotfix_text(text, other_architecture)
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
        let expected = TableTarget {
            architecture: Architecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let registry = TargetRegistry::from_hotfix_text(text, expected).unwrap();
        assert_eq!(registry.hotfix_revision(), Some(1));
        assert_eq!(
            registry.hotfix_names("steamclient").as_slice(),
            ["CUser::CheckAppOwnership"]
        );

        let wrong_family = TableTarget {
            architecture: Architecture::X86_64,
            binary_family: SteamBinaryFamily::SteamRt,
        };
        assert!(TargetRegistry::from_hotfix_text(text, wrong_family).is_err());

        let wrong_architecture = TableTarget {
            architecture: Architecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        assert!(TargetRegistry::from_hotfix_text(text, wrong_architecture).is_err());
    }

    #[test]
    fn hotfix_revision_when_present_is_a_nonzero_integer() {
        let target = TableTarget {
            architecture: Architecture::X86_64,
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

            let error = TargetRegistry::from_hotfix_text(&text, target)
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
        let target = TableTarget {
            architecture: Architecture::X86_64,
            binary_family: SteamBinaryFamily::Ordinary,
        };

        let error = TargetRegistry::from_hotfix_text(text, target)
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
        let expected = TableTarget {
            architecture: Architecture::X86,
            binary_family: SteamBinaryFamily::SteamRt,
        };
        let error = TargetRegistry::from_hotfix_text(text, expected)
            .err()
            .unwrap();
        assert!(error.contains("names no steamclient target"), "{error}");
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
        let expected = TableTarget {
            architecture: Architecture::X86,
            binary_family: SteamBinaryFamily::Ordinary,
        };
        let error = TargetRegistry::from_hotfix_text(text, expected)
            .err()
            .unwrap();
        assert!(error.contains("duplicate primary"));
    }

    fn hotfix_error(architecture: &str, family: Option<&str>, body: &str) -> String {
        let declared = family
            .map(|family| format!("binary_family = \"{family}\"\n"))
            .unwrap_or_default();
        let architecture = Architecture::from_name(architecture).unwrap();
        let text = format!(
            "[hotfix]\nformat = 1\nplatform = \"{}\"\narch = \"{}\"\n{declared}\n{body}",
            architecture.platform(),
            architecture.arch()
        );
        let target = TableTarget {
            architecture,
            binary_family: family
                .map(|family| SteamBinaryFamily::parse(family).unwrap())
                .unwrap_or(SteamBinaryFamily::SteamRt),
        };
        TargetRegistry::from_hotfix_text(&text, target)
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
            let target = TableTarget {
                architecture: Architecture::X86,
                binary_family,
            };
            TargetRegistry::from_hotfix_text(&text, target).unwrap();
        }
    }

    #[test]
    fn hotfix_rejects_patterns_without_a_literal_byte() {
        let target = TableTarget {
            architecture: Architecture::X86_64,
            binary_family: SteamBinaryFamily::SteamRt,
        };
        for pattern in ["?", "? ? ? ?"] {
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
            let error = TargetRegistry::from_hotfix_text(&text, target)
                .err()
                .unwrap();
            assert!(error.contains("no fully specified byte"), "{error}");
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
        let target = TableTarget {
            architecture: Architecture::X86_64,
            binary_family: SteamBinaryFamily::SteamRt,
        };

        let error = TargetRegistry::from_hotfix_text(&text, target)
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

    fn hotfix_for(architecture: Architecture, body: &str) -> Result<TargetRegistry, String> {
        let text = format!(
            "[hotfix]\nformat = 1\nplatform = \"{}\"\narch = \"{}\"\n\n{body}",
            architecture.platform(),
            architecture.arch()
        );
        TargetRegistry::from_hotfix_text(
            &text,
            TableTarget {
                architecture,
                binary_family: SteamBinaryFamily::Ordinary,
            },
        )
    }

    fn locate_of(registry: &TargetRegistry, module: &str, name: &str) -> Locate {
        registry
            .table()
            .unwrap()
            .get(module, name)
            .unwrap()
            .locate
            .clone()
    }

    #[test]
    fn a_hotfix_entry_replaces_the_shipped_locator() {
        const OWNERSHIP: &str = "CUser::CheckAppOwnership";
        const INIT: &str = "CNetPacket::Init";
        let x86_64 = Architecture::X86_64;

        // A recipe in place of a recipe.
        let recipe = r#"{ scope = "CheckAppOwnership" }"#;
        let registry = hotfix_for(
            x86_64,
            &format!("[steamclient.\"{OWNERSHIP}\"]\nlocate = {recipe}\n"),
        )
        .unwrap();
        assert_eq!(registry.hotfix_names("steamclient"), [OWNERSHIP]);
        assert_eq!(
            locate_of(&registry, "steamclient", OWNERSHIP),
            syntax::parse_locate(recipe).unwrap()
        );
        assert!(registry.get(OWNERSHIP).is_none());

        // A pattern in place of a recipe; the recipes reading the target read
        // the address the pattern locates.
        let registry = hotfix_for(
            x86_64,
            &format!("[steamclient.\"{INIT}\"]\nfollow = \"function\"\npattern = \"AA ? CC\"\n"),
        )
        .unwrap();
        assert_eq!(registry.get(INIT).unwrap().pattern(), "AA ? CC");
        let table = registry.table().unwrap();
        assert_eq!(
            table.get("steamclient", INIT).unwrap().locate,
            Locate::Pattern
        );
        let position = |name: &str| {
            table
                .entries()
                .iter()
                .position(|entry| entry.name == name)
                .unwrap()
        };
        assert!(position(INIT) < position("CNetPacket::Alloc"));
    }

    /// The shipped section of recipe target `name` with `check` added.
    fn with_check(architecture: Architecture, module: &str, name: &str, check: &str) -> String {
        let locate = embedded_recipes(architecture)
            .iter()
            .find(|definition| definition.module == module && definition.name == name)
            .unwrap()
            .locate;
        format!("[{module}.\"{name}\"]\nlocate = {locate}\ncheck = {check}\n")
    }

    const FILL: &str = "CSteamUIAppController::FillInAppOverview";

    #[test]
    fn a_hotfix_may_change_only_check_parameters() {
        let x86_64 = Architecture::X86_64;
        let text = with_check(x86_64, "steamui", FILL, "{ has_bits = 0x18 }");
        let registry = hotfix_for(x86_64, &text).unwrap();
        assert_eq!(registry.hotfix_names("steamui"), [FILL]);
        assert!(registry.hotfix_names("steamclient").is_empty());
        let expected = CheckParams::parse("{ has_bits = 0x18 }").unwrap();
        assert_eq!(registry.check_params("steamui", FILL), &expected);
        let table = registry.table().unwrap();
        assert_eq!(table.check_params("steamui", FILL), &expected);
        // The locator stays the shipped one, and so do other targets'
        // parameters.
        let shipped = TargetRegistry::embedded_any_family(x86_64);
        assert_eq!(
            locate_of(&registry, "steamui", FILL),
            locate_of(&shipped, "steamui", FILL)
        );
        assert!(registry
            .check_params("steamclient", "CNetPacket::Init")
            .is_empty());
        // A table with other parameters is another table.
        assert_ne!(table, shipped.table().unwrap());

        // Restating the shipped entry changes nothing.
        let text = with_check(x86_64, "steamui", FILL, "{}");
        assert!(hotfix_for(x86_64, &text)
            .unwrap()
            .hotfix_names("steamui")
            .is_empty());
    }

    #[test]
    fn check_parameters_belong_to_the_target() {
        let error = hotfix_for(
            Architecture::X86,
            "[steamclient.\"CNetPacket::Init\"]\npattern = \"AA\"\n\n\
             [[steamclient.\"CNetPacket::Init\".variants]]\npattern = \"BB\"\n\
             family = \"ordinary\"\ncheck = { fields = [0, 0x100] }\n",
        )
        .err()
        .unwrap();
        assert!(error.contains("not a variant"), "{error}");
        let text = with_check(Architecture::X86_64, "steamui", FILL, "{ has_bits = -8 }");
        let error = hotfix_for(Architecture::X86_64, &text).err().unwrap();
        assert!(error.contains("negative value"), "{error}");
    }

    #[cfg(any(feature = "runtime-semantic", feature = "tools"))]
    #[test]
    fn check_parameters_are_ones_the_check_reads() {
        let x86_64 = Architecture::X86_64;
        for (check, expected) in [
            ("{ has_bit = 0x18 }", "unknown check parameter \"has_bit\""),
            ("{ window = 0x8000 }", "outside"),
            ("{ getters = [8] }", "expected an integer"),
        ] {
            let text = with_check(x86_64, "steamui", FILL, check);
            let error = hotfix_for(x86_64, &text).err().unwrap();
            assert!(error.contains(expected), "{check}: {error}");
        }
        // Windows checks are held to the same rule.
        let windows = |check| {
            let text = with_check(
                Architecture::Win64,
                "steamclient",
                "CUser::RemoveSiteLicenses",
                check,
            );
            hotfix_for(Architecture::Win64, &text)
        };
        windows("{ window = 0x100 }").unwrap();
        let error = windows("{ windows = 0x100 }").err().unwrap();
        assert!(error.contains("unknown check parameter"), "{error}");
        // A target file read in place is held to the same rule.
        let mut edited = include_str!("../../../res/targets/linux-x86_64.toml").to_owned();
        edited = edited.replacen(
            "[steamui.\"CSteamUIAppController::FillInAppOverview\"]\n",
            "[steamui.\"CSteamUIAppController::FillInAppOverview\"]\ncheck = { has_bit = 1 }\n",
            1,
        );
        let error = TargetRegistry::from_table_text(&edited, x86_64)
            .err()
            .unwrap();
        assert!(error.contains("unknown check parameter"), "{error}");
    }

    #[cfg(any(feature = "runtime-semantic", feature = "tools"))]
    #[test]
    fn shipped_check_parameters_are_valid() {
        for architecture in Architecture::ALL {
            for definition in embedded_checks(architecture) {
                CheckParams::parse(definition.check).unwrap();
            }
            validate_checks(
                architecture,
                shipped_checks(architecture)
                    .iter()
                    .map(|(module, name, params)| (module.as_str(), name.as_str(), params)),
            )
            .unwrap();
        }
    }

    #[test]
    fn hotfix_entries_equal_to_the_shipped_ones_change_nothing() {
        let registry = hotfix_for(
            Architecture::X86,
            "[steamclient.\"CWebSocketConnection::PostDelayedCloseWorkItem\"]\n\
             locate = { vtable_ref = \"CWebSocketConnectionDelayedCloseConnectionWorkItem\", predicate = \"validated\" }\n\n\
             [steamclient.\"CNetPacket::Init\"]\n\
             locate = { string_ref = \"pubData\", predicate = \"validated\" }\n",
        )
        .unwrap();
        assert!(registry.hotfix_names("steamclient").is_empty());
        let registry = hotfix_for(
            Architecture::Win64,
            "[steamclient.\"NativeDelivery\"]\n\
             locate = { decoder = \"native_delivery\", inputs = [\"CNetPacket::Init\"] }\n",
        )
        .unwrap();
        assert!(registry.hotfix_names("steamclient").is_empty());
    }

    #[test]
    fn a_decoder_target_takes_only_its_decoder() {
        let windows = |body: &str| hotfix_for(Architecture::Win64, body);
        for body in [
            "[steamclient.\"NativeDelivery\"]\nlocate = { string_ref = \"pubData\" }\n",
            "[steamclient.\"NativeDelivery\"]\npattern = \"48 8B ? 24\"\n",
            "[steamclient.\"NativeDelivery\"]\nlocate = { decoder = \"cloud_http\", inputs = [\"CNetPacket::Init\"] }\n",
        ] {
            let error = windows(body).err().unwrap();
            assert!(
                error.contains("decoder \"native_delivery\" yields the target"),
                "{body}: {error}"
            );
        }
        // The same decoder may read other targets.
        let registry = windows(
            "[steamclient.\"NativeDelivery\"]\n\
             locate = { decoder = \"native_delivery\", inputs = [\"CCMConnection::RecvPkt\"] }\n",
        )
        .unwrap();
        assert_eq!(registry.hotfix_names("steamclient"), ["NativeDelivery"]);
        // A decoder never locates a function target.
        let error = windows(
            "[steamclient.\"CNetPacket::Init\"]\n\
             locate = { decoder = \"native_delivery\", inputs = [\"CCMConnection::RecvPkt\"] }\n",
        )
        .err()
        .unwrap();
        assert!(error.contains("not the function address"), "{error}");
    }

    #[test]
    fn the_merged_table_is_checked_whole() {
        for (architecture, body, expected) in [
            (
                Architecture::Win64,
                // GetPackageInfo is shipped as a callee of GetSubscribedApps.
                "[steamclient.\"CUser::GetSubscribedApps\"]\n\
                 locate = { callee_of = \"CPackageInfo::GetPackageInfo\" }\n",
                "targets depend on each other",
            ),
            (
                Architecture::X86_64,
                "[steamclient.\"CUser::CheckAppOwnership\"]\n\
                 locate = { string_ref = \"CheckAppOwnership\", predicate = \"package_lookup\" }\n",
                "unknown predicate \"package_lookup\"",
            ),
            (
                Architecture::X86_64,
                "[steamclient.\"CUser::CheckAppOwnership\"]\nlocate = { calls = \"Nowhere\" }\n",
                "which steamclient does not declare",
            ),
            (
                Architecture::Win64,
                "[steamclient.\"CUser::RunFrame\"]\nlocate = { calls = \"CloudHttp\" }\n",
                "which a decoder locates",
            ),
            (
                Architecture::Win64,
                "[steamclient.\"NativeDelivery\"]\n\
                 locate = { decoder = \"native_delivery\", inputs = [] }\n",
                "reads 1 targets, not 0",
            ),
        ] {
            let error = hotfix_for(architecture, body).err().unwrap();
            assert!(error.starts_with("hotfix table: "), "{error}");
            assert!(error.contains(expected), "{body}: {error}");
        }
    }
}
