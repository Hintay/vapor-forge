use std::fmt;
use std::path::{Path, PathBuf};

use crate::elf::ElfImage;
use crate::function_starts::FunctionStarts;
use crate::macho::{is_macho, MachCpu, MachOImage};
use crate::registry::{
    select_variants, FollowMode, PatternDef, PatternVariantLookup, RuntimePatternEntry,
    SteamBinaryFamily,
};
use crate::{arm64, follow_last_call_before_ret, follow_relative_call, Pattern};

const FOLLOW_CALL_SCAN_BYTES: usize = 256;

pub use crate::elf::ElfClass;

/// Instruction set of scanned code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodeArch {
    X86,
    X86_64,
    Arm64,
}

impl CodeArch {
    /// The instruction set this build runs on.
    #[cfg(target_arch = "x86")]
    pub const CURRENT: Self = Self::X86;
    /// The instruction set this build runs on.
    #[cfg(target_arch = "x86_64")]
    pub const CURRENT: Self = Self::X86_64;
    /// The instruction set this build runs on.
    #[cfg(target_arch = "aarch64")]
    pub const CURRENT: Self = Self::Arm64;

    pub fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
        }
    }

    pub fn bits(self) -> u8 {
        match self {
            Self::X86 => 32,
            Self::X86_64 | Self::Arm64 => 64,
        }
    }

    /// Byte alignment every instruction start has.
    pub fn instruction_alignment(self) -> usize {
        match self {
            Self::X86 | Self::X86_64 => 1,
            Self::Arm64 => 4,
        }
    }
}

/// The code a pattern set is resolved against: an image's executable bytes,
/// their instruction set, and its function-start table.
#[derive(Clone, Debug)]
pub struct CodeView<'a> {
    pub bytes: &'a [u8],
    pub arch: CodeArch,
    pub function_starts: FunctionStarts<'a>,
    pub file_offset: u64,
    pub vaddr: u64,
}

impl<'a> CodeView<'a> {
    /// Bare bytes with no image metadata.
    pub fn raw(bytes: &'a [u8], arch: CodeArch) -> Self {
        Self {
            bytes,
            arch,
            function_starts: FunctionStarts::default(),
            file_offset: 0,
            vaddr: 0,
        }
    }

    /// The executable code of an ELF file, the `__TEXT` segment of a thin
    /// Mach-O file, or that of a universal file's arm64 slice. ELF function
    /// starts come from
    /// `.eh_frame_hdr`, read in place; an image without one has none.
    pub fn from_file(data: &'a [u8]) -> Result<Self, String> {
        if is_macho(data) {
            return Self::from_macho(&MachOImage::parse_default(data)?);
        }
        let image = ElfImage::parse(data)?;
        let segment = image.largest_executable_segment()?;
        let arch = match (image.is_aarch64(), segment.elf_class) {
            (true, _) => CodeArch::Arm64,
            (false, ElfClass::Elf32) => CodeArch::X86,
            (false, ElfClass::Elf64) => CodeArch::X86_64,
        };
        let function_starts = match image.eh_frame_hdr_vaddr() {
            Some(_) => FunctionStarts::EhFrame {
                table: image.eh_frame_hdr()?,
                code_vaddr: segment.vaddr,
                code_len: segment.bytes.len(),
            },
            None => FunctionStarts::default(),
        };
        Ok(Self {
            bytes: segment.bytes,
            arch,
            function_starts,
            file_offset: segment.file_offset,
            vaddr: segment.vaddr,
        })
    }

    pub fn from_macho(image: &MachOImage<'a>) -> Result<Self, String> {
        let text = image
            .segment("__TEXT")
            .ok_or_else(|| "Mach-O image has no __TEXT segment".to_owned())?;
        let bytes = image.segment_bytes(text)?;
        let function_starts = image
            .function_starts()?
            .into_iter()
            .filter_map(|address| usize::try_from(address.checked_sub(text.vmaddr)?).ok())
            .filter(|&offset| offset < bytes.len())
            .collect::<Vec<_>>();
        Ok(Self {
            bytes,
            arch: match image.cpu {
                MachCpu::Arm64 => CodeArch::Arm64,
                MachCpu::X86_64 => CodeArch::X86_64,
            },
            function_starts: function_starts.into(),
            file_offset: text.fileoff,
            vaddr: text.vmaddr,
        })
    }
}

/// Borrowed view of one pattern variant.
///
/// The resolve pipeline below is written against this rather than against
/// [`PatternDef`] so it can serve both the build-time embedded table and
/// patterns a tool loaded from a file at run time, without either side owning
/// the other's storage.
#[derive(Clone, Copy, Debug)]
pub struct PatternRef<'a> {
    pub name: &'a str,
    pub pattern: &'a str,
    pub follow: FollowMode,
    pub callee_pattern: Option<&'a str>,
    pub family: Option<SteamBinaryFamily>,
    pub module: &'a str,
}

impl<'a> From<&'a PatternDef> for PatternRef<'a> {
    fn from(entry: &'a PatternDef) -> Self {
        Self {
            name: entry.name,
            pattern: entry.pattern,
            follow: entry.follow,
            callee_pattern: entry.callee_pattern,
            family: entry.family,
            module: entry.module,
        }
    }
}

impl<'a> PatternRef<'a> {
    /// One variant of a registry lookup under `name`.
    pub fn from_variant(name: &'a str, variant: PatternVariantLookup<'a>) -> Self {
        match variant {
            PatternVariantLookup::Embedded(entry) => Self::from(entry),
            PatternVariantLookup::Runtime(entry) => Self {
                name,
                pattern: &entry.pattern,
                follow: entry.follow,
                callee_pattern: entry.callee_pattern.as_deref(),
                family: entry.family,
                module: &entry.module,
            },
        }
    }
}

impl<'a> From<&'a (String, RuntimePatternEntry)> for PatternRef<'a> {
    fn from((name, entry): &'a (String, RuntimePatternEntry)) -> Self {
        Self {
            name,
            pattern: &entry.pattern,
            follow: entry.follow,
            callee_pattern: entry.callee_pattern.as_deref(),
            family: entry.family,
            module: &entry.module,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ModuleScanReport {
    pub module: String,
    pub path: PathBuf,
    pub arch: CodeArch,
    pub text_file_off: u64,
    pub text_vaddr: u64,
    pub text_size: usize,
    pub entries: Vec<PatternScanEntry>,
}

impl ModuleScanReport {
    pub fn failures(&self) -> impl Iterator<Item = &PatternScanEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.status != PatternScanStatus::Ok)
    }

    pub fn failure_count(&self) -> usize {
        self.failures().count()
    }

    pub fn ok_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.status == PatternScanStatus::Ok)
            .count()
    }

    pub fn miss_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.status != PatternScanStatus::Ok)
            .count()
    }
}

#[derive(Clone, Debug)]
pub struct PatternScanEntry {
    pub name: String,
    pub status: PatternScanStatus,
    pub match_count: usize,
    pub target_offset: Option<usize>,
    /// Index of the resolving variant within its group; 0 when unresolved.
    pub variant_index: usize,
    /// Number of variants in the entry's group.
    pub variant_count: usize,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatternScanStatus {
    Ok,
    Miss,
    Ambiguous,
    Fail,
}

impl PatternScanStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Miss => "MISS",
            Self::Ambiguous => "AMB",
            Self::Fail => "FAIL",
        }
    }
}

/// Scan one library image with the pattern set that matches its
/// architecture. `path` only selects the library family and labels the report.
/// A module without patterns scans to an empty report.
pub fn scan_module(
    module: &str,
    path: &Path,
    data: &[u8],
    patterns: &[PatternRef<'_>],
    accept: Option<CandidateCheck<'_>>,
) -> Result<ModuleScanReport, String> {
    scan_code(module, path, &CodeView::from_file(data)?, patterns, accept)
}

/// [`scan_module`] over code already extracted from the library image.
pub fn scan_code(
    module: &str,
    path: &Path,
    code: &CodeView<'_>,
    patterns: &[PatternRef<'_>],
    accept: Option<CandidateCheck<'_>>,
) -> Result<ModuleScanReport, String> {
    let variants = patterns
        .iter()
        .copied()
        .filter(|entry| entry.module == module)
        .collect::<Vec<_>>();

    let variants = select_variants_for_library_path(&variants, path);
    let entries = group_variants(&variants)
        .into_iter()
        .map(|group| scan_entry_group(code, &group, accept))
        .collect();

    Ok(ModuleScanReport {
        module: module.to_owned(),
        path: path.to_owned(),
        arch: code.arch,
        text_file_off: code.file_offset,
        text_vaddr: code.vaddr,
        text_size: code.bytes.len(),
        entries,
    })
}

/// Select, for each group, the shapes that serve the library's family.
pub fn select_variants_for_library_path<'a>(
    entries: &[PatternRef<'a>],
    path: &Path,
) -> Vec<PatternRef<'a>> {
    let family = path
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .fold(None, |family, component| match component {
            "steamrt32" | "steamrt64" | "steamrtarm64" => Some(SteamBinaryFamily::SteamRt),
            "ubuntu12_32" | "ubuntu12_64" | "linux32" | "linux64" if family.is_none() => {
                Some(SteamBinaryFamily::Ordinary)
            }
            _ => family,
        });
    group_variants(entries)
        .into_iter()
        .flat_map(|group| {
            select_variants(&group, family, |entry| entry.family)
                .into_iter()
                .copied()
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Group consecutive variants that share a name and module.
pub fn group_variants<'a>(entries: &[PatternRef<'a>]) -> Vec<Vec<PatternRef<'a>>> {
    let mut groups: Vec<Vec<PatternRef<'a>>> = Vec::new();
    for &entry in entries {
        if let Some(group) = groups
            .last_mut()
            .filter(|group| group[0].name == entry.name && group[0].module == entry.module)
        {
            group.push(entry);
        } else {
            groups.push(vec![entry]);
        }
    }
    groups
}

fn scan_entry_group(
    code: &CodeView<'_>,
    entries: &[PatternRef<'_>],
    accept: Option<CandidateCheck<'_>>,
) -> PatternScanEntry {
    let entry = entries[0];
    match resolve_entry_group_with(code, entries, accept) {
        Ok(result) => PatternScanEntry {
            name: entry.name.to_owned(),
            status: PatternScanStatus::Ok,
            match_count: result.match_count,
            target_offset: Some(result.target_offset),
            variant_index: result.variant_index,
            variant_count: entries.len(),
            error: None,
        },
        Err(error) => PatternScanEntry {
            name: entry.name.to_owned(),
            status: error.status(),
            match_count: error.match_count(),
            target_offset: None,
            variant_index: 0,
            variant_count: entries.len(),
            error: Some(error.to_string()),
        },
    }
}

#[derive(Clone, Debug)]
pub struct ResolveResult {
    pub target_offset: usize,
    pub match_count: usize,
    /// Index of the variant within its group that produced this result.
    pub variant_index: usize,
}

/// Chooses between several matches of one pattern. It receives the scanned
/// code, the entry name and a candidate match offset; returning true accepts
/// that candidate. Accepted candidates are equivalent for the caller (for
/// example several instantiations of one template), so the first accepted
/// match wins. Callers plug in the entry's check here.
pub type CandidateCheck<'c> = &'c dyn Fn(&[u8], &str, usize) -> bool;

/// Where one variant of a conflicting group resolved to.
#[derive(Clone, Copy, Debug)]
pub struct VariantTarget {
    pub variant_index: usize,
    pub target_offset: usize,
}

/// Resolve every variant of one pattern group and require them to agree.
pub fn resolve_entry_group(
    code: &CodeView<'_>,
    entries: &[PatternRef<'_>],
) -> Result<ResolveResult, ResolveError> {
    resolve_entry_group_with(code, entries, None)
}

/// [`resolve_entry_group`] with a candidate check that settles patterns
/// matching more than once.
pub fn resolve_entry_group_with(
    code: &CodeView<'_>,
    entries: &[PatternRef<'_>],
    accept: Option<CandidateCheck<'_>>,
) -> Result<ResolveResult, ResolveError> {
    let mut best_error = None;
    let mut successes = Vec::new();
    for (variant_index, entry) in entries.iter().enumerate() {
        match resolve_entry(code, entry, accept) {
            Ok(mut result) => {
                result.variant_index = variant_index;
                successes.push(result);
            }
            Err(error) => best_error = Some(prefer_resolve_error(best_error.take(), error)),
        }
    }
    if let Some(result) = unique_successful_variant(successes)? {
        return Ok(result);
    }
    Err(best_error.unwrap_or(ResolveError::NoMatch))
}

fn unique_successful_variant(
    successes: Vec<ResolveResult>,
) -> Result<Option<ResolveResult>, ResolveError> {
    let Some(first) = successes.first() else {
        return Ok(None);
    };
    if successes
        .iter()
        .all(|result| result.target_offset == first.target_offset)
    {
        return Ok(Some(first.clone()));
    }

    Err(ResolveError::VariantConflict(
        successes
            .into_iter()
            .map(|result| VariantTarget {
                variant_index: result.variant_index,
                target_offset: result.target_offset,
            })
            .collect(),
    ))
}

fn prefer_resolve_error(previous: Option<ResolveError>, current: ResolveError) -> ResolveError {
    let Some(previous) = previous else {
        return current;
    };
    let previous_rank = resolve_error_rank(&previous);
    let current_rank = resolve_error_rank(&current);
    if current_rank > previous_rank
        || current_rank == previous_rank && current.match_count() > previous.match_count()
    {
        current
    } else {
        previous
    }
}

fn resolve_error_rank(error: &ResolveError) -> u8 {
    match error {
        ResolveError::NoMatch => 0,
        ResolveError::Ambiguous(_) => 1,
        _ => 2,
    }
}

#[derive(Debug)]
pub enum ResolveError {
    PatternParse(String),
    CalleePatternParse(String),
    NoMatch,
    Ambiguous(usize),
    VariantConflict(Vec<VariantTarget>),
    Follow(String, usize),
    CalleePatternMismatch(usize),
}

impl ResolveError {
    pub fn status(&self) -> PatternScanStatus {
        match self {
            Self::NoMatch => PatternScanStatus::Miss,
            Self::Ambiguous(_) => PatternScanStatus::Ambiguous,
            _ => PatternScanStatus::Fail,
        }
    }

    pub fn match_count(&self) -> usize {
        match self {
            Self::NoMatch => 0,
            Self::Ambiguous(count)
            | Self::Follow(_, count)
            | Self::CalleePatternMismatch(count) => *count,
            Self::VariantConflict(targets) => targets.len(),
            _ => 0,
        }
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PatternParse(error) => write!(f, "pattern parse failed: {error}"),
            Self::CalleePatternParse(error) => write!(f, "callee pattern parse failed: {error}"),
            Self::NoMatch => write!(f, "pattern has no match"),
            Self::Ambiguous(count) => write!(f, "pattern is not unique: found {count} matches"),
            Self::VariantConflict(targets) => {
                write!(f, "pattern variants resolve to different targets:")?;
                for target in targets {
                    write!(
                        f,
                        " variant={} text+0x{:x}",
                        target.variant_index + 1,
                        target.target_offset
                    )?;
                }
                Ok(())
            }
            Self::Follow(error, _) => write!(f, "follow failed: {error}"),
            Self::CalleePatternMismatch(_) => {
                write!(f, "no call target matched callee_pattern")
            }
        }
    }
}

fn resolve_entry(
    code: &CodeView<'_>,
    entry: &PatternRef<'_>,
    accept: Option<CandidateCheck<'_>>,
) -> Result<ResolveResult, ResolveError> {
    let haystack = code.bytes;
    let pattern = Pattern::parse(entry.pattern)
        .map_err(|error| ResolveError::PatternParse(error.to_string()))?;
    let alignment = code.arch.instruction_alignment();
    let matches = bounded_matches(&pattern, haystack)?
        .into_iter()
        .filter(|offset| offset % alignment == 0)
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return Err(ResolveError::NoMatch);
    }

    let match_count = matches.len();
    let target_offset = match (entry.follow, matches.as_slice()) {
        // Every match is a candidate call site; the callee pattern chooses.
        (FollowMode::Call, _) => resolve_call_target(code, entry, &matches)?,
        (_, [offset]) => follow_match(code, entry, *offset, match_count)?,
        // The check judges functions, so each match is followed to its
        // function before one is chosen.
        (_, many) => {
            let mut functions = many
                .iter()
                .filter_map(|&offset| follow_match(code, entry, offset, match_count).ok())
                .collect::<Vec<_>>();
            functions.sort_unstable();
            functions.dedup();
            select_match(haystack, entry, &functions, accept)
                .map_err(|_| ResolveError::Ambiguous(match_count))?
        }
    };

    Ok(ResolveResult {
        target_offset,
        match_count,
        variant_index: 0,
    })
}

/// A pattern that matches more places than this names no target.
const MAX_PATTERN_MATCHES: usize = 4096;

fn bounded_matches(pattern: &Pattern, haystack: &[u8]) -> Result<Vec<usize>, ResolveError> {
    pattern
        .find_all_bounded(haystack, MAX_PATTERN_MATCHES)
        .map_err(|_| ResolveError::Ambiguous(MAX_PATTERN_MATCHES))
}

/// Every function `entry` leads to: each pattern match followed as its
/// follow mode says, without choosing among them. A match that cannot be
/// followed is a false one and leads nowhere.
pub fn candidate_targets(
    code: &CodeView<'_>,
    entry: &PatternRef<'_>,
) -> Result<Vec<usize>, ResolveError> {
    let pattern = Pattern::parse(entry.pattern)
        .map_err(|error| ResolveError::PatternParse(error.to_string()))?;
    let alignment = code.arch.instruction_alignment();
    let matches = bounded_matches(&pattern, code.bytes)?
        .into_iter()
        .filter(|offset| offset % alignment == 0)
        .collect::<Vec<_>>();
    let mut targets = matches
        .iter()
        .filter_map(|&offset| follow_match(code, entry, offset, matches.len()).ok())
        .collect::<Vec<_>>();
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

/// The function one match of `entry` leads to.
fn follow_match(
    code: &CodeView<'_>,
    entry: &PatternRef<'_>,
    offset: usize,
    match_count: usize,
) -> Result<usize, ResolveError> {
    let haystack = code.bytes;
    let follow_error =
        |error: crate::PatternError| ResolveError::Follow(error.to_string(), match_count);
    Ok(match entry.follow {
        FollowMode::None => offset,
        FollowMode::Branch if code.arch == CodeArch::Arm64 => {
            arm64::follow_branch(haystack, offset).map_err(follow_error)?
        }
        FollowMode::Branch => {
            usize::try_from(follow_relative_call(haystack, offset).map_err(follow_error)?)
                .ok()
                .filter(|&target| target < haystack.len())
                .ok_or_else(|| {
                    ResolveError::Follow("branch target is out of bounds".to_owned(), match_count)
                })?
        }
        FollowMode::Function => code
            .function_starts
            .function_containing(offset)
            .map_err(|error| ResolveError::Follow(error, match_count))?,
        FollowMode::Call => resolve_call_target(code, entry, &[offset])?,
    })
}

fn select_match(
    haystack: &[u8],
    entry: &PatternRef<'_>,
    matches: &[usize],
    accept: Option<CandidateCheck<'_>>,
) -> Result<usize, ResolveError> {
    match matches {
        [] => Err(ResolveError::NoMatch),
        [offset] => Ok(*offset),
        many => {
            let accepted = accept
                .map(|accept| {
                    many.iter()
                        .copied()
                        .filter(|&offset| accept(haystack, entry.name, offset))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            accepted
                .first()
                .copied()
                .ok_or(ResolveError::Ambiguous(many.len()))
        }
    }
}

fn resolve_call_target(
    code: &CodeView<'_>,
    entry: &PatternRef<'_>,
    matches: &[usize],
) -> Result<usize, ResolveError> {
    let haystack = code.bytes;
    let callee_pattern = entry
        .callee_pattern
        .map(Pattern::parse)
        .transpose()
        .map_err(|error| ResolveError::CalleePatternParse(error.to_string()))?;

    for &offset in matches {
        let target = if code.arch == CodeArch::Arm64 {
            arm64::follow_last_call_before_ret(haystack, offset, FOLLOW_CALL_SCAN_BYTES)
        } else {
            follow_last_call_before_ret(haystack, offset, FOLLOW_CALL_SCAN_BYTES)
        };
        let Ok(target) = target else {
            continue;
        };
        if let Some(callee_pattern) = callee_pattern.as_ref() {
            if !callee_pattern.matches_at(haystack, target) {
                continue;
            }
        }
        return Ok(target);
    }

    if callee_pattern.is_some() {
        Err(ResolveError::CalleePatternMismatch(matches.len()))
    } else {
        Err(ResolveError::Follow(
            "no call before RET".to_owned(),
            matches.len(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static VARIANT_A: PatternDef = PatternDef {
        name: "Test::VariantConflict",
        pattern: "AA BB",
        follow: FollowMode::None,
        callee_pattern: None,
        family: None,
        module: "steamclient",
    };

    static VARIANT_B: PatternDef = PatternDef {
        name: "Test::VariantConflict",
        pattern: "CC DD",
        follow: FollowMode::None,
        callee_pattern: None,
        family: Some(SteamBinaryFamily::Ordinary),
        module: "steamclient",
    };

    static AMBIGUOUS: PatternDef = PatternDef {
        name: "Test::Ambiguous",
        pattern: "AA BB",
        follow: FollowMode::None,
        callee_pattern: None,
        family: None,
        module: "steamclient",
    };

    static RELATIVE_CALLS: PatternDef = PatternDef {
        name: "Test::RelativeCalls",
        pattern: "E8 ? ? ? ? 88 45",
        follow: FollowMode::Branch,
        callee_pattern: None,
        family: None,
        module: "steamclient",
    };

    #[test]
    fn candidate_check_judges_followed_functions() {
        // Call sites at 0 and 10 reach functions at 30 and 40.
        let mut haystack = [0x90u8; 48];
        haystack[..7].copy_from_slice(&[0xE8, 25, 0, 0, 0, 0x88, 0x45]);
        haystack[10..17].copy_from_slice(&[0xE8, 25, 0, 0, 0, 0x88, 0x45]);
        let entries = [PatternRef::from(&RELATIVE_CALLS)];
        let code = CodeView::raw(&haystack, CodeArch::X86_64);

        let accept_second = |_: &[u8], _: &str, offset: usize| offset == 40;
        let result = resolve_entry_group_with(&code, &entries, Some(&accept_second)).unwrap();
        assert_eq!((result.target_offset, result.match_count), (40, 2));

        let reject_all = |_: &[u8], _: &str, _: usize| false;
        assert!(matches!(
            resolve_entry_group_with(&code, &entries, Some(&reject_all)),
            Err(ResolveError::Ambiguous(2))
        ));
    }

    #[test]
    fn candidate_check_settles_ambiguous_matches() {
        let haystack = [0xAA, 0xBB, 0x90, 0xAA, 0xBB];
        let entries = [PatternRef::from(&AMBIGUOUS)];
        assert!(matches!(
            resolve_entry_group(&CodeView::raw(&haystack, CodeArch::X86_64), &entries),
            Err(ResolveError::Ambiguous(2))
        ));

        let accept_second =
            |_: &[u8], name: &str, offset: usize| name == "Test::Ambiguous" && offset == 3;
        let result = resolve_entry_group_with(
            &CodeView::raw(&haystack, CodeArch::X86_64),
            &entries,
            Some(&accept_second),
        )
        .unwrap();
        assert_eq!((result.target_offset, result.match_count), (3, 2));

        // Equivalent candidates: the first accepted match wins.
        let accept_all = |_: &[u8], _: &str, _: usize| true;
        let result = resolve_entry_group_with(
            &CodeView::raw(&haystack, CodeArch::X86_64),
            &entries,
            Some(&accept_all),
        )
        .unwrap();
        assert_eq!((result.target_offset, result.match_count), (0, 2));

        let reject_all = |_: &[u8], _: &str, _: usize| false;
        assert!(matches!(
            resolve_entry_group_with(
                &CodeView::raw(&haystack, CodeArch::X86_64),
                &entries,
                Some(&reject_all)
            ),
            Err(ResolveError::Ambiguous(2))
        ));
    }

    #[test]
    fn entry_group_reports_variant_target_conflicts() {
        let haystack = [0xAA, 0xBB, 0x90, 0xCC, 0xDD];
        let entries = [PatternRef::from(&VARIANT_A), PatternRef::from(&VARIANT_B)];

        match resolve_entry_group(&CodeView::raw(&haystack, CodeArch::X86_64), &entries) {
            Err(error @ ResolveError::VariantConflict(_)) => {
                let ResolveError::VariantConflict(targets) = &error else {
                    unreachable!()
                };
                assert_eq!(
                    targets
                        .iter()
                        .map(|target| (target.variant_index, target.target_offset))
                        .collect::<Vec<_>>(),
                    vec![(0, 0), (1, 3)]
                );
                // The message names the offending variant, not just the offset.
                assert_eq!(
                    error.to_string(),
                    "pattern variants resolve to different targets: variant=1 text+0x0 variant=2 text+0x3"
                );
            }
            Ok(_) => panic!("variant conflict should not resolve as OK"),
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn library_path_selects_the_matching_binary_family() {
        let entries = [PatternRef::from(&VARIANT_A), PatternRef::from(&VARIANT_B)];
        let ordinary_x86 = select_variants_for_library_path(
            &entries,
            Path::new("/steam/ubuntu12_32/steamclient.so"),
        );
        let ordinary_x64 =
            select_variants_for_library_path(&entries, Path::new("/steam/linux64/steamclient.so"));
        let steamrt = select_variants_for_library_path(
            &entries,
            Path::new("/steam/steamrt64/steamclient.so"),
        );
        let unknown = select_variants_for_library_path(&entries, Path::new("/tmp/steamclient.so"));
        assert_eq!(ordinary_x86.len(), 1);
        assert_eq!(ordinary_x86[0].pattern, VARIANT_B.pattern);
        assert_eq!(ordinary_x64.len(), 1);
        assert_eq!(ordinary_x64[0].pattern, VARIANT_B.pattern);
        assert_eq!(steamrt.len(), 1);
        assert_eq!(steamrt[0].pattern, VARIANT_A.pattern);
        assert_eq!(unknown.len(), 2);
    }

    #[test]
    fn every_non_ok_entry_counts_as_a_failure() {
        let report = ModuleScanReport {
            module: "steamclient".to_owned(),
            path: PathBuf::from("steamclient.so"),
            arch: CodeArch::X86_64,
            text_file_off: 0,
            text_vaddr: 0,
            text_size: 0,
            entries: [
                PatternScanStatus::Ok,
                PatternScanStatus::Miss,
                PatternScanStatus::Ambiguous,
                PatternScanStatus::Fail,
            ]
            .into_iter()
            .enumerate()
            .map(|(index, status)| PatternScanEntry {
                name: format!("pattern-{index}"),
                status,
                match_count: 0,
                target_offset: None,
                variant_index: 0,
                variant_count: 1,
                error: None,
            })
            .collect(),
        };

        assert_eq!(report.ok_count(), 1);
        assert_eq!(report.failure_count(), 3);
        assert_eq!(report.failures().count(), 3);
    }

    fn pattern_def(name: &'static str, pattern: &'static str, follow: FollowMode) -> PatternDef {
        PatternDef {
            name,
            pattern,
            follow,
            callee_pattern: None,
            family: None,
            module: "steamclient",
        }
    }

    #[test]
    fn scans_an_arm64_macho_with_every_follow_mode() {
        // Code at __TEXT+0x1000. Functions start at 0x1000 and 0x1014.
        let code = [
            0xA9BF_7BFD, // 0x1000 stp x29, x30, [sp, #-16]!
            0x9400_0004, // 0x1004 bl 0x1014
            0x5280_0F00, // 0x1008 mov w0, #0x78
            0xA8C1_7BFD, // 0x100c ldp x29, x30, [sp], #16
            0xD65F_03C0, // 0x1010 ret
            0xA9BF_7BFD, // 0x1014 stp x29, x30, [sp, #-16]!
            0x5280_1E20, // 0x1018 mov w0, #0xf1
            0xA8C1_7BFD, // 0x101c ldp x29, x30, [sp], #16
            0xD65F_03C0, // 0x1020 ret
        ];
        let image = crate::macho::tests::build_image(&code, &[0x1000, 0x1014]);
        let entries = [
            pattern_def("Direct", "FD 7B BF A9 04 00 00 94", FollowMode::None),
            // `bl` with any immediate, then the mov.
            pattern_def("Branch", "? ? ? 94/FC 00 0F 80 52", FollowMode::Branch),
            pattern_def("Inside", "20 1E 80 52", FollowMode::Function),
            pattern_def("Called", "FD 7B BF A9 04 00 00 94", FollowMode::Call),
        ];
        let refs = entries.iter().map(PatternRef::from).collect::<Vec<_>>();
        let report = scan_module(
            "steamclient",
            Path::new("steamclient.dylib"),
            &image,
            &refs,
            None,
        )
        .unwrap();
        assert_eq!(report.arch, CodeArch::Arm64);
        let targets = report
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.target_offset))
            .collect::<Vec<_>>();
        assert_eq!(
            targets,
            [
                ("Direct", Some(0x1000)),
                ("Branch", Some(0x1014)),
                ("Inside", Some(0x1014)),
                ("Called", Some(0x1014)),
            ]
        );
    }

    #[test]
    fn arm64_matches_must_start_on_instruction_boundaries() {
        // The bytes `0F 80` occur at offset 2 of a word only.
        let haystack = 0x5280_0F00u32.to_le_bytes();
        let entry = pattern_def("Unaligned", "0F 80", FollowMode::None);
        let refs = [PatternRef::from(&entry)];
        assert!(matches!(
            resolve_entry_group(&CodeView::raw(&haystack, CodeArch::Arm64), &refs),
            Err(ResolveError::NoMatch)
        ));
        assert!(resolve_entry_group(&CodeView::raw(&haystack, CodeArch::X86_64), &refs).is_ok());
    }

    #[test]
    fn x86_function_follow_reads_the_eh_frame_table() {
        use crate::elf_module::{tests::eh_frame, EhFrameHdr};

        const HDR: u64 = 0x8000;
        // Code at 0x1000: a function at 0x00, its split-off fragment at 0x40.
        let mut haystack = [0x90u8; 0x60];
        haystack[0x10..0x12].copy_from_slice(&[0xAA, 0xBB]);
        haystack[0x48..0x4a].copy_from_slice(&[0xCC, 0xDD]);
        let frames = eh_frame(HDR, &[(0x1000, 0x1040, false), (0x1040, 0x1060, true)]);
        let code = CodeView {
            function_starts: FunctionStarts::EhFrame {
                table: EhFrameHdr::parse(&frames, HDR, HDR).unwrap(),
                code_vaddr: 0x1000,
                code_len: haystack.len(),
            },
            ..CodeView::raw(&haystack, CodeArch::X86)
        };
        let body = pattern_def("Body", "AA BB", FollowMode::Function);
        let result = resolve_entry_group(&code, &[PatternRef::from(&body)]).unwrap();
        assert_eq!(result.target_offset, 0);

        let cold = pattern_def("Cold", "CC DD", FollowMode::Function);
        match resolve_entry_group(&code, &[PatternRef::from(&cold)]) {
            Err(ResolveError::Follow(error, 1)) => assert!(error.contains("split-off"), "{error}"),
            other => panic!("unexpected result: {other:?}"),
        }
    }
}
