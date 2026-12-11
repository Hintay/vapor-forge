//! Hook targets of the mapped ELF or Mach-O modules of Linux and macOS,
//! located through the target tables of [`vapor_forge_targets::unix`].

use tracing::{debug, error, info, warn};
use vapor_forge_targets::check_params::CheckSource;
use vapor_forge_targets::function_starts::FunctionStarts;
use vapor_forge_targets::image::Image;
use vapor_forge_targets::registry::{Architecture, PatternLookup, TargetRegistry};
#[cfg(not(target_arch = "aarch64"))]
use vapor_forge_targets::registry::{FollowMode, PatternVariantLookup};
#[cfg(not(target_arch = "aarch64"))]
use vapor_forge_targets::{follow_last_call_before_ret, follow_relative_call, Pattern};

use super::{CodeRegion, ModuleTargets};

#[cfg(not(target_arch = "aarch64"))]
const MAX_CALLSITE_MATCHES: usize = 256;

/// The platform whose checks apply to this build's Steam modules.
pub(crate) const PLATFORM: Architecture = match Architecture::current() {
    Some(platform) => platform,
    None => panic!("no Steam client patterns for this target"),
};

/// Reader for relocated GOT entries of `module`, whose code is `code`: given
/// an entry's offset from `code.base`, the offset of the global it points to.
/// The entry must be an aligned slot in the module's data and point back
/// into the module.
#[cfg(target_arch = "aarch64")]
pub(crate) fn got_reader(code: &CodeRegion, module: &str) -> impl Fn(usize) -> Option<usize> {
    let ranges = vapor_forge_memory::find_proc_self_module_data(module, MAX_GOT_MAPPINGS)
        .unwrap_or_default();
    let base = code.base;
    let end = ranges.iter().map(|range| range.end.0).max().unwrap_or(base);
    move |entry: usize| {
        let address = base.checked_add(entry)?;
        let slot_size = std::mem::size_of::<usize>();
        if address % slot_size != 0
            || !ranges
                .iter()
                .any(|range| range.base.0 <= address && address + slot_size <= range.end.0)
        {
            return None;
        }
        // SAFETY: the slot is aligned and inside a mapped data range of the
        // module, which stays loaded while hooks are installed.
        let target = unsafe { (address as *const usize).read() };
        (base..end).contains(&target).then(|| target - base)
    }
}

/// Mappings read when collecting a module's data ranges for GOT reads.
#[cfg(target_arch = "aarch64")]
const MAX_GOT_MAPPINGS: usize = 64;

pub(crate) fn check_resolved_target(
    module: &str,
    code: &CodeRegion,
    name: &str,
    address: usize,
    source: &dyn CheckSource,
) -> bool {
    match check_target(module, code, name, address, source) {
        Ok(()) => {
            debug!(hook = name, "pattern check passed");
            true
        }
        Err(error) => {
            error!(hook = name, %error, "pattern check failed");
            false
        }
    }
}

/// Check that `address` is target `name` of `module`: its body check, with
/// the parameters `source` gives it, and its identity check where it has
/// one.
pub(crate) fn check_target(
    module: &str,
    code: &CodeRegion,
    name: &str,
    address: usize,
    source: &dyn CheckSource,
) -> Result<(), String> {
    let offset = address
        .checked_sub(code.base)
        .ok_or("resolved outside the module")?;
    vapor_forge_targets::checks::check(
        vapor_forge_targets::checks::Site::new(module, PLATFORM, source),
        name,
        code.bytes,
        offset,
    )?;
    identity_verdict(module, code, name, address)
}

/// Identity verdicts by code region, target and address. Recipe evaluation
/// records them while it has the image; a target located otherwise reads
/// the image on its first check.
static IDENTITY: std::sync::Mutex<Vec<IdentityVerdict>> = std::sync::Mutex::new(Vec::new());

/// Code region base, target, address and verdict.
type IdentityVerdict = (usize, String, usize, Result<(), String>);

fn identity_verdict(
    module: &str,
    code: &CodeRegion,
    name: &str,
    address: usize,
) -> Result<(), String> {
    if !vapor_forge_targets::identity::applies(module, name) {
        return Ok(());
    }
    let recorded = IDENTITY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(base, target, at, _)| *base == code.base && target == name && *at == address)
        .map(|(.., verdict)| verdict.clone());
    if let Some(verdict) = recorded {
        return verdict;
    }
    let verdict = mapped_image(code).and_then(|(image, slide)| {
        vapor_forge_targets::identity::check(
            &image,
            module,
            name,
            (address as u64).wrapping_sub(slide),
        )
        .map(drop)
    });
    record_identity(code.base, name, address, verdict.clone());
    verdict
}

fn record_identity(base: usize, name: &str, address: usize, verdict: Result<(), String>) {
    let mut verdicts = IDENTITY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !verdicts
        .iter()
        .any(|(at_base, target, at, _)| *at_base == base && target == name && *at == address)
    {
        verdicts.push((base, name.to_owned(), address, verdict));
    }
}

/// Function entries of each code region, by region base, decoded from the
/// image's `LC_FUNCTION_STARTS`. The ULEB128 deltas there cannot be searched
/// in place, so the decoded list is kept for the life of the process, like
/// the image it describes.
#[cfg(target_os = "macos")]
static FUNCTION_STARTS: std::sync::Mutex<Vec<(usize, &'static [usize])>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(target_os = "macos")]
fn register_function_starts(base: usize, starts: Vec<usize>) {
    let mut table = FUNCTION_STARTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if table.iter().all(|(existing, _)| *existing != base) {
        table.push((base, Vec::leak(starts)));
    }
}

/// The code region of a loaded image, by file name, from dyld.
#[cfg(target_os = "macos")]
pub(crate) fn loaded_image_code(name: &str) -> Option<CodeRegion> {
    let text = vapor_forge_memory::loaded_image_text(name)?;
    let starts = text.function_starts.map_or_else(Vec::new, |table| {
        // SAFETY: the table lies in __LINKEDIT of a loaded image, which stays
        // mapped and readable while the image is loaded.
        let table = unsafe { std::slice::from_raw_parts(table.start as *const u8, table.len()) };
        vapor_forge_targets::macho::decode_function_starts(table, 0)
            .into_iter()
            .map(|start| start as usize)
            .collect()
    });
    register_function_starts(text.base, starts);
    // SAFETY: __TEXT of a loaded image stays mapped and readable while the
    // image is loaded, and Steam never unloads its client libraries.
    let bytes = unsafe { std::slice::from_raw_parts(text.base as *const u8, text.size) };
    Some(CodeRegion {
        base: text.base,
        bytes,
    })
}

/// The function-start table of `code`, as offsets from its base.
#[cfg(target_os = "macos")]
pub(crate) fn function_starts_of(code: &CodeRegion) -> FunctionStarts<'static> {
    FUNCTION_STARTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(existing, _)| *existing == code.base)
        .map_or_else(FunctionStarts::default, |&(_, starts)| starts.into())
}

/// The function-start table of `code`: the `.eh_frame_hdr` search table of
/// its module, searched in place in the loader's mapping. Only the table's
/// location is kept, by region base; a module without a usable table has no
/// function starts.
#[cfg(target_os = "linux")]
pub(crate) fn function_starts_of(code: &CodeRegion) -> FunctionStarts<'static> {
    use std::sync::Mutex;
    use vapor_forge_targets::elf_module::EhFrameHdr;

    type Table = Option<(EhFrameHdr<'static>, u64)>;
    static TABLES: Mutex<Vec<(usize, Table)>> = Mutex::new(Vec::new());
    let mut tables = TABLES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let table = match tables.iter().find(|(base, _)| *base == code.base) {
        Some(&(_, table)) => table,
        None => {
            let table = mapped_image(code)
                .and_then(|(image, slide)| {
                    let table = image
                        .eh_frame_table()
                        .ok_or("the module has no .eh_frame_hdr")?;
                    Ok((table, slide))
                })
                .inspect_err(|error| {
                    warn!(%error, "pattern resolver: no function starts in the mapped module");
                })
                .ok();
            tables.push((code.base, table));
            table
        }
    };
    // The table holds image addresses; the region starts `slide` past them.
    table.map_or_else(FunctionStarts::default, |(table, slide)| {
        FunctionStarts::EhFrame {
            table,
            code_vaddr: (code.base as u64).wrapping_sub(slide),
            code_len: code.bytes.len(),
        }
    })
}

/// The module whose code is `code`, as the loader mapped it, and the slide
/// from its image addresses to the running process's.
#[cfg(target_os = "linux")]
pub(crate) fn mapped_image(code: &CodeRegion) -> Result<(Image<'static>, u64), String> {
    let entries = vapor_forge_memory::find_proc_self_maps_targets(
        crate::client::install::MAX_TARGET_MAPPINGS,
    )
    .map_err(|error| format!("proc maps: {error}"))?;
    let path = entries
        .iter()
        .find(|entry| entry.range.base.0 <= code.base && code.base < entry.range.end.0)
        .map(|entry| entry.path.clone())
        .ok_or("the code mapping is not listed")?;
    mapped_elf(&entries, &path)
}

/// The ELF file `path` as the loader mapped it, read in place through the
/// readable mappings `entries` list for it, and its load base.
#[cfg(target_os = "linux")]
pub(crate) fn mapped_elf(
    entries: &[vapor_forge_memory::ProcMapsEntry],
    path: &str,
) -> Result<(Image<'static>, u64), String> {
    let mut readable: Vec<(usize, usize)> = entries
        .iter()
        .filter(|entry| entry.path == path && entry.permissions.starts_with('r'))
        .map(|entry| (entry.range.base.0, entry.range.end.0))
        .collect();
    readable.sort_unstable();
    let base = entries
        .iter()
        .filter(|entry| entry.path == path && entry.file_offset == 0)
        .map(|entry| entry.range.base.0)
        .min()
        .ok_or("the module header is not mapped")?;
    let memory = |start: u64, length: usize| -> Option<&'static [u8]> {
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(length)?;
        let mut covered = start;
        for &(low, high) in &readable {
            if low <= covered && covered < high {
                covered = high;
            }
        }
        // SAFETY: the module's readable mappings cover the whole range, and
        // Steam never unloads the modules it loaded.
        (covered >= end).then(|| unsafe { std::slice::from_raw_parts(start as *const u8, length) })
    };
    let image = Image::mapped_elf(base as u64, &memory)?;
    Ok((image, base as u64))
}

/// The loaded image named `name` (a file name, as dyld lists it), read in
/// place, and dyld's slide.
#[cfg(target_os = "macos")]
pub(crate) fn mapped_macho(name: &str) -> Result<(Image<'static>, u64), String> {
    let mapped =
        vapor_forge_memory::mapped_image(name).ok_or_else(|| format!("{name} is not loaded"))?;
    let memory = |start: u64, length: usize| -> Option<&'static [u8]> {
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(length)?;
        mapped
            .segments
            .iter()
            .any(|segment| segment.start <= start && end <= segment.end)
            // SAFETY: the range lies in one mapped segment of a loaded image,
            // and Steam never unloads the modules it loaded.
            .then(|| unsafe { std::slice::from_raw_parts(start as *const u8, length) })
    };
    let slide = mapped.slide as u64;
    let image = Image::mapped_macho(mapped.header as u64, slide, &memory)?;
    Ok((image, slide))
}

/// The Steam module whose file name is `name`, as the loader mapped it, and
/// its slide.
#[cfg(target_os = "linux")]
pub(crate) fn mapped_module(name: &str) -> Result<(Image<'static>, u64), String> {
    let entries = vapor_forge_memory::find_proc_self_maps_targets(
        crate::client::install::MAX_TARGET_MAPPINGS,
    )
    .map_err(|error| format!("proc maps: {error}"))?;
    let suffix = format!("/{name}");
    let path = entries
        .iter()
        .find(|entry| entry.path.ends_with(&suffix) || entry.path == name)
        .map(|entry| entry.path.clone())
        .ok_or_else(|| format!("{name} is not mapped"))?;
    mapped_elf(&entries, &path)
}

#[cfg(target_os = "macos")]
pub(crate) fn mapped_module(name: &str) -> Result<(Image<'static>, u64), String> {
    mapped_macho(name)
}

/// The module whose code is `code`, as dyld mapped it, and its slide.
#[cfg(target_os = "macos")]
pub(crate) fn mapped_image(code: &CodeRegion) -> Result<(Image<'static>, u64), String> {
    let name = [
        vapor_forge_memory::STEAMCLIENT_MODULE,
        vapor_forge_memory::STEAMUI_MODULE,
    ]
    .into_iter()
    .find(|name| {
        vapor_forge_memory::loaded_image_text(name).is_some_and(|text| text.base == code.base)
    })
    .ok_or("the code region is not a Steam module's")?;
    mapped_module(name)
}

/// What a table's recipes locate in a module: each target's address, and for
/// interface implementations the offset from the class object to the `this`
/// each receives.
#[derive(Default)]
struct Located {
    targets: Vec<(String, Result<usize, String>)>,
    receivers: Vec<(String, usize)>,
}

/// What a table locates depends on the table and on the hotfix patterns its
/// recipes read.
struct LocatedKey {
    base: usize,
    table: vapor_forge_targets::recipe::Table,
    patterns:
        std::collections::HashMap<String, Vec<vapor_forge_targets::registry::RuntimePatternEntry>>,
}

/// What each evaluated table located, by code region. A hotfix candidate is
/// evaluated against the live module before it becomes active, so the
/// active table usually finds its result here.
static LOCATED: std::sync::Mutex<Vec<(LocatedKey, Located)>> = std::sync::Mutex::new(Vec::new());

/// The address of target `name` of `module`, as the registry's table
/// locates it: by the target's patterns or by its recipe.
pub(crate) fn resolve_target(
    registry: &TargetRegistry,
    code: &CodeRegion,
    module: &str,
    name: &str,
) -> Option<usize> {
    match registry.get(name) {
        Some(entry) => resolve_pattern_entry(code, name, &entry, registry),
        None => match located_target(registry, module, code, name) {
            Ok(address) => {
                debug!(
                    hook = name,
                    addr = format_args!("0x{address:x}"),
                    "recipe located"
                );
                Some(address)
            }
            Err(error) => {
                warn!(hook = name, %error, "recipe did not locate the target");
                None
            }
        },
    }
}

/// What the recipe of target `name` in the registry's table locates in
/// `module`, each passing its check. Every recipe of the module
/// is evaluated on first use, over the module as mapped; the image and its
/// indexes are freed before this returns.
pub(crate) fn located_target(
    registry: &TargetRegistry,
    module: &str,
    code: &CodeRegion,
    name: &str,
) -> Result<usize, String> {
    with_located(registry, module, code, |located| {
        match located.targets.iter().find(|(target, _)| target == name) {
            Some((_, result)) => result.clone(),
            None => Err("the target has neither a pattern nor a recipe".to_owned()),
        }
    })?
}

/// The offset from the class object to the `this` that target `name`, an
/// interface implementation its recipe locates, receives.
pub(crate) fn located_receiver(
    registry: &TargetRegistry,
    module: &str,
    code: &CodeRegion,
    name: &str,
) -> Option<usize> {
    with_located(registry, module, code, |located| {
        located
            .receivers
            .iter()
            .find(|(target, _)| target == name)
            .map(|(_, receiver)| *receiver)
    })
    .ok()
    .flatten()
}

/// Run `read` on what the registry's table locates in `module`, evaluating
/// the table on first use.
fn with_located<T>(
    registry: &TargetRegistry,
    module: &str,
    code: &CodeRegion,
    read: impl FnOnce(&Located) -> T,
) -> Result<T, String> {
    let table = registry
        .table()
        .map_err(|error| format!("target table: {error}"))?;
    let mut located = LOCATED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let patterns = registry.hotfix_patterns();
    let index = match located.iter().position(|(key, _)| {
        key.base == code.base && key.table == table && key.patterns == *patterns
    }) {
        Some(index) => index,
        None => {
            let targets = locate_module(registry, &table, module, code);
            let key = LocatedKey {
                base: code.base,
                table,
                patterns: patterns.clone(),
            };
            located.push((key, targets));
            located.len() - 1
        }
    };
    Ok(read(&located[index].1))
}

/// Evaluate every recipe of `module` in `table` against its mapping. A
/// recipe reading a pattern-located target reads the address the target's
/// patterns resolve to.
fn locate_module(
    registry: &TargetRegistry,
    table: &vapor_forge_targets::recipe::Table,
    module: &str,
    code: &CodeRegion,
) -> Located {
    use vapor_forge_targets::recipe::Locate;
    use vapor_forge_targets::unix;

    let started = std::time::Instant::now();
    if !table
        .entries()
        .iter()
        .any(|entry| entry.module == module && matches!(entry.locate, Locate::Recipe(_)))
    {
        return Located::default();
    }
    let (image, slide) = match mapped_image(code) {
        Ok(mapped) => mapped,
        Err(error) => {
            warn!(module, %error, "recipes: the module mapping is unreadable");
            return Located::default();
        }
    };
    let absolute = |address: u64| {
        usize::try_from(address.wrapping_add(slide))
            .ok()
            .filter(|&absolute| {
                absolute
                    .checked_sub(code.base)
                    .is_some_and(|offset| offset < code.bytes.len())
            })
    };
    let check = |name: &str, address: u64| {
        let running = absolute(address).ok_or("outside the module's code")?;
        vapor_forge_targets::checks::check(
            vapor_forge_targets::checks::Site::new(module, PLATFORM, table),
            name,
            code.bytes,
            running - code.base,
        )?;
        if !vapor_forge_targets::identity::applies(module, name) {
            return Ok(());
        }
        let verdict = vapor_forge_targets::identity::check(&image, module, name, address).map(drop);
        record_identity(code.base, name, running, verdict.clone());
        verdict
    };
    let patterns = |name: &str| {
        let entry = registry
            .get(name)
            .ok_or_else(|| format!("{name} has no pattern"))?;
        resolve_pattern_entry(code, name, &entry, table)
            .map(|address| (address as u64).wrapping_sub(slide))
            .ok_or_else(|| format!("the patterns of {name} did not resolve"))
    };
    let targets: Vec<_> = unix::locate(&image, table, module, &check, &patterns)
        .into_iter()
        .map(|(name, result)| {
            let address = result.and_then(|address| {
                absolute(address).ok_or_else(|| format!("0x{address:x} is outside the code"))
            });
            (name, address)
        })
        .collect();
    let receivers = unix::receivers(&image, table, module)
        .into_iter()
        .filter_map(|(name, receiver)| Some((name, usize::try_from(receiver).ok()?)))
        .collect();
    let index = image.reference_counts();
    drop(image);
    info!(
        module,
        targets = targets.len(),
        located = targets.iter().filter(|(_, result)| result.is_ok()).count(),
        index_entries = index.map_or(0, |(loads, calls)| loads + calls),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "recipes evaluated"
    );
    Located { targets, receivers }
}

/// Resolve through the shared scan pipeline, which knows arm64 encodings and
/// the image's function starts; several matches are settled by the entry's
/// check, as in the offline scan.
#[cfg(target_arch = "aarch64")]
pub(crate) fn resolve_pattern_entry(
    code: &CodeRegion,
    name: &str,
    entry: &PatternLookup<'_>,
    source: &dyn CheckSource,
) -> Option<usize> {
    use vapor_forge_targets::scan::{resolve_entry_group_with, CodeArch, CodeView, PatternRef};

    let lookups = entry.variants().collect::<Vec<_>>();
    let variants = lookups
        .iter()
        .map(|variant| PatternRef {
            name,
            pattern: variant.pattern(),
            follow: variant.follow(),
            callee_pattern: variant.callee_pattern(),
            family: None,
            module: variant.module(),
        })
        .collect::<Vec<_>>();
    let module = variants.first()?.module;
    let view = CodeView {
        bytes: code.bytes,
        arch: CodeArch::CURRENT,
        function_starts: function_starts_of(code),
        file_offset: 0,
        vaddr: code.base as u64,
    };
    let accept = |bytes: &[u8], name: &str, offset: usize| {
        vapor_forge_targets::checks::accept(
            vapor_forge_targets::checks::Site::new(module, PLATFORM, source),
            name,
            bytes,
            offset,
        )
        .is_some()
    };
    match resolve_entry_group_with(&view, &variants, Some(&accept)) {
        Ok(result) => {
            let addr = code.base + result.target_offset;
            debug!(
                hook = name,
                addr = format_args!("0x{addr:x}"),
                matches = result.match_count,
                "pattern resolved"
            );
            Some(addr)
        }
        Err(error) => {
            warn!(hook = name, %error, "pattern resolution failed");
            None
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
pub(crate) fn resolve_pattern_entry(
    code: &CodeRegion,
    name: &str,
    entry: &PatternLookup<'_>,
    source: &dyn CheckSource,
) -> Option<usize> {
    entry
        .variants()
        .find_map(|variant| resolve_pattern_variant(code, name, variant, source))
}

#[cfg(not(target_arch = "aarch64"))]
fn resolve_pattern_variant(
    code: &CodeRegion,
    name: &str,
    entry: PatternVariantLookup<'_>,
    source: &dyn CheckSource,
) -> Option<usize> {
    match entry.follow() {
        FollowMode::None => {
            resolve_matches(code, name, entry.module(), entry.pattern(), source, Ok)
        }
        FollowMode::Branch => resolve_callee(code, name, entry.pattern()),
        FollowMode::Function => {
            let starts = function_starts_of(code);
            resolve_matches(
                code,
                name,
                entry.module(),
                entry.pattern(),
                source,
                |offset| starts.function_containing(offset),
            )
        }
        FollowMode::Call => resolve_follow_call(code, name, entry),
    }
}

/// Resolve a pattern whose matches lead to functions through `follow`: the
/// match itself for an entry pattern, the containing function for a body
/// pattern. Several functions are settled by the entry's registered body
/// check, the rule the offline scan and the arm64 resolver apply: GCC can
/// emit equal copies of one function, of which only one is called.
#[cfg(not(target_arch = "aarch64"))]
fn resolve_matches(
    code: &CodeRegion,
    name: &str,
    module: &str,
    pattern_str: &str,
    source: &dyn CheckSource,
    follow: impl Fn(usize) -> Result<usize, String>,
) -> Option<usize> {
    let pattern = match Pattern::parse(pattern_str) {
        Ok(pattern) => pattern,
        Err(error) => {
            error!(hook = name, %error, "pattern parse failed");
            return None;
        }
    };
    let matches = match pattern.find_all_bounded(code.bytes, MAX_ENTRY_MATCHES) {
        Ok(matches) => matches,
        Err(error) => {
            warn!(hook = name, %error, "pattern match failed");
            return None;
        }
    };
    let mut functions = Vec::with_capacity(matches.len());
    for &offset in &matches {
        match follow(offset) {
            Ok(function) => functions.push(function),
            Err(error) => warn!(
                hook = name,
                offset = format_args!("0x{offset:x}"),
                %error,
                "pattern match leads to no function"
            ),
        }
    }
    functions.sort_unstable();
    functions.dedup();
    let accepted = match functions.as_slice() {
        [] => {
            warn!(hook = name, "pattern match failed: pattern has no match");
            return None;
        }
        [offset] => vec![*offset],
        _ => functions
            .iter()
            .copied()
            .filter(|&offset| {
                vapor_forge_targets::checks::accept(
                    vapor_forge_targets::checks::Site::new(module, PLATFORM, source),
                    name,
                    code.bytes,
                    offset,
                )
                .is_some()
            })
            .collect(),
    };
    let [offset] = accepted[..] else {
        warn!(
            hook = name,
            matches = matches.len(),
            accepted = accepted.len(),
            "pattern is not unique after validation"
        );
        return None;
    };
    let addr = code.base + offset;
    debug!(
        hook = name,
        addr = format_args!("0x{addr:x}"),
        matches = matches.len(),
        "pattern matched"
    );
    Some(addr)
}

/// Entry matches tried against the check before giving up.
#[cfg(not(target_arch = "aarch64"))]
const MAX_ENTRY_MATCHES: usize = 8;

#[cfg(not(target_arch = "aarch64"))]
/// Resolve a pattern that matches a call site, and follow the call.
fn resolve_callee(code: &CodeRegion, name: &str, pattern_str: &str) -> Option<usize> {
    let pattern = match Pattern::parse(pattern_str) {
        Ok(pattern) => pattern,
        Err(error) => {
            error!(hook = name, %error, "pattern parse failed");
            return None;
        }
    };
    let offset = match pattern.find_unique(code.bytes) {
        Ok(offset) => offset,
        Err(error) => {
            warn!(hook = name, %error, "pattern match failed");
            return None;
        }
    };

    match follow_relative_call(code.bytes, offset) {
        Ok(target) if target >= 0 && (target as usize) < code.bytes.len() => {
            let addr = code.base + target as usize;
            debug!(
                hook = name,
                addr = format_args!("0x{addr:x}"),
                "callee resolved"
            );
            Some(addr)
        }
        Ok(target) => {
            warn!(
                hook = name,
                offset = format_args!("0x{target:x}"),
                "callee out of bounds"
            );
            None
        }
        Err(error) => {
            error!(hook = name, %error, "follow relative call failed");
            None
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn resolve_follow_call(
    code: &CodeRegion,
    name: &str,
    entry: PatternVariantLookup<'_>,
) -> Option<usize> {
    let pattern = match Pattern::parse(entry.pattern()) {
        Ok(pattern) => pattern,
        Err(error) => {
            error!(hook = name, %error, "callsite pattern parse failed");
            return None;
        }
    };
    let callee_pattern = match entry.callee_pattern() {
        Some(pattern) => match Pattern::parse(pattern) {
            Ok(pattern) => Some(pattern),
            Err(error) => {
                error!(hook = name, %error, "callee pattern parse failed");
                return None;
            }
        },
        None => None,
    };
    let matches = match pattern.find_all_bounded(code.bytes, MAX_CALLSITE_MATCHES) {
        Ok(matches) => matches,
        Err(error) => {
            warn!(hook = name, %error, "callsite pattern is too broad");
            return None;
        }
    };
    if matches.is_empty() {
        warn!(hook = name, "callsite pattern did not match");
        return None;
    }

    for offset in matches.iter().copied() {
        let Ok(callee_offset) = follow_last_call_before_ret(code.bytes, offset, 256) else {
            continue;
        };
        if callee_pattern
            .as_ref()
            .is_some_and(|pattern| !pattern.matches_at(code.bytes, callee_offset))
        {
            continue;
        }
        let addr = code.base + callee_offset;
        debug!(
            hook = name,
            match_addr = format_args!("0x{:x}", code.base + offset),
            match_count = matches.len(),
            addr = format_args!("0x{addr:x}"),
            "call target resolved"
        );
        return Some(addr);
    }

    warn!(
        hook = name,
        match_count = matches.len(),
        has_callee_pattern = callee_pattern.is_some(),
        "no matching call target found"
    );
    None
}

/// Targets of a module the target registry's table locates.
pub(crate) struct RegistryTargets<'a> {
    pub(crate) module: &'static str,
    pub(crate) registry: &'a TargetRegistry,
    pub(crate) code: &'a CodeRegion,
}

impl ModuleTargets for RegistryTargets<'_> {
    fn code(&self) -> &CodeRegion {
        self.code
    }

    fn address(&self, name: &str) -> Option<usize> {
        let address = resolve_target(self.registry, self.code, self.module, name)?;
        check_resolved_target(self.module, self.code, name, address, self.registry)
            .then_some(address)
    }

    fn receiver(&self, name: &str) -> Option<usize> {
        located_receiver(self.registry, self.module, self.code, name)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod mapped_image_tests {
    use std::ffi::CStr;

    use super::Image;

    /// A pointer the loader relocates, kept in read-only data once loaded.
    static POINTER: &CStr = c"vapor-forge mapped image pointer probe";

    /// Loads a string only this test uses.
    #[inline(never)]
    fn probe() -> &'static CStr {
        std::hint::black_box(c"vapor-forge mapped image probe")
    }

    /// The test binary as the loader mapped it, and its slide.
    #[cfg(target_os = "linux")]
    fn mapped_self() -> (Image<'static>, u64) {
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        let entries = vapor_forge_memory::read_self_maps_entries().unwrap();
        super::mapped_elf(&entries, exe.to_str().unwrap()).unwrap()
    }

    #[cfg(target_os = "macos")]
    fn mapped_self() -> (Image<'static>, u64) {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap();
        super::mapped_macho(name).unwrap()
    }

    #[test]
    fn the_test_binary_reads_as_a_mapped_image() {
        let (image, slide) = mapped_self();
        let at = |address: usize| address as u64 - slide;

        let literal = at(probe().as_ptr() as usize);
        assert!(image
            .strings("vapor-forge mapped image probe")
            .contains(&literal));
        assert_eq!(
            image.string_at(literal, 64),
            Some("vapor-forge mapped image probe")
        );

        let function = at(probe as fn() -> &'static CStr as usize);
        assert_eq!(image.function_containing(function), Some(function));
        assert!(image
            .function_end(function)
            .is_some_and(|end| end > function));
        assert!(image.functions_referencing(&[literal]).contains(&function));

        let target = at(POINTER.as_ptr() as usize);
        let slot = at(std::ptr::addr_of!(POINTER) as usize);
        assert_eq!(image.pointer_at(slot), Some(target));
        assert!(image.pointers_to(target).contains(&slot));
    }
}
