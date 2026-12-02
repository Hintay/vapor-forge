use tracing::{debug, error, warn};
use vapor_forge_patterns::function_starts::FunctionStarts;
#[cfg(not(target_arch = "aarch64"))]
use vapor_forge_patterns::registry::{FollowMode, PatternVariantLookup};
use vapor_forge_patterns::registry::{PatternArchitecture, PatternLookup};
#[cfg(not(target_arch = "aarch64"))]
use vapor_forge_patterns::{follow_last_call_before_ret, follow_relative_call, Pattern};

#[cfg(not(target_arch = "aarch64"))]
const MAX_CALLSITE_MATCHES: usize = 256;

/// The platform whose validators check this build's Steam modules.
pub(crate) const PLATFORM: PatternArchitecture = match PatternArchitecture::current() {
    Some(platform) => platform,
    None => panic!("no Steam client patterns for this target"),
};

pub(crate) struct CodeRegion {
    pub(crate) base: usize,
    pub(crate) bytes: &'static [u8],
}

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

pub(crate) fn validate_resolved_pattern(
    module: &str,
    code: &CodeRegion,
    name: &str,
    address: usize,
) -> bool {
    let Some(offset) = address.checked_sub(code.base) else {
        error!(hook = name, "pattern resolved outside the module");
        return false;
    };
    match vapor_forge_patterns::validators::validate_live_pattern(
        module, PLATFORM, name, code.bytes, offset,
    ) {
        Ok(()) => {
            debug!(hook = name, "pattern semantic validation passed");
            true
        }
        Err(error) => {
            error!(hook = name, %error, "pattern semantic validation failed");
            false
        }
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
        vapor_forge_patterns::macho::decode_function_starts(table, 0)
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
    use vapor_forge_patterns::elf_module::EhFrameHdr;

    static TABLES: Mutex<Vec<(usize, Option<EhFrameHdr<'static>>)>> = Mutex::new(Vec::new());
    let mut tables = TABLES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let table = match tables.iter().find(|(base, _)| *base == code.base) {
        Some(&(_, table)) => table,
        None => {
            let table = mapped_module(code)
                .and_then(|module| module.functions())
                .inspect_err(|error| {
                    warn!(%error, "pattern resolver: no function starts in the mapped module");
                })
                .ok();
            tables.push((code.base, table));
            table
        }
    };
    table.map_or_else(FunctionStarts::default, |table| FunctionStarts::EhFrame {
        table,
        code_vaddr: code.base as u64,
        code_len: code.bytes.len(),
    })
}

/// Windows targets are located from `.pdata` by `win_targets`, not through
/// pattern files, so no table is read here.
#[cfg(windows)]
pub(crate) fn function_starts_of(_code: &CodeRegion) -> FunctionStarts<'static> {
    FunctionStarts::default()
}

/// The module whose code is `code`, as the loader mapped it, addressed by
/// absolute address. Only ranges its readable mappings cover are read.
#[cfg(target_os = "linux")]
pub(crate) fn mapped_module(
    code: &CodeRegion,
) -> Result<vapor_forge_patterns::elf_module::ElfModule<'static>, String> {
    use vapor_forge_patterns::elf::ElfImage;
    use vapor_forge_patterns::elf_module::{ElfModule, ModuleSegment};

    let entries = vapor_forge_memory::find_proc_self_maps_targets(
        crate::client::install::MAX_TARGET_MAPPINGS,
    )
    .map_err(|error| format!("proc maps: {error}"))?;
    let path = entries
        .iter()
        .find(|entry| entry.range.base.0 <= code.base && code.base < entry.range.end.0)
        .map(|entry| entry.path.clone())
        .ok_or("the code mapping is not listed")?;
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
    let bytes = |start: usize, length: usize| -> Option<&'static [u8]> {
        let end = start.checked_add(length)?;
        let mut covered = start;
        for &(low, high) in &readable {
            if low <= covered && covered < high {
                covered = high;
            }
        }
        // SAFETY: the readable mappings of the module cover the whole range.
        (covered >= end).then(|| unsafe { std::slice::from_raw_parts(start as *const u8, length) })
    };
    let first_mapping_end = readable
        .iter()
        .find(|&&(low, _)| low == base)
        .map(|&(_, high)| high)
        .ok_or("the module header mapping is not readable")?;
    let header = bytes(base, first_mapping_end - base).ok_or("the module header is unreadable")?;
    let image = ElfImage::parse(header)?;
    let mut segments = Vec::new();
    // Writable segments are left out: Steam changes them while they are read.
    for load in image.loads.iter().filter(|load| !load.is_writable()) {
        let start = base
            .checked_add(usize::try_from(load.vaddr).map_err(|_| "segment address overflows")?)
            .ok_or("segment address overflows")?;
        let length = usize::try_from(load.filesz).map_err(|_| "segment size overflows")?;
        let mapped = bytes(start, length).ok_or("a module segment is not mapped readable")?;
        segments.push(ModuleSegment {
            vaddr: start as u64,
            bytes: mapped,
            executable: load.is_executable(),
            writable: false,
        });
    }
    Ok(ElfModule::new(
        segments,
        image.eh_frame_hdr_vaddr().map(|vaddr| base as u64 + vaddr),
    ))
}

/// Resolve through the shared scan pipeline, which knows arm64 encodings and
/// the image's function starts; several matches are settled by the entry's
/// semantic validator, as in the offline scan.
#[cfg(target_arch = "aarch64")]
pub(crate) fn resolve_pattern_entry(
    code: &CodeRegion,
    name: &str,
    entry: &PatternLookup<'_>,
) -> Option<usize> {
    use vapor_forge_patterns::scan::{resolve_entry_group_with, CodeArch, CodeView, PatternRef};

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
        vapor_forge_patterns::validators::validator(module, PLATFORM, name)
            .is_some_and(|check| check.validate(bytes, offset).is_some())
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
) -> Option<usize> {
    entry
        .variants()
        .find_map(|variant| resolve_pattern_variant(code, name, variant))
}

#[cfg(not(target_arch = "aarch64"))]
fn resolve_pattern_variant(
    code: &CodeRegion,
    name: &str,
    entry: PatternVariantLookup<'_>,
) -> Option<usize> {
    match entry.follow() {
        FollowMode::None => resolve_matches(code, name, entry.module(), entry.pattern(), Ok),
        FollowMode::Branch => resolve_callee(code, name, entry.pattern()),
        FollowMode::Function => {
            let starts = function_starts_of(code);
            resolve_matches(code, name, entry.module(), entry.pattern(), |offset| {
                starts.function_containing(offset)
            })
        }
        FollowMode::Call => resolve_follow_call(code, name, entry),
    }
}

/// Resolve a pattern whose matches lead to functions through `follow`: the
/// match itself for an entry pattern, the containing function for a body
/// pattern. Several functions are settled by the entry's registered body
/// validator, the rule the offline scan and the arm64 resolver apply: GCC can
/// emit equal copies of one function, of which only one is called.
#[cfg(not(target_arch = "aarch64"))]
fn resolve_matches(
    code: &CodeRegion,
    name: &str,
    module: &str,
    pattern_str: &str,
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
        _ => {
            let check = vapor_forge_patterns::validators::validator(module, PLATFORM, name)?;
            functions
                .iter()
                .copied()
                .filter(|&offset| check.validate(code.bytes, offset).is_some())
                .collect()
        }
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

/// Entry matches checked against the validator before giving up.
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
