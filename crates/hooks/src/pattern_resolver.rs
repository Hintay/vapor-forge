use tracing::{debug, error, warn};
#[cfg(not(target_arch = "aarch64"))]
use vapor_forge_patterns::registry::{FollowMode, PatternVariantLookup};
use vapor_forge_patterns::registry::{PatternArchitecture, PatternLookup};
#[cfg(not(target_arch = "aarch64"))]
use vapor_forge_patterns::{
    find_prologue_upwards, follow_last_call_before_ret, follow_relative_call, Pattern,
};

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

/// Function entries of each code region, by region base. Mach-O images carry
/// them in `LC_FUNCTION_STARTS`; arm64 `entry` patterns resolve through them.
#[cfg(target_os = "macos")]
static FUNCTION_STARTS: std::sync::Mutex<Vec<(usize, &'static [usize])>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(target_os = "macos")]
pub(crate) fn register_function_starts(base: usize, starts: Vec<usize>) {
    let mut table = FUNCTION_STARTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if table.iter().all(|(existing, _)| *existing != base) {
        table.push((base, Vec::leak(starts)));
    }
}

#[cfg(target_os = "macos")]
fn function_starts(base: usize) -> &'static [usize] {
    FUNCTION_STARTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(existing, _)| *existing == base)
        .map_or(&[], |(_, starts)| starts)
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

/// Function entries of `code`, as offsets from its base.
#[cfg(target_os = "macos")]
pub(crate) fn function_starts_of(code: &CodeRegion) -> &'static [usize] {
    function_starts(code.base)
}

/// Function entries of `code`, as offsets from its base: the image's first
/// mapping starts with the ELF header (GCC/gold place text and read-only data
/// in one segment from file offset 0), so the `.eh_frame_hdr` search table is
/// read from memory.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) fn function_starts_of(code: &CodeRegion) -> &'static [usize] {
    use std::collections::HashMap;
    use std::sync::Mutex;
    // Kept for the life of the process, like the mapped image it describes.
    static CACHE: Mutex<Option<HashMap<usize, &'static [usize]>>> = Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cache = cache.get_or_insert_with(HashMap::new);
    if let Some(starts) = cache.get(&code.base) {
        return starts;
    }
    let starts = vapor_forge_patterns::elf::ElfImage::parse(code.bytes)
        .and_then(|image| image.eh_frame_function_starts())
        .map(|starts| {
            starts
                .into_iter()
                .filter_map(|address| usize::try_from(address).ok())
                .filter(|&offset| offset < code.bytes.len())
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|error| {
            warn!(%error, "pattern resolver: no function starts in the mapped image");
            Vec::new()
        });
    let starts: &'static [usize] = Vec::leak(starts);
    cache.insert(code.base, starts);
    starts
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
            prologue: variant.prologue_bytes(),
            callee_pattern: variant.callee_pattern(),
            pic_entry: variant.pic_entry(),
            family: None,
            module: variant.module(),
        })
        .collect::<Vec<_>>();
    let module = variants.first()?.module;
    let view = CodeView {
        bytes: code.bytes,
        arch: CodeArch::CURRENT,
        function_starts: function_starts_of(code).into(),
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
    for (variant_index, variant) in entry.variants().enumerate() {
        if let Some(addr) = resolve_pattern_variant(code, name, variant_index, variant) {
            return Some(addr);
        }
    }
    None
}

#[cfg(not(target_arch = "aarch64"))]
fn resolve_pattern_variant(
    code: &CodeRegion,
    name: &str,
    variant_index: usize,
    entry: PatternVariantLookup<'_>,
) -> Option<usize> {
    let addr = match entry.follow() {
        FollowMode::None => resolve_entry_match(code, name, entry.module(), entry.pattern())?,
        FollowMode::Relative => resolve_callee(code, name, entry.pattern())?,
        FollowMode::Upward => {
            let prologue = entry.prologue_bytes().or_else(|| {
                error!(
                    hook = name,
                    variant = variant_index,
                    "upward follow requires prologue bytes"
                );
                None
            })?;
            resolve_prologue_upwards(code, name, entry.pattern(), prologue)?
        }
        FollowMode::Call => resolve_follow_call(code, name, entry)?,
        FollowMode::Entry => resolve_entry_pushes(code, name, entry.pattern())?,
    };

    if entry.pic_entry() {
        find_pic_entry(code, addr)
    } else {
        Some(addr)
    }
}

/// Resolve a body match, then walk back over the entry's register saves.
#[cfg(not(target_arch = "aarch64"))]
fn resolve_entry_pushes(code: &CodeRegion, name: &str, pattern_str: &str) -> Option<usize> {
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
    match vapor_forge_patterns::find_entry_pushes(code.bytes, offset, usize::BITS) {
        Ok(entry) => {
            let addr = code.base + entry;
            debug!(
                hook = name,
                addr = format_args!("0x{addr:x}"),
                "entry resolved from register saves"
            );
            Some(addr)
        }
        Err(error) => {
            warn!(hook = name, %error, "entry push scan failed");
            None
        }
    }
}

/// Resolve a pattern that matches the function entry. Several matches are
/// settled by the entry's registered body validator, the rule the offline
/// scan and the arm64 resolver apply: GCC can emit equal copies of one
/// function, of which only one is called.
#[cfg(not(target_arch = "aarch64"))]
fn resolve_entry_match(
    code: &CodeRegion,
    name: &str,
    module: &str,
    pattern_str: &str,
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
    let accepted = match matches.as_slice() {
        [] => {
            warn!(hook = name, "pattern match failed: pattern has no match");
            return None;
        }
        [offset] => vec![*offset],
        _ => {
            let check = vapor_forge_patterns::validators::validator(module, PLATFORM, name)?;
            matches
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
fn resolve_prologue_upwards(
    code: &CodeRegion,
    name: &str,
    body_pattern_str: &str,
    prologue_bytes: &[u8],
) -> Option<usize> {
    let body_pattern = match Pattern::parse(body_pattern_str) {
        Ok(pattern) => pattern,
        Err(error) => {
            error!(hook = name, %error, "body pattern parse failed");
            return None;
        }
    };
    let body_offset = match body_pattern.find_unique(code.bytes) {
        Ok(offset) => offset,
        Err(error) => {
            warn!(hook = name, %error, "body pattern match failed");
            return None;
        }
    };

    match find_prologue_upwards(code.bytes, body_offset, prologue_bytes, 0x10000) {
        Ok(entry_offset) => {
            let addr = code.base + entry_offset;
            debug!(
                hook = name,
                body = format_args!("0x{:x}", code.base + body_offset),
                entry = format_args!("0x{addr:x}"),
                "prologue resolved"
            );
            Some(addr)
        }
        Err(error) => {
            warn!(hook = name, %error, "prologue scan failed");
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

#[cfg(not(target_arch = "aarch64"))]
fn find_pic_entry(code: &CodeRegion, prologue_addr: usize) -> Option<usize> {
    if !cfg!(target_pointer_width = "32") {
        return Some(prologue_addr);
    }
    let prologue_offset = prologue_addr.checked_sub(code.base)?;
    for preamble_len in [10usize, 11] {
        let Some(candidate_offset) = prologue_offset.checked_sub(preamble_len) else {
            continue;
        };
        if is_pic_preamble(code.bytes, candidate_offset, preamble_len) {
            return Some(code.base + candidate_offset);
        }
    }
    if code
        .bytes
        .get(prologue_offset..prologue_offset + 3)
        .is_some_and(|bytes| bytes == [0x55, 0x89, 0xe5])
    {
        return Some(prologue_addr);
    }
    warn!(
        addr = format_args!("0x{prologue_addr:x}"),
        "PIC entry preamble not found"
    );
    None
}

#[cfg(not(target_arch = "aarch64"))]
fn is_pic_preamble(code: &[u8], offset: usize, len: usize) -> bool {
    let Some(bytes) = code.get(offset..offset + len) else {
        return false;
    };
    bytes[0] == 0xe8
        && match len {
            10 => bytes[5] == 0x05,
            11 => bytes[5] == 0x81 && matches!(bytes[6], 0xc1 | 0xc3 | 0xc5 | 0xc6 | 0xc7),
            _ => false,
        }
}
