use std::collections::HashMap;
use std::path::{Path, PathBuf};

use vapor_forge_patterns::elf::{ElfImage, ExecutableSegment};
use vapor_forge_patterns::macho::is_macho;
use vapor_forge_patterns::registry::{
    parse_toml_patterns, FollowMode, PatternDef, RuntimePatternEntry, EMBEDDED_PATTERNS,
};
use vapor_forge_patterns::scan::{
    group_variants, resolve_entry_group_with, select_variants_for_library_path, CodeView,
    PatternRef,
};
use vapor_forge_patterns::validators::{
    self,
    x86::report::{
        scan_config_store_uint64_wrapper_abi, scan_cuser_adapters, scan_cuser_stats_adapters,
        scan_semantic_coverage, scan_steamclient32_layouts, scan_steamclient64_layouts,
        scan_steamui32_layouts, scan_steamui64_layouts, scan_user_stats_wrapper_abi,
    },
    x86::SemanticArch,
};
use vapor_forge_patterns::vtable_scan::{self, ElfClass};

fn main() {
    if let Err(error) = run() {
        eprintln!("vapor-forge-pattern-scan: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse(std::env::args().skip(1))?;
    let patterns = PatternSet::load(&args)?;
    let mut failed = false;

    if let Some(path) = args.steamclient.as_deref() {
        failed |= scan_module("steamclient", path, &patterns)?;
    }
    if let Some(path) = args.steamui.as_deref() {
        failed |= scan_module("steamui", path, &patterns)?;
    }

    if failed {
        Err("one or more patterns failed".to_owned())
    } else {
        Ok(())
    }
}

#[derive(Debug)]
struct Args {
    arch: Option<PatternArch>,
    patterns: Option<PathBuf>,
    steamclient: Option<PathBuf>,
    steamui: Option<PathBuf>,
}

impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut arch = None;
        let mut patterns = None;
        let mut steamclient = None;
        let mut steamui = None;
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--arch" => {
                    arch = Some(PatternArch::parse(&next_value(&mut args, "--arch")?)?);
                }
                "--patterns" => {
                    patterns = Some(next_path(&mut args, "--patterns")?);
                }
                "--steamclient" => {
                    steamclient = Some(next_path(&mut args, "--steamclient")?);
                }
                "--steamui" => {
                    steamui = Some(next_path(&mut args, "--steamui")?);
                }
                "-h" | "--help" => {
                    return Err(usage());
                }
                other => {
                    return Err(format!("unknown argument {other:?}\n{}", usage()));
                }
            }
        }

        if arch.is_some() && patterns.is_some() {
            return Err(format!(
                "--arch and --patterns cannot be used together\n{}",
                usage()
            ));
        }

        if steamclient.is_none() && steamui.is_none() {
            return Err(usage());
        }

        Ok(Self {
            arch,
            patterns,
            steamclient,
            steamui,
        })
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value\n{}", usage()))
}

fn next_path(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<PathBuf, String> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} requires a path\n{}", usage()))
}

fn usage() -> String {
    "usage: vapor-forge-pattern-scan [--arch x86|x86_64|macos-arm64|linux-arm64] [--patterns PATH] [--steamclient PATH] [--steamui PATH]".to_owned()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PatternArch {
    X86,
    X86_64,
    MacosArm64,
    LinuxArm64,
}

impl PatternArch {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "x86" | "i386" | "i686" => Ok(Self::X86),
            "x86_64" | "amd64" => Ok(Self::X86_64),
            "macos-arm64" => Ok(Self::MacosArm64),
            "linux-arm64" => Ok(Self::LinuxArm64),
            other => Err(format!("unsupported pattern arch {other:?}\n{}", usage())),
        }
    }

    fn patterns_path(self) -> PathBuf {
        let res_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../res");
        match self {
            Self::X86 => res_dir.join("patterns/x86.toml"),
            Self::X86_64 => res_dir.join("patterns/x86_64.toml"),
            Self::MacosArm64 => res_dir.join("patterns/macos-arm64.toml"),
            Self::LinuxArm64 => res_dir.join("patterns/linux-arm64.toml"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::MacosArm64 => "macos-arm64",
            Self::LinuxArm64 => "linux-arm64",
        }
    }
}

struct PatternSet {
    source: String,
    entries: Vec<ScanEntry>,
}

impl PatternSet {
    fn load(args: &Args) -> Result<Self, String> {
        if let Some(path) = args.patterns.as_deref() {
            return Self::load_file(path, format!("patterns={}", path.display()));
        }

        if let Some(arch) = args.arch {
            let path = arch.patterns_path();
            return Self::load_file(&path, format!("arch={} {}", arch.name(), path.display()));
        }

        let mut entries: Vec<_> = EMBEDDED_PATTERNS.iter().map(ScanEntry::from).collect();
        entries.sort_by(|a, b| a.module.cmp(&b.module).then_with(|| a.name.cmp(&b.name)));
        Ok(Self {
            source: "embedded patterns".to_owned(),
            entries,
        })
    }

    fn load_file(path: &Path, source: String) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let mut entries: Vec<_> = parse_toml_patterns(&text)?
            .into_iter()
            .map(ScanEntry::from)
            .collect();
        entries.sort_by(|a, b| a.module.cmp(&b.module).then_with(|| a.name.cmp(&b.name)));
        Ok(Self { source, entries })
    }
}

struct ScanEntry {
    name: String,
    pattern: String,
    follow: FollowMode,
    prologue: Option<Vec<u8>>,
    callee_pattern: Option<String>,
    pic_entry: bool,
    steamrt_variant: bool,
    module: String,
}

impl<'a> From<&'a ScanEntry> for PatternRef<'a> {
    fn from(entry: &'a ScanEntry) -> Self {
        Self {
            name: &entry.name,
            pattern: &entry.pattern,
            follow: entry.follow,
            prologue: entry.prologue.as_deref(),
            callee_pattern: entry.callee_pattern.as_deref(),
            pic_entry: entry.pic_entry,
            steamrt_variant: entry.steamrt_variant,
            module: &entry.module,
        }
    }
}

impl From<&PatternDef> for ScanEntry {
    fn from(entry: &PatternDef) -> Self {
        Self {
            name: entry.name.to_owned(),
            pattern: entry.pattern.to_owned(),
            follow: entry.follow,
            prologue: entry.prologue.map(<[u8]>::to_vec),
            callee_pattern: entry.callee_pattern.map(str::to_owned),
            pic_entry: entry.pic_entry,
            steamrt_variant: entry.steamrt_variant,
            module: entry.module.to_owned(),
        }
    }
}

impl From<(String, RuntimePatternEntry)> for ScanEntry {
    fn from((name, entry): (String, RuntimePatternEntry)) -> Self {
        Self {
            name,
            pattern: entry.pattern,
            follow: entry.follow,
            prologue: entry.prologue,
            callee_pattern: entry.callee_pattern,
            pic_entry: entry.pic_entry,
            steamrt_variant: entry.steamrt_variant,
            module: entry.module,
        }
    }
}

fn scan_module(module: &str, path: &Path, patterns: &PatternSet) -> Result<bool, String> {
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if is_macho(&data) || ElfImage::parse(&data).is_ok_and(|image| image.is_aarch64()) {
        return scan_arm64_module(module, path, &data, patterns);
    }
    let is_elf64 = data.get(4) == Some(&2);
    let segment = executable_segment(&data)?;
    let entries: Vec<_> = patterns
        .entries
        .iter()
        .filter(|entry| entry.module == module)
        .collect();
    if entries.is_empty() {
        return Err(format!(
            "no patterns for module {module:?} in {}",
            patterns.source
        ));
    }

    println!(
        "{}: {} source={} text_file_off=0x{:x} text_vaddr=0x{:x} text_size=0x{:x}",
        module,
        path.display(),
        patterns.source,
        segment.file_offset,
        segment.vaddr,
        segment.bytes.len()
    );

    let mut failed = false;
    let mut resolved = HashMap::new();
    let all_variants = entries
        .iter()
        .map(|entry| PatternRef::from(*entry))
        .collect::<Vec<_>>();
    let variants = select_variants_for_library_path(&all_variants, path);
    let code = CodeView::from_file(&data)?;
    // Several matches of one pattern are settled by the entry's registered
    // body validator, the rule the runtime and the CDN gate share.
    let accept = |bytes: &[u8], name: &str, offset: usize| {
        validators::validator(module, code.arch, name)
            .is_some_and(|validate| validate(bytes, offset).is_some())
    };
    for group in group_variants(&variants) {
        let entry = group[0];
        let resolution = resolve_entry_group_with(&code, &group, Some(&accept));
        match resolution {
            Ok(result) => {
                if group.len() == 1 {
                    println!(
                        "  OK   {:<58} text+0x{:x} va=0x{:x} hits={}",
                        entry.name,
                        result.target_offset,
                        segment.vaddr + result.target_offset as u64,
                        result.match_count
                    );
                } else {
                    println!(
                        "  OK   {:<58} text+0x{:x} va=0x{:x} hits={} variant={}/{}",
                        entry.name,
                        result.target_offset,
                        segment.vaddr + result.target_offset as u64,
                        result.match_count,
                        result.variant_index + 1,
                        group.len()
                    );
                }
                resolved.insert(entry.name, result.target_offset);
            }
            Err(error) => {
                failed = true;
                println!(
                    "  {:<4} {:<58} hits={} required ({})",
                    error.status().label(),
                    entry.name,
                    error.match_count(),
                    error
                );
            }
        }
    }

    if module == "steamclient" {
        failed |= scan_engine_work_item_layout(&data, &segment);
        failed |= scan_public_wrapper_collisions(path, segment.vaddr, &resolved);
        if is_elf64 {
            failed |= scan_appinfo_lookup(&data, &segment);
        }
        failed |= if is_elf64 {
            scan_steamclient64_layouts(segment.bytes, segment.vaddr, &resolved)
        } else {
            scan_steamclient32_layouts(segment.bytes, segment.vaddr, &resolved)
        };
        failed |= scan_config_store_uint64_wrapper_abi(path);
        failed |= scan_user_stats_wrapper_abi(path, &data);
        failed |= scan_cuser_stats_adapters(
            path,
            segment.bytes,
            segment.vaddr,
            if is_elf64 {
                SemanticArch::X86_64
            } else {
                SemanticArch::X86
            },
        );
        failed |= scan_cuser_adapters(
            path,
            segment.bytes,
            segment.vaddr,
            if is_elf64 {
                SemanticArch::X86_64
            } else {
                SemanticArch::X86
            },
            &resolved,
        );
    } else if module == "steamui" {
        failed |= if is_elf64 {
            scan_steamui64_layouts(segment.bytes, segment.vaddr, &resolved)
        } else {
            scan_steamui32_layouts(segment.bytes, segment.vaddr, &resolved)
        };
    }
    failed |= scan_semantic_coverage(
        module,
        if is_elf64 {
            SemanticArch::X86_64
        } else {
            SemanticArch::X86
        },
        &all_variants,
    );
    println!();

    Ok(failed)
}

/// Resolve every pattern against an arm64 library (the arm64 slice of a
/// Mach-O file, or an AArch64 ELF) and check each resolved body with its
/// arm64 validator.
fn scan_arm64_module(
    module: &str,
    path: &Path,
    data: &[u8],
    patterns: &PatternSet,
) -> Result<bool, String> {
    let code = CodeView::from_file(data)?;
    let entries: Vec<_> = patterns
        .entries
        .iter()
        .filter(|entry| entry.module == module)
        .collect();
    if entries.is_empty() {
        return Err(format!(
            "no patterns for module {module:?} in {}",
            patterns.source
        ));
    }
    println!(
        "{}: {} source={} arch={} text_file_off=0x{:x} text_vaddr=0x{:x} text_size=0x{:x} functions={}",
        module,
        path.display(),
        patterns.source,
        code.arch.label(),
        code.file_offset,
        code.vaddr,
        code.bytes.len(),
        code.function_starts.len()
    );
    let variants = entries
        .iter()
        .map(|entry| PatternRef::from(*entry))
        .collect::<Vec<_>>();
    let accept = |bytes: &[u8], name: &str, offset: usize| {
        validators::validator(module, code.arch, name)
            .is_some_and(|validate| validate(bytes, offset).is_some())
    };
    let mut failed = false;
    let mut resolved = Vec::new();
    for group in group_variants(&variants) {
        let entry = group[0];
        match resolve_entry_group_with(&code, &group, Some(&accept)) {
            Ok(result) => {
                println!(
                    "  OK   {:<58} text+0x{:x} va=0x{:x} hits={}",
                    entry.name,
                    result.target_offset,
                    code.vaddr + result.target_offset as u64,
                    result.match_count
                );
                resolved.push((entry.name, result.target_offset));
            }
            Err(error) => {
                failed = true;
                println!(
                    "  {:<4} {:<58} hits={} required ({})",
                    error.status().label(),
                    entry.name,
                    error.match_count(),
                    error
                );
            }
        }
    }
    let target = |name: &str| {
        resolved
            .iter()
            .find(|(entry, _)| *entry == name)
            .map(|(_, offset)| *offset)
    };
    if let (Some(alloc), Some(init), Some(release)) = (
        target("CNetPacket::Alloc"),
        target("CNetPacket::Init"),
        target("CNetPacket::Release"),
    ) {
        let label = "CNetPacket layout";
        match vapor_forge_patterns::cnet_packet::decode_api_for(code.arch, code.bytes, alloc, init, release) {
            Ok(api) => println!(
                "  OK   {label:<58} conn_id=0x{:x} data=0x{:x} size=0x{:x} owned=0x{:x} refcount=0x{:x} object=0x{:x}",
                api.fields.conn_id,
                api.fields.data,
                api.fields.size,
                api.fields.owned_data,
                api.refcount,
                api.object_size
            ),
            Err(error) => {
                failed = true;
                println!("  FAIL {label:<58} required ({error})");
            }
        }
    }
    for &(name, offset) in &resolved {
        let label = validators::checks(module, code.arch)
            .iter()
            .find(|check| check.name == name)
            .map_or(name, |check| check.label);
        match validators::validate_live_pattern(module, code.arch, name, code.bytes, offset) {
            Ok(()) => println!("  OK   {label}"),
            Err(error) => {
                failed = true;
                println!("  FAIL {label:<58} required ({error})");
            }
        }
    }
    let resolved_at = |name: &str| target(name).map(|offset| offset + code.vaddr as usize);
    // GOT entries resolve through the image's RELATIVE relocations; Mach-O
    // code reaches its globals directly.
    let relocations = if is_macho(data) {
        HashMap::new()
    } else {
        ElfImage::parse(data)?.relative_relocations()?
    };
    let got = |entry: usize| {
        relocations
            .get(&(entry as u64 + code.vaddr))
            .and_then(|&target| usize::try_from(target.checked_sub(code.vaddr)?).ok())
    };
    if module == "steamclient" {
        failed |= scan_arm64_steamclient_layouts(&code, &resolved_at, &got);
    }
    for group in group_variants(&variants) {
        if !validators::has_live_validator(module, code.arch, group[0].name) {
            failed = true;
            println!(
                "  FAIL {:<58} required (no semantic validation registered)",
                group[0].name
            );
        }
    }
    println!();
    Ok(failed)
}

/// Decode the arm64 steamclient layouts exactly as the runtime does, from
/// the resolved functions and the image. `resolved_at` gives an address in
/// the image's address space.
fn scan_arm64_steamclient_layouts(
    code: &CodeView<'_>,
    resolved_at: &dyn Fn(&str) -> Option<usize>,
    got: vapor_forge_patterns::arm64::GotReader<'_>,
) -> bool {
    use vapor_forge_patterns::{
        appinfo_cache, depot_key_loader, engine_work_item_site, env_writer, http, work_item_site,
    };
    let base = code.vaddr as usize;
    let bytes = code.bytes;
    let mut failed = false;
    let mut report = |label: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("  OK   {label:<58} {detail}"),
        Err(error) => {
            failed = true;
            println!("  FAIL {label:<58} required ({error})");
        }
    };

    if let (Some(site), Some(add_work_item)) = (
        resolved_at("CWebSocketConnection::PostDelayedCloseWorkItem"),
        resolved_at("CWorkThreadPool::AddWorkItem"),
    ) {
        report(
            "CWebSocketConnection::PostDelayedCloseWorkItem item",
            work_item_site::arm64::decode(base, bytes, site, got)
                .map_err(str::to_owned)
                .and_then(|decoded| {
                    if decoded.add_work_item == add_work_item {
                        Ok(format!(
                            "pool=0x{:x} timer_vtable=0x{:x} size=0x{:x} vptrs={:x?} refs=0x{:x} sentinels={:x?}",
                            decoded.pool_slot,
                            decoded.timer_vtable,
                            decoded.item_size,
                            decoded.timer_vptr_offsets,
                            decoded.refcount_offset,
                            decoded.sentinel_offsets
                        ))
                    } else {
                        Err("enqueue call to the resolved AddWorkItem".to_owned())
                    }
                }),
        );
    }
    if let Some(writer) = resolved_at("SetEnvString") {
        report(
            "SetEnvString parameters",
            env_writer::arm64::decode_abi(bytes, writer - base)
                .map(|abi| format!("{abi:?}"))
                .ok_or_else(|| "neither three nor five parameters".to_owned()),
        );
    }
    if let Some(loader) = resolved_at("LoadDepotDecryptionKey") {
        report(
            "LoadDepotDecryptionKey key buffer calls",
            depot_key_loader::arm64::decode(base, bytes, loader)
                .map(|calls| {
                    format!(
                        "ensure_capacity=0x{:x} seek_put=0x{:x}",
                        calls.ensure_capacity, calls.seek_put
                    )
                })
                .map_err(str::to_owned),
        );
    }
    if let Some(remove) = resolved_at("CUser::RemoveSiteLicenses") {
        report(
            "app info cache lookup",
            appinfo_cache::arm64::decode(base, bytes, remove, got)
                .map(|lookup| {
                    format!(
                        "rebuild=0x{:x} get=0x{:x} cache=0x{:x} root=0x{:x} nodes=0x{:x} stride=0x{:x}",
                        lookup.rebuild,
                        lookup.get_app_info,
                        lookup.cache_offset,
                        lookup.tree.root,
                        lookup.tree.nodes,
                        lookup.tree.stride
                    )
                })
                .map_err(str::to_owned),
        );
    }
    report(
        "CSteamEngine work-item queue and allocator",
        engine_work_item_site::arm64::discover(base, bytes, got)
            .map(|discovered| {
                let site = discovered.site;
                format!(
                    "engine=0x{:x} mutex=0x{:x} queue=0x{:x} grow=0x{:x} alloc=0x{:x} producers={}",
                    site.engine_slot,
                    site.mutex_offset,
                    site.queue_offset,
                    site.grow,
                    site.allocate,
                    discovered.agreeing_producers
                )
            })
            .map_err(str::to_owned),
    );
    report(
        "CHTTPRequestJob request layout",
        http::arm64::decode_request64(bytes)
            .map(|(request, job)| {
                format!(
                    "job.request=0x{:x} host=0x{:x} path=0x{:x} body=0x{:x}/0x{:x} handler=0x{:x}",
                    job.request,
                    request.host,
                    request.path,
                    request.body_data,
                    request.body_size,
                    request.download_handler
                )
            })
            .map_err(str::to_owned),
    );
    failed
}

fn scan_engine_work_item_layout(data: &[u8], segment: &ExecutableSegment<'_>) -> bool {
    let label = "CSteamEngine work-item queue and allocator";
    let result = vapor_forge_patterns::engine_work_item_site::discover(
        u32::from(segment.elf_class.bits()),
        segment.vaddr as usize,
        segment.bytes,
    );
    let discovered = match result {
        Ok(discovered) => discovered,
        Err(error) => {
            println!("  FAIL {label:<58} required ({error})");
            return true;
        }
    };
    let site = discovered.site;
    let image = match ElfImage::parse(data) {
        Ok(image) => image,
        Err(error) => {
            println!("  FAIL {label:<58} required ({error})");
            return true;
        }
    };
    if !image.in_module(site.engine_slot as u64)
        || image.in_text(site.engine_slot as u64)
        || !image.in_text(site.grow as u64)
        || !image.in_text(site.allocate as u64)
    {
        println!(
            "  FAIL {label:<58} required (decoded addresses have invalid segment permissions)"
        );
        return true;
    }
    println!(
        "  OK   {label:<58} engine=0x{:x} mutex=0x{:x} queue=0x{:x} item_size={} allocate=0x{:x} grow=0x{:x} producers={}",
        site.engine_slot,
        site.mutex_offset,
        site.queue_offset,
        site.item_size,
        site.allocate,
        site.grow,
        discovered.agreeing_producers
    );
    false
}

/// The app-info cache read through `MarkUnknownEntries`, as the 64-bit
/// runtime reads it, on the engine slot the work-item queue uses.
fn scan_appinfo_lookup(data: &[u8], segment: &ExecutableSegment<'_>) -> bool {
    let label = "app-info lookup (MarkUnknownEntries)";
    let located = ElfImage::parse(data)
        .and_then(|image| vapor_forge_patterns::appinfo_cache::locate_by_scopes(&image.module()));
    let lookup = match located {
        Ok(lookup) => lookup,
        Err(error) => {
            println!("  FAIL {label:<58} required ({error})");
            return true;
        }
    };
    let engine = vapor_forge_patterns::engine_work_item_site::discover(
        u32::from(segment.elf_class.bits()),
        segment.vaddr as usize,
        segment.bytes,
    )
    .map(|discovered| discovered.site.engine_slot);
    if engine.ok() != lookup.engine_slot {
        println!("  FAIL {label:<58} required (the cache is not on the work-item engine slot)");
        return true;
    }
    println!(
        "  OK   {label:<58} lookup=0x{:x} cache=0x{:x} flag=0x{:x} tree={:?}",
        lookup.get_app_info, lookup.cache_offset, lookup.unknown_flag, lookup.tree
    );
    false
}

fn scan_public_wrapper_collisions(
    path: &Path,
    text_vaddr: u64,
    resolved: &HashMap<&str, usize>,
) -> bool {
    let interfaces = vtable_scan::DEFAULT_INTERFACES
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let report = match vtable_scan::scan_file(path, Some(&interfaces)) {
        Ok(report) => report,
        Err(error) => {
            println!("  WARN {:<58} {}", "IClient public wrapper check", error);
            return false;
        }
    };

    let mut failed = false;
    let mut implementation_required = 0usize;
    for (&entry_name, &target_offset) in resolved {
        if !requires_interface_implementation(entry_name) {
            continue;
        }
        let Some(method_name) = entry_name.rsplit("::").next() else {
            continue;
        };
        let target_va = text_vaddr + target_offset as u64;
        for iface in &report.interfaces {
            if !iface.name.starts_with("IClient") {
                continue;
            }
            for method in &iface.methods {
                if method.name == method_name && method.func_va == target_va {
                    println!(
                        "  FAIL {:<58} va=0x{:x} matches public {}::{} slot {}",
                        entry_name, target_va, iface.name, method.name, method.slot
                    );
                    print_possible_implementations(path, &iface.name, method.slot);
                    failed = true;
                    implementation_required += 1;
                }
            }
        }
    }

    if !failed {
        println!(
            "  OK   {:<58} blocked={}",
            "IClient public wrapper check", implementation_required
        );
    }

    failed
}

fn print_possible_implementations(path: &Path, interface_name: &str, slot: usize) {
    let candidates = match discover_possible_implementations(path, interface_name, slot) {
        Ok(candidates) => candidates,
        Err(error) => {
            println!("       possible implementations: unavailable ({})", error);
            return;
        }
    };

    if candidates.is_empty() {
        println!("       possible implementations: none found by slot");
        return;
    }

    for candidate in candidates.into_iter().take(8) {
        if candidate.func_va == candidate.resolved_va {
            println!(
                "       possible implementation: {} slot {} func=0x{:x}",
                candidate.class_name, candidate.slot, candidate.func_va
            );
        } else {
            println!(
                "       possible implementation: {} slot {} func=0x{:x} -> 0x{:x}",
                candidate.class_name, candidate.slot, candidate.func_va, candidate.resolved_va
            );
        }
    }
}

#[derive(Clone, Debug)]
struct ImplementationCandidate {
    class_name: String,
    slot: usize,
    func_va: u64,
    resolved_va: u64,
    rank: usize,
}

fn discover_possible_implementations(
    path: &Path,
    interface_name: &str,
    slot: usize,
) -> Result<Vec<ImplementationCandidate>, String> {
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let image = ElfImage::parse(&data)?;
    let mut candidates = Vec::new();

    for (vtable_va, slots) in find_diagnostic_vtables(&image) {
        if slot >= slots.len() {
            continue;
        }
        let Some(class_name) = diagnostic_typeinfo_name(&image, vtable_va) else {
            continue;
        };
        if class_name.starts_with("IClient") {
            continue;
        }

        let func_va = slots[slot];
        let resolved_va = follow_diagnostic_thunk(&image, func_va).unwrap_or(func_va);
        candidates.push(ImplementationCandidate {
            rank: implementation_candidate_rank(interface_name, &class_name),
            class_name,
            slot,
            func_va,
            resolved_va,
        });
    }

    candidates.sort_by(|a, b| {
        a.rank
            .cmp(&b.rank)
            .then_with(|| a.class_name.cmp(&b.class_name))
            .then_with(|| a.func_va.cmp(&b.func_va))
    });
    candidates.dedup_by(|a, b| {
        a.class_name == b.class_name && a.func_va == b.func_va && a.resolved_va == b.resolved_va
    });
    Ok(candidates)
}

fn implementation_candidate_rank(interface_name: &str, class_name: &str) -> usize {
    let wanted = interface_name.trim_start_matches("IClient");
    if class_name == format!("C{wanted}") {
        return 0;
    }
    if class_name.contains(wanted) {
        return 1;
    }
    match interface_name {
        "IClientUser" if class_name == "CUser" => 0,
        "IClientRemoteStorage" if class_name.contains("RemoteStorage") => 0,
        "IClientApps" if class_name.contains("Apps") => 0,
        "IClientAppManager" if class_name.contains("AppManager") => 0,
        _ => 10,
    }
}

fn follow_diagnostic_thunk(image: &ElfImage<'_>, func_va: u64) -> Option<u64> {
    match image.class {
        ElfClass::Elf64 => follow_diagnostic_thunk_x64(image, func_va),
        ElfClass::Elf32 => follow_diagnostic_thunk_x86(image, func_va),
    }
}

fn follow_diagnostic_thunk_x64(image: &ElfImage<'_>, func_va: u64) -> Option<u64> {
    if image.read_u8_va(func_va) == Some(0xe9) {
        return relative_target(image, func_va, 1, 5);
    }
    if image.read_u8_va(func_va) == Some(0x48)
        && image.read_u8_va(func_va + 1) == Some(0x81)
        && image
            .read_u8_va(func_va + 2)
            .is_some_and(|modrm| modrm & 0xf8 == 0xe8)
        && image.read_u8_va(func_va + 7) == Some(0xe9)
    {
        return relative_target(image, func_va + 7, 1, 5);
    }
    if image.read_u8_va(func_va) == Some(0x48)
        && image.read_u8_va(func_va + 1) == Some(0x83)
        && image
            .read_u8_va(func_va + 2)
            .is_some_and(|modrm| modrm & 0xf8 == 0xe8)
        && image.read_u8_va(func_va + 4) == Some(0xe9)
    {
        return relative_target(image, func_va + 4, 1, 5);
    }
    None
}

fn follow_diagnostic_thunk_x86(image: &ElfImage<'_>, func_va: u64) -> Option<u64> {
    if image.read_u8_va(func_va) == Some(0xe9) {
        return relative_target(image, func_va, 1, 5);
    }
    if image.read_u8_va(func_va) == Some(0x81)
        && image
            .read_u8_va(func_va + 1)
            .is_some_and(|modrm| modrm & 0xf8 == 0xe8)
        && image.read_u8_va(func_va + 6) == Some(0xe9)
    {
        return relative_target(image, func_va + 6, 1, 5);
    }
    if image.read_u8_va(func_va) == Some(0x83)
        && image
            .read_u8_va(func_va + 1)
            .is_some_and(|modrm| modrm & 0xf8 == 0xe8)
        && image.read_u8_va(func_va + 3) == Some(0xe9)
    {
        return relative_target(image, func_va + 3, 1, 5);
    }
    None
}

fn relative_target(
    image: &ElfImage<'_>,
    instr_va: u64,
    disp_offset: u64,
    instr_len: u64,
) -> Option<u64> {
    let disp = image.read_i32_va(instr_va + disp_offset)?;
    let target = instr_va
        .wrapping_add(instr_len)
        .wrapping_add_signed(disp as i64);
    image.in_text(target).then_some(target)
}

fn find_diagnostic_vtables(image: &ElfImage<'_>) -> Vec<(u64, Vec<u64>)> {
    let word = image.word_size() as u64;
    let mut out = Vec::new();

    for load in &image.loads {
        if load.is_executable() {
            continue;
        }
        let mut p = load.vaddr + 2 * word;
        let end = load.vaddr + load.filesz;
        while p + word <= end {
            let Some(method0_raw) = image.read_word_va(p) else {
                break;
            };
            if !image.in_text(method0_raw) {
                p += word;
                continue;
            }

            let ti = image.read_word_va(p - word).unwrap_or(0);
            if ti == 0 || !image.in_module(ti) {
                p += word;
                continue;
            }

            let mut slots = Vec::with_capacity(64);
            slots.push(method0_raw);
            let mut q = p + word;
            while q + word <= end {
                let Some(raw) = image.read_word_va(q) else {
                    break;
                };
                if !image.in_text(raw) {
                    break;
                }
                slots.push(raw);
                if slots.len() >= 250 {
                    break;
                }
                q += word;
            }

            if slots.len() >= 3 {
                out.push((p, slots));
            }
            p += word;
        }
    }

    out
}

fn diagnostic_typeinfo_name(image: &ElfImage<'_>, vtable_va: u64) -> Option<String> {
    let word = image.word_size() as u64;
    let ti = image.read_word_va(vtable_va.checked_sub(word)?)?;
    if !image.in_module(ti) {
        return None;
    }
    let name_va = image.read_word_va(ti.checked_add(word)?)?;
    if !image.in_module(name_va) {
        return None;
    }
    let name = image.read_cstring(name_va, 96);
    let (digits, body) = split_decimal_prefix(&name)?;
    if body.len() != digits {
        return None;
    }
    Some(body.trim_end_matches("Map").to_owned())
}

fn split_decimal_prefix(text: &str) -> Option<(usize, &str)> {
    let split = text
        .as_bytes()
        .iter()
        .position(|byte| !byte.is_ascii_digit())?;
    if split == 0 {
        return None;
    }
    let value = text[..split].parse().ok()?;
    Some((value, &text[split..]))
}

/// Interface wrappers are only meaningful through the implementation they
/// forward to.
fn requires_interface_implementation(name: &str) -> bool {
    name.starts_with("IClient")
}

fn executable_segment(data: &[u8]) -> Result<ExecutableSegment<'_>, String> {
    ElfImage::parse(data)?.largest_executable_segment()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arch_aliases() {
        assert_eq!(PatternArch::parse("x86").unwrap(), PatternArch::X86);
        assert_eq!(PatternArch::parse("i686").unwrap(), PatternArch::X86);
        assert_eq!(PatternArch::parse("x86_64").unwrap(), PatternArch::X86_64);
        assert_eq!(PatternArch::parse("amd64").unwrap(), PatternArch::X86_64);
    }

    #[test]
    fn args_accept_arch_and_modules() {
        let args = Args::parse([
            "--arch".to_owned(),
            "x86_64".to_owned(),
            "--steamclient".to_owned(),
            "steamclient.so".to_owned(),
            "--steamui".to_owned(),
            "steamui.so".to_owned(),
        ])
        .unwrap();

        assert_eq!(args.arch, Some(PatternArch::X86_64));
        assert!(args.patterns.is_none());
        assert_eq!(args.steamclient.unwrap(), PathBuf::from("steamclient.so"));
        assert_eq!(args.steamui.unwrap(), PathBuf::from("steamui.so"));
    }

    #[test]
    fn args_reject_arch_with_explicit_patterns() {
        let err = Args::parse([
            "--arch".to_owned(),
            "x86_64".to_owned(),
            "--patterns".to_owned(),
            "res/patterns/x86_64.toml".to_owned(),
            "--steamclient".to_owned(),
            "steamclient.so".to_owned(),
        ])
        .unwrap_err();

        assert!(err.contains("--arch and --patterns cannot be used together"));
    }
}
