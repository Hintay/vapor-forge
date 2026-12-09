use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use vapor_forge_targets::elf::{ElfImage, ExecutableSegment};
use vapor_forge_targets::image::Image;
use vapor_forge_targets::macho::is_macho;
use vapor_forge_targets::recipe::{Locate, Table};
use vapor_forge_targets::registry::{
    parse_toml_patterns, parse_toml_table, Architecture, FollowMode, PatternVariantLookup,
    RuntimePatternEntry, SteamBinaryFamily, TableTarget, TargetRegistry,
};
use vapor_forge_targets::scan::{
    scan_code, CodeView, ModuleScanReport, PatternRef, PatternScanEntry,
};
use vapor_forge_targets::unix;
use vapor_forge_targets::unix::checks::{
    self, scan_coverage,
    x86::report::{
        scan_config_store_uint64_wrapper_abi, scan_cuser_stats_adapters,
        scan_steamclient32_layouts, scan_steamclient64_layouts, scan_steamui32_layouts,
        scan_steamui64_layouts, scan_user_stats_wrapper_abi,
    },
    x86::Isa,
};
use vapor_forge_targets::unix::vtable_scan::{self, ElfClass};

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
    arch: Option<Architecture>,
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
                    arch = Some(parse_arch(&next_value(&mut args, "--arch")?)?);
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

/// `--arch` scans a target file from the source tree as it stands;
/// `--patterns` scans a hotfix over the shipped table of the platform it
/// names; neither scans the shipped table of this host.
fn usage() -> String {
    "usage: vapor-forge-pattern-scan [--arch linux-x86|linux-x86_64|linux-arm64|macos-arm64|windows-x86_64] [--patterns HOTFIX] [--steamclient PATH] [--steamui PATH]".to_owned()
}

/// The target file `--arch` names.
fn parse_arch(value: &str) -> Result<Architecture, String> {
    Architecture::from_name(value).map_err(|_| format!("unsupported --arch {value:?}\n{}", usage()))
}

fn target_file_path(architecture: Architecture) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../res/targets")
        .join(format!("{}.toml", architecture.as_str()))
}

struct PatternSet {
    source: String,
    /// The shapes of every pattern-located target, by module and name.
    entries: Vec<ScanEntry>,
    /// Every target and how it is located, in dependency order.
    table: Table,
    /// The targets a hotfix changes.
    hotfix: Vec<String>,
    /// The architecture `--arch` names.
    architecture: Option<Architecture>,
    /// What a Windows DLL is scanned with.
    windows: WindowsTable,
}

/// The table a Windows DLL is scanned with.
enum WindowsTable {
    /// The shipped table, compiled into the scanner.
    Shipped,
    Hotfix(TargetRegistry),
    /// The target file from the source tree, as it stands.
    File(TargetRegistry),
    /// The scan names no Windows table.
    Unavailable(String),
}

impl PatternSet {
    fn load(args: &Args) -> Result<Self, String> {
        if let Some(path) = args.patterns.as_deref() {
            let text = std::fs::read_to_string(path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let registry = TargetRegistry::from_hotfix_text_any_family(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let mut set = Self::from_registry(&registry, format!("hotfix={}", path.display()))?;
            set.windows = match TargetRegistry::from_hotfix_text(&text, WIN64) {
                Ok(registry) => WindowsTable::Hotfix(registry),
                Err(error) => WindowsTable::Unavailable(format!("{}: {error}", path.display())),
            };
            return Ok(set);
        }

        if let Some(arch) = args.arch {
            let path = target_file_path(arch);
            let mut set = Self::load_file(
                &path,
                arch,
                format!("arch={} {}", arch.as_str(), path.display()),
            )?;
            set.architecture = Some(arch);
            set.windows = if arch == Architecture::Win64 {
                let text = std::fs::read_to_string(&path)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                let registry = TargetRegistry::from_table_text(&text, arch)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                WindowsTable::File(registry)
            } else {
                WindowsTable::Unavailable(format!("--arch {} is not Windows", arch.as_str()))
            };
            return Ok(set);
        }

        let architecture = Architecture::current()
            .ok_or("this host has no shipped target file; use --arch or --patterns")?;
        Self::from_registry(
            &TargetRegistry::embedded_any_family(architecture),
            "embedded patterns".to_owned(),
        )
    }

    /// The effective table of `registry`, every family's shapes included.
    fn from_registry(registry: &TargetRegistry, source: String) -> Result<Self, String> {
        let table = registry.table()?;
        let mut entries = Vec::new();
        for entry in table.entries() {
            if entry.locate != Locate::Pattern {
                continue;
            }
            let lookup = registry
                .get(&entry.name)
                .ok_or_else(|| format!("{} has no pattern", entry.name))?;
            entries.extend(
                lookup
                    .variants()
                    .map(|variant| ScanEntry::from_variant(&entry.name, variant)),
            );
        }
        entries.sort_by(|a, b| a.module.cmp(&b.module).then_with(|| a.name.cmp(&b.name)));
        let hotfix = ["steamclient", "steamui"]
            .into_iter()
            .flat_map(|module| registry.hotfix_names(module))
            .map(str::to_owned)
            .collect();
        Ok(Self {
            source,
            entries,
            table,
            hotfix,
            architecture: None,
            windows: WindowsTable::Shipped,
        })
    }

    /// A complete target file for `architecture`.
    fn load_file(path: &Path, architecture: Architecture, source: String) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let mut entries: Vec<_> = parse_toml_patterns(&text)?
            .into_iter()
            .map(ScanEntry::from)
            .collect();
        entries.sort_by(|a, b| a.module.cmp(&b.module).then_with(|| a.name.cmp(&b.name)));
        let table = parse_toml_table(&text, architecture)?;
        Ok(Self {
            source,
            entries,
            table,
            hotfix: Vec::new(),
            architecture: None,
            windows: WindowsTable::Shipped,
        })
    }

    /// Every pattern variant of `module`, in file order.
    fn module_variants(&self, module: &str) -> Result<Vec<PatternRef<'_>>, String> {
        let variants: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| entry.module == module)
            .map(PatternRef::from)
            .collect();
        if variants.is_empty()
            && !self
                .table
                .entries()
                .iter()
                .any(|entry| entry.module == module)
        {
            return Err(format!(
                "no patterns for module {module:?} in {}",
                self.source
            ));
        }
        Ok(variants)
    }

    /// The marker of a target a hotfix changes.
    fn marker(&self, name: &str) -> &'static str {
        if self.hotfix.iter().any(|changed| changed == name) {
            " hotfix"
        } else {
            ""
        }
    }
}

struct ScanEntry {
    name: String,
    pattern: String,
    follow: FollowMode,
    callee_pattern: Option<String>,
    family: Option<SteamBinaryFamily>,
    module: String,
}

impl<'a> From<&'a ScanEntry> for PatternRef<'a> {
    fn from(entry: &'a ScanEntry) -> Self {
        Self {
            name: &entry.name,
            pattern: &entry.pattern,
            follow: entry.follow,
            callee_pattern: entry.callee_pattern.as_deref(),
            family: entry.family,
            module: &entry.module,
        }
    }
}

impl ScanEntry {
    fn from_variant(name: &str, variant: PatternVariantLookup<'_>) -> Self {
        let family = match variant {
            PatternVariantLookup::Embedded(entry) => entry.family,
            PatternVariantLookup::Runtime(entry) => entry.family,
        };
        Self {
            name: name.to_owned(),
            pattern: variant.pattern().to_owned(),
            follow: variant.follow(),
            callee_pattern: variant.callee_pattern().map(str::to_owned),
            family,
            module: variant.module().to_owned(),
        }
    }
}

impl From<(String, RuntimePatternEntry)> for ScanEntry {
    fn from((name, entry): (String, RuntimePatternEntry)) -> Self {
        Self {
            name,
            pattern: entry.pattern,
            follow: entry.follow,
            callee_pattern: entry.callee_pattern,
            family: entry.family,
            module: entry.module,
        }
    }
}

fn scan_module(module: &str, path: &Path, patterns: &PatternSet) -> Result<bool, String> {
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if data.starts_with(b"MZ") {
        return scan_pe_module(module, path, &data, patterns);
    }
    if patterns.architecture == Some(Architecture::Win64) {
        return Err(format!(
            "{}: --arch windows-x86_64 scans Windows DLLs only",
            path.display()
        ));
    }
    if is_macho(&data) || ElfImage::parse(&data).is_ok_and(|image| image.is_aarch64()) {
        return scan_arm64_module(module, path, &data, patterns);
    }
    let segment = executable_segment(&data)?;
    let variants = patterns.module_variants(module)?;

    println!(
        "{}: {} source={} text_file_off=0x{:x} text_vaddr=0x{:x} text_size=0x{:x}",
        module,
        path.display(),
        patterns.source,
        segment.file_offset,
        segment.vaddr,
        segment.bytes.len()
    );

    let code = CodeView::from_file(&data)?;
    let (platform, isa) = match segment.elf_class {
        ElfClass::Elf64 => (Architecture::X86_64, Isa::X86_64),
        ElfClass::Elf32 => (Architecture::X86, Isa::X86),
    };
    let report = resolve_and_report(module, path, &data, &code, platform, &variants, patterns)?;
    let mut failed = report.failure_count() > 0;
    failed |= scan_identity(module, &data, &code, &report)?;
    let resolved: HashMap<_, _> = resolved_targets(&report).collect();

    if module == "steamclient" {
        failed |= scan_engine_work_item_layout(&data, &segment);
        failed |= scan_public_wrapper_collisions(path, segment.vaddr, &resolved);
        if isa == Isa::X86_64 {
            failed |= scan_appinfo_lookup(&data, &segment);
        }
        failed |= match isa {
            Isa::X86_64 => scan_steamclient64_layouts(segment.bytes, segment.vaddr, &resolved),
            Isa::X86 => scan_steamclient32_layouts(segment.bytes, segment.vaddr, &resolved),
        };
        failed |= scan_config_store_uint64_wrapper_abi(path);
        failed |= scan_user_stats_wrapper_abi(path, &data);
        failed |= scan_cuser_stats_adapters(path, segment.bytes, segment.vaddr, isa);
    } else if module == "steamui" {
        failed |= match isa {
            Isa::X86_64 => scan_steamui64_layouts(segment.bytes, segment.vaddr, &resolved),
            Isa::X86 => scan_steamui32_layouts(segment.bytes, segment.vaddr, &resolved),
        };
    }
    failed |= scan_coverage(module, platform, &variants);
    failed |= scan_recipe_coverage(module, platform, patterns);
    println!();

    Ok(failed)
}

/// Resolve every pattern group and every recipe of `module` against the
/// image and print one line per target, by name. Several matches of one
/// pattern are settled by the entry's registered body check, the rule
/// the runtime and the CDN gate share; a recipe's address must pass it.
fn resolve_and_report(
    module: &str,
    path: &Path,
    data: &[u8],
    code: &CodeView<'_>,
    platform: Architecture,
    variants: &[PatternRef<'_>],
    patterns: &PatternSet,
) -> Result<ModuleScanReport, String> {
    let accept = |bytes: &[u8], name: &str, offset: usize| {
        checks::find(module, platform, name)
            .is_some_and(|check| check.accept(bytes, offset).is_some())
    };
    let mut report = scan_code(module, path, code, variants, Some(&accept))?;
    let located = locate_recipes(module, data, code, platform, patterns, &report)?;
    let recipes: Vec<&str> = located.iter().map(|entry| entry.name.as_str()).collect();
    let recipes: Vec<String> = recipes.into_iter().map(str::to_owned).collect();
    report.entries.extend(located);
    report.entries.sort_by(|a, b| a.name.cmp(&b.name));
    for entry in &report.entries {
        let by_recipe = recipes.contains(&entry.name);
        match entry.target_offset {
            Some(offset) => {
                print!(
                    "  OK   {:<58} text+0x{:x} va=0x{:x}",
                    entry.name,
                    offset,
                    code.vaddr + offset as u64,
                );
                if by_recipe {
                    print!(" recipe");
                    if entry.match_count > 1 {
                        print!(" copies={}", entry.match_count);
                    }
                } else {
                    print!(" hits={}", entry.match_count);
                }
                if entry.variant_count > 1 {
                    print!(
                        " variant={}/{}",
                        entry.variant_index + 1,
                        entry.variant_count
                    );
                }
                println!("{}", patterns.marker(&entry.name));
            }
            None if by_recipe => println!(
                "  {:<4} {:<58} recipe required ({}){}",
                entry.status.label(),
                entry.name,
                entry.error.as_deref().unwrap_or_default(),
                patterns.marker(&entry.name)
            ),
            None => println!(
                "  {:<4} {:<58} hits={} required ({}){}",
                entry.status.label(),
                entry.name,
                entry.match_count,
                entry.error.as_deref().unwrap_or_default(),
                patterns.marker(&entry.name)
            ),
        }
    }
    Ok(report)
}

/// The targets the table's recipes locate in `module`, each checked by its
/// check, as report entries. A recipe reading a pattern-located
/// target reads the address `scanned` resolved it to.
fn locate_recipes(
    module: &str,
    data: &[u8],
    code: &CodeView<'_>,
    platform: Architecture,
    patterns: &PatternSet,
    scanned: &ModuleScanReport,
) -> Result<Vec<PatternScanEntry>, String> {
    let pattern_address = |name: &str| {
        let entry = scanned
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or_else(|| format!("{name} has no pattern"))?;
        entry
            .target_offset
            .map(|offset| code.vaddr + offset as u64)
            .ok_or_else(|| format!("{name} is unresolved"))
    };
    unix::scan_recipes(
        module,
        data,
        code,
        platform,
        &patterns.table,
        &pattern_address,
    )
}

/// Report every recipe target of `module` that has no check.
/// Returns true when any is missing.
fn scan_recipe_coverage(module: &str, platform: Architecture, patterns: &PatternSet) -> bool {
    let mut failed = false;
    for entry in patterns
        .table
        .entries()
        .iter()
        .filter(|entry| entry.module == module && matches!(entry.locate, Locate::Recipe(_)))
    {
        if !checks::has_check(module, platform, &entry.name) {
            println!("  FAIL {:<58} required (no check registered)", entry.name);
            failed = true;
        }
    }
    failed
}

/// Check the identity of every resolved target that has an identity check,
/// as the runtime does. Returns true when any fails.
fn scan_identity(
    module: &str,
    data: &[u8],
    code: &CodeView<'_>,
    report: &ModuleScanReport,
) -> Result<bool, String> {
    let image = Image::parse(data)?;
    let mut failed = false;
    for (name, offset) in resolved_targets(report) {
        if !unix::identity::applies(module, name) {
            continue;
        }
        let label = format!("{name} identity");
        match unix::identity::check(&image, module, name, code.vaddr + offset as u64) {
            Ok(detail) => println!("  OK   {label:<58} {detail}"),
            Err(error) => {
                failed = true;
                println!("  FAIL {label:<58} required ({error})");
            }
        }
    }
    Ok(failed)
}

/// Resolved entries of a report, in pattern order.
fn resolved_targets(report: &ModuleScanReport) -> impl Iterator<Item = (&str, usize)> {
    report
        .entries
        .iter()
        .filter_map(|entry| Some((entry.name.as_str(), entry.target_offset?)))
}

/// The Windows table the scanner locates a DLL's targets with.
const WIN64: TableTarget = TableTarget {
    architecture: Architecture::Win64,
    binary_family: SteamBinaryFamily::Ordinary,
};

/// Locate every target of a Windows module through `windows`, which
/// checks each one, and report it. Fails when a target is not located.
fn scan_pe_module(
    module: &str,
    path: &Path,
    data: &[u8],
    patterns: &PatternSet,
) -> Result<bool, String> {
    use vapor_forge_targets::msvc_vtable::PeImage;
    use vapor_forge_targets::windows::Analysis;

    let image = PeImage::from_file(data).map_err(|error| format!("{}: {error}", path.display()))?;
    let analysis = Analysis::new(&image)?;
    let shipped;
    let (registry, source) = match &patterns.windows {
        WindowsTable::Hotfix(registry) | WindowsTable::File(registry) => {
            (registry, patterns.source.as_str())
        }
        WindowsTable::Shipped => {
            shipped = TargetRegistry::embedded_for_target(WIN64);
            (&shipped, "shipped windows-x86_64")
        }
        WindowsTable::Unavailable(reason) => {
            return Err(format!("{}: no Windows table ({reason})", path.display()));
        }
    };
    println!(
        "{}: {} source={source} arch=x86_64 PE",
        module,
        path.display(),
    );
    let mut failed = false;
    let mut report = |name: &str, located: Result<String, &String>| match located {
        Ok(detail) => println!("  OK   {name:<58} {detail}"),
        Err(error) => {
            failed = true;
            println!("  FAIL {name:<58} required ({error})");
        }
    };
    let rva = |rva: &u32| format!("rva=0x{rva:x}");
    match module {
        "steamui" => {
            let targets = analysis.resolve_steamui(registry);
            for (name, located) in targets.functions.iter() {
                report(name, located.as_ref().map(rva));
            }
            report(
                "RepeatedField<uint32>",
                targets
                    .repeated_field
                    .as_ref()
                    .map(|field| format!("add=0x{:x} reserve=0x{:x}", field.add, field.reserve)),
            );
            report(
                "CHTMLWindow",
                targets
                    .html_window
                    .as_ref()
                    .map(|window| format!("execute_js=0x{:x}", window.execute_javascript)),
            );
        }
        _ => {
            let targets = analysis.resolve(registry);
            for (name, located) in targets.functions.iter() {
                report(name, located.as_ref().map(rva));
            }
            report(
                "CNetPacket::Init layout",
                targets
                    .cnet_packet_init
                    .as_ref()
                    .map(|(_, fields)| format!("{fields:?}")),
            );
            report(
                "LoadDepotDecryptionKey calls",
                targets.load_depot_key.as_ref().map(|(_, calls)| {
                    format!(
                        "ensure_capacity=0x{:x} seek_put=0x{:x}",
                        calls.ensure_capacity, calls.seek_put
                    )
                }),
            );
            report(
                "current pipe AppID",
                targets.current_app.as_ref().map(|site| {
                    format!("engine=0x{:x} helper=0x{:x}", site.engine_slot, site.helper)
                }),
            );
            report(
                "proxy vtables",
                targets.proxy_vtables.as_ref().map(|vtables| {
                    format!(
                        "user=0x{:x} stats=0x{:x} config=0x{:x}",
                        vtables.user, vtables.stats, vtables.config_store
                    )
                }),
            );
            report(
                "app-info lookup",
                targets
                    .app_info
                    .as_ref()
                    .map(|lookup| format!("{lookup:x?}")),
            );
            report(
                "cloud HTTP",
                targets
                    .cloud_http
                    .as_ref()
                    .map(|http| format!("start=0x{:x}", http.start)),
            );
            report(
                "native delivery",
                targets.native_delivery.as_ref().map(|delivery| {
                    format!(
                        "alloc=0x{:x} release=0x{:x}",
                        delivery.packet_alloc, delivery.packet_release
                    )
                }),
            );
        }
    }
    for (name, copies) in analysis.check_copies(module, registry) {
        report(
            &name,
            copies
                .as_ref()
                .map(|copies| format!("equivalent copies={copies}")),
        );
    }
    Ok(failed)
}

/// Resolve every pattern against an arm64 library (the arm64 slice of a
/// Mach-O file, or an AArch64 ELF) and check each resolved body with its
/// arm64 check.
fn scan_arm64_module(
    module: &str,
    path: &Path,
    data: &[u8],
    patterns: &PatternSet,
) -> Result<bool, String> {
    let code = CodeView::from_file(data)?;
    let platform = if is_macho(data) {
        Architecture::MacosArm64
    } else {
        Architecture::LinuxArm64
    };
    let variants = patterns.module_variants(module)?;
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
    let report = resolve_and_report(module, path, data, &code, platform, &variants, patterns)?;
    let mut failed = report.failure_count() > 0;
    failed |= scan_identity(module, data, &code, &report)?;
    let resolved: Vec<_> = resolved_targets(&report).collect();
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
        match vapor_forge_targets::cnet_packet::decode_api_for(code.arch, code.bytes, alloc, init, release) {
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
        let label = checks::table(module, platform)
            .iter()
            .find(|check| check.name == name)
            .map_or(Cow::Borrowed(name), |check| check.label());
        match checks::check(module, platform, name, code.bytes, offset) {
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
    failed |= scan_coverage(module, platform, &variants);
    failed |= scan_recipe_coverage(module, platform, patterns);
    println!();
    Ok(failed)
}

/// Decode the arm64 steamclient layouts exactly as the runtime does, from
/// the resolved functions and the image. `resolved_at` gives an address in
/// the image's address space.
fn scan_arm64_steamclient_layouts(
    code: &CodeView<'_>,
    resolved_at: &dyn Fn(&str) -> Option<usize>,
    got: vapor_forge_targets::arm64::GotReader<'_>,
) -> bool {
    use vapor_forge_targets::unix::{engine_work_item_site, env_writer, http};
    use vapor_forge_targets::{appinfo_cache, depot_key_loader, work_item_site};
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
    let engine = engine_work_item_site::arm64::discover(base, bytes, got);
    report(
        "app-info lookup (MarkUnknownEntries)",
        appinfo_cache::arm64::locate_by_scopes(base, bytes, &code.function_starts, got).and_then(
            |lookup| {
                if engine.as_ref().ok().map(|found| found.site.engine_slot) != lookup.engine_slot {
                    return Err("the cache is not on the work-item engine slot".to_owned());
                }
                Ok(format!(
                    "lookup=0x{:x} cache=0x{:x} flag=0x{:x} tree={:?}",
                    lookup.get_app_info, lookup.cache_offset, lookup.unknown_flag, lookup.tree
                ))
            },
        ),
    );
    report(
        "CSteamEngine work-item queue and allocator",
        engine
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
    let result = vapor_forge_targets::unix::engine_work_item_site::discover(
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
    let located = Image::parse(data)
        .and_then(|image| vapor_forge_targets::appinfo_cache::locate_by_scopes(&image));
    let lookup = match located {
        Ok(lookup) => lookup,
        Err(error) => {
            println!("  FAIL {label:<58} required ({error})");
            return true;
        }
    };
    let engine = vapor_forge_targets::unix::engine_work_item_site::discover(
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
/// An `IClient*` target must be the implementation, except an
/// `IClient*Map::` target, which names the IPC proxy wrapper on purpose.
fn requires_interface_implementation(name: &str) -> bool {
    name.split("::")
        .next()
        .is_some_and(|class| class.starts_with("IClient") && !class.ends_with("Map"))
}

fn executable_segment(data: &[u8]) -> Result<ExecutableSegment<'_>, String> {
    ElfImage::parse(data)?.largest_executable_segment()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arch_names() {
        assert_eq!(parse_arch("linux-x86").unwrap(), Architecture::X86);
        assert_eq!(parse_arch("linux-x86_64").unwrap(), Architecture::X86_64);
        assert_eq!(parse_arch("linux-arm64").unwrap(), Architecture::LinuxArm64);
        assert_eq!(parse_arch("macos-arm64").unwrap(), Architecture::MacosArm64);
        assert!(parse_arch("x86_64").is_err());
        assert_eq!(parse_arch("windows-x86_64").unwrap(), Architecture::Win64);
    }

    #[test]
    fn args_accept_arch_and_modules() {
        let args = Args::parse([
            "--arch".to_owned(),
            "linux-x86_64".to_owned(),
            "--steamclient".to_owned(),
            "steamclient.so".to_owned(),
            "--steamui".to_owned(),
            "steamui.so".to_owned(),
        ])
        .unwrap();

        assert_eq!(args.arch, Some(Architecture::X86_64));
        assert!(args.patterns.is_none());
        assert_eq!(args.steamclient.unwrap(), PathBuf::from("steamclient.so"));
        assert_eq!(args.steamui.unwrap(), PathBuf::from("steamui.so"));
    }

    #[test]
    fn args_reject_arch_with_explicit_patterns() {
        let err = Args::parse([
            "--arch".to_owned(),
            "linux-x86_64".to_owned(),
            "--patterns".to_owned(),
            "res/targets/linux-x86_64.toml".to_owned(),
            "--steamclient".to_owned(),
            "steamclient.so".to_owned(),
        ])
        .unwrap_err();

        assert!(err.contains("--arch and --patterns cannot be used together"));
    }
}
