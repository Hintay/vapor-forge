use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use vapor_forge_targets::checks::{self, scan_coverage};
use vapor_forge_targets::elf::ElfImage;
use vapor_forge_targets::identity;
use vapor_forge_targets::image::Image;
use vapor_forge_targets::macho::{is_macho, MachCpu};
use vapor_forge_targets::recipe::{Locate, Table};
use vapor_forge_targets::registry::{
    parse_toml_patterns, parse_toml_table, Architecture, FollowMode, PatternVariantLookup,
    RuntimePatternEntry, SteamBinaryFamily, TableTarget, TargetRegistry,
};
use vapor_forge_targets::scan::{
    scan_code, CodeArch, CodeView, ModuleScanReport, PatternRef, PatternScanEntry,
};
use vapor_forge_targets::unix;
use vapor_forge_targets::unix::proxy_abi;
use vapor_forge_targets::user_stats_abi;

fn main() {
    if let Err(error) = run() {
        eprintln!("vapor-forge-target-scan: {error}");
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
    "usage: vapor-forge-target-scan [--arch linux-x86|linux-x86_64|linux-arm64|macos-arm64|macos-x86_64|windows-x86_64] [--patterns HOTFIX] [--steamclient PATH] [--steamui PATH]".to_owned()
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
    let mut data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if patterns.architecture == Some(Architecture::MacosX86_64) && is_macho(&data) {
        data = vapor_forge_targets::macho::select_slice(&data, MachCpu::X86_64)
            .map_err(|error| format!("{}: {error}", path.display()))?
            .to_vec();
    }
    if data.starts_with(b"MZ") {
        return scan_pe_module(module, path, &data, patterns);
    }
    if patterns.architecture == Some(Architecture::Win64) {
        return Err(format!(
            "{}: --arch windows-x86_64 scans Windows DLLs only",
            path.display()
        ));
    }
    scan_recipe_module(module, path, &data, patterns)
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
        checks::accept(
            checks::Site::new(module, platform, &patterns.table),
            name,
            bytes,
            offset,
        )
        .is_some()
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
        if !identity::applies(module, name) {
            continue;
        }
        let label = format!("{name} identity");
        match identity::check(&image, module, name, code.vaddr + offset as u64) {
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
                "IClientUserStats game argument",
                targets
                    .user_stats_game_id
                    .as_ref()
                    .map(|argument| argument.declaration().to_owned()),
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
                    .map(|http| {
                        format!(
                            "start=0x{:x} host=0x{:x} path=0x{:x} body=0x{:x}/0x{:x} handler=0x{:x} job.request=0x{:x} job.response=0x{:x} status=0x{:x}",
                            http.start,
                            http.host,
                            http.path,
                            http.body_data,
                            http.body_size,
                            http.download_handler,
                            http.job_request,
                            http.job_response,
                            http.response_status
                        )
                    }),
            );
            report(
                "native delivery",
                targets.native_delivery.as_ref().map(|delivery| {
                    let site = &delivery.work_item_site;
                    format!(
                        "alloc=0x{:x} release=0x{:x} pool=0x{:x} timer_vtable=0x{:x} size=0x{:x} vptrs={:x?} refs=0x{:x} sentinels={:x?} add=0x{:x}",
                        delivery.packet_alloc,
                        delivery.packet_release,
                        site.pool_slot,
                        site.timer_vtable,
                        site.item_size,
                        site.timer_vptr_offsets,
                        site.refcount_offset,
                        site.sentinel_offsets,
                        site.add_work_item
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

/// Resolve every target of a Mach-O library or an ELF and check each
/// resolved body with the check of its platform.
fn scan_recipe_module(
    module: &str,
    path: &Path,
    data: &[u8],
    patterns: &PatternSet,
) -> Result<bool, String> {
    let code = CodeView::from_file(data)?;
    let platform = match (is_macho(data), code.arch) {
        (true, CodeArch::X86_64) => Architecture::MacosX86_64,
        (true, _) => Architecture::MacosArm64,
        (false, CodeArch::X86_64) => Architecture::X86_64,
        (false, CodeArch::X86) => Architecture::X86,
        (false, _) => Architecture::LinuxArm64,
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
        match checks::check(
            checks::Site::new(module, platform, &patterns.table),
            name,
            code.bytes,
            offset,
        ) {
            Ok(()) => println!("  OK   {label}"),
            Err(error) => {
                failed = true;
                println!("  FAIL {label:<58} required ({error})");
            }
        }
    }
    let resolved_at = |name: &str| target(name).map(|offset| offset + code.vaddr as usize);
    if module == "steamclient" {
        failed |= scan_proxy_abi(data, code.vaddr, resolved.iter().copied());
        if code.arch == CodeArch::Arm64 {
            // GOT entries resolve through the image's RELATIVE relocations;
            // Mach-O code reaches its globals directly.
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
            failed |= scan_arm64_steamclient_layouts(data, &code, &resolved_at, &got);
        } else {
            failed |= scan_x86_steamclient_layouts(data, &code, &resolved_at);
        }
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
    data: &[u8],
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
            work_item_site::decode_for(CodeArch::Arm64, base, bytes, site, got)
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
            env_writer::decode_abi_for(CodeArch::Arm64, bytes, writer - base)
                .map(|abi| format!("{abi:?}"))
                .ok_or_else(|| "neither three nor five parameters".to_owned()),
        );
    }
    if let Some(loader) = resolved_at("LoadDepotDecryptionKey") {
        report(
            "LoadDepotDecryptionKey key buffer calls",
            depot_key_loader::decode_for(CodeArch::Arm64, base, bytes, loader)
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
        "CUserStats current IPC AppID resolver",
        current_app_adapter(data, code).and_then(|offset| {
            current_app_site(vapor_forge_targets::unix::current_app::arm64::resolve(
                bytes, code.vaddr, offset, got,
            ))
        }),
    );
    report(
        "CHTTPRequestJob request layout",
        http::decode_for(CodeArch::Arm64, bytes, &code.function_starts)
            .map(|request| {
                format!(
                    "job.request=0x{:x} host=0x{:x} path=0x{:x} body=0x{:x}/0x{:x} handler=0x{:x}",
                    request.job_request,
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

/// Decode the x86 steamclient layouts exactly as the runtime of the same
/// width does.
fn scan_x86_steamclient_layouts(
    data: &[u8],
    code: &CodeView<'_>,
    resolved_at: &dyn Fn(&str) -> Option<usize>,
) -> bool {
    use vapor_forge_targets::unix::{engine_work_item_site, env_writer, http};
    use vapor_forge_targets::{appinfo_cache, depot_key_loader, work_item_site};
    let base = code.vaddr as usize;
    let bytes = code.bytes;
    let bits = u32::from(code.arch.bits());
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
            work_item_site::decode_for(x86_arch(bits), base, bytes, site, &|_| None)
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
            env_writer::decode_abi_for(x86_arch(bits), bytes, writer - base)
                .map(|abi| format!("{abi:?}"))
                .ok_or_else(|| "neither three nor five parameters".to_owned()),
        );
    }
    if let Some(loader) = resolved_at("LoadDepotDecryptionKey") {
        report(
            "LoadDepotDecryptionKey key buffer calls",
            depot_key_loader::decode_for(x86_arch(bits), base, bytes, loader)
                .map(|calls| {
                    format!(
                        "ensure_capacity=0x{:x} seek_put=0x{:x}",
                        calls.ensure_capacity, calls.seek_put
                    )
                })
                .map_err(str::to_owned),
        );
    }
    let engine = engine_work_item_site::discover(bits, base, bytes);
    // 32-bit builds reach the lookup from the license cache rebuild
    // `RemoveSiteLicenses` ends with, as their runtime does.
    let lookup = if bits == 32 {
        resolved_at("CUser::RemoveSiteLicenses")
            .ok_or_else(|| "RemoveSiteLicenses is unresolved".to_owned())
            .and_then(|remove| {
                appinfo_cache::decode(bits, base, bytes, remove).map_err(str::to_owned)
            })
    } else {
        Image::parse(data).and_then(|image| appinfo_cache::locate_by_scopes(&image))
    };
    report(
        "app-info lookup (MarkUnknownEntries)",
        lookup.and_then(|lookup| {
            // As at runtime: a lookup that names its engine slot must name
            // the work-item engine's; PIC code reaches it through a register
            // and names none.
            let engine_slot = engine
                .as_ref()
                .map_err(|&error| error.to_owned())?
                .site
                .engine_slot;
            if lookup.engine_slot.is_some_and(|slot| slot != engine_slot) {
                return Err("the cache is not on the work-item engine slot".to_owned());
            }
            Ok(format!(
                "lookup=0x{:x} cache=0x{:x} flag=0x{:x} tree={:?}",
                lookup.get_app_info, lookup.cache_offset, lookup.unknown_flag, lookup.tree
            ))
        }),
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
        "CUserStats current IPC AppID resolver",
        current_app_adapter(data, code).and_then(|offset| {
            current_app_site(vapor_forge_targets::unix::current_app::resolve(
                bytes, code.vaddr, offset, bits,
            ))
        }),
    );
    report(
        "CHTTPRequestJob request layout",
        http::decode_for(x86_arch(bits), bytes, &code.function_starts)
            .map(|request| {
                format!(
                    "job.request=0x{:x} host=0x{:x} path=0x{:x} body=0x{:x}/0x{:x} handler=0x{:x}",
                    request.job_request,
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

/// Offset in `code` of the `CUserStats::IndicateAchievementProgress` adapter,
/// whose fallback to the calling pipe's AppID the runtime resolver reads.
fn current_app_adapter(data: &[u8], code: &CodeView<'_>) -> Result<usize, String> {
    let (function, _) = Image::parse(data)?.implementation(
        "CUserStats",
        "IClientUserStats",
        "IndicateAchievementProgress",
    )?;
    function
        .checked_sub(code.vaddr)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or_else(|| format!("adapter 0x{function:x} is outside the code"))
}

fn current_app_site(
    site: Option<vapor_forge_targets::unix::current_app::CurrentAppSite>,
) -> Result<String, String> {
    site.map(|site| {
        format!(
            "engine-slot=0x{:x} helper=+0x{:x}",
            site.engine_slot, site.helper
        )
    })
    .ok_or_else(|| "no unique validated helper site".to_owned())
}

/// The IPC calling conventions the runtime assumes, read from the proxy
/// wrappers, and no `IClient*` target resolved to its public wrapper.
/// `resolved` gives code offsets from `code_vaddr`.
fn scan_proxy_abi<'n>(
    data: &[u8],
    code_vaddr: u64,
    resolved: impl Iterator<Item = (&'n str, usize)>,
) -> bool {
    let image = match Image::parse(data) {
        Ok(image) => image,
        Err(error) => {
            println!("  FAIL {:<58} required ({error})", "IPC proxy wrappers");
            return true;
        }
    };
    let mut failed = false;
    let mut report = |label: &str, result: Result<String, String>| match result {
        Ok(detail) => println!("  OK   {label:<58} {detail}"),
        Err(error) => {
            failed = true;
            println!("  FAIL {label:<58} required ({error})");
        }
    };
    report(
        "IClientConfigStore uint64 wrapper ABI",
        proxy_abi::config_store_uint64(&image),
    );
    report(
        "IClientUserStats game argument",
        user_stats_abi::decode(&image).map(|argument| argument.declaration().to_owned()),
    );
    let resolved = resolved
        .map(|(name, offset)| (name, code_vaddr + offset as u64))
        .collect::<Vec<_>>();
    let collisions = proxy_abi::public_wrapper_collisions(&image, &resolved);
    for (target, interface, slot) in &collisions {
        let method = target.rsplit("::").next().unwrap_or(target);
        println!(
            "  FAIL {target:<58} is the public {interface}::{method} wrapper (slot {slot}); \
             find the implementation with vapor-forge-image-query --impl CLASS:{interface}::{method}"
        );
    }
    if collisions.is_empty() {
        report("IClient public wrapper check", Ok("none".to_owned()));
    }
    failed || !collisions.is_empty()
}

/// The x86 instruction set of a `bits`-bit build.
fn x86_arch(bits: u32) -> CodeArch {
    if bits == 64 {
        CodeArch::X86_64
    } else {
        CodeArch::X86
    }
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
