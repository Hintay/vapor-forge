use std::path::PathBuf;

use serde_json::json;
use vapor_forge_targets::unix::vtable_scan::{scan_image, DEFAULT_INTERFACES};

fn main() {
    if let Err(error) = run() {
        eprintln!("vapor-forge-vtable-scan: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse(std::env::args().skip(1))?;
    let interfaces = args.interfaces();
    let mut reports = Vec::new();
    let mut checks_failed = false;

    for path in &args.paths {
        let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        if bytes.starts_with(b"MZ") {
            if let Some(patterns) = &args.patterns {
                print_patterns(path, &bytes, patterns, interfaces.as_deref())?;
            } else if args.checks {
                checks_failed |= print_checks(path, &bytes)?;
            } else {
                print_pe(path, &bytes, interfaces.as_deref(), &shipped())?;
            }
            continue;
        }
        let image = vapor_forge_targets::image::Image::parse(&bytes)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let report = scan_image(&image, &path.display().to_string(), interfaces.as_deref());
        if report
            .interfaces
            .iter()
            .any(|interface| interface.name == "IClientConfigStore")
        {
            vapor_forge_targets::unix::vtable_scan::validate_config_store_uint64_abi(
                &image, &report,
            )
            .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        reports.push(report);
    }

    if args.json {
        print_json(&reports)?;
    } else {
        print_text(&reports);
    }

    if checks_failed {
        return Err("a check does not accept exactly one function".to_owned());
    }
    Ok(())
}

#[derive(Debug)]
struct Args {
    json: bool,
    /// For a Windows DLL, how many functions each target check accepts.
    checks: bool,
    /// A Windows hotfix to resolve the DLL's targets with.
    patterns: Option<PathBuf>,
    all: bool,
    interfaces: Vec<String>,
    paths: Vec<PathBuf>,
}

impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut json = false;
        let mut checks = false;
        let mut patterns = None;
        let mut all = false;
        let mut interfaces = Vec::new();
        let mut paths = Vec::new();
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--json" => json = true,
                "--checks" => checks = true,
                "--patterns" => {
                    patterns = Some(PathBuf::from(next_value(&mut args, "--patterns")?))
                }
                "--all" => all = true,
                "--interface" | "-i" => {
                    interfaces.push(next_value(&mut args, "--interface")?);
                }
                "-h" | "--help" => return Err(usage()),
                other if other.starts_with('-') => {
                    return Err(format!("unknown argument {other:?}\n{}", usage()));
                }
                path => paths.push(PathBuf::from(path)),
            }
        }

        if checks && patterns.is_some() {
            return Err(format!(
                "--checks and --patterns cannot be used together\n{}",
                usage()
            ));
        }
        if all && !interfaces.is_empty() {
            return Err(format!(
                "--all and --interface cannot be used together\n{}",
                usage()
            ));
        }
        if paths.is_empty() {
            return Err(usage());
        }

        Ok(Self {
            json,
            checks,
            patterns,
            all,
            interfaces,
            paths,
        })
    }

    fn interfaces(&self) -> Option<Vec<String>> {
        if self.all {
            None
        } else if self.interfaces.is_empty() {
            Some(DEFAULT_INTERFACES.iter().map(|s| (*s).to_owned()).collect())
        } else {
            Some(self.interfaces.clone())
        }
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value\n{}", usage()))
}

fn usage() -> String {
    "usage: vapor-forge-vtable-scan [--json] [--checks | --patterns WINDOWS_X86_64_HOTFIX] [--all | -i IFACE ...] STEAMCLIENT_SO|STEAMCLIENT64_DLL..."
        .to_owned()
}

const WIN64: vapor_forge_targets::registry::TableTarget =
    vapor_forge_targets::registry::TableTarget {
        architecture: vapor_forge_targets::registry::Architecture::Win64,
        binary_family: vapor_forge_targets::registry::SteamBinaryFamily::Ordinary,
    };

/// The shipped Windows table.
fn shipped() -> vapor_forge_targets::registry::TargetRegistry {
    vapor_forge_targets::registry::TargetRegistry::embedded_for_target(WIN64)
}

/// Check a Windows hotfix against this DLL: every target it changes must
/// resolve and pass its check. Then report every target as the hotfix's
/// table resolves it.
fn print_patterns(
    path: &std::path::Path,
    bytes: &[u8],
    patterns: &std::path::Path,
    interfaces: Option<&[String]>,
) -> Result<(), String> {
    use vapor_forge_targets::msvc_vtable::PeImage;
    use vapor_forge_targets::registry::TargetRegistry;
    use vapor_forge_targets::windows::Analysis;

    let registry = TargetRegistry::with_hotfix(patterns, WIN64)?;
    let image =
        PeImage::from_file(bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    let analysis = Analysis::new(&image)?;
    let module = module_of(&analysis);
    let table = registry.table()?;
    let checked = analysis
        .check_hotfix(module, &registry)
        .map_err(|error| format!("{}: hotfix rejected: {error}", path.display()))?;
    println!("{}: {module} hotfix {}", path.display(), patterns.display());
    if checked.is_empty() {
        println!("  (changes no {module} target)");
    }
    for (name, function) in &checked {
        let by = match table.get(module, name).map(|entry| &entry.locate) {
            Some(vapor_forge_targets::recipe::Locate::Pattern) => "pattern",
            Some(vapor_forge_targets::recipe::Locate::Decoder { .. }) => "decoder",
            _ => "recipe",
        };
        match function {
            Some(rva) => println!("  OK   {name:58} 0x{rva:x} {by}"),
            None => println!("  OK   {name:58} decoded {by}"),
        }
    }
    drop(analysis);
    print_pe(path, bytes, interfaces, &registry)
}

/// For each target of this DLL, the functions its check accepts; a specific
/// check accepts exactly one. Leaf targets have no function entry to sweep.
/// Returns whether any check failed.
fn print_checks(path: &std::path::Path, bytes: &[u8]) -> Result<bool, String> {
    use vapor_forge_targets::msvc_vtable::PeImage;
    use vapor_forge_targets::recipe::Locate;
    use vapor_forge_targets::windows::Analysis;

    let image =
        PeImage::from_file(bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    let analysis = Analysis::new(&image)?;
    let module = module_of(&analysis);
    let registry = shipped();
    let table = registry.table()?;
    let mut names: Vec<&str> = table
        .entries()
        .iter()
        .filter(|entry| entry.module == module && !matches!(entry.locate, Locate::Decoder { .. }))
        .map(|entry| entry.name.as_str())
        .collect();
    names.sort_unstable();
    println!("{}: {module} checks", path.display());
    let mut failed = false;
    for name in names {
        if Analysis::is_leaf_target(name) {
            println!("  SKIP {name:58} leaf");
            continue;
        }
        match analysis.accepted_functions(module, name, &registry) {
            Ok(accepted) => {
                failed |= accepted.len() != 1;
                let status = if accepted.len() == 1 { "OK  " } else { "FAIL" };
                let listed: Vec<String> = accepted
                    .iter()
                    .take(6)
                    .map(|rva| format!("0x{rva:x}"))
                    .collect();
                println!(
                    "  {status} {name:58} accepted={} {}",
                    accepted.len(),
                    listed.join(" ")
                );
            }
            Err(error) => {
                failed = true;
                println!("  FAIL {name:58} {error}");
            }
        }
    }
    for (name, copies) in analysis.check_copies(module, &registry) {
        match copies {
            Ok(copies) => println!("  OK   {name:58} equivalent copies={copies}"),
            Err(error) => {
                failed = true;
                println!("  FAIL {name:58} {error}");
            }
        }
    }
    Ok(failed)
}

/// Text report for a Windows DLL: proxy slot names and every class that
/// implements each interface, with the implementation function per slot.
fn print_pe(
    path: &std::path::Path,
    bytes: &[u8],
    interfaces: Option<&[String]>,
    registry: &vapor_forge_targets::registry::TargetRegistry,
) -> Result<(), String> {
    use vapor_forge_targets::msvc_vtable::{base_class_offset, PeImage};
    use vapor_forge_targets::windows::Analysis;

    let image =
        PeImage::from_file(bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    let analysis = Analysis::new(&image)?;
    let vtables = analysis.vtables();
    println!("{}: PE64 vtables={}", path.display(), vtables.len());
    if module_of(&analysis) == "steamui" {
        print_steamui(&analysis, registry);
        return Ok(());
    }
    let targets = analysis.resolve(registry);
    let show = |name: &str, value: Result<String, &String>| match value {
        Ok(text) => println!("  target {name:52} {text}"),
        Err(error) => println!("  target {name:52} unresolved: {error}"),
    };
    fn rva(value: &Result<u32, String>) -> Result<String, &String> {
        value.as_ref().map(|rva| format!("0x{rva:x}"))
    }
    for (name, result) in targets.functions.iter() {
        show(name, rva(result));
    }
    show(
        "CNetPacket::Init layout",
        targets
            .cnet_packet_init
            .as_ref()
            .map(|(rva, fields)| format!("0x{rva:x} {fields:?}")),
    );
    show(
        "LoadDepotDecryptionKey calls",
        targets.load_depot_key.as_ref().map(|(rva, calls)| {
            format!(
                "0x{rva:x} ensure_capacity=0x{:x} seek_put=0x{:x}",
                calls.ensure_capacity, calls.seek_put
            )
        }),
    );
    show(
        "proxy vtables",
        targets.proxy_vtables.as_ref().map(|v| {
            format!(
                "user=0x{:x} stats=0x{:x} config=0x{:x}",
                v.user, v.stats, v.config_store
            )
        }),
    );
    show(
        "current pipe AppID",
        targets
            .current_app
            .as_ref()
            .map(|site| format!("engine=0x{:x} helper=0x{:x}", site.engine_slot, site.helper)),
    );
    show(
        "app-info lookup",
        targets
            .app_info
            .as_ref()
            .map(|lookup| format!("{lookup:x?}")),
    );
    show(
        "cloud HTTP",
        targets.cloud_http.as_ref().map(|http| format!("{http:x?}")),
    );
    show(
        "native delivery",
        targets.native_delivery.as_ref().map(|delivery| {
            format!(
                "alloc=0x{:x} release=0x{:x} {:?} {:x?}",
                delivery.packet_alloc,
                delivery.packet_release,
                delivery.packet,
                delivery.work_item_site
            )
        }),
    );
    let names: Vec<String> = match interfaces {
        Some(names) => names.to_vec(),
        None => vtables
            .iter()
            .filter_map(|vtable| {
                vtable
                    .type_name
                    .strip_prefix(".?AV")
                    .and_then(|name| name.strip_suffix("Map@@"))
                    .filter(|name| name.starts_with("IClient"))
                    .map(str::to_owned)
            })
            .collect(),
    };
    for name in names {
        let Ok(layout) = analysis.image().interface(&name) else {
            println!("  {name} not found");
            continue;
        };
        let interface_type = format!(".?AV{name}@@");
        let implementers: Vec<_> = vtables
            .iter()
            .filter(|vtable| {
                !vtable.type_name.ends_with("Map@@")
                    && !vtable.type_name.starts_with(".?AV?$InterfaceMapBase@")
                    && base_class_offset(&image, vtable.hierarchy_rva, &interface_type)
                        == Some(vtable.subobject_offset)
            })
            .collect();
        println!(
            "  {} proxy=0x{:x} slots={} named={} implementers={}",
            layout.name,
            layout.proxy_vtable,
            layout.slot_count,
            layout.methods.len(),
            implementers
                .iter()
                .map(|vtable| format!("{}@0x{:x}", vtable.type_name, vtable.vtable_rva))
                .collect::<Vec<_>>()
                .join(",")
        );
        let implementation = (implementers.len() == 1).then(|| implementers[0]);
        for method in &layout.methods {
            let function = implementation
                .and_then(|vtable| vtable.slots.get(method.slot))
                .map_or_else(String::new, |rva| format!(" impl=0x{rva:x}"));
            println!(
                "    {:3} {:36} wrapper=0x{:x} hash=0x{:08x}{function}",
                method.slot, method.name, method.wrapper, method.func_hash
            );
        }
    }
    Ok(())
}

/// "steamui" for SteamUI.dll, else "steamclient".
fn module_of(analysis: &vapor_forge_targets::windows::Analysis<'_>) -> &'static str {
    let app_controller = vapor_forge_targets::windows::APP_CONTROLLER_TYPE;
    if analysis
        .vtables()
        .iter()
        .any(|vtable| vtable.type_name == app_controller)
    {
        "steamui"
    } else {
        "steamclient"
    }
}

fn print_steamui(
    analysis: &vapor_forge_targets::windows::Analysis<'_>,
    registry: &vapor_forge_targets::registry::TargetRegistry,
) {
    let targets = analysis.resolve_steamui(registry);
    let show = |name: &str, value: &Result<u32, String>| match value {
        Ok(rva) => println!("  target {name:40} 0x{rva:x}"),
        Err(error) => println!("  target {name:40} unresolved: {error}"),
    };
    for (name, result) in targets.functions.iter() {
        show(name, result);
    }
    match &targets.repeated_field {
        Ok(field) => println!(
            "  target {:40} add=0x{:x} reserve=0x{:x}",
            "RepeatedField<uint32>", field.add, field.reserve
        ),
        Err(error) => println!(
            "  target {:40} unresolved: {error}",
            "RepeatedField<uint32>"
        ),
    }
    match &targets.html_window {
        Ok(window) => println!(
            "  target {:40} execute_js=0x{:x} register_js_method=0x{:x} destructor=0x{:x} new=0x{:x} delete=0x{:x}",
            "CHTMLWindow",
            window.execute_javascript,
            window.register_js_method,
            window.destructor,
            window.operator_new,
            window.operator_delete
        ),
        Err(error) => println!("  target {:40} unresolved: {error}", "CHTMLWindow"),
    }
}

fn print_text(reports: &[vapor_forge_targets::unix::vtable_scan::VtableScanReport]) {
    for report in reports {
        println!(
            "{}: {} candidates={} interfaces={}",
            report.path,
            report.format,
            report.candidate_count,
            report.interfaces.len()
        );
        for iface in &report.interfaces {
            let named = iface
                .methods
                .iter()
                .filter(|method| !method.name.is_empty())
                .count();
            println!(
                "  {} vtable=0x{:x} candidates={} slots={} named={}",
                iface.name,
                iface.vtable_va,
                iface.candidate_count,
                iface.methods.len(),
                named
            );
            for method in iface.methods.iter().filter(|m| !m.name.is_empty()) {
                if method.func_hash != 0 {
                    println!(
                        "    {:3} {:36} func=0x{:x} hash=0x{:08x}",
                        method.slot, method.name, method.func_va, method.func_hash
                    );
                } else {
                    println!(
                        "    {:3} {:36} func=0x{:x}",
                        method.slot, method.name, method.func_va
                    );
                }
            }
        }
        if let Some(summary) = config_store_summary(report) {
            println!(
                "  IClientConfigStore uint64 ABI get_slot={} set_slot={} get_hash=0x{:08x} set_hash=0x{:08x}",
                summary.get_slot, summary.set_slot, summary.get_hash, summary.set_hash
            );
        }
    }
}

fn print_json(
    reports: &[vapor_forge_targets::unix::vtable_scan::VtableScanReport],
) -> Result<(), String> {
    let value = json!({
        "modules": reports.iter().map(|report| {
            let config_store = config_store_summary(report);
            json!({
                "path": report.path,
                "format": report.format,
                "candidate_count": report.candidate_count,
                "config_store_uint64_abi": config_store.map(|summary| json!({
                    "get_slot": summary.get_slot,
                    "set_slot": summary.set_slot,
                    "get_hash": format!("0x{:08x}", summary.get_hash),
                    "set_hash": format!("0x{:08x}", summary.set_hash),
                })),
                "interfaces": report.interfaces.iter().map(|iface| {
                    json!({
                        "name": iface.name,
                        "vtable_va": format!("0x{:x}", iface.vtable_va),
                        "candidate_count": iface.candidate_count,
                        "methods": iface.methods.iter().map(|method| {
                            json!({
                                "slot": method.slot,
                                "name": method.name,
                                "func_va": format!("0x{:x}", method.func_va),
                                "func_hash": if method.func_hash == 0 {
                                    serde_json::Value::Null
                                } else {
                                    json!(format!("0x{:08x}", method.func_hash))
                                },
                            })
                        }).collect::<Vec<_>>(),
                    })
                }).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?;
    println!("{text}");
    Ok(())
}

fn config_store_summary(
    report: &vapor_forge_targets::unix::vtable_scan::VtableScanReport,
) -> Option<vapor_forge_targets::unix::vtable_scan::ConfigStoreUint64AbiSummary> {
    report
        .interfaces
        .iter()
        .any(|interface| interface.name == "IClientConfigStore")
        .then(|| {
            let data = std::fs::read(PathBuf::from(&report.path))
                .expect("the scanned file is still readable");
            let image = vapor_forge_targets::image::Image::parse(&data)
                .expect("the scanned file still parses");
            vapor_forge_targets::unix::vtable_scan::validate_config_store_uint64_abi(&image, report)
                .expect("config-store semantics were validated before reporting")
        })
}
