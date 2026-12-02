use std::path::PathBuf;

use serde_json::json;
use vapor_forge_patterns::vtable_scan::{scan_file, DEFAULT_INTERFACES};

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

    for path in &args.paths {
        let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        if bytes.starts_with(b"MZ") {
            if let Some(patterns) = &args.patterns {
                print_patterns(path, &bytes, patterns, interfaces.as_deref())?;
            } else if args.checks {
                print_checks(path, &bytes)?;
            } else {
                print_pe(path, &bytes, interfaces.as_deref(), &shipped())?;
            }
            continue;
        }
        let report = scan_file(path, interfaces.as_deref())?;
        if report
            .interfaces
            .iter()
            .any(|interface| interface.name == "IClientConfigStore")
        {
            vapor_forge_patterns::vtable_scan::validate_config_store_uint64_abi(path, &report)
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        reports.push(report);
    }

    if args.json {
        print_json(&reports)?;
    } else {
        print_text(&reports);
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

const WIN64: vapor_forge_patterns::registry::PatternTarget =
    vapor_forge_patterns::registry::PatternTarget {
        architecture: vapor_forge_patterns::registry::PatternArchitecture::Win64,
        binary_family: vapor_forge_patterns::registry::SteamBinaryFamily::Ordinary,
    };

/// The shipped Windows table.
fn shipped() -> vapor_forge_patterns::registry::PatternRegistry {
    vapor_forge_patterns::registry::PatternRegistry::embedded_for_target(WIN64)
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
    use vapor_forge_patterns::msvc_vtable::PeImage;
    use vapor_forge_patterns::registry::PatternRegistry;
    use vapor_forge_patterns::win_targets::Analysis;

    let registry = PatternRegistry::with_hotfix(patterns, WIN64)?;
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
            Some(vapor_forge_patterns::recipe::Locate::Pattern) => "pattern",
            Some(vapor_forge_patterns::recipe::Locate::Decoder { .. }) => "decoder",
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

/// For each target of this DLL that has a semantic check, the functions the
/// check accepts; a specific check accepts exactly one.
fn print_checks(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use vapor_forge_patterns::msvc_vtable::PeImage;
    use vapor_forge_patterns::recipe::Locate;
    use vapor_forge_patterns::win_targets::Analysis;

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
    for name in names {
        match analysis.accepted_functions(name) {
            Ok(accepted) => {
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
            Err(error) if error.ends_with("has no check") => {}
            Err(error) => println!("  FAIL {name:58} {error}"),
        }
    }
    for (name, copies) in analysis.check_copies(module, &registry) {
        match copies {
            Ok(copies) => println!("  OK   {name:58} equivalent copies={copies}"),
            Err(error) => println!("  FAIL {name:58} {error}"),
        }
    }
    Ok(())
}

/// Text report for a Windows DLL: proxy slot names and every class that
/// implements each interface, with the implementation function per slot.
fn print_pe(
    path: &std::path::Path,
    bytes: &[u8],
    interfaces: Option<&[String]>,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) -> Result<(), String> {
    use vapor_forge_patterns::msvc_vtable::{base_class_offset, PeImage};
    use vapor_forge_patterns::win_targets::Analysis;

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
        Ok(text) => println!("  target {name:28} {text}"),
        Err(error) => println!("  target {name:28} unresolved: {error}"),
    };
    fn rva(value: &Result<u32, String>) -> Result<String, &String> {
        value.as_ref().map(|rva| format!("0x{rva:x}"))
    }
    show(
        "CUser::CheckAppOwnership",
        rva(&targets.check_app_ownership),
    );
    show(
        "CUser::GetSubscribedApps",
        rva(&targets.get_subscribed_apps),
    );
    show("CCMConnection::RecvPkt", rva(&targets.recv_pkt));
    show("BBuildAndAsyncSendFrame", rva(&targets.send_frame));
    show(
        "CNetPacket::Init",
        targets
            .cnet_packet_init
            .as_ref()
            .map(|(rva, fields)| format!("0x{rva:x} {fields:?}")),
    );
    show("BuildDepotDependency", rva(&targets.build_depot_dependency));
    show("CUser::RunFrame", rva(&targets.user_run_frame));
    show(
        "CUser::RemoveSiteLicenses",
        rva(&targets.remove_site_licenses),
    );
    show(
        "CUser::MarkLicenseAsChanged",
        rva(&targets.mark_license_as_changed),
    );
    show(
        "CPackageInfo::GetPackageInfo",
        rva(&targets.get_package_info),
    );
    show("CUtlVector<u32>::GrowVector", rva(&targets.grow_vector_u32));
    show(
        "GetAppOwnershipTicketExtendedData",
        rva(&targets.ticket_ext_data),
    );
    show("BUpdateAppOwnershipTicket", rva(&targets.update_ticket));
    show(
        "GetEncryptedAppTicket",
        rva(&targets.get_encrypted_app_ticket),
    );
    show(
        "IsUserSubscribedAppInTicket",
        rva(&targets.is_subscribed_in_ticket),
    );
    show("CUser::GetSteamID", rva(&targets.cuser_get_steam_id));
    show(
        "RegisterInternalCallback",
        rva(&targets.register_internal_callback),
    );
    show("CUserInterface::Init", rva(&targets.user_interface_init));
    show(
        "CUserInterface::~CUserInterface",
        rva(&targets.user_interface_destructor),
    );
    show(
        "CSteamEngine::SetAPICallResult",
        rva(&targets.set_api_call_result),
    );
    show(
        "IClientUser::GetSteamID proxy",
        rva(&targets.proxy_get_steam_id),
    );
    show(
        "IClientConfigStore::GetUint64",
        rva(&targets.config_store_get_uint64),
    );
    show(
        "IClientConfigStore::SetUint64",
        rva(&targets.config_store_set_uint64),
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
        "LoadDepotDecryptionKey",
        targets.load_depot_key.as_ref().map(|(rva, calls)| {
            format!(
                "0x{rva:x} ensure_capacity=0x{:x} seek_put=0x{:x}",
                calls.ensure_capacity, calls.seek_put
            )
        }),
    );
    show(
        "IsAppDlcInstalled proxy",
        rva(&targets.is_app_dlc_installed),
    );
    show("BIsDlcEnabled proxy", rva(&targets.b_is_dlc_enabled));
    show(
        "IsCloudEnabledForApp proxy",
        rva(&targets.is_cloud_enabled_for_app),
    );
    show(
        "SetCloudEnabledForApp proxy",
        rva(&targets.set_cloud_enabled_for_app),
    );
    show(
        "IsCloudEnabledForAccount proxy",
        rva(&targets.is_cloud_enabled_for_account),
    );
    show("RequiresLegacyCDKey", rva(&targets.requires_legacy_cdkey));
    show(
        "CUserRemoteStorage::FileWrite",
        rva(&targets.remote_storage_file_write),
    );
    show("GetShaderCacheDepot", rva(&targets.get_shader_cache_depot));
    show("GetLockingAccount", rva(&targets.get_locking_account));
    show("CUser::SpawnProcess", rva(&targets.spawn_process));
    show("CIPCServer dispatch", rva(&targets.ipc_dispatch));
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
fn module_of(analysis: &vapor_forge_patterns::win_targets::Analysis<'_>) -> &'static str {
    let app_controller = vapor_forge_patterns::win_targets::APP_CONTROLLER_TYPE;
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
    analysis: &vapor_forge_patterns::win_targets::Analysis<'_>,
    registry: &vapor_forge_patterns::registry::PatternRegistry,
) {
    let targets = analysis.resolve_steamui(registry);
    let show = |name: &str, value: &Result<u32, String>| match value {
        Ok(rva) => println!("  target {name:40} 0x{rva:x}"),
        Err(error) => println!("  target {name:40} unresolved: {error}"),
    };
    show("CSteamUIAppController::RunFrame", &targets.run_frame);
    show(
        "CSteamUIAppController::FillInAppOverview",
        &targets.fill_in_app_overview,
    );
    show("BuildCompleteAppOverviewChange", &targets.build_complete);
    show("CSteamUIAppController::GetAppByID", &targets.get_app_by_id);
    show("CUpdateManager::MarkAppChange", &targets.mark_app_change);
    show(
        "CSteamApp::IsVisibleInGamesList",
        &targets.is_visible_in_games_list,
    );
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

fn print_text(reports: &[vapor_forge_patterns::vtable_scan::VtableScanReport]) {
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
    reports: &[vapor_forge_patterns::vtable_scan::VtableScanReport],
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
    report: &vapor_forge_patterns::vtable_scan::VtableScanReport,
) -> Option<vapor_forge_patterns::vtable_scan::ConfigStoreUint64AbiSummary> {
    report
        .interfaces
        .iter()
        .any(|interface| interface.name == "IClientConfigStore")
        .then(|| {
            vapor_forge_patterns::vtable_scan::validate_config_store_uint64_abi(
                &PathBuf::from(&report.path),
                report,
            )
            .expect("config-store semantics were validated before reporting")
        })
}
