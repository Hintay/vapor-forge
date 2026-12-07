//! Structural queries against a Steam client image on any platform: the
//! anchors hook targets are located from, answered by the shared image
//! layer.

use std::path::PathBuf;
use std::time::Instant;

use vapor_forge_patterns::image::{Image, Vtable};
use vapor_forge_patterns::unix::vtable_scan::DEFAULT_INTERFACES;

fn main() {
    if let Err(error) = run() {
        eprintln!("vapor-forge-image-query: {error}");
        std::process::exit(1);
    }
}

enum Query {
    Anchors,
    Strings(String),
    References(String),
    Vtables(String),
    Interface(String),
    Implementation(String, String, String),
    Callees(u64),
    Callers(u64),
    Function(u64),
}

fn usage() -> String {
    "usage: vapor-forge-image-query [--strings TEXT | --refs TEXT | --vtables CLASS | --interface IFACE | --impl CLASS:IFACE::METHOD | --callees ADDR | --callers ADDR | --function ADDR] FILE..."
        .to_owned()
}

fn parse_args() -> Result<(Query, Vec<PathBuf>), String> {
    let mut query = Query::Anchors;
    let mut paths = Vec::new();
    let mut args = std::env::args().skip(1);
    let address = |value: String| {
        u64::from_str_radix(value.trim_start_matches("0x"), 16)
            .map_err(|_| format!("{value:?} is not a hex address"))
    };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(usage);
        query = match arg.as_str() {
            "--strings" => Query::Strings(value()?),
            "--refs" => Query::References(value()?),
            "--vtables" => Query::Vtables(value()?),
            "--interface" => Query::Interface(value()?),
            "--impl" => {
                let value = value()?;
                let (class, method) = value.split_once(':').ok_or_else(usage)?;
                let (interface, method) = method.split_once("::").ok_or_else(usage)?;
                Query::Implementation(class.to_owned(), interface.to_owned(), method.to_owned())
            }
            "--callees" => Query::Callees(address(value()?)?),
            "--callers" => Query::Callers(address(value()?)?),
            "--function" => Query::Function(address(value()?)?),
            "-h" | "--help" => return Err(usage()),
            other if other.starts_with('-') => return Err(format!("unknown argument {other:?}")),
            path => {
                paths.push(PathBuf::from(path));
                continue;
            }
        };
    }
    if paths.is_empty() {
        return Err(usage());
    }
    Ok((query, paths))
}

fn run() -> Result<(), String> {
    let (query, paths) = parse_args()?;
    for path in paths {
        let data = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let image = Image::parse(&data).map_err(|error| format!("{}: {error}", path.display()))?;
        println!("{}: {:?} {:?}", path.display(), image.arch(), image.abi());
        match &query {
            Query::Anchors => anchors(&image),
            Query::Strings(text) => list("strings", image.strings(text)),
            Query::References(text) => list("functions", image.functions_referencing_string(text)),
            Query::Vtables(class) => {
                for vtable in image.vtables_of(class) {
                    print_vtable(&image, &vtable);
                }
            }
            Query::Interface(name) => match image.interface(name) {
                Ok(layout) => {
                    println!(
                        "  proxy=0x{:x} slots={} named={}",
                        layout.proxy_vtable,
                        layout.slot_count,
                        layout.methods.len()
                    );
                    for method in &layout.methods {
                        println!(
                            "    {:3} {:40} wrapper=0x{:x} hash=0x{:08x}",
                            method.slot, method.name, method.wrapper, method.func_hash
                        );
                    }
                }
                Err(error) => println!("  {error}"),
            },
            Query::Implementation(class, interface, method) => {
                show(
                    "implementation",
                    image
                        .implementation(class, interface, method)
                        .map(|(function, offset)| format!("0x{function:x} subobject=0x{offset:x}")),
                );
            }
            Query::Callees(function) => list("callees", image.callees(*function)),
            Query::Callers(function) => list("callers", image.callers(*function)),
            Query::Function(address) => show(
                "function",
                image
                    .function_bounds(*address)
                    .map(|(start, end)| format!("0x{start:x}..0x{end:x}"))
                    .ok_or_else(|| "no function".to_owned()),
            ),
        }
    }
    Ok(())
}

fn list(what: &str, items: Vec<u64>) {
    let shown: Vec<String> = items.iter().map(|item| format!("0x{item:x}")).collect();
    println!("  {what} ({}): {}", items.len(), shown.join(" "));
}

fn show(name: &str, value: Result<String, String>) {
    match value {
        Ok(text) => println!("  {name:44} {text}"),
        Err(error) => println!("  {name:44} ERROR {error}"),
    }
}

fn print_vtable(image: &Image<'_>, vtable: &Vtable) {
    let first: Vec<String> = vtable
        .slots
        .iter()
        .take(4)
        .map(|&slot| format!("0x{:x}", image.thunk_target(slot)))
        .collect();
    println!(
        "  vtable 0x{:x} offset-to-top={} slots={} first={}",
        vtable.address,
        vtable.offset_to_top,
        vtable.slots.len(),
        first.join(",")
    );
}

/// The one function, or why there is not exactly one.
fn one(functions: Vec<u64>, what: &str) -> Result<u64, String> {
    match functions[..] {
        [function] => Ok(function),
        _ => Err(format!(
            "{} {what}: {:x?}",
            functions.len(),
            &functions[..functions.len().min(6)]
        )),
    }
}

fn hex(value: Result<u64, String>) -> Result<String, String> {
    value.map(|address| format!("0x{address:x}"))
}

/// The anchors the hook targets are located from.
fn anchors(image: &Image<'_>) {
    let started = Instant::now();
    let (loads, calls) = image.references().counts();
    println!(
        "  reference index: {loads} address loads, {calls} calls, built in {:.0} ms",
        started.elapsed().as_secs_f64() * 1000.0
    );
    if image.primary_vtable("CSteamUIAppController").is_ok() {
        return steamui_anchors(image);
    }
    show(
        "GetShaderCacheDepot",
        hex(one(
            image.functions_referencing_string("shadercachedepot"),
            "functions referencing shadercachedepot",
        )),
    );
    show(
        "RecvPkt",
        hex(one(
            image.functions_referencing_string("CCMConnection::RecvPkt() multi"),
            "functions referencing RecvPkt() multi",
        )),
    );
    let check_app_ownership = image
        .implementation("CUser", "IClientUser", "GetAppOwnershipInfo")
        .and_then(|(adapter, _)| {
            let end = image.function_end(adapter).unwrap_or(adapter + 0x100);
            image
                .calls_in(adapter, end)
                .first()
                .map(|&(_, target)| target)
                .ok_or_else(|| "GetAppOwnershipInfo makes no direct call".to_owned())
        });
    show("CheckAppOwnership", hex(check_app_ownership.clone()));
    show(
        "BuildDepotDependency",
        hex(check_app_ownership.and_then(|ownership| {
            // Linux and macOS load the bare scope name, Windows the
            // qualified one.
            let mut names = image.strings("BuildDepotDependency");
            names.extend(image.strings_ending("::BuildDepotDependency"));
            let callers: Vec<u64> = image
                .functions_referencing(&names)
                .into_iter()
                .filter(|&function| image.callees(function).contains(&ownership))
                .collect();
            one(
                callers,
                "BuildDepotDependency functions calling CheckAppOwnership",
            )
        })),
    );
    for (name, class, interface, method) in [
        (
            "WriteVdfFile",
            "CUserRemoteStorage",
            "IClientRemoteStorage",
            "FileWrite",
        ),
        ("GetSteamID", "CUser", "IClientUser", "GetSteamID"),
        (
            "GetSubscribedApps",
            "CUser",
            "IClientUser",
            "GetSubscribedApps",
        ),
        (
            "SetAPICallResultWithoutPostingCallback",
            "CSteamEngine",
            "IClientUtils",
            "SetAPICallResultWithoutPostingCallback",
        ),
    ] {
        show(
            &format!("{name} implementation"),
            image
                .implementation(class, interface, method)
                .map(|(function, offset)| format!("0x{function:x} subobject=0x{offset:x}")),
        );
    }
    show(
        "CUserRemoteStorage slot 0",
        image
            .vtables_of("CUserRemoteStorage")
            .iter()
            .map(|vtable| {
                Ok(format!(
                    "0x{:x} (offset-to-top={} slots={})",
                    image.thunk_target(*vtable.slots.first().ok_or("no slots")?),
                    vtable.offset_to_top,
                    vtable.slots.len()
                ))
            })
            .collect::<Result<Vec<_>, String>>()
            .map(|found| found.join(" ")),
    );
    show(
        "CUser IClientUser vtable",
        image
            .subobject_vtable("CUser", "IClientUser")
            .map(|vtable| {
                format!(
                    "0x{:x} offset-to-top=0x{:x} slots={}",
                    vtable.address,
                    vtable.offset_to_top as u64,
                    vtable.slots.len()
                )
            })
            .ok_or_else(|| "not found".to_owned()),
    );
    for interface in DEFAULT_INTERFACES {
        show(
            &format!("{interface} proxy"),
            image.interface(interface).map(|layout| {
                format!(
                    "vtable=0x{:x} slots={} named={}",
                    layout.proxy_vtable,
                    layout.slot_count,
                    layout.methods.len()
                )
            }),
        );
    }
    show(
        "IClientUser::GetSteamID wrapper",
        hex(image.proxy_method("IClientUser", "GetSteamID")),
    );
    println!("  total {:.0} ms", started.elapsed().as_secs_f64() * 1000.0);
}

fn steamui_anchors(image: &Image<'_>) {
    show(
        "CSteamUIAppController slots",
        image.primary_vtable("CSteamUIAppController").map(|vtable| {
            let slots: Vec<String> = vtable
                .slots
                .iter()
                .map(|&slot| format!("0x{:x}", image.thunk_target(slot)))
                .collect();
            slots.join(" ")
        }),
    );
    let mut names = image.strings("IsVisibleInGamesList");
    names.extend(image.strings_ending("::IsVisibleInGamesList"));
    show(
        "IsVisibleInGamesList",
        hex(one(
            image.functions_referencing(&names),
            "functions referencing IsVisibleInGamesList",
        )),
    );
}
