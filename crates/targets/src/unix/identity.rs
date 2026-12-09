//! Identity checks: what a target's own code cannot prove, read from the
//! whole image. A body check sees one function's instructions, so every
//! IPC proxy wrapper looks alike to it; the image adds the names a wrapper
//! serializes, the strings a function loads, and the layout of the class a
//! hook reads. Every address of a target listed here must pass both checks,
//! however it was located.

use crate::image::{Event, Image};
use crate::names;
use crate::steam_app;

/// Bytes of a function searched for the strings it loads.
const STRING_WINDOW: u64 = 0x4000;
/// Instructions decoded from a function for the strings it loads.
const STRING_INSTRUCTIONS: usize = 0x1000;

enum Identity {
    /// The IPC proxy wrapper serializing `interface::method`.
    Proxy {
        interface: &'static str,
        method: &'static str,
    },
    /// A method that opens a profiling scope named after itself, and is not
    /// the IPC proxy wrapper of the same name.
    Scope {
        scope: &'static str,
        interface: &'static str,
    },
    /// A function the hooks read `CSteamApp` objects around.
    SteamApp,
}

fn identity(module: &str, name: &str) -> Option<Identity> {
    let proxy = |interface, method| Some(Identity::Proxy { interface, method });
    match (module, name) {
        ("steamclient", names::PROXY_GET_STEAM_ID) => proxy("IClientUser", "GetSteamID"),
        ("steamclient", names::CONFIG_STORE_GET_UINT64) => proxy("IClientConfigStore", "GetUint64"),
        ("steamclient", names::CONFIG_STORE_SET_UINT64) => proxy("IClientConfigStore", "SetUint64"),
        ("steamclient", names::IS_CLOUD_ENABLED_FOR_APP) => {
            proxy("IClientRemoteStorage", "IsCloudEnabledForApp")
        }
        ("steamclient", names::SET_CLOUD_ENABLED_FOR_APP) => {
            proxy("IClientRemoteStorage", "SetCloudEnabledForApp")
        }
        ("steamclient", names::IS_CLOUD_ENABLED_FOR_ACCOUNT) => {
            proxy("IClientRemoteStorage", "IsCloudEnabledForAccount")
        }
        ("steamclient", names::IS_APP_DLC_INSTALLED) => Some(Identity::Scope {
            scope: "IsAppDlcInstalled",
            interface: "IClientAppManager",
        }),
        (
            "steamui",
            names::FILL_IN_APP_OVERVIEW | names::IS_VISIBLE_IN_GAMES_LIST | names::GET_APP_BY_ID,
        ) => Some(Identity::SteamApp),
        _ => None,
    }
}

/// Whether target `name` of `module` has an identity check.
pub fn applies(module: &str, name: &str) -> bool {
    identity(module, name).is_some()
}

/// Check the identity of target `name` of `module` at image address
/// `address`; the result describes what was found. Targets without an
/// identity check pass.
pub fn check(image: &Image, module: &str, name: &str, address: u64) -> Result<String, String> {
    match identity(module, name) {
        None => Ok(String::new()),
        Some(Identity::Proxy { interface, method }) => {
            match image.decode_wrapper(address, interface) {
                Some((found, _)) if found == method => {
                    Ok(format!("serializes {interface}::{method}"))
                }
                Some((found, _)) => Err(format!("serializes {interface}::{found}, not {method}")),
                None => Err(format!("is not an {interface} proxy wrapper")),
            }
        }
        Some(Identity::Scope { scope, interface }) => {
            if image.decode_wrapper(address, interface).is_some() {
                return Err(format!("is the {interface} proxy wrapper"));
            }
            if loads_string(image, address, scope) {
                Ok(format!("opens the {scope} scope"))
            } else {
                Err(format!("does not open the {scope} scope"))
            }
        }
        Some(Identity::SteamApp) => {
            steam_app::check_layout(image).map(|()| "CSteamApp field offsets".to_owned())
        }
    }
}

/// Whether the function at `address` loads the string `text`.
fn loads_string(image: &Image, address: u64, text: &str) -> bool {
    let end = image
        .function_end(address)
        .unwrap_or_else(|| address.saturating_add(STRING_WINDOW))
        .min(address.saturating_add(STRING_WINDOW));
    let mut found = false;
    image.walk(address, end, STRING_INSTRUCTIONS, |event| {
        if let Event::Load { target, .. } = event {
            found = image.string_at(target, text.len()) == Some(text);
        }
        !found
    });
    found
}
