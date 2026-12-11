//! Identity checks: what a target's own code cannot prove, read from the
//! whole image. A body check sees one function's instructions, so every
//! IPC proxy wrapper looks alike to it; the image adds the names a wrapper
//! serializes, the strings a function loads, the class whose vtable holds
//! it, and the layout of the class a hook reads. Every address of a target listed here must pass both checks,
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
    /// A method that opens a profiling scope named after itself (the name may
    /// go on with more detail), and is not
    /// the IPC proxy wrapper of `interface` when it has one.
    Scope {
        scope: &'static str,
        interface: Option<&'static str>,
    },
    /// A function the hooks read `CSteamApp` objects around.
    SteamApp,
    /// A function that loads a string starting with this text, such as an
    /// assertion it makes.
    Loads(&'static str),
    /// A virtual method in the primary vtable of this class.
    Virtual(&'static str),
}

const fn proxy(interface: &'static str, method: &'static str) -> Identity {
    Identity::Proxy { interface, method }
}

const fn scope(scope: &'static str) -> Identity {
    Identity::Scope {
        scope,
        interface: None,
    }
}

/// Module, target and the identities its address must show.
const IDENTITIES: &[(&str, &str, &[Identity])] = &[
    (
        "steamclient",
        names::RECV_PKT,
        &[Identity::Virtual("CCMConnection")],
    ),
    (
        "steamclient",
        names::USER_RUN_FRAME,
        &[Identity::Virtual("CUser")],
    ),
    (
        "steamclient",
        names::IPC_DISPATCH,
        &[Identity::Virtual("CIPCServer")],
    ),
    (
        "steamclient",
        names::GET_ENCRYPTED_APP_TICKET,
        &[Identity::Loads(
            "GetEncryptedAppTicket::No ticket available",
        )],
    ),
    (
        "steamclient",
        names::B_IS_DLC_ENABLED,
        &[
            Identity::Loads("AppManagesDLC"),
            Identity::Loads("DisabledDLC"),
        ],
    ),
    (
        "steamclient",
        names::GET_OR_ADD_APP_DATA,
        &[Identity::Loads("unAppID != k_uAppIdInvalid")],
    ),
    (
        "steamclient",
        names::PROXY_GET_STEAM_ID,
        &[proxy("IClientUser", "GetSteamID")],
    ),
    (
        "steamclient",
        names::CONFIG_STORE_GET_UINT64,
        &[proxy("IClientConfigStore", "GetUint64")],
    ),
    (
        "steamclient",
        names::CONFIG_STORE_SET_UINT64,
        &[proxy("IClientConfigStore", "SetUint64")],
    ),
    (
        "steamclient",
        names::IS_CLOUD_ENABLED_FOR_APP,
        &[proxy("IClientRemoteStorage", "IsCloudEnabledForApp")],
    ),
    (
        "steamclient",
        names::SET_CLOUD_ENABLED_FOR_APP,
        &[proxy("IClientRemoteStorage", "SetCloudEnabledForApp")],
    ),
    (
        "steamclient",
        names::IS_CLOUD_ENABLED_FOR_ACCOUNT,
        &[proxy("IClientRemoteStorage", "IsCloudEnabledForAccount")],
    ),
    (
        "steamclient",
        names::IS_APP_DLC_INSTALLED,
        &[Identity::Scope {
            scope: "IsAppDlcInstalled",
            interface: Some("IClientAppManager"),
        }],
    ),
    (
        "steamui",
        names::FILL_IN_APP_OVERVIEW,
        &[scope(names::FILL_IN_APP_OVERVIEW), Identity::SteamApp],
    ),
    (
        "steamui",
        names::IS_VISIBLE_IN_GAMES_LIST,
        &[scope("IsVisibleInGamesList"), Identity::SteamApp],
    ),
    (
        "steamui",
        names::GET_APP_BY_ID,
        &[scope(names::GET_APP_BY_ID), Identity::SteamApp],
    ),
    (
        "steamui",
        names::BUILD_COMPLETE,
        &[scope(names::BUILD_COMPLETE)],
    ),
    (
        "steamui",
        names::UI_RUN_FRAME,
        &[Identity::Virtual("CSteamUIAppController")],
    ),
];

fn identity(module: &str, name: &str) -> &'static [Identity] {
    IDENTITIES
        .iter()
        .find(|&&(table_module, target, _)| table_module == module && target == name)
        .map_or(&[], |&(_, _, identities)| identities)
}

/// Whether target `name` of `module` has an identity check.
pub fn applies(module: &str, name: &str) -> bool {
    !identity(module, name).is_empty()
}

/// Check the identity of target `name` of `module` at image address
/// `address`; the result describes what was found. Targets without an
/// identity check pass.
pub fn check(image: &Image, module: &str, name: &str, address: u64) -> Result<String, String> {
    let found = identity(module, name)
        .iter()
        .map(|identity| check_one(image, identity, address))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(found.join(", "))
}

fn check_one(image: &Image, identity: &Identity, address: u64) -> Result<String, String> {
    match *identity {
        Identity::Proxy { interface, method } => match image.decode_wrapper(address, interface) {
            Some((found, _)) if found == method => Ok(format!("serializes {interface}::{method}")),
            Some((found, _)) => Err(format!("serializes {interface}::{found}, not {method}")),
            None => Err(format!("is not an {interface} proxy wrapper")),
        },
        Identity::Scope { scope, interface } => {
            if let Some(interface) = interface {
                if image.decode_wrapper(address, interface).is_some() {
                    return Err(format!("is the {interface} proxy wrapper"));
                }
            }
            // GCC names a scope `method`, MSVC `Class::method`.
            let opens = |text: &str| {
                text.starts_with(scope)
                    || text
                        .split_once("::")
                        .is_some_and(|(_, method)| method.starts_with(scope))
            };
            if loads_string(image, address, opens) {
                Ok(format!("opens the {scope} scope"))
            } else {
                Err(format!("does not open the {scope} scope"))
            }
        }
        Identity::SteamApp => {
            steam_app::check_layout(image).map(|()| "CSteamApp field offsets".to_owned())
        }
        Identity::Loads(text) => {
            if loads_string(image, address, |loaded| loaded.starts_with(text)) {
                Ok(format!("loads {text:?}"))
            } else {
                Err(format!("does not load {text:?}"))
            }
        }
        Identity::Virtual(class) => {
            let virtual_of = image
                .vtables_of(class)
                .iter()
                .filter(|vtable| vtable.offset_to_top == 0)
                .flat_map(|vtable| vtable.slots.iter())
                .any(|&slot| image.thunk_target(slot) == address);
            if virtual_of {
                Ok(format!("{class} virtual"))
            } else {
                Err(format!("is not a {class} virtual"))
            }
        }
    }
}

/// Longest string compared with what a function loads.
const STRING_MAX: usize = 256;

/// Whether the function at `address` loads a string that `matches`.
fn loads_string(image: &Image, address: u64, matches: impl Fn(&str) -> bool) -> bool {
    let end = image
        .function_end(address)
        .unwrap_or_else(|| address.saturating_add(STRING_WINDOW))
        .min(address.saturating_add(STRING_WINDOW));
    let mut found = false;
    image.walk(address, end, STRING_INSTRUCTIONS, |event| {
        if let Event::Load { target, .. } = event {
            found = image.string_at(target, STRING_MAX).is_some_and(&matches);
        }
        !found
    });
    found
}
