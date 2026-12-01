/// File name of Steam's client library on this platform.
#[cfg(target_os = "macos")]
pub const STEAMCLIENT_MODULE: &str = "steamclient.dylib";
/// File name of Steam's UI library on this platform.
#[cfg(target_os = "macos")]
pub const STEAMUI_MODULE: &str = "steamui.dylib";
/// File name of Steam's client library on this platform.
#[cfg(windows)]
pub const STEAMCLIENT_MODULE: &str = "steamclient64.dll";
/// File name of Steam's UI library on this platform.
#[cfg(windows)]
pub const STEAMUI_MODULE: &str = "steamui.dll";
/// File name of Steam's client library on this platform.
#[cfg(not(any(target_os = "macos", windows)))]
pub const STEAMCLIENT_MODULE: &str = "steamclient.so";
/// File name of Steam's UI library on this platform.
#[cfg(not(any(target_os = "macos", windows)))]
pub const STEAMUI_MODULE: &str = "steamui.so";

/// Steam client and UI library names on every supported platform. The names
/// never collide across platforms, so matching all of them is unambiguous.
const TARGET_NAMES: [&str; 4] = [
    "steamclient.so",
    "steamui.so",
    "steamclient.dylib",
    "steamui.dylib",
];

pub fn is_steam_target_name(name_or_path: &str) -> bool {
    steam_target_display_name(name_or_path).is_some()
}

fn module_name_matches(name_or_path: &str, expected: &str) -> bool {
    name_or_path == expected || name_or_path.rsplit('/').next() == Some(expected)
}

pub(crate) fn steam_target_display_name(name_or_path: &str) -> Option<&'static str> {
    TARGET_NAMES
        .into_iter()
        .find(|name| module_name_matches(name_or_path, name))
}
