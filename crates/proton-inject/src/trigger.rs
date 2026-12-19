// Trigger detection: decide when to inject the user's DLL.
// Pure safe code operating on slices.

use crate::maps::MapEntry;
/// Trigger-name matching lives in `vapor-forge-pe` next to the DLL list; this
/// module keeps the process-local half of the check.
pub use crate::pe::is_trigger_name;
use crate::pe::TRIGGER_DLLS;

/// Check if any trigger DLL is already loaded (scan /proc/self/maps).
pub fn trigger_already_loaded(maps: &[MapEntry]) -> bool {
    TRIGGER_DLLS.iter().any(|dll| {
        maps.iter().any(|e| {
            e.path
                .rsplit('/')
                .next()
                .is_some_and(|name| ascii_eq_ci(name, dll))
        })
    })
}

/// Convert a Linux absolute path to a Wine NT path in UTF-16LE.
/// Result: `\\??\\unix` + path, NUL-terminated; `None` when it is longer than
/// a `UNICODE_STRING` can describe.
pub fn linux_path_to_wine_nt(path: &str) -> Option<Vec<u16>> {
    let mut out: Vec<u16> = "\\??\\unix".encode_utf16().collect();
    out.extend(path.encode_utf16());
    out.push(0);
    (out.len() * 2 <= usize::from(u16::MAX)).then_some(out)
}

fn ascii_eq_ci(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .all(|(x, y)| x.eq_ignore_ascii_case(&y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_to_wine_path() {
        let result = linux_path_to_wine_nt("/home/user/mod.dll").unwrap();
        let expected: Vec<u16> = "\\??\\unix/home/user/mod.dll\0".encode_utf16().collect();
        assert_eq!(result, expected);
    }

    #[test]
    fn linux_to_wine_path_keeps_non_ascii_names() {
        let result = linux_path_to_wine_nt("/home/user/\u{6e38}\u{620f}/mod.dll").unwrap();
        let expected: Vec<u16> = "\\??\\unix/home/user/\u{6e38}\u{620f}/mod.dll\0"
            .encode_utf16()
            .collect();
        assert_eq!(result, expected);
    }

    #[test]
    fn linux_to_wine_path_refuses_overlong_paths() {
        assert!(linux_path_to_wine_nt(&"a".repeat(40_000)).is_none());
    }

    #[test]
    fn trigger_in_maps() {
        let maps = vec![MapEntry {
            base: 0x1000,
            end: 0x2000,
            perms: "r-xp".into(),
            offset: 0,
            path: "/some/path/steam_api64.dll".into(),
        }];
        assert!(trigger_already_loaded(&maps));

        let maps = vec![MapEntry {
            base: 0x1000,
            end: 0x2000,
            perms: "r-xp".into(),
            offset: 0,
            path: "/usr/lib/libc.so.6".into(),
        }];
        assert!(!trigger_already_loaded(&maps));
    }
}
