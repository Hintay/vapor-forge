//! Windows DLLs the launch asks not to load. A load of a listed DLL is
//! answered with `kernel32.dll`, which every process has loaded: the caller
//! gets a valid module, and none of the listed DLL's code runs.

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::sync::OnceLock;

/// File names separated by ':', which cannot appear in a Windows file name.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub const ENV_SKIP_DLLS: &str = "VAPOR_FORGE_SKIP_DLLS";

/// `kernel32.dll`, NUL-terminated, as UTF-16.
pub const STAND_IN: [u16; 13] = [
    b'k' as u16,
    b'e' as u16,
    b'r' as u16,
    b'n' as u16,
    b'e' as u16,
    b'l' as u16,
    b'3' as u16,
    b'2' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn names() -> &'static [Vec<u16>] {
    static NAMES: OnceLock<Vec<Vec<u16>>> = OnceLock::new();
    NAMES.get_or_init(|| {
        std::env::var(ENV_SKIP_DLLS)
            .map(|value| parse(&value))
            .unwrap_or_default()
    })
}

fn parse(value: &str) -> Vec<Vec<u16>> {
    value
        .split(':')
        .filter(|name| !name.is_empty())
        .map(|name| name.encode_utf16().collect())
        .collect()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn enabled() -> bool {
    !names().is_empty()
}

/// Whether a module name or path names a listed DLL.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn is_skipped(name: &[u16]) -> bool {
    matches_any(names(), name)
}

/// Whether the last path component of `name` equals one of `names`, ignoring
/// ASCII case.
fn matches_any(names: &[Vec<u16>], name: &[u16]) -> bool {
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    let file = name
        .rsplit(|&unit| unit == u16::from(b'\\') || unit == u16::from(b'/'))
        .next()
        .unwrap_or(name);
    names.iter().any(|listed| {
        listed.len() == file.len()
            && listed
                .iter()
                .zip(file)
                .all(|(&a, &b)| fold_ascii(a) == fold_ascii(b))
    })
}

fn fold_ascii(unit: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
        unit + 32
    } else {
        unit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn parses_the_list_and_drops_empty_names() {
        assert_eq!(
            parse("coldloader.dll::Foo.DLL:"),
            vec![utf16("coldloader.dll"), utf16("Foo.DLL")]
        );
        assert!(parse("").is_empty());
    }

    #[test]
    fn matches_a_listed_file_name_in_any_case() {
        let names = parse("coldloader.dll:Foo.dll");
        assert!(matches_any(
            &names,
            &utf16(r"S:\steamapps\common\Game\coldclient\coldloader.dll")
        ));
        assert!(matches_any(&names, &utf16("ColdLoader.DLL")));
        assert!(matches_any(&names, &utf16("game/bin/FOO.dll\0")));
    }

    #[test]
    fn ignores_other_modules() {
        let names = parse("coldloader.dll");
        assert!(!matches_any(
            &names,
            &utf16(r"C:\Program Files (x86)\Steam\steamclient64.dll")
        ));
        assert!(!matches_any(
            &names,
            &utf16(r"coldclient\coldloader.dll.bak")
        ));
        assert!(!matches_any(&names, &utf16("xcoldloader.dll")));
        assert!(!matches_any(&names, &[]));
        assert!(!matches_any(&[], &utf16("coldloader.dll")));
    }

    #[test]
    fn stand_in_is_kernel32() {
        assert_eq!(String::from_utf16_lossy(&STAND_IN[..12]), "kernel32.dll");
        assert_eq!(STAND_IN[12], 0);
    }
}
