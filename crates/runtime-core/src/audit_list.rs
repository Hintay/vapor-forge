//! Vapor Forge's entries in the dynamic loader's audit list (`LD_AUDIT`).
//!
//! Steam passes the list on to every process it starts. Vapor Forge only
//! belongs in the client, so its own entries are taken out there while other
//! audit libraries listed by the user stay.

/// File name of the audit library that loads Vapor Forge into the Steam client.
pub const AUDIT_LIBRARY_NAME: &[u8] = b"libvapor_forge.so";

/// The colon-separated audit list `value` without Vapor Forge's own audit
/// library, from whichever architecture directory it is listed. Empty entries
/// are dropped as well.
pub fn without_own_audit_entries(value: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(value.len());
    for entry in value.split(|&byte| byte == b':') {
        if entry.is_empty() || is_own_entry(entry) {
            continue;
        }
        if !kept.is_empty() {
            kept.push(b':');
        }
        kept.extend_from_slice(entry);
    }
    kept
}

fn is_own_entry(entry: &[u8]) -> bool {
    let name = entry.rsplit(|&byte| byte == b'/').next().unwrap_or(entry);
    name == AUDIT_LIBRARY_NAME
}

#[cfg(test)]
mod tests {
    use super::without_own_audit_entries;

    #[test]
    fn removes_both_architectures() {
        assert_eq!(
            without_own_audit_entries(
                b"/opt/vf/i686/libvapor_forge.so:/opt/vf/x86_64/libvapor_forge.so"
            ),
            b""
        );
    }

    #[test]
    fn keeps_other_audit_libraries_in_order() {
        assert_eq!(
            without_own_audit_entries(
                b"/a/libguard.so:/opt/vf/x86_64/libvapor_forge.so::/b/libother.so"
            ),
            b"/a/libguard.so:/b/libother.so"
        );
    }

    #[test]
    fn matches_the_file_name_only() {
        assert_eq!(
            without_own_audit_entries(
                b"/opt/vf/libvapor_forge_proton_inject.so:/opt/libvapor_forge.so.bak"
            ),
            b"/opt/vf/libvapor_forge_proton_inject.so:/opt/libvapor_forge.so.bak"
        );
        assert_eq!(without_own_audit_entries(b"libvapor_forge.so"), b"");
    }
}
