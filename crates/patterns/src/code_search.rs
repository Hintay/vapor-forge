//! Byte-level searches shared by the ELF, PE and arm64 readers: whole
//! strings, x86-64 RIP-relative `lea` targets, and the functions holding a
//! set of references.

/// Offsets in `bytes` of `text` stored as a whole NUL-terminated string:
/// preceded by a NUL or the start of `bytes`, and followed by a NUL.
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub(crate) fn whole_string_offsets(bytes: &[u8], text: &str) -> Vec<usize> {
    let mut needle = text.as_bytes().to_vec();
    needle.push(0);
    memchr::memmem::find_iter(bytes, &needle)
        .filter(|&at| at == 0 || bytes[at - 1] == 0)
        .collect()
}

/// Target of the x86-64 `lea r64, [rip + disp32]` (REX.W, optionally REX.R)
/// at offset `at` of `code` mapped at `base`.
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub(crate) fn rip_lea_target(code: &[u8], at: usize, base: u64) -> Option<u64> {
    let bytes = code.get(at..at.checked_add(7)?)?;
    if !matches!(bytes[0], 0x48 | 0x4c) || bytes[1] != 0x8d || bytes[2] & 0xc7 != 0x05 {
        return None;
    }
    let displacement = i32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
    Some((base + at as u64 + 7).wrapping_add_signed(i64::from(displacement)))
}

/// The functions holding `references`, sorted and deduplicated, as
/// `containing` maps each reference.
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub(crate) fn functions_containing<R, F: Ord>(
    references: impl IntoIterator<Item = R>,
    containing: impl FnMut(R) -> Option<F>,
) -> Vec<F> {
    let mut functions: Vec<F> = references.into_iter().filter_map(containing).collect();
    functions.sort_unstable();
    functions.dedup();
    functions
}

#[cfg(all(test, any(feature = "runtime-semantic", feature = "tools")))]
mod tests {
    use super::*;

    #[test]
    fn finds_only_whole_strings() {
        let bytes = b"Scope\0xScope\0Scope2\0\0Scope\0Scope";
        assert_eq!(whole_string_offsets(bytes, "Scope"), vec![0, 21]);
    }

    #[test]
    fn decodes_rip_relative_lea() {
        // lea rax, [rip + 0x10]; lea r9, [rip - 7]; mov eax, [rip + 0]
        let code = [
            0x48, 0x8d, 0x05, 0x10, 0, 0, 0, //
            0x4c, 0x8d, 0x0d, 0xf9, 0xff, 0xff, 0xff, //
            0x8b, 0x05, 0, 0, 0, 0,
        ];
        assert_eq!(rip_lea_target(&code, 0, 0x1000), Some(0x1017));
        assert_eq!(rip_lea_target(&code, 7, 0x1000), Some(0x1007));
        assert_eq!(rip_lea_target(&code, 14, 0x1000), None);
        assert_eq!(rip_lea_target(&code, 15, 0x1000), None);
    }
}
