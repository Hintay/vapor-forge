#![forbid(unsafe_code)]

#[cfg(feature = "runtime-semantic")]
extern crate self as vapor_forge_patterns;

use thiserror::Error;

#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod appinfo_cache;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod arg_flow;
pub mod arm64;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod cnet_packet;
mod code_search;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod current_app;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod cuser_adapter;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod depot_key_loader;
pub mod elf;
pub mod elf_module;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod engine_work_item_site;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod env_writer;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod http;
pub mod macho;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod msvc_vtable;
pub mod semantic;
#[cfg(feature = "runtime-semantic")]
pub mod validators;
pub mod vtable_scan;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod win_targets;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod work_item_site;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
mod x86;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatternToken {
    Byte(u8),
    Wildcard,
    /// `VV/MM`: a byte whose bits under `MM` equal `VV`. AArch64 packs
    /// registers and immediates into bit fields that do not line up with
    /// bytes, so an opcode is often only part of one.
    Masked {
        value: u8,
        mask: u8,
    },
}

impl PatternToken {
    pub fn is_literal(self) -> bool {
        matches!(self, Self::Byte(_))
    }

    pub fn matches(self, byte: u8) -> bool {
        match self {
            Self::Byte(expected) => expected == byte,
            Self::Wildcard => true,
            Self::Masked { value, mask } => byte & mask == value,
        }
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PatternError {
    #[error("pattern is empty")]
    Empty,
    #[error("invalid pattern token: {0}")]
    InvalidToken(String),
    #[error("pattern has no match")]
    NoMatch,
    #[error("pattern is not unique: found {0} matches")]
    Ambiguous(usize),
    #[error("pattern exceeds the {0}-match scan limit")]
    TooManyMatches(usize),
    #[error("relative follow target is out of bounds")]
    FollowOutOfBounds,
    #[error("relative follow requires a call/jmp rel32 opcode at the match offset")]
    FollowUnsupportedOpcode,
    #[error("no call target found before RET")]
    NoCallTarget,
}

/// Frequency rank of each byte in x86 and x86_64 machine code, 255 for the most
/// common. Counted over the `.text` of an i686 and an x86_64 steamclient.so.
///
/// The substring search prefilters on the anchor's two rarest bytes. Its
/// built-in ranking is tuned for text, where it rates bytes such as `0x48` and
/// `0x89` as rare, so on code it picks bytes that occur everywhere and checks
/// far more candidates than it needs to.
const MACHINE_CODE_BYTE_RANK: [u8; 256] = [
    255, 245, 221, 203, 239, 193, 171, 190, 242, 133, 119, 96, 226, 112, 55, 249, 241, 114, 91, 62,
    205, 130, 60, 66, 219, 72, 39, 36, 191, 44, 46, 216, 214, 51, 31, 27, 248, 131, 202, 33, 200,
    122, 23, 126, 146, 56, 79, 22, 182, 210, 35, 43, 144, 123, 17, 26, 174, 197, 24, 163, 153, 137,
    21, 58, 224, 228, 115, 181, 237, 233, 185, 173, 253, 218, 85, 61, 231, 167, 92, 63, 230, 127,
    151, 208, 199, 213, 198, 194, 159, 81, 97, 201, 192, 207, 175, 161, 124, 4, 47, 125, 147, 90,
    222, 19, 149, 49, 188, 57, 142, 32, 99, 108, 157, 30, 71, 107, 240, 225, 145, 83, 162, 34, 29,
    100, 177, 150, 148, 140, 196, 168, 50, 250, 234, 243, 165, 128, 180, 252, 13, 251, 88, 247, 89,
    74, 217, 18, 25, 73, 101, 129, 45, 28, 110, 5, 1, 7, 77, 82, 9, 16, 109, 2, 3, 11, 80, 10, 0,
    6, 170, 12, 15, 41, 84, 14, 20, 40, 113, 8, 42, 48, 187, 166, 184, 65, 158, 94, 135, 64, 105,
    143, 154, 87, 235, 209, 186, 223, 236, 141, 211, 232, 155, 156, 102, 37, 244, 53, 59, 52, 189,
    104, 183, 69, 121, 54, 103, 68, 152, 120, 67, 106, 86, 70, 78, 164, 195, 76, 132, 38, 139, 95,
    111, 134, 246, 229, 117, 212, 227, 118, 116, 172, 176, 75, 93, 179, 136, 98, 215, 160, 204,
    138, 169, 178, 206, 220, 238, 254,
];

struct MachineCodeRank;

impl memchr::arch::all::packedpair::HeuristicFrequencyRank for MachineCodeRank {
    fn rank(&self, byte: u8) -> u8 {
        MACHINE_CODE_BYTE_RANK[usize::from(byte)]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pattern {
    tokens: Vec<PatternToken>,
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self, PatternError> {
        let mut tokens = Vec::new();
        for raw in text.split_whitespace() {
            let token = match raw {
                "?" | "??" => PatternToken::Wildcard,
                masked if masked.contains('/') => parse_masked_token(masked)?,
                hex => {
                    let value = u8::from_str_radix(hex, 16)
                        .map_err(|_| PatternError::InvalidToken(hex.to_owned()))?;
                    PatternToken::Byte(value)
                }
            };
            tokens.push(token);
        }

        if tokens.is_empty() {
            return Err(PatternError::Empty);
        }

        Ok(Self { tokens })
    }

    /// Whether the pattern constrains fewer than all bits of its bytes.
    pub fn has_wildcard(&self) -> bool {
        self.tokens.iter().any(|token| !token.is_literal())
    }

    pub fn tokens(&self) -> &[PatternToken] {
        &self.tokens
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    pub fn matches_at(&self, haystack: &[u8], offset: usize) -> bool {
        let Some(window) = haystack.get(offset..offset + self.tokens.len()) else {
            return false;
        };
        self.tokens
            .iter()
            .zip(window)
            .all(|(token, &byte)| token.matches(byte))
    }

    pub fn find_all(&self, haystack: &[u8]) -> Vec<usize> {
        self.find_matches(haystack, usize::MAX).0
    }

    pub fn find_all_bounded(
        &self,
        haystack: &[u8],
        max_matches: usize,
    ) -> Result<Vec<usize>, PatternError> {
        let (matches, truncated) = self.find_matches(haystack, max_matches);
        if truncated {
            Err(PatternError::TooManyMatches(max_matches))
        } else {
            Ok(matches)
        }
    }

    fn find_matches(&self, haystack: &[u8], max_matches: usize) -> (Vec<usize>, bool) {
        if haystack.len() < self.tokens.len() {
            return (Vec::new(), false);
        }
        let limit = haystack.len() - self.tokens.len();

        let Some((anchor_index, anchor_bytes)) = self.longest_literal_run() else {
            let count = limit.saturating_add(1);
            return ((0..count.min(max_matches)).collect(), count > max_matches);
        };

        let mut matches = Vec::with_capacity(max_matches.min(16));
        let finder = memchr::memmem::FinderBuilder::new()
            .build_forward_with_ranker(MachineCodeRank, &anchor_bytes);
        let mut search_from = 0usize;
        while let Some(relative) = finder.find(&haystack[search_from..]) {
            let anchor_offset = search_from + relative;
            if anchor_offset >= anchor_index {
                let candidate = anchor_offset - anchor_index;
                if candidate <= limit && self.matches_at(haystack, candidate) {
                    if matches.len() == max_matches {
                        return (matches, true);
                    }
                    matches.push(candidate);
                }
            }
            search_from = anchor_offset + 1;
        }

        (matches, false)
    }

    pub fn find_unique(&self, haystack: &[u8]) -> Result<usize, PatternError> {
        let (matches, truncated) = self.find_matches(haystack, 2);
        match matches.len() {
            0 => Err(PatternError::NoMatch),
            1 => Ok(matches[0]),
            _ if truncated => Err(PatternError::Ambiguous(2)),
            n => Err(PatternError::Ambiguous(n)),
        }
    }

    fn longest_literal_run(&self) -> Option<(usize, Vec<u8>)> {
        let mut best_start = 0usize;
        let mut best_len = 0usize;
        let mut current_start = 0usize;
        let mut current_len = 0usize;

        for (idx, token) in self.tokens.iter().enumerate() {
            match token {
                PatternToken::Byte(_) => {
                    if current_len == 0 {
                        current_start = idx;
                    }
                    current_len += 1;
                    if current_len > best_len {
                        best_start = current_start;
                        best_len = current_len;
                    }
                }
                PatternToken::Wildcard | PatternToken::Masked { .. } => {
                    current_len = 0;
                }
            }
        }

        if best_len == 0 {
            return None;
        }

        let bytes = self.tokens[best_start..best_start + best_len]
            .iter()
            .map(|token| match token {
                PatternToken::Byte(byte) => *byte,
                PatternToken::Wildcard | PatternToken::Masked { .. } => {
                    unreachable!("literal run contains no wildcards")
                }
            })
            .collect();
        Some((best_start, bytes))
    }
}

fn parse_masked_token(text: &str) -> Result<PatternToken, PatternError> {
    let invalid = || PatternError::InvalidToken(text.to_owned());
    let (value, mask) = text.split_once('/').ok_or_else(invalid)?;
    let value = u8::from_str_radix(value, 16).map_err(|_| invalid())?;
    let mask = u8::from_str_radix(mask, 16).map_err(|_| invalid())?;
    if value & !mask != 0 {
        return Err(invalid());
    }
    Ok(match mask {
        0 => PatternToken::Wildcard,
        0xFF => PatternToken::Byte(value),
        _ => PatternToken::Masked { value, mask },
    })
}

/// Scan backward from `body_offset` to find a function prologue.
///
/// The prologue bytes are stored in reverse order:
/// "scan order", i.e. `prologue[0]` is the byte **closest** to the body
/// (highest address), and `prologue[N-1]` is the function entry byte
/// (lowest address). The returned offset is the function entry point.
///
/// This mirrors the C++ logic:
/// ```text
/// for i in 0..max_scan:
///     for j in 0..prologue.len():
///         check haystack[body_offset - i - j] == prologue[j]
///     if all match: return body_offset - i - prologue.len() + 1
/// ```
/// Bytes scanned back from a body match while looking for the entry's pushes.
/// A prologue saves at most a handful of registers, so this only has to cover
/// their encodings.
const ENTRY_PUSH_SCAN: usize = 0x20;

/// Walk back from `body_offset` over the register saves a function entry begins
/// with, and return the entry.
///
/// `body_offset` must be the first byte after those saves. Unlike
/// `find_prologue_upwards` this does not pin how many registers are saved, so
/// one pattern covers builds whose entry saves a different number of them: the
/// same code then resolves to the real entry instead of two bytes into it.
///
/// Only `push r32`/`push r64` encodings are crossed, plus a frame pointer
/// set up as `push ebp/rbp; mov ebp/rbp, esp/rsp`, which keeps the stop
/// condition unambiguous: builds that keep or drop the frame pointer resolve
/// to the same entry. The bytes ahead of a function are padding or a
/// terminator, neither of which decodes as a push.
///
/// `bitness` is 32 or 64. Bytes 0x40..=0x4f are REX prefixes only in 64-bit
/// code; in 32-bit code they are one-byte `inc`/`dec`, which must stop the walk
/// rather than be read as part of a push.
/// Length of a `push ebp/rbp; mov ebp/rbp, esp/rsp` frame setup that ends
/// `code`, in either `mov` encoding.
fn frame_setup_len(code: &[u8], bitness: u32) -> Option<usize> {
    let setups: &[&[u8]] = if bitness == 64 {
        &[&[0x55, 0x48, 0x89, 0xE5], &[0x55, 0x48, 0x8B, 0xEC]]
    } else {
        &[&[0x55, 0x89, 0xE5], &[0x55, 0x8B, 0xEC]]
    };
    setups
        .iter()
        .find(|setup| code.ends_with(setup))
        .map(|setup| setup.len())
}

pub fn find_entry_pushes(
    haystack: &[u8],
    body_offset: usize,
    bitness: u32,
) -> Result<usize, PatternError> {
    if body_offset > haystack.len() {
        return Err(PatternError::NoMatch);
    }
    let limit = ENTRY_PUSH_SCAN.min(body_offset);
    let mut entry = body_offset;
    loop {
        let consumed = body_offset - entry;
        // A REX-prefixed push spans two bytes, so prefer it when the byte ahead
        // of a bare push is a REX prefix.
        let two = (bitness == 64 && entry >= 2 && consumed + 2 <= limit)
            .then(|| &haystack[entry - 2..entry])
            .filter(|window| (0x40..=0x4f).contains(&window[0]) && is_push_opcode(window[1]));
        let one = (entry >= 1 && consumed < limit)
            .then(|| haystack[entry - 1])
            .filter(|&byte| is_push_opcode(byte));
        let frame =
            frame_setup_len(&haystack[..entry], bitness).filter(|&len| consumed + len <= limit);
        entry -= match (frame, two, one) {
            (Some(len), _, _) => len,
            (None, Some(_), _) => 2,
            (None, None, Some(_)) => 1,
            (None, None, None) => break,
        };
    }
    if entry == body_offset {
        return Err(PatternError::NoMatch);
    }
    Ok(entry)
}

fn is_push_opcode(byte: u8) -> bool {
    (0x50..=0x57).contains(&byte)
}

pub fn find_prologue_upwards(
    haystack: &[u8],
    body_offset: usize,
    prologue: &[u8],
    max_scan: usize,
) -> Result<usize, PatternError> {
    if prologue.is_empty() {
        return Err(PatternError::Empty);
    }

    let limit = max_scan.min(body_offset);
    for i in 0..=limit {
        let anchor = body_offset - i;
        let mut found = true;
        for (j, &expected) in prologue.iter().enumerate() {
            if anchor < j {
                found = false;
                break;
            }
            if haystack[anchor - j] != expected {
                found = false;
                break;
            }
        }
        if found {
            // Function entry is at the lowest-addressed prologue byte.
            return Ok(anchor - prologue.len() + 1);
        }
    }

    Err(PatternError::NoMatch)
}

/// Follows an `E8` (call) or `E9` (jmp) rel32 at `match_offset` to its target,
/// returned as a byte offset relative to the start of `haystack`.
pub fn follow_relative_call(haystack: &[u8], match_offset: usize) -> Result<i64, PatternError> {
    const REL32_INSTR_LEN: usize = 5;

    let opcode = *haystack
        .get(match_offset)
        .ok_or(PatternError::FollowOutOfBounds)?;
    if opcode != 0xE8 && opcode != 0xE9 {
        return Err(PatternError::FollowUnsupportedOpcode);
    }

    let disp_bytes = haystack
        .get(match_offset + 1..match_offset + REL32_INSTR_LEN)
        .ok_or(PatternError::FollowOutOfBounds)?;
    let displacement =
        i32::from_le_bytes([disp_bytes[0], disp_bytes[1], disp_bytes[2], disp_bytes[3]]);

    Ok(match_offset as i64 + REL32_INSTR_LEN as i64 + displacement as i64)
}

/// Scan forward from `offset` for up to `max_scan` bytes, find the last
/// `E8 rel32` CALL before the next `C3` RET, and return its target offset
/// relative to the start of `haystack`.
pub fn follow_last_call_before_ret(
    haystack: &[u8],
    offset: usize,
    max_scan: usize,
) -> Result<usize, PatternError> {
    let end = offset.saturating_add(max_scan).min(haystack.len());
    let mut last_call_target = None;

    let mut pos = offset;
    while pos + 5 <= end {
        let byte = haystack[pos];
        if byte == 0xC3 {
            break;
        }
        if byte == 0xE8 {
            let rel = i32::from_le_bytes([
                haystack[pos + 1],
                haystack[pos + 2],
                haystack[pos + 3],
                haystack[pos + 4],
            ]);
            let target = pos as i64 + 5 + rel as i64;
            if target >= 0 && (target as usize) < haystack.len() {
                last_call_target = Some(target as usize);
            }
            pos += 5;
        } else {
            pos += 1;
        }
    }

    last_call_target.ok_or(PatternError::NoCallTarget)
}

// ---------------------------------------------------------------------------
// Pattern registry loaded from TOML file
// ---------------------------------------------------------------------------

pub mod registry;
pub mod scan;

#[cfg(test)]
mod tests {
    use super::{
        find_entry_pushes, find_prologue_upwards, follow_last_call_before_ret,
        follow_relative_call, Pattern, PatternError, PatternToken, MACHINE_CODE_BYTE_RANK,
    };

    #[test]
    fn parses_bytes_and_wildcards() {
        let pattern = Pattern::parse("E8 ? ?? 83 c4").expect("pattern should parse");
        assert_eq!(
            pattern.tokens(),
            &[
                PatternToken::Byte(0xE8),
                PatternToken::Wildcard,
                PatternToken::Wildcard,
                PatternToken::Byte(0x83),
                PatternToken::Byte(0xC4),
            ]
        );
    }

    #[test]
    fn rejects_empty_pattern() {
        assert_eq!(Pattern::parse("   "), Err(PatternError::Empty));
    }

    #[test]
    fn rejects_invalid_hex() {
        assert_eq!(
            Pattern::parse("E8 ZZ"),
            Err(PatternError::InvalidToken("ZZ".to_owned()))
        );
    }

    #[test]
    fn finds_all_matches_including_wildcards() {
        let haystack = [0x00, 0x83, 0xC4, 0x90, 0x83, 0x10];
        let pattern = Pattern::parse("83 ?").expect("pattern should parse");
        assert_eq!(pattern.find_all(&haystack), vec![1, 4]);
    }

    #[test]
    fn finds_matches_with_leading_wildcard() {
        let haystack = [0x00, 0x83, 0xC4, 0x90, 0x83, 0x10];
        let pattern = Pattern::parse("? 83").expect("pattern should parse");
        assert_eq!(pattern.find_all(&haystack), vec![0, 3]);
    }

    #[test]
    fn finds_overlapping_literal_anchor_matches() {
        let haystack = [0xAA, 0xAA, 0xAA];
        let pattern = Pattern::parse("AA AA").expect("pattern should parse");
        assert_eq!(pattern.find_all(&haystack), vec![0, 1]);
        assert_eq!(
            pattern.find_unique(&haystack),
            Err(PatternError::Ambiguous(2))
        );
    }

    #[test]
    fn bounded_scan_rejects_broad_literal_and_wildcard_patterns() {
        let literal = Pattern::parse("AA").unwrap();
        let wildcard = Pattern::parse("?").unwrap();
        let haystack = [0xaa; 32];

        assert_eq!(
            literal.find_all_bounded(&haystack, 4),
            Err(PatternError::TooManyMatches(4))
        );
        assert_eq!(
            wildcard.find_all_bounded(&haystack, 4),
            Err(PatternError::TooManyMatches(4))
        );
        assert_eq!(
            wildcard.find_unique(&haystack),
            Err(PatternError::Ambiguous(2))
        );
    }

    /// `push r14; push r13; push r12; push rbp; push rbx`, the five-register
    /// save, behind int3 padding.
    const FIVE_SAVES: &[u8] = &[
        0xcc, 0xcc, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x55, 0x53, 0x48, 0x83, 0xec, 0x20,
    ];
    /// The same entry with one register fewer.
    const FOUR_SAVES: &[u8] = &[
        0xcc, 0xcc, 0x41, 0x55, 0x41, 0x54, 0x55, 0x53, 0x48, 0x83, 0xec, 0x28,
    ];

    #[test]
    fn entry_push_scan_spans_either_register_save_count() {
        // The body offset is the frame setup in both, and the entry is the
        // first push, wherever that is.
        assert_eq!(find_entry_pushes(FIVE_SAVES, 10, 64), Ok(2));
        assert_eq!(find_entry_pushes(FOUR_SAVES, 8, 64), Ok(2));
    }

    #[test]
    fn entry_push_scan_crosses_a_frame_pointer_setup() {
        // `push rbp; mov rbp, rsp; push r15; push rbx; sub rsp, 0x20`: the
        // same body as a build without the frame pointer resolves to `push rbp`.
        let code = [
            0xcc, 0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x53, 0x48, 0x83, 0xec, 0x20,
        ];
        assert_eq!(find_entry_pushes(&code, 8, 64), Ok(1));
        // `push ebp; mov ebp, esp; push edi; push esi` in 32-bit code.
        let code = [0xc3, 0x55, 0x89, 0xe5, 0x57, 0x56, 0x83, 0xec, 0x10];
        assert_eq!(find_entry_pushes(&code, 6, 32), Ok(1));
        // A `mov` with no `push rbp` ahead of it is not a frame setup.
        let code = [0xc3, 0x48, 0x89, 0xe5, 0x53, 0x90];
        assert_eq!(find_entry_pushes(&code, 5, 64), Ok(4));
    }

    #[test]
    fn entry_push_scan_prefers_the_rex_prefixed_push() {
        // Read one byte at a time, `41 55` would look like `push rbp` at the
        // 0x55 and leave the 0x41 behind, landing two bytes into the function.
        assert_eq!(find_entry_pushes(&[0xcc, 0x41, 0x55, 0x90], 3, 64), Ok(1));
    }

    #[test]
    fn entry_push_scan_reads_rex_bytes_as_instructions_in_32_bit_code() {
        // `dec ebx; push ebx; push ebp`: in 32-bit code 0x4b is its own
        // instruction, so the entry is the first push, not the dec.
        let code = [0xcc, 0x4b, 0x53, 0x55, 0x90];
        assert_eq!(find_entry_pushes(&code, 4, 32), Ok(2));
        // The same bytes in 64-bit code are `push r11; push rbp`.
        assert_eq!(find_entry_pushes(&code, 4, 64), Ok(1));
    }

    #[test]
    fn entry_push_scan_stops_at_a_terminator() {
        // `ret` then two pushes: the scan must not cross the ret.
        let code = [0xc3, 0x55, 0x53, 0x90];
        assert_eq!(find_entry_pushes(&code, 3, 64), Ok(1));
    }

    #[test]
    fn entry_push_scan_rejects_a_body_with_no_saves() {
        assert_eq!(
            find_entry_pushes(&[0xcc, 0xcc, 0x90, 0x90], 3, 64),
            Err(PatternError::NoMatch)
        );
        assert_eq!(
            find_entry_pushes(&[0x55], 5, 64),
            Err(PatternError::NoMatch)
        );
    }

    #[test]
    fn machine_code_rank_is_a_permutation() {
        let mut seen = [false; 256];
        for &rank in &MACHINE_CODE_BYTE_RANK {
            assert!(!seen[usize::from(rank)]);
            seen[usize::from(rank)] = true;
        }
        // Padding, REX.W and mov are among the most common bytes in code.
        for byte in [0x00, 0x48, 0x89] {
            assert!(MACHINE_CODE_BYTE_RANK[byte] > 240);
        }
    }

    #[test]
    fn find_unique_returns_single_offset() {
        let haystack = [0x90, 0xE8, 0x01, 0x02, 0x03, 0x04, 0x88];
        let pattern = Pattern::parse("E8 ? ? ? ? 88").expect("pattern should parse");
        assert_eq!(pattern.find_unique(&haystack), Ok(1));
    }

    #[test]
    fn find_unique_rejects_ambiguous() {
        let haystack = [0x83, 0xC4, 0x00, 0x83, 0xC4];
        let pattern = Pattern::parse("83 C4").expect("pattern should parse");
        assert_eq!(
            pattern.find_unique(&haystack),
            Err(PatternError::Ambiguous(2))
        );
    }

    #[test]
    fn find_unique_rejects_no_match() {
        let haystack = [0x00, 0x11, 0x22];
        let pattern = Pattern::parse("DE AD").expect("pattern should parse");
        assert_eq!(pattern.find_unique(&haystack), Err(PatternError::NoMatch));
    }

    #[test]
    fn masked_tokens_match_only_the_masked_bits() {
        let pattern = Pattern::parse("? ? ? 94/FC").unwrap();
        assert_eq!(
            pattern.tokens()[3],
            PatternToken::Masked {
                value: 0x94,
                mask: 0xFC
            }
        );
        assert!(pattern.has_wildcard());
        // bl with a negative immediate sets the low bits of the top byte.
        assert!(pattern.matches_at(&0x97FF_FFFFu32.to_le_bytes(), 0));
        assert!(!pattern.matches_at(&0x17FF_FFFFu32.to_le_bytes(), 0));
        assert_eq!(
            Pattern::parse("94/FF").unwrap().tokens(),
            &[PatternToken::Byte(0x94)]
        );
        assert_eq!(
            Pattern::parse("00/00").unwrap().tokens(),
            &[PatternToken::Wildcard]
        );
        assert!(Pattern::parse("95/FC").is_err(), "value outside its mask");
        assert!(Pattern::parse("94/").is_err());
    }

    #[test]
    fn follows_forward_call_rel32() {
        // E8 03 00 00 00 at offset 0 -> target = 0 + 5 + 3 = 8
        let haystack = [0xE8, 0x03, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0xC3];
        assert_eq!(follow_relative_call(&haystack, 0), Ok(8));
    }

    #[test]
    fn follows_backward_call_rel32() {
        // at offset 10: E8 F6 FF FF FF -> disp = -10 -> target = 10 + 5 - 10 = 5
        let mut haystack = [0x90u8; 16];
        haystack[10] = 0xE8;
        haystack[11] = 0xF6;
        haystack[12] = 0xFF;
        haystack[13] = 0xFF;
        haystack[14] = 0xFF;
        assert_eq!(follow_relative_call(&haystack, 10), Ok(5));
    }

    #[test]
    fn rejects_non_call_opcode() {
        let haystack = [0x90, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert_eq!(
            follow_relative_call(&haystack, 0),
            Err(PatternError::FollowUnsupportedOpcode)
        );
    }

    #[test]
    fn rejects_truncated_displacement() {
        let haystack = [0xE8, 0x01, 0x02];
        assert_eq!(
            follow_relative_call(&haystack, 0),
            Err(PatternError::FollowOutOfBounds)
        );
    }

    #[test]
    fn finds_prologue_upwards_standard() {
        // Memory layout:
        //   offset 3: 55 89 E5  (push ebp; mov ebp, esp; function prologue)
        //   offset 10: 83 EC 24 (sub esp, 0x24; body pattern match)
        //
        // Prologue bytes in scan order (closest to body first):
        //   [0xE5, 0x89, 0x55]
        // Scanning from body_offset=10 backward:
        //   anchor=10: haystack[10]=0x83 != 0xE5
        //   ...
        //   anchor=5: haystack[5]=0xE5 == [0], haystack[4]=0x89 == [1], haystack[3]=0x55 == [2]
        //   → function entry = 5 - 3 + 1 = 3
        let mut buf = [0x90u8; 20];
        buf[3] = 0x55;
        buf[4] = 0x89;
        buf[5] = 0xE5;
        buf[10] = 0x83;
        buf[11] = 0xEC;
        buf[12] = 0x24;
        let result = find_prologue_upwards(&buf, 10, &[0xE5, 0x89, 0x55], 100);
        assert_eq!(result, Ok(3));
    }

    #[test]
    fn finds_prologue_upwards_four_byte() {
        // Simulate: prologue "53 56 57 55" (scan order = closest to body first)
        // In memory (forward): 55 57 56 53 ... body
        let mut buf = [0x90u8; 30];
        buf[4] = 0x55;
        buf[5] = 0x57;
        buf[6] = 0x56;
        buf[7] = 0x53;
        // body at offset 15
        buf[15] = 0x83;
        buf[16] = 0xEC;
        buf[17] = 0x0C;
        // Scan from 15, prologue [0x53, 0x56, 0x57, 0x55]
        // anchor=7: buf[7]=0x53, buf[6]=0x56, buf[5]=0x57, buf[4]=0x55 → match
        // entry = 7 - 4 + 1 = 4
        let result = find_prologue_upwards(&buf, 15, &[0x53, 0x56, 0x57, 0x55], 100);
        assert_eq!(result, Ok(4));
    }

    #[test]
    fn prologue_not_found_returns_no_match() {
        let buf = [0x90u8; 20];
        let result = find_prologue_upwards(&buf, 15, &[0x55, 0x89, 0xE5], 100);
        assert_eq!(result, Err(PatternError::NoMatch));
    }

    #[test]
    fn prologue_respects_max_scan() {
        // Prologue exists but beyond max_scan distance
        let mut buf = [0x90u8; 30];
        buf[3] = 0x55;
        buf[4] = 0x89;
        buf[5] = 0xE5;
        // body at offset 20
        let result = find_prologue_upwards(&buf, 20, &[0xE5, 0x89, 0x55], 5);
        assert_eq!(result, Err(PatternError::NoMatch));
    }

    #[test]
    fn resolves_call_site_then_follows_to_callee() {
        // Synthetic buffer: a unique call-site signature, then NOPs, then the callee.
        // The call at offset 4 (E8 0A 00 00 00) targets 4 + 5 + 10 = 19.
        let mut haystack = [0x90u8; 32];
        haystack[4] = 0xE8;
        haystack[5] = 0x0A;
        haystack[6] = 0x00;
        haystack[7] = 0x00;
        haystack[8] = 0x00;
        haystack[9] = 0x88;
        haystack[10] = 0x45;

        let pattern = Pattern::parse("E8 ? ? ? ? 88 45").expect("pattern should parse");
        let site = pattern.find_unique(&haystack).expect("call site is unique");
        assert_eq!(site, 4);

        let callee = follow_relative_call(&haystack, site).expect("callee resolves");
        assert_eq!(callee, 19);
    }

    #[test]
    fn follows_last_call_before_ret() {
        let mut haystack = [0x90u8; 40];
        haystack[4] = 0xE8;
        haystack[5] = 0x05;
        haystack[6] = 0x00;
        haystack[7] = 0x00;
        haystack[8] = 0x00;
        haystack[12] = 0xE8;
        haystack[13] = 0x09;
        haystack[14] = 0x00;
        haystack[15] = 0x00;
        haystack[16] = 0x00;
        haystack[20] = 0xC3;

        assert_eq!(follow_last_call_before_ret(&haystack, 0, 32), Ok(26));
    }

    #[test]
    fn last_call_stops_at_ret() {
        let mut haystack = [0x90u8; 32];
        haystack[3] = 0xC3;
        haystack[4] = 0xE8;
        haystack[5] = 0x01;

        assert_eq!(
            follow_last_call_before_ret(&haystack, 0, 16),
            Err(PatternError::NoCallTarget)
        );
    }
}
