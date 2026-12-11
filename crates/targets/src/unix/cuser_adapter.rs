//! `CUser` implementations behind IClientUser vtable entries.
//!
//! Steam exposes `IClientUser` as a secondary base of `CUser`, so a vtable
//! entry is usually a `this`-adjusting thunk that tail-jumps into the
//! implementation.

use iced_x86::{Decoder, DecoderOptions, FlowControl, MemorySize, Mnemonic, OpKind, Register};

const IMPLEMENTATION_SCAN: usize = 0x80;

fn bounded(code: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = code.len().min(offset.checked_add(len)?);
    code.get(offset..end)
}

/// `CUser::RequiresLegacyCDKey(AppId_t, bool *pbHasKey)` clears `*pbHasKey`
/// through a register before its first early return. That byte store is the
/// evidence that the out-parameter contract assumed by the hook still holds.
pub fn validate_requires_legacy_cdkey(code: &[u8], offset: usize, bitness: u32) -> bool {
    let Some(bytes) = bounded(code, offset, IMPLEMENTATION_SCAN) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(bitness, bytes, offset as u64, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return false;
        }
        let clears_flag = instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_size() == MemorySize::UInt8
            && instruction.memory_displacement64() == 0
            && !matches!(
                instruction.memory_base(),
                Register::None | Register::RSP | Register::RBP | Register::ESP | Register::EBP
            )
            && instruction.op1_kind() == OpKind::Immediate8
            && instruction.immediate8() == 0;
        if clears_flag {
            return true;
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
        ) {
            return false;
        }
    }
    false
}

/// arm64 forms of the adapter resolution. A secondary-base thunk is
/// `mov xN, #-adjust; add x0, x0, xN; b implementation` (or `sub x0, x0,
/// #adjust; b implementation`).
pub mod arm64 {
    use crate::arm64::{decode_at, trace, Insn, Origin, ZR_OR_SP};

    const THUNK_SCAN: usize = 0x10;
    const IMPLEMENTATION_SCAN: usize = 0x80;

    /// The `this` adjustment at `offset` and the offset after it: `sub x0,
    /// x0, #adj`, or the adjustment in a scratch register, added negative
    /// (clang) or subtracted (GCC).
    fn this_adjustment(code: &[u8], offset: usize) -> Option<usize> {
        match decode_at(code, offset)? {
            Insn::SubImm { rd: 0, rn: 0, .. } => Some(offset + 4),
            Insn::MovImm { rd, value } if rd != 0 => match decode_at(code, offset + 4)? {
                Insn::AddReg {
                    rd: 0,
                    rn: 0,
                    rm,
                    shift: 0,
                } if rm == rd && (value as i64) < 0 => Some(offset + 8),
                Insn::SubReg {
                    rd: 0,
                    rn: 0,
                    rm,
                    shift: 0,
                } if rm == rd && (value as i64) > 0 => Some(offset + 8),
                _ => None,
            },
            _ => None,
        }
    }

    /// Offset of the implementation behind a `this`-adjusting adapter thunk at
    /// `offset`, or `None` when the code there is not such a thunk.
    pub fn adapter_thunk_target(code: &[u8], offset: usize) -> Option<usize> {
        let jump = this_adjustment(code, offset)?;
        if jump >= offset + THUNK_SCAN {
            return None;
        }
        match decode_at(code, jump)? {
            Insn::B { target } => usize::try_from(target)
                .ok()
                .filter(|&target| target < code.len()),
            _ => None,
        }
    }

    /// `CUser::RequiresLegacyCDKey(this, app, has_key)` clears `*has_key`
    /// before it can return.
    pub fn validate_requires_legacy_cdkey(code: &[u8], offset: usize) -> bool {
        trace(code, offset, IMPLEMENTATION_SCAN)
            .iter()
            .filter(|step| step.reachable)
            .any(|step| {
                matches!(step.insn, Insn::Store { rt: ZR_OR_SP, rn, offset: 0, size: 1, simd: false }
                    if step.origin(rn) == Some(Origin::Argument(2)))
            })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn code(words: &[u32]) -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        }

        #[test]
        fn accepts_the_flag_clearing_implementation() {
            // strb wzr, [x2]; ret
            assert!(validate_requires_legacy_cdkey(
                &code(&[0x3900_005F, 0xD65F_03C0]),
                0
            ));
        }

        #[test]
        fn rejects_a_cdkey_body_without_the_flag_clear() {
            // strb wzr, [x1]; ret
            assert!(!validate_requires_legacy_cdkey(
                &code(&[0x3900_003F, 0xD65F_03C0]),
                0
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::validate_requires_legacy_cdkey;

    const IMPLEMENTATION_X64: &[u8] = &[
        0x41, 0x55, // push r13
        0x49, 0x89, 0xfd, // mov r13, rdi
        0x49, 0x89, 0xd4, // mov r12, rdx
        0xc6, 0x02, 0x00, // mov byte [rdx], 0
        0xc3, // ret
    ];
    const IMPLEMENTATION_X86: &[u8] = &[
        0x55, // push ebp
        0x8b, 0x44, 0x24, 0x0c, // mov eax, [esp + 0xc]
        0xc6, 0x00, 0x00, // mov byte [eax], 0
        0xc3, // ret
    ];
    const UNRELATED_X64: &[u8] = &[
        0x41, 0x55, // push r13
        0xc6, 0x44, 0x24, 0x24, 0x00, // mov byte [rsp + 0x24], 0
        0xc3, // ret
    ];
    const UNRELATED_X86: &[u8] = &[
        0x55, // push ebp
        0xc6, 0x44, 0x24, 0x10, 0x00, // mov byte [esp + 0x10], 0
        0xc3, // ret
    ];

    #[test]
    fn accepts_the_flag_clearing_implementation() {
        assert!(validate_requires_legacy_cdkey(IMPLEMENTATION_X64, 0, 64));
        assert!(validate_requires_legacy_cdkey(IMPLEMENTATION_X86, 0, 32));
    }

    #[test]
    fn rejects_implementation_without_flag_reset() {
        assert!(!validate_requires_legacy_cdkey(UNRELATED_X64, 0, 64));
        assert!(!validate_requires_legacy_cdkey(UNRELATED_X86, 0, 32));
    }
}
