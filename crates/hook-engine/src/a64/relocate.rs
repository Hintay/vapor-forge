//! AArch64 instruction relocation for detour trampolines.
//!
//! A detour overwrites one instruction at the function entry with a `B` to a
//! nearby thunk. The overwritten instruction runs from the trampoline instead,
//! so every PC-relative form is rewritten into a position-independent sequence
//! that reproduces its effect from any address.

use thiserror::Error;

/// Scratch registers AAPCS64 lets a veneer clobber between a call and entry.
const IP0: u32 = 16;
const IP1: u32 = 17;

const LR: u32 = 30;

const NOP: u32 = 0xD503_201F;
const BR: u32 = 0xD61F_0000;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum RelocateError {
    #[error("instruction uses both scratch registers x16 and x17")]
    NoScratchRegister,
    #[error("instruction at the hook site is a return or indirect branch")]
    TerminatesFunction,
}

/// Rewrite the instruction originally at `pc` and append a jump back to
/// `pc + 4`, producing the complete trampoline body.
pub fn build_trampoline(insn: u32, pc: u64) -> Result<Vec<u32>, RelocateError> {
    if is_return_or_indirect_branch(insn) {
        return Err(RelocateError::TerminatesFunction);
    }
    let scratch = scratch_register(insn)?;
    let mut out = Vec::with_capacity(12);
    relocate(insn, pc, scratch, &mut out);
    if !is_branch_imm26(insn) {
        emit_jump(&mut out, scratch, pc.wrapping_add(4));
    }
    Ok(out)
}

/// Build a thunk that jumps to `destination` through x16.
pub fn build_jump_thunk(destination: u64) -> Vec<u32> {
    let mut out = Vec::with_capacity(4);
    emit_jump(&mut out, IP0, destination);
    out
}

/// Encode `B` from `from` to `to`, or `None` when out of the ±128 MiB range.
pub fn encode_branch(from: u64, to: u64) -> Option<u32> {
    let delta = (to as i64).wrapping_sub(from as i64);
    if delta % 4 != 0 || !fits_signed(delta >> 2, 26) {
        return None;
    }
    Some(0x1400_0000 | ((delta >> 2) as u32 & 0x03FF_FFFF))
}

fn relocate(insn: u32, pc: u64, scratch: u32, out: &mut Vec<u32>) {
    // B / BL imm26
    if insn & 0x7C00_0000 == 0x1400_0000 {
        let target = pc.wrapping_add_signed(sign_extend(insn & 0x03FF_FFFF, 26) << 2);
        if insn & 0x8000_0000 != 0 {
            // BL: the callee returns straight into the original function.
            emit_load_constant(out, LR, pc.wrapping_add(4));
        }
        emit_jump(out, scratch, target);
        return;
    }
    // B.cond imm19, CBZ/CBNZ imm19
    if insn & 0xFF00_0010 == 0x5400_0000 || insn & 0x7E00_0000 == 0x3400_0000 {
        let target = pc.wrapping_add_signed(sign_extend((insn >> 5) & 0x7FFFF, 19) << 2);
        let taken_skip = (insn & !(0x7FFFF << 5)) | (2 << 5);
        emit_conditional(out, taken_skip, scratch, target);
        return;
    }
    // TBZ/TBNZ imm14
    if insn & 0x7E00_0000 == 0x3600_0000 {
        let target = pc.wrapping_add_signed(sign_extend((insn >> 5) & 0x3FFF, 14) << 2);
        let taken_skip = (insn & !(0x3FFF << 5)) | (2 << 5);
        emit_conditional(out, taken_skip, scratch, target);
        return;
    }
    // ADR / ADRP
    if insn & 0x1F00_0000 == 0x1000_0000 {
        let rd = insn & 0x1F;
        let imm = sign_extend(((insn >> 5) & 0x7FFFF) << 2 | ((insn >> 29) & 0x3), 21);
        let value = if insn & 0x8000_0000 != 0 {
            (pc & !0xFFF).wrapping_add_signed(imm << 12)
        } else {
            pc.wrapping_add_signed(imm)
        };
        if rd != 31 {
            emit_load_constant(out, rd, value);
        }
        return;
    }
    // Load register (literal)
    if insn & 0x3B00_0000 == 0x1800_0000 {
        let rt = insn & 0x1F;
        let address = pc.wrapping_add_signed(sign_extend((insn >> 5) & 0x7FFFF, 19) << 2);
        let opc = insn >> 30;
        let simd = insn & 0x0400_0000 != 0;
        match (opc, simd) {
            // PRFM (literal) only hints the cache.
            (0b11, false) => out.push(NOP),
            (_, false) => {
                emit_load_constant(out, rt, address);
                out.push(
                    match opc {
                        0b00 => 0xB940_0000, // LDR Wt, [Xn]
                        0b01 => 0xF940_0000, // LDR Xt, [Xn]
                        _ => 0xB980_0000,    // LDRSW Xt, [Xn]
                    } | (rt << 5)
                        | rt,
                );
            }
            (_, true) => {
                emit_load_constant(out, scratch, address);
                out.push(
                    match opc {
                        0b00 => 0xBD40_0000, // LDR St, [Xn]
                        0b01 => 0xFD40_0000, // LDR Dt, [Xn]
                        _ => 0x3DC0_0000,    // LDR Qt, [Xn]
                    } | (scratch << 5)
                        | rt,
                );
            }
        }
        return;
    }
    out.push(insn);
}

/// `<cond> +8; B +20; <jump to target>`: the copied condition reaches the
/// absolute jump when taken and falls through past it otherwise.
fn emit_conditional(out: &mut Vec<u32>, taken_skip: u32, scratch: u32, target: u64) {
    out.push(taken_skip);
    out.push(0x1400_0005);
    emit_jump(out, scratch, target);
}

/// `LDR Xs, #8; BR Xs; .quad target`
fn emit_jump(out: &mut Vec<u32>, scratch: u32, target: u64) {
    out.push(0x5800_0040 | scratch);
    out.push(BR | (scratch << 5));
    push_u64(out, target);
}

/// `LDR Xd, #8; B #12; .quad value`
fn emit_load_constant(out: &mut Vec<u32>, rd: u32, value: u64) {
    out.push(0x5800_0040 | rd);
    out.push(0x1400_0003);
    push_u64(out, value);
}

fn push_u64(out: &mut Vec<u32>, value: u64) {
    out.push(value as u32);
    out.push((value >> 32) as u32);
}

/// Pick x16 or x17, whichever the instruction cannot write, so the jump back
/// does not clobber a value it produced. Registers it only reads do not
/// matter: the scratch is overwritten after the instruction has run, and
/// AAPCS64 lets x16/x17 hold garbage at function entry.
fn scratch_register(insn: u32) -> Result<u32, RelocateError> {
    let mut written = vec![insn & 0x1F];
    if is_load_store(insn) {
        // Base register writeback.
        written.push((insn >> 5) & 0x1F);
        if is_load_store_pair(insn) {
            written.push((insn >> 10) & 0x1F);
        }
    }
    [IP0, IP1]
        .into_iter()
        .find(|reg| !written.contains(reg))
        .ok_or(RelocateError::NoScratchRegister)
}

fn is_load_store(insn: u32) -> bool {
    insn & 0x0A00_0000 == 0x0800_0000
}

fn is_load_store_pair(insn: u32) -> bool {
    insn & 0x3A00_0000 == 0x2800_0000
}

fn is_branch_imm26(insn: u32) -> bool {
    insn & 0x7C00_0000 == 0x1400_0000
}

fn is_return_or_indirect_branch(insn: u32) -> bool {
    // BR, BLR, RET and their pointer-authenticated forms.
    insn & 0xFE00_0000 == 0xD600_0000
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

fn fits_signed(value: i64, bits: u32) -> bool {
    let limit = 1i64 << (bits - 1);
    (-limit..limit).contains(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PC: u64 = 0x1_0000_4000;

    fn quad(words: &[u32]) -> u64 {
        u64::from(words[0]) | (u64::from(words[1]) << 32)
    }

    #[test]
    fn copies_plain_instruction_and_jumps_back() {
        // stp x29, x30, [sp, #-16]!
        let body = build_trampoline(0xA9BF_7BFD, PC).unwrap();
        assert_eq!(body[0], 0xA9BF_7BFD);
        assert_eq!(body[1], 0x5800_0050);
        assert_eq!(body[2], 0xD61F_0200);
        assert_eq!(quad(&body[3..]), PC + 4);
    }

    #[test]
    fn avoids_scratch_written_by_the_instruction() {
        // mov x16, #0x1230 (stack probe setup)
        let body = build_trampoline(0xD282_4610, PC).unwrap();
        assert_eq!(body[0], 0xD282_4610);
        assert_eq!(body[1], 0x5800_0051, "jump back must use x17");
        assert_eq!(body[2], 0xD61F_0220);
    }

    #[test]
    fn rewrites_adrp_to_absolute_page() {
        // adrp x8, #+0x3000
        let body = build_trampoline(0xF000_0008, PC + 0x123).unwrap();
        assert_eq!(body[0], 0x5800_0048);
        assert_eq!(body[1], 0x1400_0003);
        assert_eq!(quad(&body[2..]), PC + 0x3000);
    }

    #[test]
    fn rewrites_adr_with_negative_offset() {
        // adr x1, #-4
        let body = build_trampoline(0x10FF_FFE1, PC).unwrap();
        assert_eq!(body[0], 0x5800_0041);
        assert_eq!(quad(&body[2..]), PC - 4);
    }

    #[test]
    fn rewrites_bl_to_return_into_the_original() {
        // bl #+0x100
        let body = build_trampoline(0x9400_0040, PC).unwrap();
        assert_eq!(body.len(), 8);
        assert_eq!(body[0], 0x5800_005E, "loads x30");
        assert_eq!(quad(&body[2..]), PC + 4);
        assert_eq!(body[4], 0x5800_0050);
        assert_eq!(body[5], 0xD61F_0200);
        assert_eq!(quad(&body[6..]), PC + 0x100);
    }

    #[test]
    fn rewrites_b_without_jump_back() {
        // b #-0x200
        let body = build_trampoline(0x17FF_FF80, PC).unwrap();
        assert_eq!(body.len(), 4);
        assert_eq!(quad(&body[2..]), PC - 0x200);
    }

    #[test]
    fn rewrites_conditional_branches() {
        // b.ne #+0x40, cbz w0, #+0x40, tbnz x1, #3, #+0x40
        for insn in [0x5400_0201u32, 0x3400_0200, 0x3718_0201] {
            let body = build_trampoline(insn, PC).unwrap();
            let skip_field = if insn & 0x7E00_0000 == 0x3600_0000 {
                (body[0] >> 5) & 0x3FFF
            } else {
                (body[0] >> 5) & 0x7FFFF
            };
            assert_eq!(skip_field, 2, "{insn:08x}");
            assert_eq!(body[0] & 0x1F, insn & 0x1F);
            assert_eq!(body[1], 0x1400_0005);
            assert_eq!(quad(&body[4..]), PC + 0x40);
            assert_eq!(quad(&body[8..]), PC + 4);
        }
    }

    #[test]
    fn rewrites_literal_loads() {
        // ldr x3, #+0x20
        let body = build_trampoline(0x5800_0103, PC).unwrap();
        assert_eq!(body[0], 0x5800_0043);
        assert_eq!(quad(&body[2..]), PC + 0x20);
        assert_eq!(body[4], 0xF940_0063);
        // ldrsw x2, #-8
        let body = build_trampoline(0x98FF_FFC2, PC).unwrap();
        assert_eq!(body[4], 0xB980_0042);
        assert_eq!(quad(&body[2..]), PC - 8);
        // ldr q0, #+0x10
        let body = build_trampoline(0x9C00_0080, PC).unwrap();
        assert_eq!(body[0], 0x5800_0050);
        assert_eq!(body[4], 0x3DC0_0200);
        // prfm pldl1keep, #+0x10
        let body = build_trampoline(0xD800_0080, PC).unwrap();
        assert_eq!(body[0], NOP);
    }

    #[test]
    fn avoids_scratch_written_by_load_pair() {
        // ldp x16, x17, [sp], #16
        assert_eq!(
            build_trampoline(0xA8C1_47F0, PC),
            Err(RelocateError::NoScratchRegister)
        );
        // ldp x0, x16, [sp]
        let body = build_trampoline(0xA940_43E0, PC).unwrap();
        assert_eq!(body[1], 0x5800_0051);
    }

    #[test]
    fn rejects_returns() {
        assert_eq!(
            build_trampoline(0xD65F_03C0, PC),
            Err(RelocateError::TerminatesFunction)
        );
    }

    #[test]
    fn branch_range_is_checked() {
        assert_eq!(encode_branch(PC, PC + 8), Some(0x1400_0002));
        assert_eq!(encode_branch(PC, PC - 4), Some(0x17FF_FFFF));
        assert!(encode_branch(PC, PC + (128 << 20)).is_none());
        assert!(encode_branch(PC, PC - (128 << 20)).is_some());
    }
}
