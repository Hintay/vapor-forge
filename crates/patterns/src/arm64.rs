//! AArch64 counterparts of the x86 follow helpers. Instructions are 4 bytes
//! and 4-byte aligned, so every walk steps by whole instructions.

use crate::PatternError;

const RET: u32 = 0xD65F_03C0;

fn word(haystack: &[u8], offset: usize) -> Option<u32> {
    haystack
        .get(offset..offset.checked_add(4)?)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
}

/// The instruction at `offset` of `code`, decoded with `offset` as its
/// address.
pub fn decode_at(code: &[u8], offset: usize) -> Option<Insn> {
    Some(decode(word(code, offset)?, offset as i64))
}

/// Target of a `B imm26` or `BL imm26` encoding at `pc`.
pub fn branch_imm26_target(insn: u32, pc: i64) -> Option<i64> {
    if insn & 0x7C00_0000 != 0x1400_0000 {
        return None;
    }
    let imm = ((insn & 0x03FF_FFFF) << 6) as i32 >> 6;
    Some(pc + i64::from(imm) * 4)
}

fn is_bl(insn: u32) -> bool {
    insn & 0xFC00_0000 == 0x9400_0000
}

/// Follow the `B`/`BL` at `match_offset` to its target, as an offset into
/// `haystack`.
pub fn follow_branch(haystack: &[u8], match_offset: usize) -> Result<usize, PatternError> {
    if match_offset % 4 != 0 {
        return Err(PatternError::FollowUnsupportedOpcode);
    }
    let insn = word(haystack, match_offset).ok_or(PatternError::FollowOutOfBounds)?;
    let target = branch_imm26_target(insn, match_offset as i64)
        .ok_or(PatternError::FollowUnsupportedOpcode)?;
    usize::try_from(target)
        .ok()
        .filter(|&target| target < haystack.len())
        .ok_or(PatternError::FollowOutOfBounds)
}

/// Walk forward from `offset` to the next `RET` and follow the last `BL`
/// before it.
pub fn follow_last_call_before_ret(
    haystack: &[u8],
    offset: usize,
    max_scan: usize,
) -> Result<usize, PatternError> {
    let start = offset.next_multiple_of(4);
    let end = offset.saturating_add(max_scan).min(haystack.len());
    let mut last = None;
    let mut pc = start;
    while pc + 4 <= end {
        let insn = word(haystack, pc).ok_or(PatternError::FollowOutOfBounds)?;
        if insn == RET {
            break;
        }
        if is_bl(insn) {
            last = branch_imm26_target(insn, pc as i64)
                .and_then(|target| usize::try_from(target).ok())
                .filter(|&target| target < haystack.len());
        }
        pc += 4;
    }
    last.ok_or(PatternError::NoCallTarget)
}

// ---------------------------------------------------------------------------
// Instruction decoding for semantic validation
// ---------------------------------------------------------------------------

/// Register number 31: the zero register or the stack pointer, by context.
pub const ZR_OR_SP: u8 = 31;

/// The instruction classes semantic validators reason about. Anything else
/// is [`Insn::Other`], which keeps the raw word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Insn {
    /// MOVZ, MOVN, or ORR with the zero register and a bitmask immediate.
    MovImm {
        rd: u8,
        value: u64,
    },
    Movk {
        rd: u8,
        imm: u16,
        shift: u8,
    },
    /// ORR with the zero register: a register copy.
    MovReg {
        rd: u8,
        rm: u8,
    },
    AddImm {
        rd: u8,
        rn: u8,
        imm: u64,
    },
    SubImm {
        rd: u8,
        rn: u8,
        imm: u64,
    },
    /// ADD (shifted register) with LSL: `rd = rn + (rm << shift)`.
    AddReg {
        rd: u8,
        rn: u8,
        rm: u8,
        shift: u8,
    },
    /// SUB (shifted register) with LSL and no flags: `rd = rn - (rm << shift)`.
    SubReg {
        rd: u8,
        rn: u8,
        rm: u8,
        shift: u8,
    },
    AndImm {
        rd: u8,
        rn: u8,
        imm: u64,
    },
    OrrImm {
        rd: u8,
        rn: u8,
        imm: u64,
    },
    /// ANDS with the zero register as destination.
    TstImm {
        rn: u8,
        imm: u64,
    },
    /// FCVT between single and double precision; `to_single` for D -> S.
    Fcvt {
        rd: u8,
        rn: u8,
        to_single: bool,
    },
    /// FCMP of two registers.
    Fcmp,
    /// Byte reversal (REV), as for a big-endian value.
    Rev {
        rd: u8,
        rn: u8,
    },
    /// SUBS/ADDS with the zero register as destination; CMN is a negative
    /// immediate.
    CmpImm {
        rn: u8,
        imm: i64,
    },
    CmpReg {
        rn: u8,
        rm: u8,
    },
    Load {
        rt: u8,
        rn: u8,
        offset: i64,
        size: u8,
        signed: bool,
        simd: bool,
    },
    LoadIndexed {
        rt: u8,
        rn: u8,
        rm: u8,
        size: u8,
        signed: bool,
    },
    /// Store to `[rn + rm (scaled)]`.
    StoreIndexed {
        rt: u8,
        rn: u8,
        rm: u8,
        size: u8,
    },
    Store {
        rt: u8,
        rn: u8,
        offset: i64,
        size: u8,
        simd: bool,
    },
    /// LDP, LDNP or LDPSW of general registers. `offset` is the scaled
    /// immediate; with `writeback`, `rn` moves by it.
    LoadPair {
        rt: u8,
        rt2: u8,
        rn: u8,
        offset: i64,
        writeback: bool,
    },
    /// STP or STNP of general registers. `offset` is the scaled immediate;
    /// with `writeback`, `rn` moves by it.
    StorePair {
        rt: u8,
        rt2: u8,
        rn: u8,
        offset: i64,
        size: u8,
        writeback: bool,
    },
    /// LDP, STP, LDNP or STNP of SIMD and floating-point registers, which
    /// leaves every general register but a written-back base unchanged.
    SimdPair {
        load: bool,
        rn: u8,
        offset: i64,
        size: u8,
        writeback: bool,
    },
    /// Logical shift left by an immediate (UBFM with `imms + 1 == immr`).
    Lsl {
        rd: u8,
        rn: u8,
        shift: u8,
    },
    /// Logical shift right by an immediate (UBFM with all upper bits).
    Lsr {
        rd: u8,
        rn: u8,
        shift: u8,
    },
    Adrp {
        rd: u8,
        page: i64,
    },
    Bl {
        target: i64,
    },
    B {
        target: i64,
    },
    Blr {
        rn: u8,
    },
    Br {
        rn: u8,
    },
    Ret,
    Cbz {
        rt: u8,
        nonzero: bool,
        target: i64,
    },
    Tbz {
        rt: u8,
        target: i64,
    },
    BCond {
        target: i64,
    },
    Other(u32),
}

impl Insn {
    /// Registers the instruction may overwrite. Unknown instructions are
    /// assumed to write bits 4:0, which only ever loses provenance.
    pub fn written(self) -> [Option<u8>; 3] {
        match self {
            Self::MovImm { rd, .. }
            | Self::Movk { rd, .. }
            | Self::MovReg { rd, .. }
            | Self::AddImm { rd, .. }
            | Self::SubImm { rd, .. }
            | Self::AddReg { rd, .. }
            | Self::SubReg { rd, .. }
            | Self::AndImm { rd, .. }
            | Self::OrrImm { rd, .. }
            | Self::Rev { rd, .. }
            | Self::Adrp { rd, .. } => [Some(rd), None, None],
            Self::Load {
                rt, rn: _, simd, ..
            } => [(!simd).then_some(rt), None, None],
            Self::LoadIndexed { rt, .. } => [Some(rt), None, None],
            Self::LoadPair {
                rt,
                rt2,
                rn,
                writeback,
                ..
            } => [Some(rt), Some(rt2), writeback.then_some(rn)],
            Self::StorePair { rn, writeback, .. } | Self::SimdPair { rn, writeback, .. } => {
                [writeback.then_some(rn), None, None]
            }
            Self::Lsr { rd, .. } | Self::Lsl { rd, .. } => [Some(rd), None, None],
            Self::CmpImm { .. }
            | Self::CmpReg { .. }
            | Self::TstImm { .. }
            | Self::Fcvt { .. }
            | Self::Fcmp
            | Self::Store { .. }
            | Self::StoreIndexed { .. }
            | Self::Bl { .. }
            | Self::B { .. }
            | Self::Blr { .. }
            | Self::Br { .. }
            | Self::Ret
            | Self::Cbz { .. }
            | Self::Tbz { .. }
            | Self::BCond { .. } => [None, None, None],
            Self::Other(word) => other_written(word),
        }
    }

    pub fn is_call(self) -> bool {
        matches!(self, Self::Bl { .. } | Self::Blr { .. })
    }
}

fn reg(word: u32, shift: u32) -> u8 {
    ((word >> shift) & 0x1F) as u8
}

fn sext(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// The immediate of a single-register load or store with a pre- or
/// post-indexed base, by which the base moves.
/// The general registers an undecoded instruction may write: its encoding
/// group says whether bits 4:0 name a general register it writes, and a
/// pre- or post-indexed access writes its base too.
fn other_written(word: u32) -> [Option<u8>; 3] {
    let rd = reg(word, 0);
    let base = writeback_imm9(word).map(|_| reg(word, 5));
    let written = if word & 0x1C00_0000 == 0x1400_0000 {
        // Branches and system instructions; MRS and SYSL read into Rt.
        (word & 0xFFD0_0000 == 0xD510_0000 && word & 0x0020_0000 != 0).then_some(rd)
    } else if word & 0x0A00_0000 == 0x0800_0000 {
        return load_store_written(word, base);
    } else if word & 0x0E00_0000 == 0x0E00_0000 {
        // SIMD and floating point write a vector register, except the moves
        // and conversions into a general one.
        fp_to_general(word).then_some(rd)
    } else {
        Some(rd)
    };
    [written, base, None]
}

/// The load/store group: loads write Rt, stores write nothing but a status
/// or compare register, and SIMD loads write a vector register.
fn load_store_written(word: u32, base: Option<u8>) -> [Option<u8>; 3] {
    let rt = reg(word, 0);
    let simd = word & 0x0400_0000 != 0;
    // Load/store exclusive, ordered and compare-and-swap.
    if word & 0x3F00_0000 == 0x0800_0000 {
        let load = word & 0x0040_0000 != 0;
        let pair = word & 0x0020_0000 != 0 && word & 0x0080_0000 == 0;
        return if load {
            [Some(rt), pair.then(|| reg(word, 10)), None]
        } else {
            // The status of a store exclusive, or the value a CAS read.
            [Some(reg(word, 16)), None, None]
        };
    }
    // Load register (literal): LDR, LDRSW; opc 11 is PRFM.
    if word & 0x3B00_0000 == 0x1800_0000 {
        return [(!simd && word >> 30 != 3).then_some(rt), None, None];
    }
    // Load/store pair.
    if word & 0x3A00_0000 == 0x2800_0000 {
        let load = word & 0x0040_0000 != 0;
        let writeback = (word >> 23) & 0x3 != 0 && (word >> 23) & 0x3 != 2;
        let rn = writeback.then(|| reg(word, 5));
        return if load && !simd {
            [Some(rt), Some(reg(word, 10)), rn]
        } else {
            [rn, None, None]
        };
    }
    // Load/store register: every addressing form, and the atomics.
    if word & 0x3800_0000 == 0x3800_0000 {
        if simd {
            return [base, None, None];
        }
        let size = word >> 30;
        let opc = (word >> 22) & 0x3;
        let atomic = word & 0x0120_0C00 == 0x0020_0000;
        if atomic {
            return [Some(rt), None, None];
        }
        let prefetch = size == 3 && opc == 2;
        let load = opc != 0 && !prefetch;
        return [load.then_some(rt), base, None];
    }
    [Some(rt), base, None]
}

/// FMOV, FCVT*, FJCVTZS to a general register, and UMOV/SMOV.
fn fp_to_general(word: u32) -> bool {
    if word & 0x5F20_FC00 == 0x1E20_0000 {
        let opcode = (word >> 16) & 0x7;
        // SCVTF, UCVTF and FMOV from a general register write the vector.
        return !(opcode & 0b110 == 0b010 || opcode == 0b111);
    }
    let imm4 = (word >> 11) & 0xF;
    word & 0x9FE0_8400 == 0x0E00_0400 && (imm4 == 0b0101 || imm4 == 0b0111)
}

fn writeback_imm9(word: u32) -> Option<i64> {
    (word & 0x3B20_0400 == 0x3800_0400).then(|| sext(u64::from((word >> 12) & 0x1FF), 9))
}

/// Whether a pre-indexed access lands at the moved base rather than the old
/// one. Bits 24:23 of a register pair and bit 11 of a single register.
fn pre_indexed(word: u32) -> bool {
    if word & 0x3A00_0000 == 0x2800_0000 {
        (word >> 23) & 0x3 == 3
    } else {
        word & 0x800 != 0
    }
}

/// AArch64 `DecodeBitMasks` for logical immediates.
pub fn decode_bit_mask(n: u32, imms: u32, immr: u32, wide: bool) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3F);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let size = 1u32 << len;
    let levels = size - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let element_mask = if size == 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    };
    let ones = (1u64 << (s + 1)) - 1;
    let element = if r == 0 {
        ones
    } else {
        ((ones >> r) | (ones << (size - r))) & element_mask
    };
    let mut value = 0u64;
    let mut position = 0;
    while position < 64 {
        value |= element << position;
        position += size;
    }
    Some(if wide { value } else { value & 0xFFFF_FFFF })
}

/// Decode one instruction at byte offset `pc`.
pub fn decode(word: u32, pc: i64) -> Insn {
    let wide = word & 0x8000_0000 != 0;
    let narrow = |value: u64| if wide { value } else { value & 0xFFFF_FFFF };
    let rd = reg(word, 0);
    let rn = reg(word, 5);

    if let Some(target) = branch_imm26_target(word, pc) {
        return if word & 0x8000_0000 != 0 {
            Insn::Bl { target }
        } else {
            Insn::B { target }
        };
    }
    match word & 0xFFFF_FC1F {
        0xD63F_0000 => return Insn::Blr { rn },
        0xD61F_0000 => return Insn::Br { rn },
        0xD65F_0000 => return Insn::Ret,
        _ => {}
    }
    let imm19_target = pc + (sext(u64::from((word >> 5) & 0x7FFFF), 19) << 2);
    if word & 0x7E00_0000 == 0x3400_0000 {
        return Insn::Cbz {
            rt: rd,
            nonzero: word & 0x0100_0000 != 0,
            target: imm19_target,
        };
    }
    if word & 0x7E00_0000 == 0x3600_0000 {
        return Insn::Tbz {
            rt: rd,
            target: pc + (sext(u64::from((word >> 5) & 0x3FFF), 14) << 2),
        };
    }
    if word & 0xFF00_0010 == 0x5400_0000 {
        return Insn::BCond {
            target: imm19_target,
        };
    }
    if word & 0x9F00_0000 == 0x9000_0000 {
        let imm = sext(
            u64::from(((word >> 5) & 0x7FFFF) << 2 | ((word >> 29) & 0x3)),
            21,
        );
        return Insn::Adrp {
            rd,
            page: (pc & !0xFFF).wrapping_add(imm << 12),
        };
    }

    // Move wide immediate.
    let hw = (word >> 21) & 0x3;
    let imm16 = u64::from((word >> 5) & 0xFFFF);
    match word & 0x7F80_0000 {
        0x5280_0000 => {
            return Insn::MovImm {
                rd,
                value: narrow(imm16 << (16 * hw)),
            }
        }
        0x1280_0000 => {
            return Insn::MovImm {
                rd,
                value: narrow(!(imm16 << (16 * hw))),
            }
        }
        0x7280_0000 => {
            return Insn::Movk {
                rd,
                imm: imm16 as u16,
                shift: (16 * hw) as u8,
            }
        }
        _ => {}
    }

    // Logical immediate.
    let logical = |word: u32| {
        decode_bit_mask(
            (word >> 22) & 1,
            (word >> 10) & 0x3F,
            (word >> 16) & 0x3F,
            wide,
        )
    };
    match word & 0x7F80_0000 {
        0x3200_0000 => {
            if let Some(value) = logical(word) {
                return if rn == ZR_OR_SP {
                    Insn::MovImm { rd, value }
                } else {
                    Insn::OrrImm { rd, rn, imm: value }
                };
            }
        }
        0x1200_0000 => {
            if let Some(imm) = logical(word) {
                return Insn::AndImm { rd, rn, imm };
            }
        }
        0x7200_0000 if rd == ZR_OR_SP => {
            if let Some(imm) = logical(word) {
                return Insn::TstImm { rn, imm };
            }
        }
        _ => {}
    }

    // Add/subtract immediate.
    let imm12 = u64::from((word >> 10) & 0xFFF) << if word & 0x0040_0000 != 0 { 12 } else { 0 };
    match word & 0x7F80_0000 {
        0x1100_0000 => return Insn::AddImm { rd, rn, imm: imm12 },
        0x5100_0000 => return Insn::SubImm { rd, rn, imm: imm12 },
        0x7100_0000 if rd == ZR_OR_SP => {
            return Insn::CmpImm {
                rn,
                imm: imm12 as i64,
            }
        }
        0x3100_0000 if rd == ZR_OR_SP => {
            return Insn::CmpImm {
                rn,
                imm: -(imm12 as i64),
            }
        }
        // SUBS that keeps its result, as in a decrement-and-test.
        0x7100_0000 => return Insn::SubImm { rd, rn, imm: imm12 },
        _ => {}
    }

    match word & 0xFFFF_FC00 {
        0x1E62_4000 => {
            return Insn::Fcvt {
                rd,
                rn,
                to_single: true,
            }
        }
        0x1E22_C000 => {
            return Insn::Fcvt {
                rd,
                rn,
                to_single: false,
            }
        }
        _ => {}
    }
    // FCMP and FCMPE, single or double precision, against a register or zero.
    if word & 0xFFA0_FC07 == 0x1E20_2000 {
        return Insn::Fcmp;
    }
    if word & 0xFFFF_FC00 == 0x5AC0_0800 || word & 0xFFFF_FC00 == 0xDAC0_0C00 {
        return Insn::Rev { rd, rn };
    }

    // Bitfield moves: the 32-bit forms leave immr and imms above 31
    // unallocated, so those words decode as nothing in particular.
    let bitfield_fields = |top: u32| {
        let imms = (word >> 10) & 0x3F;
        let immr = (word >> 16) & 0x3F;
        (imms <= top && immr <= top).then_some((imms, immr))
    };

    // UBFM with imms covering the top bit is LSR.
    if word & 0x7F80_0000 == 0x5300_0000 {
        let top = if wide { 63 } else { 31 };
        if let Some((imms, immr)) =
            bitfield_fields(top).filter(|_| (word >> 22) & 1 == u32::from(wide))
        {
            if imms == top {
                return Insn::Lsr {
                    rd,
                    rn,
                    shift: immr as u8,
                };
            }
            if imms + 1 == immr {
                return Insn::Lsl {
                    rd,
                    rn,
                    shift: (top - imms) as u8,
                };
            }
        }
    }

    // SBFM with imms below immr is SBFIZ: a sign-extended field shifted
    // left, as a scaled 32-bit index. Kept as LSL by the field position.
    if word & 0x7F80_0000 == 0x1300_0000 && (word >> 22) & 1 == u32::from(wide) {
        let size = if wide { 64 } else { 32 };
        let Some((imms, immr)) = bitfield_fields(size - 1) else {
            return Insn::Other(word);
        };
        if imms < immr {
            return Insn::Lsl {
                rd,
                rn,
                shift: (size - immr) as u8,
            };
        }
    }

    // Register forms.
    if word & 0x7FE0_FFE0 == 0x2A00_03E0 {
        return Insn::MovReg {
            rd,
            rm: reg(word, 16),
        };
    }
    // ADD (shifted register) with LSL.
    if word & 0x7FE0_0000 == 0x0B00_0000 {
        return Insn::AddReg {
            rd,
            rn,
            rm: reg(word, 16),
            shift: ((word >> 10) & 0x3F) as u8,
        };
    }
    // SUB (shifted register) with LSL.
    if word & 0x7FE0_0000 == 0x4B00_0000 {
        return Insn::SubReg {
            rd,
            rn,
            rm: reg(word, 16),
            shift: ((word >> 10) & 0x3F) as u8,
        };
    }
    if (word & 0x7F20_0000 == 0x6B00_0000 || word & 0x7FE0_0000 == 0x6B20_0000) && rd == ZR_OR_SP {
        return Insn::CmpReg {
            rn,
            rm: reg(word, 16),
        };
    }

    // Loads and stores.
    let size_bits = word >> 30;
    let simd = word & 0x0400_0000 != 0;
    let opc = (word >> 22) & 0x3;
    let access_size = |opc: u32| -> u8 {
        if simd && opc & 0x2 != 0 {
            16
        } else {
            1 << size_bits
        }
    };
    let classify = |offset: i64| -> Insn {
        let size = access_size(opc);
        match (simd, opc) {
            (_, 0) | (true, 2) => Insn::Store {
                rt: rd,
                rn,
                offset,
                size,
                simd,
            },
            (false, 2) | (false, 3) => Insn::Load {
                rt: rd,
                rn,
                offset,
                size,
                signed: true,
                simd,
            },
            _ => Insn::Load {
                rt: rd,
                rn,
                offset,
                size,
                signed: false,
                simd,
            },
        }
    };
    // PRFM and PRFUM share the GPR load classes; their Rt is a prefetch
    // operation, not a destination.
    let prefetch = size_bits == 3 && !simd && opc == 2;
    if prefetch
        && (word & 0x3B00_0000 == 0x3900_0000
            || word & 0x3B20_0C00 == 0x3800_0000
            || word & 0x3B20_0C00 == 0x3820_0800)
    {
        return Insn::Other(word);
    }
    if word & 0x3B00_0000 == 0x3900_0000 {
        let scale = u32::from(access_size(opc)).trailing_zeros();
        return classify((i64::from((word >> 10) & 0xFFF)) << scale);
    }
    if word & 0x3B20_0C00 == 0x3800_0000 {
        return classify(sext(u64::from((word >> 12) & 0x1FF), 9));
    }
    if word & 0x3B20_0C00 == 0x3820_0800 && !simd && opc == 0 {
        return Insn::StoreIndexed {
            rt: rd,
            rn,
            rm: reg(word, 16),
            size: 1 << size_bits,
        };
    }
    if word & 0x3B20_0C00 == 0x3820_0800 && !simd && opc != 0 {
        return Insn::LoadIndexed {
            rt: rd,
            rn,
            rm: reg(word, 16),
            size: 1 << size_bits,
            signed: opc & 0x2 != 0,
        };
    }
    // Register pairs. Bits 24:23 select the addressing: 00 no-allocate and
    // 10 signed offset leave the base alone, 01 post- and 11 pre-index write
    // it back.
    if word & 0x3A00_0000 == 0x2800_0000 {
        let writeback = (word >> 23) & 0x1 != 0;
        let load = word & 0x0040_0000 != 0;
        let imm7 = sext(u64::from((word >> 15) & 0x7F), 7);
        let rt2 = reg(word, 10);
        if simd {
            let size: u8 = match size_bits {
                0 => 4,
                1 => 8,
                2 => 16,
                _ => return Insn::Other(word),
            };
            return Insn::SimdPair {
                load,
                rn,
                offset: imm7 * i64::from(size),
                size,
                writeback,
            };
        }
        return match (size_bits, load) {
            // 32-bit, LDPSW and 64-bit pairs.
            (0, _) | (1, true) | (2, _) => {
                let size: u8 = if size_bits == 2 { 8 } else { 4 };
                let offset = imm7 * i64::from(size);
                if load {
                    Insn::LoadPair {
                        rt: rd,
                        rt2,
                        rn,
                        offset,
                        writeback,
                    }
                } else {
                    Insn::StorePair {
                        rt: rd,
                        rt2,
                        rn,
                        offset,
                        size,
                        writeback,
                    }
                }
            }
            // STGP and reserved encodings.
            _ => Insn::Other(word),
        };
    }
    Insn::Other(word)
}

/// Reads a GOT entry of the image being decoded: given the entry's offset in
/// the image, the offset of the global it points to. GCC's arm64 code reaches
/// default-visibility globals through the GOT, which code bytes alone cannot
/// resolve: the runtime reads the relocated entry, offline tools apply the
/// image's relocations.
pub type GotReader<'a> = &'a dyn Fn(usize) -> Option<usize>;

/// Where a register's value came from, as far as straight-line copies show.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// The value of argument register `x<n>` at function entry.
    Argument(u8),
    Constant(u64),
    /// The value returned by the call at this byte offset.
    Returned(usize),
    /// Entry argument `x<n>` plus a constant: a pointer into the argument.
    ArgumentPlus(u8, u64),
    /// `sp + offset`: the address of a stack slot.
    Stack(i64),
    /// An image offset formed by ADRP and later immediate adds: the address
    /// of a string, a global or a code location in the traced image.
    Address(i64),
    /// A pointer-sized value loaded from entry argument `x<n>` plus an
    /// offset: a field of the argument's object.
    Field(u8, u64),
}

/// One decoded instruction with the register provenance in effect before it.
#[derive(Clone, Debug)]
pub struct Step {
    pub offset: usize,
    pub insn: Insn,
    pub before: [Option<Origin>; 32],
    /// Values spilled to `[sp + offset]` and still in place.
    pub slots: Vec<(i64, Origin)>,
    /// Whether a path from the entry reaches this instruction inside the
    /// traced window.
    pub reachable: bool,
}

impl Step {
    pub fn origin(&self, register: u8) -> Option<Origin> {
        self.before[usize::from(register)]
    }

    pub fn constant(&self, register: u8) -> Option<u64> {
        match self.origin(register) {
            Some(Origin::Constant(value)) => Some(value),
            _ => None,
        }
    }
}

/// Whether `word` opens a function: `sub sp, sp, #n`, a pre-indexed `stp`
/// onto the stack, or `pacibsp`.
fn is_frame_setup(word: u32) -> bool {
    word & 0xFF80_03FF == 0xD100_03FF || word & 0xFFC0_03E0 == 0xA980_03E0 || word == 0xD503_237F
}

/// Register and stack-slot provenance at one point.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Provenance {
    registers: [Option<Origin>; 32],
    /// `[sp + offset]` slots holding a known value, by offset.
    slots: Vec<(i64, Origin)>,
}

impl Provenance {
    fn merge(&mut self, other: &Self) {
        for (slot, incoming) in self.registers.iter_mut().zip(other.registers) {
            if *slot != incoming {
                *slot = None;
            }
        }
        self.slots.retain(|entry| other.slots.contains(entry));
    }

    fn forget_slots(&mut self, offset: i64, size: u8) {
        let end = offset + i64::from(size);
        self.slots
            .retain(|&(slot, _)| slot + 8 <= offset || slot >= end);
    }

    fn spill(&mut self, offset: i64, size: u8, origin: Option<Origin>) {
        self.forget_slots(offset, size);
        if let (Some(origin), 4 | 8) = (origin, size) {
            self.slots.push((offset, origin));
        }
    }

    fn slot(&self, offset: i64) -> Option<Origin> {
        self.slots
            .iter()
            .find(|&&(slot, _)| slot == offset)
            .map(|&(_, origin)| origin)
    }

    /// The stack pointer moved by `delta`: keep slots and stack addresses
    /// relative to the new value.
    fn move_sp(&mut self, delta: i64) {
        for (slot, _) in &mut self.slots {
            *slot -= delta;
        }
        for register in self.registers.iter_mut() {
            if let Some(Origin::Stack(offset)) = register {
                *offset -= delta;
            }
        }
    }

    /// The stack pointer changed by an unknown amount.
    fn lose_sp(&mut self) {
        self.slots.clear();
        for register in self.registers.iter_mut() {
            if matches!(register, Some(Origin::Stack(_))) {
                *register = None;
            }
        }
    }
}

/// How an instruction changes the stack pointer.
enum SpChange {
    By(i64),
    Unknown,
}

fn sp_change(insn: Insn, word: u32) -> Option<SpChange> {
    match insn {
        Insn::AddImm {
            rd: ZR_OR_SP,
            rn: ZR_OR_SP,
            imm,
        } => Some(SpChange::By(imm as i64)),
        Insn::SubImm {
            rd: ZR_OR_SP,
            rn: ZR_OR_SP,
            imm,
        } => Some(SpChange::By(-(imm as i64))),
        Insn::LoadPair {
            rn: ZR_OR_SP,
            offset,
            writeback: true,
            ..
        }
        | Insn::StorePair {
            rn: ZR_OR_SP,
            offset,
            writeback: true,
            ..
        }
        | Insn::SimdPair {
            rn: ZR_OR_SP,
            offset,
            writeback: true,
            ..
        } => Some(SpChange::By(offset)),
        Insn::Other(word) if reg(word, 5) == ZR_OR_SP && writeback_imm9(word).is_some() => {
            writeback_imm9(word).map(SpChange::By)
        }
        _ => writes_sp(insn, word).then_some(SpChange::Unknown),
    }
}

/// Whether `insn` sets SP to a value this tracker does not follow. Register
/// 31 is SP only as the destination of non-flag-setting immediate arithmetic
/// and logic and of extended-register add/subtract; elsewhere it is XZR or a
/// SIMD register.
fn writes_sp(insn: Insn, word: u32) -> bool {
    match insn {
        Insn::AddImm { rd, .. }
        | Insn::SubImm { rd, .. }
        | Insn::AndImm { rd, .. }
        | Insn::OrrImm { rd, .. } => rd == ZR_OR_SP,
        // MOVZ and MOVN write XZR; ORR (immediate) writes SP.
        Insn::MovImm { rd, .. } => rd == ZR_OR_SP && word & 0x7F80_0000 == 0x3200_0000,
        Insn::Other(word) => {
            let extended = matches!(word & 0x7FE0_0000, 0x0B20_0000 | 0x4B20_0000);
            let eor_immediate = word & 0x7F80_0000 == 0x5200_0000;
            reg(word, 0) == ZR_OR_SP && (extended || eor_immediate)
        }
        _ => false,
    }
}

/// Decode `len` bytes from a function entry and work out, for every
/// instruction, which registers still hold an entry argument or a constant,
/// and whether the entry reaches it at all.
///
/// Direct branches inside the window are followed; where paths join, a
/// register keeps its origin only if every path agrees. A call clobbers the
/// caller-saved registers. Instructions no path in the window reaches have no
/// known provenance.
pub fn trace(code: &[u8], entry: usize, len: usize) -> Vec<Step> {
    let start = entry - entry % 4;
    let end = start.saturating_add(len).min(code.len());
    let mut words = Vec::with_capacity(end.saturating_sub(start) / 4);
    let mut offset = start;
    while offset + 4 <= end {
        let Some(word) = word(code, offset) else {
            break;
        };
        words.push(word);
        offset += 4;
    }
    let insns: Vec<Insn> = words
        .iter()
        .enumerate()
        .map(|(index, &word)| decode(word, (start + index * 4) as i64))
        .collect();
    let index_of = |target: i64| -> Option<usize> {
        let target = usize::try_from(target).ok()?;
        (target >= start && target < start + insns.len() * 4 && target % 4 == 0)
            .then(|| (target - start) / 4)
    };

    let mut entry_state = Provenance::default();
    for (index, slot) in entry_state.registers.iter_mut().enumerate().take(8) {
        *slot = Some(Origin::Argument(index as u8));
    }
    let mut states: Vec<Option<Provenance>> = vec![None; insns.len()];
    let mut worklist = Vec::new();
    if !insns.is_empty() {
        states[0] = Some(entry_state);
        worklist.push(0usize);
    }
    while let Some(index) = worklist.pop() {
        let Some(before) = states[index].clone() else {
            continue;
        };
        let insn = insns[index];
        let after = transfer(words[index], insn, before, start + index * 4);
        let mut successors = [None, None];
        match insn {
            // A branch onto another function's frame setup is a tail call.
            Insn::B { target } => {
                successors[0] = index_of(target).filter(|&next| {
                    next == 0
                        || word(code, start + next * 4).is_none_or(|word| !is_frame_setup(word))
                })
            }
            Insn::BCond { target } | Insn::Cbz { target, .. } | Insn::Tbz { target, .. } => {
                successors = [Some(index + 1), index_of(target)];
            }
            Insn::Ret | Insn::Br { .. } => {}
            _ => successors[0] = Some(index + 1),
        }
        for next in successors.into_iter().flatten() {
            if next >= insns.len() {
                continue;
            }
            let merged = match &states[next] {
                None => after.clone(),
                Some(existing) => {
                    let mut merged = existing.clone();
                    merged.merge(&after);
                    merged
                }
            };
            if states[next].as_ref() != Some(&merged) {
                states[next] = Some(merged);
                worklist.push(next);
            }
        }
    }

    insns
        .into_iter()
        .zip(states)
        .enumerate()
        .map(|(index, (insn, state))| {
            let reachable = state.is_some();
            let state = state.unwrap_or_default();
            Step {
                offset: start + index * 4,
                insn,
                before: state.registers,
                slots: state.slots,
                reachable,
            }
        })
        .collect()
}

/// A pointer `value` bytes past `base`, when `base` is an entry argument.
fn offset_from(base: Option<Origin>, value: u64) -> Option<Origin> {
    match base {
        Some(Origin::Address(address)) => Some(Origin::Address(address.wrapping_add(value as i64))),
        Some(Origin::Argument(argument)) => Some(Origin::ArgumentPlus(argument, value)),
        Some(Origin::ArgumentPlus(argument, offset)) => {
            Some(Origin::ArgumentPlus(argument, offset.wrapping_add(value)))
        }
        _ => None,
    }
}

fn transfer(word: u32, insn: Insn, mut state: Provenance, offset: usize) -> Provenance {
    let registers = state.registers;
    let copied = match insn {
        Insn::MovReg { rd, rm } => Some((
            rd,
            if rm == ZR_OR_SP {
                Some(Origin::Constant(0))
            } else {
                registers[usize::from(rm)]
            },
        )),
        Insn::MovImm { rd, value } => Some((rd, Some(Origin::Constant(value)))),
        Insn::Adrp { rd, page } => Some((rd, Some(Origin::Address(page)))),
        Insn::Movk { rd, imm, shift } => {
            let updated = match registers[usize::from(rd)] {
                Some(Origin::Constant(value)) => Some(Origin::Constant(
                    (value & !(0xFFFFu64 << shift)) | (u64::from(imm) << shift),
                )),
                _ => None,
            };
            Some((rd, updated))
        }
        Insn::Load {
            rt,
            rn: ZR_OR_SP,
            offset,
            size: 4 | 8,
            simd: false,
            ..
        } => Some((rt, state.slot(offset))),
        Insn::Load {
            rt,
            rn,
            offset,
            size: 8,
            simd: false,
            ..
        } => Some((
            rt,
            match registers[usize::from(rn)] {
                Some(Origin::Argument(argument)) => Some(Origin::Field(argument, offset as u64)),
                Some(Origin::ArgumentPlus(argument, base)) => {
                    Some(Origin::Field(argument, base.wrapping_add(offset as u64)))
                }
                _ => None,
            },
        )),
        Insn::AddImm {
            rd,
            rn: ZR_OR_SP,
            imm,
        } => Some((rd, Some(Origin::Stack(imm as i64)))),
        Insn::AddImm { rd, rn, imm } => Some((rd, offset_from(registers[usize::from(rn)], imm))),
        Insn::AddReg {
            rd,
            rn,
            rm,
            shift: 0,
        } => Some((
            rd,
            match (registers[usize::from(rn)], registers[usize::from(rm)]) {
                (base, Some(Origin::Constant(value))) | (Some(Origin::Constant(value)), base) => {
                    offset_from(base, value)
                }
                _ => None,
            },
        )),
        _ => None,
    };
    match insn {
        Insn::Store {
            rt,
            rn: ZR_OR_SP,
            offset,
            size,
            simd,
        } => {
            let origin = (!simd && rt != ZR_OR_SP)
                .then(|| registers[usize::from(rt)])
                .flatten();
            state.spill(offset, size, origin);
        }
        Insn::StorePair {
            rt,
            rt2,
            rn: ZR_OR_SP,
            offset,
            size,
            writeback,
        } => {
            let origin = |register: u8| {
                (register != ZR_OR_SP)
                    .then(|| registers[usize::from(register)])
                    .flatten()
            };
            // A post-indexed store lands at the old stack pointer.
            let at = if writeback && !pre_indexed(word) {
                0
            } else {
                offset
            };
            state.spill(at, size, origin(rt));
            state.spill(at + i64::from(size), size, origin(rt2));
        }
        Insn::SimdPair {
            load: false,
            rn: ZR_OR_SP,
            offset,
            size,
            writeback,
        } => {
            let at = if writeback && !pre_indexed(word) {
                0
            } else {
                offset
            };
            state.forget_slots(at, size.saturating_mul(2));
        }
        // Single-register stores to the stack with a written-back base.
        Insn::Other(word)
            if reg(word, 5) == ZR_OR_SP
                && word & 0x0040_0000 == 0
                && writeback_imm9(word).is_some() =>
        {
            let at = if pre_indexed(word) {
                writeback_imm9(word).unwrap_or(0)
            } else {
                0
            };
            let rt = reg(word, 0);
            // STR of a general register (V=0, opc=00); other forms only
            // overwrite what was there.
            if word & 0x04C0_0000 == 0 && rt != ZR_OR_SP {
                state.spill(at, 1 << (word >> 30), registers[usize::from(rt)]);
            } else {
                state.forget_slots(at, 16);
            }
        }
        _ => {}
    }
    if let Some((rd, origin)) = copied {
        if rd != ZR_OR_SP {
            state.registers[usize::from(rd)] = origin;
        }
    } else {
        for written in insn.written().into_iter().flatten() {
            if written != ZR_OR_SP {
                state.registers[usize::from(written)] = None;
            }
        }
    }
    match sp_change(insn, word) {
        Some(SpChange::By(delta)) => state.move_sp(delta),
        Some(SpChange::Unknown) => state.lose_sp(),
        None => {}
    }
    if insn.is_call() {
        for slot in state.registers.iter_mut().take(19) {
            *slot = None;
        }
        state.registers[30] = None;
        state.registers[0] = Some(Origin::Returned(offset));
    }
    state
}

/// Argument registers a function reads within `window` bytes of its entry: a register
/// still holding an entry argument (or a pointer into one) that an
/// instruction on a path from the entry uses.
pub fn arguments_read(code: &[u8], offset: usize, window: usize) -> Vec<u8> {
    let mut read = Vec::new();
    for step in trace(code, offset, window) {
        if !step.reachable {
            continue;
        }
        let sources: Vec<u8> = match step.insn {
            Insn::Bl { .. } => (0..8).collect(),
            other => sources(other),
        };
        for register in sources {
            if let Some(Origin::Argument(argument) | Origin::ArgumentPlus(argument, _)) =
                step.origin(register)
            {
                if !read.contains(&argument) {
                    read.push(argument);
                }
            }
        }
        if matches!(step.insn, Insn::Ret) {
            break;
        }
    }
    read.sort_unstable();
    read
}

/// General registers an arm64 instruction reads.
fn sources(insn: Insn) -> Vec<u8> {
    match insn {
        Insn::MovReg { rm, .. } => vec![rm],
        Insn::AddImm { rn, .. }
        | Insn::SubImm { rn, .. }
        | Insn::AndImm { rn, .. }
        | Insn::OrrImm { rn, .. }
        | Insn::TstImm { rn, .. }
        | Insn::CmpImm { rn, .. }
        | Insn::Rev { rn, .. }
        | Insn::Lsl { rn, .. }
        | Insn::Lsr { rn, .. }
        | Insn::Load { rn, .. }
        | Insn::LoadPair { rn, .. }
        | Insn::SimdPair { rn, .. }
        | Insn::Blr { rn }
        | Insn::Br { rn } => vec![rn],
        Insn::AddReg { rn, rm, .. }
        | Insn::SubReg { rn, rm, .. }
        | Insn::CmpReg { rn, rm }
        | Insn::LoadIndexed { rn, rm, .. } => vec![rn, rm],
        Insn::Store { rt, rn, simd, .. } => match simd {
            true => vec![rn],
            false => vec![rt, rn],
        },
        Insn::StoreIndexed { rt, rn, rm, .. } => vec![rt, rn, rm],
        Insn::StorePair { rt, rt2, rn, .. } => vec![rt, rt2, rn],
        Insn::Cbz { rt, .. } | Insn::Tbz { rt, .. } => vec![rt],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn follows_bl_and_b_in_both_directions() {
        // 0: bl +8, 4: b -4, 8: ret
        let haystack = code(&[0x9400_0002, 0x17FF_FFFF, RET]);
        assert_eq!(follow_branch(&haystack, 0), Ok(8));
        assert_eq!(follow_branch(&haystack, 4), Ok(0));
        assert_eq!(
            follow_branch(&haystack, 8),
            Err(PatternError::FollowUnsupportedOpcode)
        );
        assert_eq!(
            follow_branch(&haystack, 2),
            Err(PatternError::FollowUnsupportedOpcode)
        );
    }

    #[test]
    fn rejects_branch_targets_outside_the_haystack() {
        let haystack = code(&[0x9400_0010]);
        assert_eq!(
            follow_branch(&haystack, 0),
            Err(PatternError::FollowOutOfBounds)
        );
    }

    #[test]
    fn follows_the_last_bl_before_ret() {
        // 0: bl +16, 4: nop, 8: bl +12, 12: ret, 16: bl -16, 20: ret
        let haystack = code(&[0x9400_0004, 0xD503_201F, 0x9400_0003, RET, 0x97FF_FFFC, RET]);
        assert_eq!(follow_last_call_before_ret(&haystack, 0, 64), Ok(20));
        assert_eq!(
            follow_last_call_before_ret(&haystack, 12, 64),
            Err(PatternError::NoCallTarget)
        );
    }

    #[test]
    fn bitfield_moves_decode_every_field_combination() {
        // The image layer decodes every word of a text section, data and
        // unallocated encodings included, so no field value may overflow.
        for base in [0x1300_0000u32, 0x5300_0000] {
            for sf_n in [0, 0x8040_0000, 0x8000_0000, 0x0040_0000] {
                for immr in 0..64 {
                    for imms in 0..64 {
                        decode_one(base | sf_n | (immr << 16) | (imms << 10) | 0x21);
                    }
                }
            }
        }
        // sbfiz w0, w1, #2, #30 and the 32-bit form with immr 33 (unallocated).
        assert_eq!(
            decode_one(0x131E_7420),
            Insn::Lsl {
                rd: 0,
                rn: 1,
                shift: 2
            }
        );
        assert!(matches!(decode_one(0x1321_7420), Insn::Other(_)));
    }

    #[test]
    fn any_word_decodes_without_overflow() {
        let mut word = 0x2545_F491u32;
        for _ in 0..1_000_000 {
            word ^= word << 13;
            word ^= word >> 17;
            word ^= word << 5;
            decode(word, 0x7FFF_FFFF_F000);
            decode(word, 0);
        }
    }

    fn decode_one(word: u32) -> Insn {
        decode(word, 0x1000)
    }

    #[test]
    fn decodes_constants_fields_and_shifts() {
        assert_eq!(
            decode_one(0x9268_1D09),
            Insn::AndImm {
                rd: 9,
                rn: 8,
                imm: 0xFF00_0000
            }
        );
        assert_eq!(
            decode_one(0x5318_7C08),
            Insn::Lsr {
                rd: 8,
                rn: 0,
                shift: 24
            }
        );
        assert_eq!(decode_one(0x3100_06FF), Insn::CmpImm { rn: 23, imm: -1 });
        assert_eq!(
            decode_one(0xF940_0D08),
            Insn::Load {
                rt: 8,
                rn: 8,
                offset: 0x18,
                size: 8,
                signed: false,
                simd: false
            }
        );
        assert_eq!(
            decode_one(0xA9BF_7BFD),
            Insn::StorePair {
                rt: 29,
                rt2: 30,
                rn: ZR_OR_SP,
                offset: -16,
                size: 8,
                writeback: true
            }
        );
        assert_eq!(decode_one(0xAA01_03F4), Insn::MovReg { rd: 20, rm: 1 });
    }

    fn trace_words(words: &[u32]) -> Vec<Step> {
        trace(&code(words), 0, words.len() * 4)
    }

    #[test]
    fn traces_constants_built_with_movk() {
        // movz w9, #0xde81 ; movk w9, #0x28, lsl #16 ; ret
        let steps = trace_words(&[0x529B_D029, 0x72A0_0509, RET]);
        assert_eq!(steps[2].constant(9), Some(0x28_DE81));
    }

    #[test]
    fn traces_arguments_through_stack_spills_and_calls() {
        // str x0, [sp, #0x60] ; bl +0x40 ; ldr x8, [sp, #0x60] ; ret
        let steps = trace_words(&[0xF900_33E0, 0x9400_0010, 0xF940_33E8, RET]);
        assert_eq!(steps[1].origin(0), Some(Origin::Argument(0)));
        assert_eq!(
            steps[2].origin(0),
            Some(Origin::Returned(4)),
            "x0 holds the call's result"
        );
        assert_eq!(steps[3].origin(8), Some(Origin::Argument(0)));
    }

    #[test]
    fn writes_to_xzr_and_v31_keep_the_stack_slots() {
        // str x0, [sp, #0x60] ; tst x0, x1 ; fmov d31, x0 ; ldr x8, [sp, #0x60] ; ret
        let steps = trace_words(&[0xF900_33E0, 0xEA01_001F, 0x9E67_001F, 0xF940_33E8, RET]);
        assert_eq!(steps[4].origin(8), Some(Origin::Argument(0)));

        // str x0, [sp, #0x60] ; add sp, sp, x16, uxtx ; ldr x8, [sp, #0x60] ; ret
        let steps = trace_words(&[0xF900_33E0, 0x8B30_63FF, 0xF940_33E8, RET]);
        assert_eq!(steps[3].origin(8), None);
    }

    #[test]
    fn joins_keep_only_agreeing_origins() {
        // cbz w2, +8 ; mov x1, x3 ; bl +0x40 ; ret
        let steps = trace_words(&[0x3400_0042, 0xAA03_03E1, 0x9400_0010, RET]);
        assert_eq!(steps[2].origin(0), Some(Origin::Argument(0)));
        assert_eq!(steps[2].origin(1), None);
    }

    #[test]
    fn code_after_the_last_return_is_unreachable() {
        // ret ; mov x0, x1
        let steps = trace_words(&[RET, 0xAA01_03E0]);
        assert!(steps[0].reachable);
        assert!(!steps[1].reachable);
    }
    #[test]
    fn decodes_tests_shifts_conversions_and_indexed_stores() {
        // tst w8, #6
        assert_eq!(decode_one(0x721F_051F), Insn::TstImm { rn: 8, imm: 6 });
        // lsl x8, x24, #2
        assert_eq!(
            decode_one(0xD37E_F708),
            Insn::Lsl {
                rd: 8,
                rn: 24,
                shift: 2
            }
        );
        // fcvt s8, d0 ; fcvt d0, s0
        assert_eq!(
            decode_one(0x1E62_4008),
            Insn::Fcvt {
                rd: 8,
                rn: 0,
                to_single: true
            }
        );
        assert_eq!(
            decode_one(0x1E22_C000),
            Insn::Fcvt {
                rd: 0,
                rn: 0,
                to_single: false
            }
        );
        // str x9, [x8, x21, lsl #3]
        assert_eq!(
            decode_one(0xF835_7909),
            Insn::StoreIndexed {
                rt: 9,
                rn: 8,
                rm: 21,
                size: 8
            }
        );
        // orr w8, w22, #0x80
        assert_eq!(
            decode_one(0x3219_02C8),
            Insn::OrrImm {
                rd: 8,
                rn: 22,
                imm: 0x80
            }
        );
    }

    #[test]
    fn traces_call_results_and_derived_pointers() {
        // bl ; mov x20, x0 ; mov w8, #0x23a0 ; add x0, x19?, ...
        // add x1, sp, #0xc ; mov x8, #0x23a0 ; add x9, x0, x8 ; bl +0x40 ; mov x1, x9? ret
        let steps = trace_words(&[
            0x9100_33E1, // add x1, sp, #0xc
            0xD284_7408, // mov x8, #0x23a0
            0x8B08_0009, // add x9, x0, x8
            0xAA09_03E0, // mov x0, x9
            0x9400_0010, // bl +0x40
            0xAA00_03F4, // mov x20, x0
            RET,
        ]);
        assert_eq!(steps[4].origin(1), Some(Origin::Stack(0xC)));
        assert_eq!(steps[4].origin(0), Some(Origin::ArgumentPlus(0, 0x23A0)));
        assert_eq!(steps[6].origin(20), Some(Origin::Returned(0x10)));
    }

    #[test]
    fn decodes_gcc_scaled_index_subtraction_and_signaling_compare() {
        // sbfiz x3, x3, #5, #32
        assert!(matches!(
            decode(0x937B_7C63, 0),
            Insn::Lsl {
                rd: 3,
                rn: 3,
                shift: 5
            }
        ));
        // sub x0, x0, x13
        assert!(matches!(
            decode(0xCB0D_0000, 0),
            Insn::SubReg {
                rd: 0,
                rn: 0,
                rm: 13,
                shift: 0
            }
        ));
        // fcmpe d1, d9
        assert!(matches!(decode(0x1E69_2030, 0), Insn::Fcmp));
    }

    #[test]
    fn traces_page_addresses_and_argument_fields() {
        let steps = trace_words(&[
            0xB000_0008, // adrp x8, +0x1000
            0x9101_0108, // add x8, x8, #0x40
            0xF940_7C09, // ldr x9, [x0, #0xf8]
            RET,
        ]);
        assert_eq!(steps[2].origin(8), Some(Origin::Address(0x1040)));
        assert_eq!(steps[3].origin(9), Some(Origin::Field(0, 0xF8)));
    }

    #[test]
    fn simd_pairs_leave_general_registers_alone() {
        // stp d8, d9, [sp, #0x30]
        assert_eq!(
            decode_one(0x6D03_27E8),
            Insn::SimdPair {
                load: false,
                rn: ZR_OR_SP,
                offset: 0x30,
                size: 8,
                writeback: false
            }
        );
        // ldp q0, q1, [x1], #0x20
        assert_eq!(
            decode_one(0xACC1_0420),
            Insn::SimdPair {
                load: true,
                rn: 1,
                offset: 0x20,
                size: 16,
                writeback: true
            }
        );
        assert_eq!(decode_one(0xACC1_0420).written(), [Some(1), None, None]);
        let steps = trace_words(&[
            0xF900_1BE0, // str x0, [sp, #0x30]
            0xAA01_03E8, // mov x8, x1
            0x6D03_27E8, // stp d8, d9, [sp, #0x30]
            0x6D43_27E8, // ldp d8, d9, [sp, #0x30]
            0xF940_1BEA, // ldr x10, [sp, #0x30]
            RET,
        ]);
        assert_eq!(steps[2].slots, [(0x30, Origin::Argument(0))]);
        assert!(steps[3].slots.is_empty(), "the pair overwrote the spill");
        assert_eq!(steps[5].origin(8), Some(Origin::Argument(1)));
        assert_eq!(steps[5].origin(9), None);
        assert_eq!(steps[5].origin(10), None);
    }

    #[test]
    fn non_temporal_pairs_do_not_write_back() {
        // ldnp x8, x9, [x0]
        assert_eq!(
            decode_one(0xA840_2408),
            Insn::LoadPair {
                rt: 8,
                rt2: 9,
                rn: 0,
                offset: 0,
                writeback: false
            }
        );
        // stnp x0, x1, [sp, #0x10]
        assert_eq!(
            decode_one(0xA801_07E0),
            Insn::StorePair {
                rt: 0,
                rt2: 1,
                rn: ZR_OR_SP,
                offset: 0x10,
                size: 8,
                writeback: false
            }
        );
        let steps = trace_words(&[0xA840_2408, 0xA801_07E0, RET]);
        assert_eq!(steps[1].origin(0), Some(Origin::Argument(0)));
        assert_eq!(
            steps[2].slots,
            [(0x10, Origin::Argument(0)), (0x18, Origin::Argument(1))]
        );
    }

    #[test]
    fn written_back_pair_loads_write_both_registers_and_the_base() {
        // ldp x8, x9, [x0], #0x10
        let insn = decode_one(0xA8C1_2408);
        assert_eq!(
            insn,
            Insn::LoadPair {
                rt: 8,
                rt2: 9,
                rn: 0,
                offset: 0x10,
                writeback: true
            }
        );
        assert_eq!(insn.written(), [Some(8), Some(9), Some(0)]);
        // mov x9, x1 ; ldp x8, x9, [x0], #0x10 ; ret
        let steps = trace_words(&[0xAA01_03E9, 0xA8C1_2408, RET]);
        assert_eq!(steps[1].origin(9), Some(Origin::Argument(1)));
        assert_eq!(steps[2].origin(9), None);
        assert_eq!(steps[2].origin(0), None);
        // ldr x8, [x0], #8 writes the base too.
        assert_eq!(decode_one(0xF840_8408).written(), [Some(8), Some(0), None]);
    }

    #[test]
    fn stack_slots_follow_the_stack_pointer() {
        let steps = trace_words(&[
            0xF900_0BE0, // str x0, [sp, #0x10]
            0xD100_83FF, // sub sp, sp, #0x20
            0xF940_1BE8, // ldr x8, [sp, #0x30]
            0xA9BF_7BFD, // stp x29, x30, [sp, #-0x10]!
            0x9100_23E1, // add x1, sp, #8
            0xF940_23E9, // ldr x9, [sp, #0x40]
            0xA8C1_7BFD, // ldp x29, x30, [sp], #0x10
            0x9100_83FF, // add sp, sp, #0x20
            0xF81F_0FE2, // str x2, [sp, #-0x10]!
            0xF940_0FEA, // ldr x10, [sp, #0x18]
            0x9100_03BF, // mov sp, x29
            RET,
        ]);
        assert_eq!(steps[2].slots, [(0x30, Origin::Argument(0))]);
        assert_eq!(steps[3].origin(8), Some(Origin::Argument(0)));
        assert_eq!(steps[6].origin(9), Some(Origin::Argument(0)));
        assert_eq!(steps[6].origin(1), Some(Origin::Stack(8)));
        assert_eq!(steps[7].origin(1), Some(Origin::Stack(-8)));
        assert_eq!(steps[8].slots, [(0x10, Origin::Argument(0))]);
        assert_eq!(
            steps[9].slots,
            [(0x20, Origin::Argument(0)), (0, Origin::Argument(2))]
        );
        assert_eq!(steps[10].origin(10), None, "slot 0x18 was never spilled");
        assert!(steps[11].slots.is_empty());
        assert_eq!(steps[11].origin(1), None);
    }

    #[test]
    fn undecoded_loads_and_moves_to_general_registers_write_them() {
        for (word, written) in [
            (0x5800_0048, [Some(8), None, None]),    // ldr x8, <pc+8>
            (0x9800_0048, [Some(8), None, None]),    // ldrsw x8, <pc+8>
            (0xD800_0040, [None, None, None]),       // prfm pldl1keep, <pc+8>
            (0x1C00_0048, [None, None, None]),       // ldr s8, <pc+8>
            (0xB880_4C28, [Some(8), Some(1), None]), // ldrsw x8, [x1, #4]!
            (0x3880_1428, [Some(8), Some(1), None]), // ldrsb x8, [x1], #1
            (0xF822_0028, [Some(8), None, None]),    // ldadd x2, x8, [x1]
            (0xF8A2_8028, [Some(8), None, None]),    // swpa x2, x8, [x1]
            (0xC85F_7C28, [Some(8), None, None]),    // ldxr x8, [x1]
            (0xC802_7C28, [Some(2), None, None]),    // stxr w2, x8, [x1]
            (0xC8A2_7C28, [Some(2), None, None]),    // cas x2, x8, [x1]
            (0x9E66_0108, [Some(8), None, None]),    // fmov x8, d8
            (0x9E67_0108, [None, None, None]),       // fmov d8, x8
            (0x9E78_0108, [Some(8), None, None]),    // fcvtzs x8, d8
            (0x9E62_0108, [None, None, None]),       // scvtf d8, x8
            (0x4E08_3D08, [Some(8), None, None]),    // umov x8, v8.d[0]
            (0x4E08_0D08, [None, None, None]),       // dup v8.2d, x8
            (0xD53B_D048, [Some(8), None, None]),    // mrs x8, tpidr_el0
            (0xD51B_D048, [None, None, None]),       // msr tpidr_el0, x8
            (0xF800_0428, [None, Some(1), None]),    // str x8, [x1], #0
        ] {
            let insn = decode_one(word);
            if matches!(insn, Insn::Other(_)) {
                assert_eq!(insn.written(), written, "{word:08x}");
            } else {
                assert_eq!(insn.written()[0], written[0], "{word:08x} {insn:?}");
            }
        }
    }

    #[test]
    fn prefetches_write_no_register() {
        for word in [
            0xF980_0020, // prfm pldl1keep, [x1]
            0xF89F_8020, // prfum pldl1keep, [x1, #-8]
            0xF8A2_6820, // prfm pldl1keep, [x1, x2]
        ] {
            assert_eq!(decode_one(word), Insn::Other(word));
            assert_eq!(decode_one(word).written(), [None, None, None]);
            let steps = trace_words(&[word, RET]);
            assert_eq!(steps[1].origin(0), Some(Origin::Argument(0)));
        }
    }

    #[test]
    fn tail_calls_end_the_traced_function() {
        // b +8 ; nop ; sub sp, sp, #0x40 (another function's entry)
        let steps = trace_words(&[0x1400_0002, 0xD503_201F, 0xD101_03FF]);
        assert!(!steps[2].reachable);
    }
}
