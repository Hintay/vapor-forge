//! Lowering of traced AArch64 code.

use std::ops::Range;

use super::{
    same_constant, Access, AccessKind, Against, Arith, Call, Compare, Fact, Float, Index, Isa, Op,
    Origin, Reg, Value,
};
use crate::arm64::{self, Insn, Step, ZR_OR_SP};

/// AAPCS64 (and Apple's variant of it).
pub struct Arm64;

const FRAME_POINTER: Reg = 29;
const LINK: Reg = 30;
const CALLEE_SAVED: std::ops::RangeInclusive<Reg> = 19..=28;
/// Instructions searched back from a `blr` for the load of its target.
const SLOT_LOOKBACK: usize = 12;

/// Instructions searched before a slot load for the load of the called
/// object.
const SLOT_LOAD_LOOKBACK: usize = 12;

impl Isa for Arm64 {
    const ALIGN: usize = 4;
    const POINTER: u8 = 8;
    const ARGUMENTS: &'static [Reg] = &[0, 1, 2, 3, 4, 5, 6, 7];
    const RETURN: Reg = 0;

    fn lower(code: &[u8], entry: usize, len: usize) -> Vec<Fact> {
        let mut steps = arm64::trace(code, entry, len);
        steps.retain(|step| step.reachable);
        let masked = masked_arguments(&steps);
        steps
            .iter()
            .enumerate()
            .map(|(index, step)| {
                let mut fact = lower(step, &steps[..index]);
                fact.kept |= masked[index];
                fact
            })
            .collect()
    }

    fn has_direct_caller(code: &[u8], offset: usize) -> bool {
        code.chunks_exact(4).enumerate().any(|(index, word)| {
            let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            arm64::branch_imm26_target(word, index as i64 * 4) == Some(offset as i64)
        })
    }

    /// `ldr xD, [xC, #slot]`, the load of the slot a `blr` then calls,
    /// after `ldr xC, [xA]` reads the vtable of an object that
    /// `ldr xA, [x, #field]` read from `this_field`.
    fn slot_calls(code: &[u8], slots: &[i64], this_field: Range<i64>) -> Vec<usize> {
        let words: Vec<u32> = code
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
            .collect();
        // An unsigned-offset 64-bit `ldr`: destination, base and byte offset.
        let load = |word: u32| {
            (word & 0xFFC0_0000 == 0xF940_0000).then(|| {
                (
                    word & 0x1F,
                    (word >> 5) & 0x1F,
                    i64::from((word >> 10) & 0xFFF) * 8,
                )
            })
        };
        (0..words.len())
            .filter(|&index| {
                let Some((_, vtable, slot)) = load(words[index]) else {
                    return false;
                };
                if !slots.contains(&slot) {
                    return false;
                }
                let earlier = &words[index.saturating_sub(SLOT_LOAD_LOOKBACK)..index];
                earlier.iter().enumerate().any(|(at, &word)| {
                    let Some((destination, object, 0)) = load(word) else {
                        return false;
                    };
                    destination == vtable
                        && earlier[..at].iter().any(|&word| {
                            load(word).is_some_and(|(loaded, _, field)| {
                                loaded == object && this_field.contains(&field)
                            })
                        })
                })
            })
            .map(|index| index * 4)
            .collect()
    }

    fn mentions_constant(code: &[u8], entry: usize, len: usize, value: u64) -> bool {
        let end = code.len().min(entry.saturating_add(len));
        (entry..end)
            .step_by(4)
            .any(|offset| match arm64::decode_at(code, offset) {
                Some(
                    Insn::MovImm { value: imm, .. }
                    | Insn::AddImm { imm, .. }
                    | Insn::SubImm { imm, .. }
                    | Insn::AndImm { imm, .. }
                    | Insn::OrrImm { imm, .. }
                    | Insn::TstImm { imm, .. },
                ) => same_constant(imm, value),
                Some(Insn::CmpImm { imm, .. }) => same_constant(imm as u64, value),
                // A constant built in pieces holds each `movk` chunk.
                Some(Insn::Movk { imm, shift, .. }) => (value >> shift) & 0xFFFF == u64::from(imm),
                _ => false,
            })
    }
}

fn value(step: &Step, register: Reg) -> Value {
    Value {
        register: Some(register),
        origin: step.origin(register),
    }
}

/// A store's source: register 31 is the zero register.
fn stored(step: &Step, register: Reg) -> Value {
    if register == ZR_OR_SP {
        Value {
            register: None,
            origin: Some(Origin::Constant(0)),
        }
    } else {
        value(step, register)
    }
}

/// A load or store base: register 31 is the stack pointer.
fn base(step: &Step, register: Reg) -> Value {
    if register == ZR_OR_SP {
        Value {
            register: None,
            origin: Some(Origin::Stack(0)),
        }
    } else {
        value(step, register)
    }
}

fn access(
    step: &Step,
    kind: AccessKind,
    rn: Reg,
    displacement: i64,
    size: u8,
    float: bool,
    data: Value,
) -> Access {
    Access {
        kind,
        base: base(step, rn),
        displacement,
        index: None,
        size,
        float,
        value: data,
        stack: (rn == ZR_OR_SP).then_some(displacement),
    }
}

/// SIMD register `n`, numbered past the general registers.
fn vector(register: Reg) -> Value {
    Value {
        register: Some(32 + register),
        origin: None,
    }
}

fn loaded(register: Reg) -> Value {
    Value {
        register: Some(register),
        origin: None,
    }
}

fn arith(op: Op, rd: Reg, source: Value, immediate: Option<u64>) -> Option<Arith> {
    Some(Arith {
        op,
        destination: Some(rd),
        source,
        immediate,
    })
}

fn lower(step: &Step, earlier: &[Step]) -> Fact {
    let mut fact = Fact {
        offset: step.offset,
        slots: step.slots.clone(),
        writes: step.insn.written(),
        ..Fact::default()
    };
    for (position, slot) in fact.arguments.iter_mut().enumerate() {
        *slot = step.origin(position as Reg);
    }
    for argument in 0..8u8 {
        let wanted = Some(Origin::Argument(argument));
        if CALLEE_SAVED
            .clone()
            .any(|register| step.origin(register) == wanted)
            || step.slots.iter().any(|&(_, origin)| Some(origin) == wanted)
        {
            fact.kept |= 1 << argument;
        }
    }

    match step.insn {
        Insn::MovImm {
            rd,
            value: constant,
        } => {
            fact.constant = Some(constant);
            fact.arith = arith(Op::Move, rd, Value::default(), Some(constant));
        }
        Insn::Movk { rd, imm, shift } => {
            let patched = step
                .constant(rd)
                .map(|value| (value & !(0xFFFFu64 << shift)) | (u64::from(imm) << shift));
            fact.constant = patched;
            fact.arith = arith(Op::Move, rd, Value::default(), patched);
        }
        Insn::MovReg { rd, rm } => {
            fact.arith = arith(Op::Move, rd, stored(step, rm), None);
        }
        Insn::AddImm { rd, rn, imm } => {
            fact.constant = Some(imm);
            if rd == FRAME_POINTER && rn == ZR_OR_SP {
                fact.frame = true;
            }
            if rn != ZR_OR_SP {
                if let Some(Origin::Address(page)) = step.origin(rn) {
                    fact.address = Some(page.wrapping_add(imm as i64));
                }
                fact.arith = arith(Op::Add, rd, value(step, rn), Some(imm));
            }
        }
        Insn::SubImm { rd, rn, imm } => {
            fact.constant = Some(imm);
            if rn != ZR_OR_SP {
                fact.arith = arith(Op::Sub, rd, value(step, rn), Some(imm));
            }
        }
        Insn::AddReg { rd, rn, rm, shift } => {
            let op = if shift == 0 {
                Op::Add
            } else {
                Op::ShiftedAdd(shift)
            };
            let immediate = (shift == 0).then(|| step.constant(rm)).flatten();
            fact.arith = arith(op, rd, value(step, rn), immediate);
        }
        Insn::SubReg { rd, rn, rm, shift } => {
            let immediate = (shift == 0).then(|| step.constant(rm)).flatten();
            fact.arith = arith(Op::Sub, rd, value(step, rn), immediate);
        }
        Insn::AndImm { rd, rn, imm } => {
            fact.constant = Some(imm);
            fact.arith = arith(Op::And, rd, value(step, rn), Some(imm));
        }
        Insn::OrrImm { rd, rn, imm } => {
            fact.constant = Some(imm);
            fact.arith = arith(Op::Or, rd, value(step, rn), Some(imm));
        }
        Insn::TstImm { rn, imm } => {
            fact.constant = Some(imm);
            fact.compare = Some(Compare {
                left: value(step, rn),
                right: Against::Bits(Some(imm)),
            });
        }
        Insn::Lsl { rd, rn, shift } => {
            fact.arith = arith(Op::Shl, rd, value(step, rn), Some(u64::from(shift)));
        }
        Insn::Lsr { rd, rn, shift } => {
            fact.arith = arith(Op::Shr, rd, value(step, rn), Some(u64::from(shift)));
        }
        Insn::Ubfx { rd, rn, lsb, width } => {
            fact.arith = arith(
                Op::Extract(width),
                rd,
                value(step, rn),
                Some(u64::from(lsb)),
            );
        }
        Insn::Fcvt { to_single, .. } => {
            fact.float = Some(if to_single {
                Float::Narrow
            } else {
                Float::Widen
            });
        }
        Insn::Fcmp => fact.float = Some(Float::Compare),
        Insn::Rev { .. } => fact.byte_swap = true,
        Insn::CmpImm { rn, imm } => {
            fact.constant = Some(imm as u64);
            fact.compare = Some(Compare {
                left: value(step, rn),
                right: Against::Constant(imm as u64),
            });
        }
        Insn::CmpReg { rn, rm } => {
            fact.compare = Some(Compare {
                left: value(step, rn),
                right: Against::Value(stored(step, rm)),
            });
        }
        Insn::Load {
            rt,
            rn,
            offset,
            size,
            simd,
            ..
        } => {
            let data = if simd { vector(rt) } else { loaded(rt) };
            fact.accesses
                .push(access(step, AccessKind::Load, rn, offset, size, simd, data));
        }
        Insn::LoadIndexed {
            rt, rn, rm, size, ..
        } => {
            let mut load = access(step, AccessKind::Load, rn, 0, size, false, loaded(rt));
            load.index = Some(Index {
                scale: None,
                constant: step.constant(rm),
            });
            fact.accesses.push(load);
        }
        Insn::Store {
            rt,
            rn,
            offset,
            size,
            simd,
        } => {
            let data = if simd { vector(rt) } else { stored(step, rt) };
            fact.accesses.push(access(
                step,
                AccessKind::Store,
                rn,
                offset,
                size,
                simd,
                data,
            ));
        }
        Insn::StoreIndexed { rt, rn, rm, size } => {
            let mut store = access(
                step,
                AccessKind::Store,
                rn,
                0,
                size,
                false,
                stored(step, rt),
            );
            store.index = Some(Index {
                scale: None,
                constant: step.constant(rm),
            });
            fact.accesses.push(store);
        }
        Insn::LoadPair {
            rt,
            rt2,
            rn,
            offset,
            ..
        } => {
            fact.frame = rn == ZR_OR_SP && rt == FRAME_POINTER && rt2 == LINK;
            fact.accesses.push(access(
                step,
                AccessKind::Load,
                rn,
                offset,
                8,
                false,
                loaded(rt),
            ));
            fact.accesses.push(access(
                step,
                AccessKind::Load,
                rn,
                offset + 8,
                8,
                false,
                loaded(rt2),
            ));
        }
        Insn::StorePair {
            rt,
            rt2,
            rn,
            offset,
            size,
            ..
        } => {
            fact.frame = rn == ZR_OR_SP && rt == FRAME_POINTER && rt2 == LINK;
            fact.accesses.push(access(
                step,
                AccessKind::Store,
                rn,
                offset,
                size,
                false,
                stored(step, rt),
            ));
            fact.accesses.push(access(
                step,
                AccessKind::Store,
                rn,
                offset + i64::from(size),
                size,
                false,
                stored(step, rt2),
            ));
        }
        Insn::SimdPair {
            load,
            rn,
            offset,
            size,
            ..
        } => {
            let kind = if load {
                AccessKind::Load
            } else {
                AccessKind::Store
            };
            for half in 0..2 {
                fact.accesses.push(access(
                    step,
                    kind,
                    rn,
                    offset + half * i64::from(size),
                    size,
                    true,
                    Value::default(),
                ));
            }
        }
        Insn::Bl { target } => {
            fact.call = Some(Call {
                target: usize::try_from(target).ok(),
                tail: false,
                slot: None,
            });
        }
        Insn::B { target } => {
            fact.call = Some(Call {
                target: usize::try_from(target).ok(),
                tail: true,
                slot: None,
            });
        }
        Insn::Blr { rn } | Insn::Br { rn } => {
            fact.call = Some(Call {
                target: None,
                tail: matches!(step.insn, Insn::Br { .. }),
                slot: target_slot(earlier, rn),
            });
        }
        Insn::Ret => {
            fact.ret = true;
            fact.result = step.origin(0);
        }
        Insn::Cbz { rt, .. } => {
            fact.conditional = true;
            fact.compare = Some(Compare {
                left: value(step, rt),
                right: Against::Constant(0),
            });
        }
        Insn::Tbz { rt, .. } => {
            fact.conditional = true;
            fact.compare = Some(Compare {
                left: value(step, rt),
                right: Against::Bits(None),
            });
        }
        Insn::BCond { .. } => fact.conditional = true,
        Insn::Adrp { .. } | Insn::Other(_) => {}
    }
    fact
}

/// The vtable slot an indirect branch through `register` reads: the
/// displacement of the 8-byte load that last wrote it.
fn target_slot(earlier: &[Step], register: Reg) -> Option<i64> {
    for step in earlier.iter().rev().take(SLOT_LOOKBACK) {
        match step.insn {
            Insn::Load {
                rt,
                offset,
                size: 8,
                simd: false,
                ..
            } if rt == register => return Some(offset),
            insn if insn.written().contains(&Some(register)) => return None,
            _ => {}
        }
    }
    None
}

/// Entry arguments narrowed with an AND mask, as a flag or small integer,
/// and then kept in a callee-saved register or a stack slot: the bit mask
/// of such arguments at each step.
fn masked_arguments(steps: &[Step]) -> Vec<u16> {
    let mut kept = vec![0u16; steps.len()];
    for (index, step) in steps.iter().enumerate() {
        let Insn::AndImm { rd, rn, .. } = step.insn else {
            continue;
        };
        let Some(Origin::Argument(argument)) = step.origin(rn) else {
            continue;
        };
        let bit = 1u16 << argument;
        if CALLEE_SAVED.contains(&rd) {
            kept[index] |= bit;
            continue;
        }
        for (later, store) in steps.iter().enumerate().skip(index + 1) {
            let spills = match store.insn {
                Insn::Store {
                    rt, rn: ZR_OR_SP, ..
                } => rt == rd,
                Insn::StorePair {
                    rt,
                    rt2,
                    rn: ZR_OR_SP,
                    ..
                } => rt == rd || rt2 == rd,
                _ => false,
            };
            if spills {
                kept[later] |= bit;
                break;
            }
            if store.insn.written().contains(&Some(rd)) {
                break;
            }
        }
    }
    kept
}
