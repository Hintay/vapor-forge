//! x86 instruction predicates shared by the iced-based analyses.

pub(crate) mod trace;

use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};

/// Target of a direct near `call`.
pub(crate) fn near_call_target(instruction: &Instruction) -> Option<u64> {
    (instruction.mnemonic() == Mnemonic::Call
        && matches!(
            instruction.op0_kind(),
            OpKind::NearBranch32 | OpKind::NearBranch64
        ))
    .then(|| instruction.near_branch_target())
}

/// Full registers `instruction` writes, conditionally or not.
pub(crate) fn written_registers(
    factory: &mut InstructionInfoFactory,
    instruction: &Instruction,
) -> Vec<Register> {
    writes(factory, instruction).collect()
}

/// [`written_registers`] without collecting them.
pub(crate) fn writes<'a>(
    factory: &'a mut InstructionInfoFactory,
    instruction: &Instruction,
) -> impl Iterator<Item = Register> + 'a {
    factory
        .info(instruction)
        .used_registers()
        .iter()
        .filter(|used| {
            matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            )
        })
        .map(|used| used.register().full_register())
}

/// Whether any operand is an immediate whose sign-extended 64-bit value is
/// `value`.
pub(crate) fn has_immediate(instruction: &Instruction, value: u64) -> bool {
    (0..instruction.op_count()).any(|operand| {
        matches!(
            instruction.op_kind(operand),
            OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
        ) && instruction.immediate(operand) == value
    })
}

/// Whether operand `operand` is an immediate of at most 32 bits equal to
/// `value`. Sign-extended forms compare their low 32 bits, so `-1` matches
/// `u32::MAX`.
pub(crate) fn is_immediate32(instruction: &Instruction, operand: u32, value: u64) -> bool {
    match instruction.op_kind(operand) {
        OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 => {
            instruction.immediate(operand) == value
        }
        OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate32to64 => {
            instruction.immediate(operand) as u32 == value as u32
        }
        _ => false,
    }
}
