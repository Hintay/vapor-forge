//! Lowering of traced x86 code: x86_64 System V and Microsoft, and i386
//! with cdecl or GCC's regparm(3) for local functions.

use std::ops::Range;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use super::{
    same_constant, Access, AccessKind, Against, Arith, Call, Compare, Fact, Float, Index, Isa, Op,
    Origin, Reg, Value,
};
use crate::x86::trace::{self, Convention, Step};

/// x86_64 with the System V calling convention.
pub struct X86_64;

/// x86_64 with the Microsoft calling convention.
pub struct Win64;

/// i386 with the System V calling convention: arguments on the stack, or
/// the first three in registers for a regparm(3) local function.
pub struct X86;

/// Register numbers, as [`trace`] indexes the general registers.
const RAX: Reg = 0;
const RSP: Reg = 4;
const RBP: Reg = 5;

impl Isa for X86_64 {
    const ALIGN: usize = 1;
    const POINTER: u8 = 8;
    const ARGUMENTS: &'static [Reg] = &[7, 6, 2, 1, 8, 9];
    const RETURN: Reg = RAX;

    fn lower(code: &[u8], entry: usize, len: usize) -> Vec<Fact> {
        trace::reachable(code, entry, len, Convention::SysV64)
            .iter()
            .map(|step| lower(step, Convention::SysV64, code))
            .collect()
    }

    fn has_direct_caller(code: &[u8], offset: usize) -> bool {
        has_direct_caller(64, code, offset)
    }

    fn mentions_constant(code: &[u8], entry: usize, len: usize, value: u64) -> bool {
        mentions_constant(64, code, entry, len, value)
    }

    fn slot_calls(code: &[u8], slots: &[i64], this_field: Range<i64>) -> Vec<usize> {
        slot_calls(code, slots, this_field)
    }
}

impl Isa for Win64 {
    const ALIGN: usize = 1;
    const POINTER: u8 = 8;
    const ARGUMENTS: &'static [Reg] = &[1, 2, 8, 9];
    const RETURN: Reg = RAX;
    const RESULT_AFTER_THIS: bool = true;

    fn lower(code: &[u8], entry: usize, len: usize) -> Vec<Fact> {
        trace::reachable(code, entry, len, Convention::Win64)
            .iter()
            .map(|step| lower(step, Convention::Win64, code))
            .collect()
    }

    fn has_direct_caller(code: &[u8], offset: usize) -> bool {
        has_direct_caller(64, code, offset)
    }

    fn mentions_constant(code: &[u8], entry: usize, len: usize, value: u64) -> bool {
        mentions_constant(64, code, entry, len, value)
    }

    fn slot_calls(code: &[u8], slots: &[i64], this_field: Range<i64>) -> Vec<usize> {
        slot_calls(code, slots, this_field)
    }
}

impl Isa for X86 {
    const ALIGN: usize = 1;
    const POINTER: u8 = 4;
    // The regparm(3) registers; cdecl passes none.
    const ARGUMENTS: &'static [Reg] = &[0, 2, 1];
    const RETURN: Reg = RAX;
    const CLASS_IN_MEMORY: bool = true;

    fn lower(code: &[u8], entry: usize, len: usize) -> Vec<Fact> {
        trace::reachable(code, entry, len, Convention::I386)
            .iter()
            .map(|step| lower(step, Convention::I386, code))
            .collect()
    }

    fn regparm(code: &[u8], entry: usize) -> bool {
        trace::is_regparm(code, entry)
    }

    fn has_direct_caller(code: &[u8], offset: usize) -> bool {
        has_direct_caller(32, code, offset)
    }

    fn mentions_constant(code: &[u8], entry: usize, len: usize, value: u64) -> bool {
        mentions_constant(32, code, entry, len, value)
    }

    fn slot_calls(code: &[u8], slots: &[i64], this_field: Range<i64>) -> Vec<usize> {
        slot_calls(code, slots, this_field)
    }
}

/// Bytes searched before a slot call for the load of the called object.
const SLOT_LOAD_LOOKBACK: usize = 0x30;

/// `call [C + disp8]` with a displacement in `slots` (`FF /2` with a
/// one-byte displacement and no SIB byte), after `mov C, [A]` reads the
/// vtable of an object that `mov A, [B + disp32]` read from `this_field`.
/// Registers are compared by their low three bits.
fn slot_calls(code: &[u8], slots: &[i64], this_field: Range<i64>) -> Vec<usize> {
    let displacements: Vec<u8> = slots
        .iter()
        .filter_map(|&slot| u8::try_from(slot).ok().filter(|&slot| slot < 0x80))
        .collect();
    // `mov r, [base + disp]` with the ModRM `mode`: destination and base.
    let load = |bytes: &[u8], mode: u8| {
        (bytes.len() >= 2
            && bytes[0] == 0x8B
            && bytes[1] & 0xC0 == mode
            && !matches!(bytes[1] & 0x07, 0x04 | 0x05))
        .then(|| ((bytes[1] >> 3) & 0x07, bytes[1] & 0x07))
    };
    let loads_object = |at: usize, vtable: u8| {
        let window = &code[at.saturating_sub(SLOT_LOAD_LOOKBACK)..at];
        (0..window.len()).any(|read| {
            load(&window[read..], 0x00).is_some_and(|(destination, object)| {
                destination == vtable
                    && (0..read).any(|field| {
                        let bytes = &window[field..read];
                        load(bytes, 0x80).is_some_and(|(loaded, _)| loaded == object)
                            && bytes.len() >= 6
                            && this_field.contains(&i64::from(i32::from_le_bytes([
                                bytes[2], bytes[3], bytes[4], bytes[5],
                            ])))
                    })
            })
        })
    };
    // Search for the rarer displacement byte, then check the two bytes
    // before it.
    let mut calls: Vec<usize> = displacements
        .iter()
        .flat_map(|&disp| memchr::memchr_iter(disp, code))
        .filter_map(|disp| disp.checked_sub(2))
        .filter(|&at| {
            matches!(code[at..at + 2], [0xFF, modrm]
                if modrm & 0xF8 == 0x50 && modrm != 0x54 && loads_object(at, modrm & 0x07))
        })
        .collect();
    calls.sort_unstable();
    calls
}

/// Lowering gives a fact a constant only from an immediate operand.
fn mentions_constant(bits: u32, code: &[u8], entry: usize, len: usize, value: u64) -> bool {
    let Some(window) = code.get(entry..) else {
        return false;
    };
    let window = &window[..window.len().min(len)];
    let mut decoder = Decoder::with_ip(bits, window, entry as u64, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        if immediate(&instruction).is_some_and(|constant| same_constant(constant, value)) {
            return true;
        }
    }
    false
}

/// Whether a `call rel32` or `jmp rel32` at any byte position targets
/// `offset`.
fn has_direct_caller(bits: u32, code: &[u8], offset: usize) -> bool {
    (0..code.len().saturating_sub(4)).any(|at| {
        matches!(code[at], 0xE8 | 0xE9)
            && Decoder::with_ip(bits, &code[at..at + 5], at as u64, DecoderOptions::NONE)
                .decode()
                .near_branch_target()
                == offset as u64
    })
}

fn register(register: Register) -> Option<Reg> {
    trace::register_index(register).map(|index| index as Reg)
}

fn value(step: &Step, operand: u32) -> Value {
    let instruction = &step.instruction;
    Value {
        register: (instruction.op_kind(operand) == OpKind::Register)
            .then(|| register(instruction.op_register(operand)))
            .flatten(),
        origin: step.operand(operand),
    }
}

fn register_value(step: &Step, reg: Register) -> Value {
    Value {
        register: register(reg),
        origin: step.origin(reg),
    }
}

fn immediate(instruction: &Instruction) -> Option<u64> {
    (0..instruction.op_count())
        .find(|&operand| {
            matches!(
                instruction.op_kind(operand),
                OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64
            )
        })
        .map(|operand| instruction.immediate(operand))
}

fn uses_vector_register(instruction: &Instruction) -> bool {
    is_x87(instruction)
        || (0..instruction.op_count()).any(|operand| {
            instruction.op_kind(operand) == OpKind::Register
                && instruction.op_register(operand).is_xmm()
        })
}

/// Whether the instruction works on the x87 stack, as i386 float code does.
fn is_x87(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Fld
            | Mnemonic::Fst
            | Mnemonic::Fstp
            | Mnemonic::Fadd
            | Mnemonic::Fsub
            | Mnemonic::Fsubr
            | Mnemonic::Fmul
            | Mnemonic::Fdiv
            | Mnemonic::Fdivr
            | Mnemonic::Fcom
            | Mnemonic::Fcomp
            | Mnemonic::Fcomi
            | Mnemonic::Fcomip
            | Mnemonic::Fucom
            | Mnemonic::Fucomp
            | Mnemonic::Fucomi
            | Mnemonic::Fucomip
    )
}

/// The precision change of an x87 instruction: a single-precision operand
/// read onto the stack is widened, one written from it narrowed.
fn x87_float(instruction: &Instruction) -> Option<Float> {
    let single = (0..instruction.op_count())
        .any(|operand| instruction.op_kind(operand) == OpKind::Memory)
        && instruction.memory_size() == iced_x86::MemorySize::Float32;
    match instruction.mnemonic() {
        Mnemonic::Fcomi
        | Mnemonic::Fcomip
        | Mnemonic::Fucomi
        | Mnemonic::Fucomip
        | Mnemonic::Fcom
        | Mnemonic::Fcomp
        | Mnemonic::Fucom
        | Mnemonic::Fucomp => Some(Float::Compare),
        Mnemonic::Fst | Mnemonic::Fstp if single => Some(Float::Narrow),
        Mnemonic::Fld
        | Mnemonic::Fadd
        | Mnemonic::Fsub
        | Mnemonic::Fsubr
        | Mnemonic::Fmul
        | Mnemonic::Fdiv
        | Mnemonic::Fdivr
            if single =>
        {
            Some(Float::Widen)
        }
        _ => None,
    }
}

/// Whether the instruction writes, reads, or both, its memory operand.
fn memory_use(instruction: &Instruction) -> (bool, bool) {
    let Some(operand) =
        (0..instruction.op_count()).find(|&operand| instruction.op_kind(operand) == OpKind::Memory)
    else {
        return (false, false);
    };
    let mnemonic = instruction.mnemonic();
    if matches!(mnemonic, Mnemonic::Lea | Mnemonic::Nop) {
        return (false, false);
    }
    if operand != 0 {
        return (true, false);
    }
    match mnemonic {
        Mnemonic::Cmp
        | Mnemonic::Test
        | Mnemonic::Push
        | Mnemonic::Call
        | Mnemonic::Jmp
        | Mnemonic::Bt => (true, false),
        Mnemonic::Mov
        | Mnemonic::Movss
        | Mnemonic::Movsd
        | Mnemonic::Movaps
        | Mnemonic::Movups
        | Mnemonic::Movapd
        | Mnemonic::Movupd
        | Mnemonic::Movdqa
        | Mnemonic::Movdqu
        | Mnemonic::Movq
        | Mnemonic::Movd
        | Mnemonic::Movnti
        | Mnemonic::Pop => (false, true),
        _ if is_set(mnemonic) => (false, true),
        _ => (true, true),
    }
}

fn is_set(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sete
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Setne
            | Mnemonic::Setno
            | Mnemonic::Setnp
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setp
            | Mnemonic::Sets
    )
}

fn memory_access(step: &Step, kind: AccessKind, data: Value) -> Access {
    let instruction = &step.instruction;
    let base = match instruction.memory_base() {
        Register::RIP | Register::EIP => Value {
            register: None,
            origin: Some(Origin::Address(instruction.memory_displacement64() as i64)),
        },
        Register::None => Value::default(),
        reg => register_value(step, reg),
    };
    let displacement = if matches!(instruction.memory_base(), Register::RIP | Register::EIP) {
        0
    } else {
        instruction.memory_displacement64() as i64
    };
    let index = (instruction.memory_index() != Register::None).then(|| Index {
        scale: Some(instruction.memory_index_scale() as u8),
        constant: step.constant(instruction.memory_index()),
    });
    Access {
        kind,
        base,
        displacement,
        index,
        size: instruction.memory_size().size() as u8,
        float: uses_vector_register(instruction),
        value: data,
        stack: (instruction.memory_base().full_register() == Register::RSP).then_some(displacement),
    }
}

fn lower(step: &Step, convention: Convention, code: &[u8]) -> Fact {
    let bits = convention.bits();
    let instruction = &step.instruction;
    let mnemonic = instruction.mnemonic();
    let word = (bits / 8) as u8;
    let pic = bits == 32 && is_pic_setup(step, code);
    let mut fact = Fact {
        offset: step.offset,
        slots: step.slots.clone(),
        frame: trace::is_frame_step(instruction)
            || is_prologue_step(instruction, convention)
            || pic,
        ret: mnemonic == Mnemonic::Ret,
        conditional: instruction.flow_control() == FlowControl::ConditionalBranch,
        byte_swap: mnemonic == Mnemonic::Bswap,
        constant: immediate(instruction),
        result: (mnemonic == Mnemonic::Ret)
            .then(|| step.origin(Register::RAX))
            .flatten(),
        ..Fact::default()
    };
    match convention {
        Convention::SysV64 => {
            for (position, reg) in convention.argument_registers().iter().enumerate() {
                fact.arguments[position] = step.origin(*reg);
            }
        }
        Convention::Win64 => fact.arguments = outgoing_arguments_win64(step),
        Convention::I386 => fact.arguments = outgoing_arguments32(step, code),
    }

    // Arguments held in a callee-saved register, in a slot below the
    // return address or in the Win64 register home area, or read from their
    // stack slot above it.
    let callee_saved = convention.callee_saved();
    let home = if convention == Convention::Win64 {
        8..trace::WIN64_STACK_ARGUMENTS
    } else {
        0..0
    };
    for argument in 0..10u8 {
        let wanted = Some(Origin::Argument(argument));
        if callee_saved.iter().any(|&reg| step.origin(reg) == wanted)
            || step
                .slots
                .iter()
                .any(|&(slot, origin)| (slot < 0 || home.contains(&slot)) && Some(origin) == wanted)
        {
            fact.kept |= 1 << argument;
        }
    }

    let destination = (instruction.op_count() > 0 && instruction.op0_kind() == OpKind::Register)
        .then(|| register(instruction.op0_register()))
        .flatten();
    if !matches!(
        mnemonic,
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Push
            | Mnemonic::Bt
            | Mnemonic::Call
            | Mnemonic::Jmp
    ) {
        fact.writes[0] = destination;
    }

    let (reads, writes) = memory_use(instruction);
    if mnemonic == Mnemonic::Push {
        fact.accesses.push(Access {
            kind: AccessKind::Store,
            base: Value {
                register: Some(RSP),
                origin: step
                    .origin(Register::RSP)
                    .and_then(|sp| sp.plus(-i64::from(word))),
            },
            displacement: 0,
            index: None,
            size: word,
            float: false,
            value: value(step, 0),
            stack: Some(0),
        });
    }
    if reads {
        let data = Value {
            register: if writes { None } else { fact.writes[0] },
            origin: None,
        };
        let load = memory_access(step, AccessKind::Load, data);
        // A stack argument read from its slot above the return address.
        if let Some(Origin::Stack(slot)) = load.address() {
            if let Some(Origin::Argument(argument)) = step.slot(slot).filter(|_| slot > 0) {
                if argument < 16 {
                    fact.kept |= 1 << argument;
                }
            }
        }
        fact.accesses.push(load);
    }
    if writes {
        let data = if matches!(mnemonic, Mnemonic::Mov) || uses_vector_register(instruction) {
            value(step, 1)
        } else {
            Value::default()
        };
        fact.accesses
            .push(memory_access(step, AccessKind::Store, data));
    }

    match mnemonic {
        Mnemonic::Cmp => {
            let right = match immediate(instruction) {
                Some(constant) => Against::Constant(constant),
                None => Against::Value(value(step, 1)),
            };
            fact.compare = Some(Compare {
                left: value(step, 0),
                right,
            });
        }
        Mnemonic::Test => {
            let same = instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == instruction.op1_register();
            fact.compare = if same {
                Some(Compare {
                    left: value(step, 0),
                    right: Against::Constant(0),
                })
            } else {
                immediate(instruction).map(|mask| Compare {
                    left: value(step, 0),
                    right: Against::Bits(Some(mask)),
                })
            };
        }
        Mnemonic::Bt => {
            fact.compare = Some(Compare {
                left: value(step, 0),
                right: Against::Bits(immediate(instruction).map(|bit| 1u64 << (bit & 63))),
            });
        }
        // A load from memory is an access, not a move.
        Mnemonic::Mov if destination.is_some() && instruction.op1_kind() != OpKind::Memory => {
            fact.arith = Some(Arith {
                op: Op::Move,
                destination,
                source: value(step, 1),
                immediate: immediate(instruction),
            });
        }
        Mnemonic::Lea => lower_lea(step, &mut fact, destination),
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Shl
        | Mnemonic::Shr
        | Mnemonic::Sar
        | Mnemonic::Imul
        | Mnemonic::Inc
        | Mnemonic::Dec => {
            let op = match mnemonic {
                Mnemonic::Add | Mnemonic::Inc => Op::Add,
                Mnemonic::Sub | Mnemonic::Dec => Op::Sub,
                Mnemonic::And => Op::And,
                Mnemonic::Or => Op::Or,
                Mnemonic::Shl => Op::Shl,
                Mnemonic::Shr | Mnemonic::Sar => Op::Shr,
                _ => Op::Mul,
            };
            let immediate = match mnemonic {
                Mnemonic::Inc | Mnemonic::Dec => Some(1),
                _ => immediate(instruction),
            };
            // The register written or, for a memory destination, none.
            let source = if instruction.op_count() == 3 {
                value(step, 1)
            } else {
                value(step, 0)
            };
            fact.arith = Some(Arith {
                op,
                destination,
                source,
                immediate,
            });
        }
        _ if is_x87(instruction) => fact.float = x87_float(instruction),
        Mnemonic::Cvtsd2ss => fact.float = Some(Float::Narrow),
        Mnemonic::Cvtss2sd => fact.float = Some(Float::Widen),
        Mnemonic::Ucomiss | Mnemonic::Ucomisd | Mnemonic::Comiss | Mnemonic::Comisd => {
            fact.float = Some(Float::Compare)
        }
        Mnemonic::Call | Mnemonic::Jmp if !pic => {
            fact.call = Some(Call {
                target: step.branch_target(),
                tail: mnemonic == Mnemonic::Jmp,
                slot: (instruction.op0_kind() == OpKind::Memory)
                    .then(|| instruction.memory_displacement64() as i64),
            });
        }
        _ => {}
    }
    fact
}

/// Saving or restoring a callee-saved register, or moving the stack
/// pointer by a constant: function setup and teardown.
fn is_prologue_step(instruction: &Instruction, convention: Convention) -> bool {
    let register = |operand| {
        (instruction.op_kind(operand) == OpKind::Register)
            .then(|| instruction.op_register(operand).full_register())
    };
    match instruction.mnemonic() {
        Mnemonic::Push | Mnemonic::Pop => {
            instruction.op0_kind() == OpKind::Register && {
                let reg = instruction.op0_register();
                convention.callee_saved().contains(&reg)
            }
        }
        Mnemonic::Add | Mnemonic::Sub => {
            register(0) == Some(Register::RSP)
                && instruction.op1_kind() != OpKind::Register
                && instruction.op1_kind() != OpKind::Memory
        }
        _ => false,
    }
}

/// The i386 PIC base set up: its call, and the GOT offset added to it.
fn is_pic_setup(step: &Step, code: &[u8]) -> bool {
    let instruction = &step.instruction;
    trace::is_pic_call(code, instruction)
        || (instruction.mnemonic() == Mnemonic::Add
            && instruction.op0_kind() == OpKind::Register
            && matches!(
                step.origin(instruction.op0_register()),
                Some(Origin::Address(_))
            )
            && instruction.op1_kind() != OpKind::Register)
}

/// The arguments a Win64 call or tail jump passes: four registers, then
/// the stack past the register home area, from the stack pointer (a call)
/// or past the return address (a jump).
fn outgoing_arguments_win64(step: &Step) -> [Option<Origin>; 8] {
    let mut arguments = [None; 8];
    let registers = Convention::Win64.argument_registers();
    for (position, register) in registers.iter().enumerate() {
        arguments[position] = step.origin(*register);
    }
    let Some(Origin::Stack(sp)) = step.origin(Register::RSP) else {
        return arguments;
    };
    let jump = step.instruction.mnemonic() == Mnemonic::Jmp;
    let first = sp
        + if jump {
            trace::WIN64_STACK_ARGUMENTS
        } else {
            0x20
        };
    for (position, argument) in arguments.iter_mut().enumerate().skip(registers.len()) {
        *argument = step.slot(first + 8 * (position - registers.len()) as i64);
    }
    arguments
}

/// The arguments a call or tail jump passes: on i386, in the regparm
/// registers when the direct target reads them, otherwise on the stack
/// from the stack pointer (a call) or past the return address (a jump).
fn outgoing_arguments32(step: &Step, code: &[u8]) -> [Option<Origin>; 8] {
    let instruction = &step.instruction;
    let mut arguments = [None; 8];
    let Some(Origin::Stack(sp)) = step.origin(Register::ESP) else {
        return arguments;
    };
    let jump = instruction.mnemonic() == Mnemonic::Jmp;
    let first = if jump { sp + 4 } else { sp };
    let in_registers = step
        .branch_target()
        .filter(|_| matches!(instruction.mnemonic(), Mnemonic::Call | Mnemonic::Jmp))
        .is_some_and(|target| trace::is_regparm(code, target));
    let registers: &[Register] = if in_registers {
        &[Register::EAX, Register::EDX, Register::ECX]
    } else {
        &[]
    };
    for (position, argument) in arguments.iter_mut().enumerate() {
        *argument = match registers.get(position) {
            Some(&register) => step.origin(register),
            None => step.slot(first + 4 * (position - registers.len()) as i64),
        };
    }
    arguments
}

/// `lea`: a RIP-relative address, a pointer plus a constant, or a scaled
/// index.
fn lower_lea(step: &Step, fact: &mut Fact, destination: Option<Reg>) {
    let instruction = &step.instruction;
    let displacement = instruction.memory_displacement64();
    // An i386 address formed from the PIC base.
    if instruction.memory_index() == Register::None {
        if let Some(Origin::Address(base)) = step.origin(instruction.memory_base()) {
            fact.address = Some(base.wrapping_add(displacement as i64));
        }
    }
    match (instruction.memory_base(), instruction.memory_index()) {
        (Register::RIP | Register::EIP, _) => fact.address = Some(displacement as i64),
        (base, Register::None) => {
            if !matches!(register(base), Some(RSP | RBP) | None) && fact.address.is_none() {
                fact.arith = Some(Arith {
                    op: Op::Add,
                    destination,
                    source: register_value(step, base),
                    immediate: Some(displacement),
                });
            }
        }
        (base, index) => {
            fact.arith = Some(Arith {
                op: Op::ScaledIndex {
                    scale: instruction.memory_index_scale() as u8,
                    base: base != Register::None,
                    same: base == index,
                },
                destination,
                source: register_value(step, index),
                immediate: Some(displacement),
            });
        }
    }
}
