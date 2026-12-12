//! Register provenance through x86 code, following branches: System V
//! and Microsoft x86_64, or i386 cdecl with GCC's regparm(3) registers and
//! PIC base.
//!
//! The x86 counterpart of [`crate::arm64::trace`]: every instruction a
//! path from the entry reaches inside a window is paired with what each
//! general register and stack slot held before it, as far as copies,
//! constants, address arithmetic and spills show. Where paths join, a value
//! survives only if every path agrees. Checks built on it compare argument
//! positions, constants and field offsets instead of the registers a
//! compiler happened to allocate.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};

/// System V integer argument registers, in order.
const ARGUMENTS: [Register; 6] = [
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::RCX,
    Register::R8,
    Register::R9,
];

/// i386 regparm(3) argument registers, in order.
const ARGUMENTS32: [Register; 3] = [Register::EAX, Register::EDX, Register::ECX];

/// Microsoft x64 integer argument registers, in order.
const WIN64_ARGUMENTS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];

/// Microsoft x64 stack arguments start past the return address and the
/// 32-byte register home area.
pub const WIN64_STACK_ARGUMENTS: i64 = 0x28;

/// Arguments read from the stack above the return address.
const STACK_ARGUMENTS: u8 = 10;

/// The calling convention of traced code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Convention {
    /// x86_64 System V.
    SysV64,
    /// x86_64 Microsoft.
    Win64,
    /// i386 cdecl, or GCC's regparm(3) for local functions.
    I386,
}

impl Convention {
    pub fn bits(self) -> u32 {
        match self {
            Self::SysV64 | Self::Win64 => 64,
            Self::I386 => 32,
        }
    }

    /// The integer argument registers, in order; i386 regparm(3) ones.
    pub fn argument_registers(self) -> &'static [Register] {
        match self {
            Self::SysV64 => &ARGUMENTS,
            Self::Win64 => &WIN64_ARGUMENTS,
            Self::I386 => &ARGUMENTS32,
        }
    }

    /// Registers a call may change.
    fn caller_saved(self) -> &'static [Register] {
        match self {
            Self::SysV64 => &CALLER_SAVED,
            Self::Win64 => &CALLER_SAVED_WIN64,
            Self::I386 => &CALLER_SAVED32,
        }
    }

    /// Registers a callee preserves.
    pub fn callee_saved(self) -> &'static [Register] {
        match self {
            Self::SysV64 => &CALLEE_SAVED,
            Self::Win64 => &CALLEE_SAVED_WIN64,
            Self::I386 => &CALLEE_SAVED32,
        }
    }
}

/// Registers a call may change.
const CALLER_SAVED: [Register; 9] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

/// Microsoft x64 registers a call may change.
const CALLER_SAVED_WIN64: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

/// Microsoft x64 registers a callee preserves.
pub const CALLEE_SAVED_WIN64: [Register; 8] = [
    Register::RBX,
    Register::RBP,
    Register::RDI,
    Register::RSI,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

/// i386 registers a call may change.
const CALLER_SAVED32: [Register; 3] = [Register::EAX, Register::ECX, Register::EDX];

/// i386 registers a callee preserves.
pub const CALLEE_SAVED32: [Register; 4] =
    [Register::EBX, Register::EBP, Register::ESI, Register::EDI];

/// Registers a callee preserves.
pub const CALLEE_SAVED: [Register; 6] = [
    Register::RBX,
    Register::RBP,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

pub use crate::flow::Origin;

/// One decoded instruction with the provenance in effect before it.
#[derive(Clone, Debug)]
pub struct Step {
    pub offset: usize,
    pub instruction: Instruction,
    before: [Option<Origin>; 16],
    /// Stack slots holding a known value, by entry-relative offset.
    pub slots: Vec<(i64, Origin)>,
    /// Whether a path from the entry reaches this instruction inside the
    /// traced window.
    pub reachable: bool,
}

impl Step {
    /// What `register` (any width) held before this instruction.
    pub fn origin(&self, register: Register) -> Option<Origin> {
        index(register).and_then(|index| self.before[index])
    }

    pub fn constant(&self, register: Register) -> Option<u64> {
        match self.origin(register) {
            Some(Origin::Constant(value)) => Some(value),
            _ => None,
        }
    }

    pub fn slot(&self, offset: i64) -> Option<Origin> {
        self.slots
            .iter()
            .find(|&&(slot, _)| slot == offset)
            .map(|&(_, origin)| origin)
    }

    /// The address a plain `[base + disp]` memory operand names.
    pub fn memory_address(&self) -> Option<Origin> {
        let instruction = &self.instruction;
        if instruction.memory_index() != Register::None {
            return None;
        }
        let displacement = instruction.memory_displacement64() as i64;
        match instruction.memory_base() {
            Register::RIP => Some(Origin::Address(displacement)),
            Register::None => None,
            base => plus(self.origin(base), displacement),
        }
    }

    /// The value of operand `operand` before the instruction: a register's
    /// origin, an immediate or a stack slot's value.
    pub fn operand(&self, operand: u32) -> Option<Origin> {
        match self.instruction.op_kind(operand) {
            OpKind::Register => self.origin(self.instruction.op_register(operand)),
            OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => {
                Some(Origin::Constant(self.instruction.immediate(operand)))
            }
            // A stack slot holding a known value.
            OpKind::Memory => match self.memory_address() {
                Some(Origin::Stack(slot)) => self.slot(slot),
                _ => None,
            },
            _ => None,
        }
    }

    /// A direct call's or branch's target code offset.
    pub fn branch_target(&self) -> Option<usize> {
        matches!(
            self.instruction.op0_kind(),
            OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
        )
        .then(|| self.instruction.near_branch_target() as usize)
    }
}

/// `push rbp`, `mov rbp, rsp` or `pop rbp`: frame-pointer setup and
/// teardown, which Apple clang emits in every function.
pub fn is_frame_step(instruction: &Instruction) -> bool {
    let full = |operand, register| {
        instruction.op_kind(operand) == OpKind::Register
            && instruction.op_register(operand).size() >= 4
            && instruction.op_register(operand).full_register() == register
    };
    match instruction.mnemonic() {
        Mnemonic::Push | Mnemonic::Pop => full(0, Register::RBP),
        Mnemonic::Mov => full(0, Register::RBP) && full(1, Register::RSP),
        _ => false,
    }
}

/// Whether the i386 function at `entry` takes its first arguments in the
/// regparm(3) registers: it reads `eax`, `edx` or `ecx` before writing it.
/// Code following cdecl never does.
pub fn is_regparm(code: &[u8], entry: usize) -> bool {
    let Some(window) = code.get(entry..) else {
        return false;
    };
    let window = &window[..window.len().min(0x60)];
    let mut decoder = Decoder::with_ip(32, window, entry as u64, DecoderOptions::NONE);
    let mut factory = InstructionInfoFactory::new();
    let mut written = [false; 3];
    let slot = |register: Register| {
        ARGUMENTS32
            .iter()
            .position(|&argument| argument == register.full_register32())
    };
    for _ in 0..24 {
        if !decoder.can_decode() {
            break;
        }
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        // A PIC base call writes only the thunk's register.
        if is_pic_call(code, &instruction) {
            if let Some(position) =
                pic_thunk(code, instruction.near_branch_target()).and_then(&slot)
            {
                written[position] = true;
            }
            continue;
        }
        let zeroing = matches!(instruction.mnemonic(), Mnemonic::Xor | Mnemonic::Sub)
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Register
            && instruction.op0_register() == instruction.op1_register();
        let info = factory.info(&instruction);
        for used in info.used_registers() {
            let Some(position) = slot(used.register()) else {
                continue;
            };
            let reads = matches!(
                used.access(),
                OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            );
            if reads && !zeroing && !written[position] {
                return true;
            }
        }
        for used in info.used_registers() {
            if let Some(position) = slot(used.register()) {
                if matches!(
                    used.access(),
                    OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite
                ) {
                    written[position] = true;
                }
            }
        }
        if instruction.flow_control() != FlowControl::Next {
            break;
        }
    }
    false
}

/// The 64-bit general register index of `register`, any width: 0 for
/// `rax` through 15 for `r15`, in encoding order.
pub(crate) fn register_index(register: Register) -> Option<usize> {
    index(register)
}

fn index(register: Register) -> Option<usize> {
    let full = register.full_register();
    let index = match full {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => return None,
    };
    Some(index)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct State {
    registers: [Option<Origin>; 16],
    /// Known stack slots: offset, size and value, by ascending offset.
    slots: Vec<(i64, i64, Origin)>,
}

impl State {
    fn entry(convention: Convention, regparm: bool) -> Self {
        let mut state = Self::default();
        state.set(Register::RSP, Some(Origin::Stack(0)));
        match convention {
            Convention::I386 => {
                // Arguments past the registers sit above the return address.
                let mut first = 0;
                if regparm {
                    for (position, register) in ARGUMENTS32.iter().enumerate() {
                        state.set(*register, Some(Origin::Argument(position as u8)));
                    }
                    first = ARGUMENTS32.len() as u8;
                }
                for position in first..STACK_ARGUMENTS {
                    let slot = 4 + 4 * i64::from(position - first);
                    state.slots.push((slot, 4, Origin::Argument(position)));
                }
            }
            Convention::SysV64 | Convention::Win64 => {
                let registers = convention.argument_registers();
                for (position, register) in registers.iter().enumerate() {
                    state.set(*register, Some(Origin::Argument(position as u8)));
                }
                // Arguments past the registers sit above the return address,
                // and on Win64 above the register home area too.
                let first = registers.len() as u8;
                let base = if convention == Convention::Win64 {
                    WIN64_STACK_ARGUMENTS
                } else {
                    8
                };
                for position in first..STACK_ARGUMENTS {
                    let slot = base + 8 * i64::from(position - first);
                    state.slots.push((slot, 8, Origin::Argument(position)));
                }
            }
        }
        state
    }

    fn get(&self, register: Register) -> Option<Origin> {
        index(register).and_then(|index| self.registers[index])
    }

    fn set(&mut self, register: Register, origin: Option<Origin>) {
        if let Some(index) = index(register) {
            self.registers[index] = origin;
        }
    }

    fn merge(&mut self, other: &Self) {
        for (slot, incoming) in self.registers.iter_mut().zip(other.registers) {
            if *slot != incoming {
                *slot = None;
            }
        }
        // Both lists ascend by offset and slots do not overlap, so one pass
        // keeps the entries both hold.
        let mut theirs = other.slots.iter().peekable();
        self.slots.retain(|entry| {
            while theirs.next_if(|theirs| theirs.0 < entry.0).is_some() {}
            theirs.peek() == Some(&entry)
        });
    }

    fn forget(&mut self, offset: i64, size: i64) {
        let end = offset + size;
        self.slots
            .retain(|&(slot, slot_size, _)| slot + slot_size <= offset || slot >= end);
    }

    fn spill(&mut self, offset: i64, size: i64, origin: Option<Origin>) {
        self.forget(offset, size);
        if let (Some(origin), 4 | 8) = (origin, size) {
            let at = self.slots.partition_point(|&(slot, _, _)| slot < offset);
            self.slots.insert(at, (offset, size, origin));
        }
    }

    fn slot(&self, offset: i64) -> Option<Origin> {
        self.slots
            .binary_search_by_key(&offset, |&(slot, _, _)| slot)
            .ok()
            .map(|index| self.slots[index].2)
    }

    /// The stack offset a `[base + disp]` operand addresses.
    fn stack_address(&self, instruction: &Instruction) -> Option<i64> {
        if instruction.memory_index() != Register::None {
            return None;
        }
        match self.get(instruction.memory_base()) {
            Some(Origin::Stack(base)) => {
                Some(base.wrapping_add(instruction.memory_displacement64() as i64))
            }
            _ => None,
        }
    }
}

/// The value a `size`-byte load from a memory operand reads: a known stack
/// slot, or a field of an argument's object.
fn loaded(state: &State, instruction: &Instruction, size: usize) -> Option<Origin> {
    if let Some(at) = state.stack_address(instruction) {
        return (size >= 4).then(|| state.slot(at)).flatten();
    }
    if instruction.memory_index() != Register::None || !matches!(size, 4 | 8) {
        return None;
    }
    let displacement = instruction.memory_displacement64();
    if instruction.memory_base() == Register::RIP {
        return Some(Origin::Global(displacement as i64));
    }
    match state.get(instruction.memory_base()) {
        Some(Origin::Address(address)) => {
            Some(Origin::Global(address.wrapping_add(displacement as i64)))
        }
        Some(Origin::Argument(argument)) => Some(Origin::Field(argument, displacement)),
        Some(Origin::ArgumentPlus(argument, base)) => {
            Some(Origin::Field(argument, base.wrapping_add(displacement)))
        }
        _ => Some(Origin::Loaded(instruction.ip() as usize)),
    }
}

fn plus(base: Option<Origin>, value: i64) -> Option<Origin> {
    match base? {
        Origin::Address(address) => Some(Origin::Address(address.wrapping_add(value))),
        // A pointer moved back onto the argument itself is the argument.
        Origin::Argument(argument) if value == 0 => Some(Origin::Argument(argument)),
        Origin::Argument(argument) => Some(Origin::ArgumentPlus(argument, value as u64)),
        Origin::ArgumentPlus(argument, offset) => match offset.wrapping_add(value as u64) {
            0 => Some(Origin::Argument(argument)),
            offset => Some(Origin::ArgumentPlus(argument, offset)),
        },
        Origin::Stack(offset) => Some(Origin::Stack(offset.wrapping_add(value))),
        Origin::Constant(constant) => Some(Origin::Constant(constant.wrapping_add(value as u64))),
        _ => None,
    }
}

/// The value a memory operand's address forms.
fn address_of(state: &State, instruction: &Instruction) -> Option<Origin> {
    if instruction.memory_index() != Register::None {
        return None;
    }
    let displacement = instruction.memory_displacement64() as i64;
    match instruction.memory_base() {
        Register::RIP => Some(Origin::Address(displacement)),
        Register::None => Some(Origin::Constant(displacement as u64)),
        base => plus(state.get(base), displacement),
    }
}

/// Whether the instruction at `offset` opens a frame: `push rbp`. Apple
/// clang keeps a frame pointer in every function and pushes `rbp` only in a
/// prologue, which it may shrink-wrap past early exits.
fn opens_frame(code: &[u8], offset: usize) -> bool {
    code.get(offset) == Some(&0x55)
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

/// A push of `value` onto the stack.
fn push(state: &mut State, word: i64, value: Option<Origin>) {
    if let Some(Origin::Stack(sp)) = state.get(Register::RSP) {
        state.spill(sp - word, word, value);
        state.set(Register::RSP, Some(Origin::Stack(sp - word)));
    } else {
        state.slots.clear();
    }
}

/// The register an i386 PIC thunk at `target` loads its return address
/// into: `mov reg, [esp]; ret`.
fn pic_thunk(code: &[u8], target: u64) -> Option<Register> {
    const REGISTERS: [Register; 8] = [
        Register::EAX,
        Register::ECX,
        Register::EDX,
        Register::EBX,
        Register::ESP,
        Register::EBP,
        Register::ESI,
        Register::EDI,
    ];
    let bytes = code.get(usize::try_from(target).ok()?..)?.get(..4)?;
    match *bytes {
        [0x8B, modrm, 0x24, 0xC3] if modrm & 0xC7 == 0x04 && modrm != 0x24 => {
            Some(REGISTERS[usize::from(modrm >> 3 & 7)])
        }
        _ => None,
    }
}

/// The bytes an i386 callee at `target` pops on return: the operand of
/// the first `ret imm16` decoded straight from its entry. A PLT stub or
/// any other indirect jump first leaves it unknown, taken as none.
fn callee_pops(code: &[u8], target: u64) -> i64 {
    let Some(window) = usize::try_from(target)
        .ok()
        .and_then(|target| code.get(target..))
    else {
        return 0;
    };
    let window = &window[..window.len().min(0x400)];
    let mut decoder = Decoder::with_ip(32, window, target, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        if instruction.flow_control() == FlowControl::IndirectBranch {
            return 0;
        }
        if instruction.mnemonic() == Mnemonic::Ret {
            return match instruction.op0_kind() {
                OpKind::Immediate16 => i64::from(instruction.immediate16()),
                _ => 0,
            };
        }
    }
    0
}

/// Whether an i386 call only loads the PIC base: a call to the next
/// instruction or to a `mov reg, [esp]; ret` thunk.
pub fn is_pic_call(code: &[u8], instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Call
        && instruction.op0_kind() == OpKind::NearBranch32
        && (instruction.near_branch_target() == instruction.next_ip()
            || pic_thunk(code, instruction.near_branch_target()).is_some())
}

fn transfer(
    instruction: &Instruction,
    factory: &mut InstructionInfoFactory,
    mut state: State,
    convention: Convention,
    code: &[u8],
) -> State {
    let bits = convention.bits();
    let mnemonic = instruction.mnemonic();
    let op0 = instruction.op0_kind();
    let op1 = instruction.op1_kind();
    let width = |register: Register| register.size() as i64;
    let word = i64::from(bits / 8);

    // The i386 PIC base: a call to the next instruction pushes its address,
    // and a thunk call loads it into one register.
    if bits == 32 && is_pic_call(code, instruction) {
        let next = Some(Origin::Address(instruction.next_ip() as i64));
        match pic_thunk(code, instruction.near_branch_target()) {
            Some(register) => state.set(register, next),
            None => push(&mut state, word, next),
        }
        return state;
    }

    // Stores to the stack, and pushes.
    if mnemonic == Mnemonic::Push {
        let value = match op0 {
            OpKind::Register => state.get(instruction.op0_register()),
            kind if is_immediate(kind) => Some(Origin::Constant(instruction.immediate(0))),
            OpKind::Memory => loaded(&state, instruction, instruction.memory_size().size()),
            _ => None,
        };
        push(&mut state, word, value);
        return state;
    }
    if mnemonic == Mnemonic::Pop {
        let sp = state.get(Register::RSP);
        let value = match sp {
            Some(Origin::Stack(sp)) => state.slot(sp),
            _ => None,
        };
        if op0 == OpKind::Register {
            state.set(instruction.op0_register(), value);
        }
        state.set(Register::RSP, plus(sp, word));
        return state;
    }
    if op0 == OpKind::Memory {
        if let Some(at) = state.stack_address(instruction) {
            let size = instruction.memory_size().size() as i64;
            let value = match (mnemonic, op1) {
                (Mnemonic::Mov, OpKind::Register) => state.get(instruction.op1_register()),
                (Mnemonic::Mov, kind) if is_immediate(kind) => {
                    Some(Origin::Constant(instruction.immediate(1)))
                }
                _ => None,
            };
            let writes = factory
                .info(instruction)
                .used_memory()
                .iter()
                .any(|memory| {
                    matches!(
                        memory.access(),
                        OpAccess::Write
                            | OpAccess::ReadWrite
                            | OpAccess::CondWrite
                            | OpAccess::ReadCondWrite
                    )
                });
            if writes {
                state.spill(at, size.max(1), value);
            }
        }
    }

    let copied: Option<(Register, Option<Origin>)> = match (mnemonic, op0, op1) {
        (Mnemonic::Mov, OpKind::Register, OpKind::Register) => {
            let destination = instruction.op0_register();
            let source = state.get(instruction.op1_register());
            let value = if width(destination) >= 4 {
                source
            } else {
                None
            };
            Some((destination, value))
        }
        // A widened copy keeps naming the argument a bool or small integer
        // came from.
        (
            Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd,
            OpKind::Register,
            OpKind::Register,
        ) => Some((
            instruction.op0_register(),
            state.get(instruction.op1_register()),
        )),
        (Mnemonic::Mov, OpKind::Register, kind) if is_immediate(kind) => Some((
            instruction.op0_register(),
            Some(Origin::Constant(instruction.immediate(1))),
        )),
        (Mnemonic::Xor | Mnemonic::Sub, OpKind::Register, OpKind::Register)
            if instruction.op0_register() == instruction.op1_register() =>
        {
            Some((instruction.op0_register(), Some(Origin::Constant(0))))
        }
        (Mnemonic::Lea, OpKind::Register, OpKind::Memory) => {
            Some((instruction.op0_register(), address_of(&state, instruction)))
        }
        (
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd,
            OpKind::Register,
            OpKind::Memory,
        ) => {
            let destination = instruction.op0_register();
            let size = instruction.memory_size().size();
            Some((destination, loaded(&state, instruction, size)))
        }
        (Mnemonic::Add | Mnemonic::Sub, OpKind::Register, kind) if is_immediate(kind) => {
            let destination = instruction.op0_register();
            let value = instruction.immediate(1) as i64;
            let delta = if mnemonic == Mnemonic::Add {
                value
            } else {
                value.wrapping_neg()
            };
            Some((destination, plus(state.get(destination), delta)))
        }
        (Mnemonic::Add, OpKind::Register, OpKind::Register) => {
            let destination = instruction.op0_register();
            let value = match (
                state.get(destination),
                state.get(instruction.op1_register()),
            ) {
                (base, Some(Origin::Constant(value))) | (Some(Origin::Constant(value)), base) => {
                    plus(base, value as i64)
                }
                _ => None,
            };
            Some((destination, value))
        }
        _ => None,
    };

    let is_call = matches!(
        instruction.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    );
    let stack_before = state.get(Register::RSP);
    match copied {
        Some((destination, value)) => state.set(destination, value),
        None => {
            for used in factory.info(instruction).used_registers() {
                // A call returns with the stack pointer it was made with.
                if is_call && used.register().full_register() == Register::RSP {
                    continue;
                }
                if matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite
                ) {
                    state.set(used.register(), None);
                }
            }
        }
    }
    // A stack pointer the tracker lost invalidates the slots it addressed.
    if stack_before.is_some() && state.get(Register::RSP).is_none() {
        state.slots.clear();
    }

    // An i386 callee returning a class through a hidden pointer pops it.
    if is_call && bits == 32 && op0 == OpKind::NearBranch32 {
        let popped = callee_pops(code, instruction.near_branch_target());
        if popped > 0 {
            let sp = state.get(Register::RSP);
            state.set(Register::RSP, plus(sp, popped));
        }
    }

    if is_call {
        for &register in convention.caller_saved() {
            state.set(register, None);
        }
        state.set(
            Register::RAX,
            Some(Origin::Returned(instruction.ip() as usize)),
        );
    }
    state
}

/// Decode `len` bytes of `convention` code from the function entry at `entry`
/// and work out, for every instruction, the provenance of each register and
/// stack slot and whether a path from the entry reaches it.
///
/// Direct branches inside the window are followed; an unconditional jump
/// onto a `push rbp`, this function's own included, is a tail call, and a
/// call or padding never falls through onto one. A call clobbers the caller-saved
/// registers and leaves its result in `rax`.
pub fn trace(code: &[u8], entry: usize, len: usize, convention: Convention) -> Vec<Step> {
    let bits = convention.bits();
    let Some(window) = code.get(entry..) else {
        return Vec::new();
    };
    let window = &window[..window.len().min(len)];
    let mut decoder = Decoder::with_ip(bits, window, entry as u64, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        instructions.push(instruction);
    }

    let entry_state = State::entry(
        convention,
        convention == Convention::I386 && is_regparm(code, entry),
    );
    // A call whose fall-through meets a branch with another stack pointer
    // does not return: flow again without its fall-through until none is
    // left.
    let mut no_return = Vec::new();
    let states = loop {
        let (states, found) = flow(&instructions, code, convention, &entry_state, &no_return);
        if found.is_empty() || no_return.len() > 16 {
            break states;
        }
        no_return.extend(found);
    };

    instructions
        .into_iter()
        .zip(states)
        .map(|(instruction, state)| {
            let reachable = state.is_some();
            let state = state.unwrap_or_default();
            Step {
                offset: instruction.ip() as usize,
                instruction,
                before: state.registers,
                slots: state
                    .slots
                    .into_iter()
                    .map(|(offset, _, origin)| (offset, origin))
                    .collect(),
                reachable,
            }
        })
        .collect()
}

/// The state before every instruction, with the fall-through of the calls
/// at `no_return` cut, and the calls whose fall-through disagreed on the
/// stack pointer with a branch to the same place.
fn flow(
    instructions: &[Instruction],
    code: &[u8],
    convention: Convention,
    entry: &State,
    no_return: &[usize],
) -> (Vec<Option<State>>, Vec<usize>) {
    let index_of = |target: u64| {
        instructions
            .binary_search_by_key(&target, Instruction::ip)
            .ok()
    };
    let mut factory = InstructionInfoFactory::new();
    let mut states: Vec<Option<State>> = vec![None; instructions.len()];
    // The call whose fall-through alone has reached an instruction.
    let mut reached_by_call: Vec<Option<usize>> = vec![None; instructions.len()];
    let mut found = Vec::new();
    let mut worklist = Vec::new();
    if !instructions.is_empty() {
        states[0] = Some(entry.clone());
        worklist.push(0usize);
    }
    while let Some(position) = worklist.pop() {
        let Some(before) = states[position].clone() else {
            continue;
        };
        let instruction = instructions[position];
        let after = transfer(&instruction, &mut factory, before, convention, code);
        let call = instruction.mnemonic() == Mnemonic::Call;
        let mut successors = [None, None];
        match instruction.flow_control() {
            FlowControl::UnconditionalBranch => {
                successors[0] = match instruction.op0_kind() {
                    OpKind::NearBranch64 | OpKind::NearBranch32 => {
                        let target = instruction.near_branch_target();
                        index_of(target).filter(|_| !opens_frame(code, target as usize))
                    }
                    _ => None,
                };
            }
            FlowControl::ConditionalBranch => {
                successors = [
                    Some(position + 1),
                    index_of(instruction.near_branch_target()),
                ];
            }
            FlowControl::Return
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception => {}
            _ => successors[0] = Some(position + 1),
        }
        for next in successors.into_iter().flatten() {
            // Code after a call that does not return runs, through any
            // padding, into the next function. A shrink-wrapped prologue is
            // reached from a branch, not a call.
            if next >= instructions.len()
                || (next == position + 1
                    && matches!(
                        instruction.mnemonic(),
                        Mnemonic::Call | Mnemonic::Nop | Mnemonic::Int3
                    )
                    && opens_frame(code, instructions[next].ip() as usize))
            {
                continue;
            }
            let from_call = call && next == position + 1;
            if from_call && no_return.contains(&position) {
                continue;
            }
            let merged = match &states[next] {
                None => {
                    reached_by_call[next] = from_call.then_some(position);
                    after.clone()
                }
                Some(existing) => {
                    let (known, incoming) = (existing.get(Register::RSP), after.get(Register::RSP));
                    if known.is_some() && incoming.is_some() && known != incoming {
                        if from_call {
                            found.push(position);
                        } else if let Some(caller) = reached_by_call[next] {
                            found.push(caller);
                        }
                    }
                    if !from_call {
                        reached_by_call[next] = None;
                    }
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
    found.sort_unstable();
    found.dedup();
    (states, found)
}

/// The steps a path from the entry reaches.
pub fn reachable(code: &[u8], entry: usize, len: usize, convention: Convention) -> Vec<Step> {
    let mut steps = trace(code, entry, len, convention);
    steps.retain(|step| step.reachable);
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;

    fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(64).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(0).unwrap()
    }

    #[test]
    fn follows_arguments_through_copies_spills_and_frames() {
        let code = assemble(|a| {
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.push(rbx)?;
            a.mov(rbx, rsi)?;
            a.mov(qword_ptr(rbp - 0x10), rdx)?;
            a.call(0x1000u64)?;
            a.mov(rcx, qword_ptr(rbp - 0x10))?;
            a.mov(qword_ptr(rcx + 8), rbx)?;
            a.pop(rbx)?;
            a.pop(rbp)?;
            a.ret()
        });
        let steps = reachable(&code, 0, code.len(), Convention::SysV64);
        let store = steps
            .iter()
            .find(|step| {
                step.instruction.mnemonic() == Mnemonic::Mov
                    && step.instruction.op0_kind() == OpKind::Memory
                    && step.instruction.memory_displacement64() == 8
            })
            .unwrap();
        assert_eq!(store.memory_address(), Some(Origin::ArgumentPlus(2, 8)));
        assert_eq!(store.operand(1), Some(Origin::Argument(1)));
    }

    #[test]
    fn joins_keep_only_agreeing_values() {
        let code = assemble(|a| {
            let mut other = a.create_label();
            let mut join = a.create_label();
            a.test(edx, edx)?;
            a.je(other)?;
            a.mov(eax, 1)?;
            a.mov(rcx, rdi)?;
            a.jmp(join)?;
            a.set_label(&mut other)?;
            a.mov(eax, 2)?;
            a.mov(rcx, rdi)?;
            a.set_label(&mut join)?;
            a.ret()
        });
        let steps = reachable(&code, 0, code.len(), Convention::SysV64);
        let ret = steps.last().unwrap();
        assert_eq!(ret.origin(Register::RAX), None);
        assert_eq!(ret.origin(Register::RCX), Some(Origin::Argument(0)));
    }

    #[test]
    fn a_jump_onto_a_frame_setup_is_a_tail_call() {
        let code = assemble(|a| {
            let mut other = a.create_label();
            a.jmp(other)?;
            a.mov(eax, 1)?;
            a.set_label(&mut other)?;
            a.push(rbp)?;
            a.ret()
        });
        let steps = trace(&code, 0, code.len(), Convention::SysV64);
        assert!(steps.iter().skip(1).all(|step| !step.reachable));
    }

    #[test]
    fn stack_arguments_are_read_from_the_entry_slots() {
        let code = assemble(|a| {
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.mov(rax, qword_ptr(rbp + 0x10))?;
            a.mov(rcx, qword_ptr(rbp + 0x18))?;
            a.pop(rbp)?;
            a.ret()
        });
        let steps = reachable(&code, 0, code.len(), Convention::SysV64);
        let ret = steps.last().unwrap();
        assert_eq!(ret.origin(Register::RAX), Some(Origin::Argument(6)));
        assert_eq!(ret.origin(Register::RCX), Some(Origin::Argument(7)));
    }

    #[test]
    fn a_spilled_value_is_the_memory_operand() {
        let code = assemble(|a| {
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.mov(qword_ptr(rbp - 8), rsi)?;
            a.cmp(qword_ptr(rbp - 8), 0)?;
            a.pop(rbp)?;
            a.ret()
        });
        let steps = reachable(&code, 0, code.len(), Convention::SysV64);
        let compare = steps
            .iter()
            .find(|step| step.instruction.mnemonic() == Mnemonic::Cmp)
            .unwrap();
        assert_eq!(compare.operand(0), Some(Origin::Argument(1)));
    }

    #[test]
    fn flow_does_not_fall_from_a_call_into_the_next_function() {
        let code = assemble(|a| {
            a.call(0x1000u64)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.pop(rbp)?;
            a.ret()
        });
        let steps = trace(&code, 0, code.len(), Convention::SysV64);
        assert!(steps.iter().skip(1).all(|step| !step.reachable));
    }

    #[test]
    fn a_shrink_wrapped_prologue_is_reached_by_falling_through() {
        let code = assemble(|a| {
            let mut empty = a.create_label();
            a.test(rdi, rdi)?;
            a.je(empty)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.mov(rax, rdi)?;
            a.pop(rbp)?;
            a.ret()?;
            a.set_label(&mut empty)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        let steps = trace(&code, 0, code.len(), Convention::SysV64);
        let copy = steps
            .iter()
            .find(|step| {
                step.instruction.mnemonic() == Mnemonic::Mov
                    && step.instruction.op0_register() == Register::RAX
            })
            .unwrap();
        assert!(copy.reachable);
        assert_eq!(copy.origin(Register::RDI), Some(Origin::Argument(0)));
    }

    #[test]
    fn rip_relative_lea_names_an_address() {
        let code = assemble(|a| {
            let mut data = a.create_label();
            a.lea(rsi, qword_ptr(data))?;
            a.ret()?;
            a.set_label(&mut data)?;
            a.db(b"text\0")
        });
        let steps = reachable(&code, 0, code.len(), Convention::SysV64);
        let data = (steps[0].instruction.len() + 1) as i64;
        assert_eq!(steps[1].origin(Register::RSI), Some(Origin::Address(data)));
    }

    #[test]
    fn win64_arguments_arrive_in_registers_then_past_the_home_area() {
        let code = assemble(|a| {
            a.mov(qword_ptr(rsp + 8), rcx)?;
            a.push(rbx)?;
            a.sub(rsp, 0x20)?;
            a.mov(rbx, rdx)?;
            a.mov(rax, qword_ptr(rsp + 0x50))?;
            a.mov(rcx, qword_ptr(rsp + 0x30))?;
            a.call(0)?;
            a.add(rsp, 0x20)?;
            a.pop(rbx)?;
            a.ret()
        });
        let steps = reachable(&code, 0, code.len(), Convention::Win64);
        let load = &steps[4];
        assert_eq!(load.origin(Register::RBX), Some(Origin::Argument(1)));
        assert_eq!(load.memory_address(), Some(Origin::Stack(0x28)));
        assert_eq!(load.operand(1), Some(Origin::Argument(4)));
        // The home-area spill of argument 0 reloads as argument 0.
        assert_eq!(steps[5].operand(1), Some(Origin::Argument(0)));
        // rbx survives the call; rcx does not.
        let after = &steps[7];
        assert_eq!(after.origin(Register::RBX), Some(Origin::Argument(1)));
        assert_eq!(after.origin(Register::RCX), None);
    }
}
