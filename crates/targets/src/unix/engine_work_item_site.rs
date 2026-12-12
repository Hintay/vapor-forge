#![forbid(unsafe_code)]

//! Discovery of Steam's next-frame `CSteamEngine` work-item queue.
//!
//! The queue producer is an inlined template, so there is no callable enqueue
//! wrapper. Steam emits many copies of the same producer. The decoder admits a
//! layout only when at least two copies independently identify the same engine
//! global, mutex, vector fields, item ABI, and typed vector-grow function.

use std::collections::{HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

use crate::x86::near_call_target;

const FORWARD_WINDOW: usize = 0x180;
const BACKWARD_WINDOW: usize = 0x90;
const MIN_ENGINE_FIELD: usize = 0x100;
const MAX_ENGINE_FIELD: usize = 0x10000;
const MIN_AGREEING_PRODUCERS: usize = 2;
/// The libc++ x86_64 item: a name, then a `std::function` aligned to 16 whose
/// pointer to the stored functor follows its 0x20-byte buffer.
const LIBCXX_ITEM_SIZE_64: usize = 0x40;
const LIBCXX_FUNCTOR_SLOT_64: usize = 0x30;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct EngineWorkItemSite {
    /// Pointer slot holding the process-lifetime `CSteamEngine` instance.
    pub engine_slot: usize,
    pub mutex_offset: usize,
    pub queue_offset: usize,
    /// `CUtlMemory<void *>::Grow(int)` used by the queue itself.
    pub grow: usize,
    /// Native allocation entry called by the queue producer.
    pub allocate: usize,
    pub item_size: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveredEngineWorkItemSite {
    pub site: EngineWorkItemSite,
    pub agreeing_producers: usize,
}

pub fn discover(
    bitness: u32,
    code_base: usize,
    code: &[u8],
) -> Result<DiscoveredEngineWorkItemSite, &'static str> {
    let anchors = match bitness {
        32 => &[&b"\xc7\x04\x24\x14\x00\x00\x00"[..]][..],
        64 => &[&b"\xbf\x28\x00\x00\x00"[..], &b"\xbf\x40\x00\x00\x00"[..]][..],
        _ => return Err("unsupported pointer width"),
    };
    let mut layouts: HashMap<EngineWorkItemSite, usize> = HashMap::new();
    for anchor in anchors {
        let mut cursor = 0usize;
        while let Some(relative) = memchr::memmem::find(&code[cursor..], anchor) {
            let offset = cursor + relative;
            if let Some(site) = decode_producer(bitness, code_base, code, offset) {
                *layouts.entry(site).or_default() += 1;
            }
            cursor = offset.saturating_add(1);
        }
    }

    let mut admitted = layouts
        .into_iter()
        .filter(|(_, count)| *count >= MIN_AGREEING_PRODUCERS);
    let Some((site, agreeing_producers)) = admitted.next() else {
        return Err("no repeated CSteamEngine work-item producer was found");
    };
    if admitted.next().is_some() {
        return Err("CSteamEngine work-item producers disagree on their layout");
    }
    Ok(DiscoveredEngineWorkItemSite {
        site,
        agreeing_producers,
    })
}

fn decode_producer(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    anchor_offset: usize,
) -> Option<EngineWorkItemSite> {
    let pointer_size = bitness as usize / 8;
    let anchor_ip = code_base.checked_add(anchor_offset)?;
    let window = code.get(anchor_offset..)?;
    let window = &window[..window.len().min(FORWARD_WINDOW)];
    let mut decoder = Decoder::with_ip(bitness, window, anchor_ip as u64, DecoderOptions::NONE);
    let mut instruction = Instruction::default();

    decoder.decode_out(&mut instruction);
    let item_size = allocation_size(&instruction, bitness)?;
    if item_size != pointer_size * 5 && !(bitness == 64 && item_size == LIBCXX_ITEM_SIZE_64) {
        return None;
    }
    decoder.decode_out(&mut instruction);
    let allocate = near_call_target(&instruction)? as usize;

    let item_register = if bitness == 64 {
        Register::RAX
    } else {
        Register::EAX.full_register()
    };
    let mut item_registers = HashSet::from([item_register]);
    let mut has_name = false;
    let mut has_functor_slot = false;
    let mut callable_bytes = HashSet::new();
    let mut field_accesses: HashMap<(Register, usize), HashSet<usize>> = HashMap::new();
    let mut expressions: HashMap<Register, (Register, usize)> = HashMap::new();
    let mut queued_calls = Vec::new();

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            break;
        }

        if instruction.op0_kind() == OpKind::Memory
            && instruction.memory_index() == Register::None
            && item_registers.contains(&instruction.memory_base().full_register())
        {
            let offset = usize::try_from(instruction.memory_displacement64()).ok()?;
            let width = instruction.memory_size().size();
            if offset == 0 && width == pointer_size {
                has_name = true;
            }
            if offset == LIBCXX_FUNCTOR_SLOT_64 && width == pointer_size {
                has_functor_slot = true;
            }
            let callable_start = pointer_size * 3;
            let callable_end = pointer_size * 5;
            for byte in offset.max(callable_start)..offset.saturating_add(width).min(callable_end) {
                callable_bytes.insert(byte);
            }
        }

        if instruction.op0_kind() == OpKind::Memory || instruction.op1_kind() == OpKind::Memory {
            let base = instruction.memory_base().full_register();
            if base.is_gpr() && instruction.memory_index() == Register::None {
                if let Ok(offset) = usize::try_from(instruction.memory_displacement64()) {
                    if (MIN_ENGINE_FIELD..MAX_ENGINE_FIELD).contains(&offset) {
                        field_accesses
                            .entry((base, offset))
                            .or_default()
                            .insert(instruction.memory_size().size());
                    }
                }
            }
        }

        if instruction.mnemonic() == Mnemonic::Lea
            && instruction.op0_kind() == OpKind::Register
            && instruction.memory_index() == Register::None
            && instruction.memory_base().is_gpr()
        {
            if let Ok(offset) = usize::try_from(instruction.memory_displacement64()) {
                expressions.insert(
                    instruction.op0_register().full_register(),
                    (instruction.memory_base().full_register(), offset),
                );
            }
        }
        if bitness == 32
            && instruction.mnemonic() == Mnemonic::Push
            && instruction.op0_kind() == OpKind::Register
        {
            if let Some(expression) = expressions.get(&instruction.op0_register().full_register()) {
                expressions.insert(Register::RSP, *expression);
            }
        }
        if let Some(target) = near_call_target(&instruction).map(|target| target as usize) {
            let argument = if bitness == 64 {
                expressions.get(&Register::RDI).copied()
            } else {
                expressions.get(&Register::RSP).copied()
            };
            if let Some((base, offset)) = argument {
                queued_calls.push((base, offset, target));
            }
            if bitness == 32 {
                expressions.remove(&Register::RSP);
            }
        }

        let register_copy = (instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Register)
            .then(|| instruction.op1_register().full_register());
        let copies_item = register_copy.is_some_and(|source| item_registers.contains(&source));
        if instruction.op0_kind() == OpKind::Register {
            let destination = instruction.op0_register().full_register();
            if !copies_item {
                item_registers.remove(&destination);
            }
            if instruction.mnemonic() != Mnemonic::Lea {
                match register_copy.and_then(|source| expressions.get(&source).copied()) {
                    Some(expression) => expressions.insert(destination, expression),
                    None => expressions.remove(&destination),
                };
            }
            if copies_item {
                item_registers.insert(destination);
            }
        }
    }

    let item_stored = if item_size == LIBCXX_ITEM_SIZE_64 {
        has_functor_slot
    } else {
        callable_bytes.len() == pointer_size * 2
    };
    if !has_name || !item_stored {
        return None;
    }

    let allocation_delta = pointer_size;
    let count_delta = if bitness == 64 {
        pointer_size * 2
    } else {
        pointer_size * 3
    };
    let mut queues = Vec::new();
    for &(base, offset) in field_accesses.keys() {
        let pointer = field_accesses
            .get(&(base, offset))
            .is_some_and(|widths| widths.contains(&pointer_size));
        let allocation = field_accesses
            .get(&(base, offset + allocation_delta))
            .is_some_and(|widths| widths.contains(&4));
        let count = field_accesses
            .get(&(base, offset + count_delta))
            .is_some_and(|widths| widths.contains(&4));
        if pointer && allocation && count {
            queues.push((base, offset));
        }
    }
    queues.sort_unstable_by_key(|(base, offset)| (base.number(), *offset));
    queues.dedup();
    let [(engine_register, queue_offset)] = queues[..] else {
        return None;
    };
    let grow = queued_calls
        .iter()
        .find(|(base, offset, _)| *base == engine_register && *offset == queue_offset)
        .map(|(_, _, target)| *target)?;
    let (engine_slot, mutex_offset) = decode_producer_prefix(
        bitness,
        code_base,
        code,
        anchor_offset,
        engine_register,
        queue_offset,
    )?;

    Some(EngineWorkItemSite {
        engine_slot,
        mutex_offset,
        queue_offset,
        grow,
        allocate,
        item_size,
    })
}

fn decode_producer_prefix(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    anchor_offset: usize,
    engine_register: Register,
    queue_offset: usize,
) -> Option<(usize, usize)> {
    let pic = if bitness == 32 {
        Some(find_pic_anchor(code_base, code, anchor_offset)?)
    } else {
        None
    };
    let start = anchor_offset.saturating_sub(BACKWARD_WINDOW);
    let anchor_ip = code_base.checked_add(anchor_offset)?;
    let mut results = HashSet::new();

    for candidate_start in start..anchor_offset {
        let bytes = code.get(candidate_start..anchor_offset)?;
        let candidate_ip = code_base.checked_add(candidate_start)?;
        let mut decoder =
            Decoder::with_ip(bitness, bytes, candidate_ip as u64, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        let mut engine_slot = None;
        let mut slot_addresses: HashMap<Register, usize> = HashMap::new();
        let mut recent_leas: Vec<(usize, usize)> = Vec::new();
        let mut mutexes = HashSet::new();
        let mut decoded = 0usize;

        while decoder.can_decode() {
            decoder.decode_out(&mut instruction);
            if instruction.is_invalid() {
                break;
            }
            decoded += 1;
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register().full_register() == engine_register
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
            {
                engine_slot = resolve_global_memory(&instruction, pic).or_else(|| {
                    (instruction.memory_displacement64() == 0)
                        .then(|| {
                            slot_addresses
                                .get(&instruction.memory_base().full_register())
                                .copied()
                        })
                        .flatten()
                });
            }
            if instruction.op0_kind() == OpKind::Register {
                let destination = instruction.op0_register().full_register();
                if instruction.mnemonic() == Mnemonic::Lea && instruction.is_ip_rel_memory_operand()
                {
                    slot_addresses
                        .insert(destination, instruction.ip_rel_memory_address() as usize);
                } else {
                    slot_addresses.remove(&destination);
                }
            }
            if instruction.mnemonic() == Mnemonic::Lea
                && instruction.memory_base().full_register() == engine_register
                && instruction.memory_index() == Register::None
            {
                if let Ok(offset) = usize::try_from(instruction.memory_displacement64()) {
                    if (MIN_ENGINE_FIELD..queue_offset).contains(&offset) {
                        recent_leas.push((decoded, offset));
                    }
                }
            }
            if near_call_target(&instruction).is_some() {
                for &(lea_instruction, offset) in &recent_leas {
                    if decoded.saturating_sub(lea_instruction) <= 3 {
                        mutexes.insert(offset);
                    }
                }
            }
        }
        if decoder.ip() as usize != anchor_ip {
            continue;
        }
        if mutexes.len() != 1 {
            continue;
        }
        let Some(engine_slot) = engine_slot else {
            continue;
        };
        let mutex_offset = *mutexes.iter().next()?;
        results.insert((engine_slot, mutex_offset));
    }
    if results.len() != 1 {
        return None;
    }
    results.into_iter().next()
}

/// The size `instruction` passes as the allocation's first argument.
fn allocation_size(instruction: &Instruction, bitness: u32) -> Option<usize> {
    if instruction.mnemonic() != Mnemonic::Mov {
        return None;
    }
    let size = match instruction.op1_kind() {
        OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 => {
            usize::try_from(instruction.immediate(1)).ok()?
        }
        _ => return None,
    };
    let first_argument = if bitness == 64 {
        instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == Register::RDI
    } else {
        instruction.op0_kind() == OpKind::Memory
            && instruction.memory_base().full_register() == Register::RSP
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement64() == 0
    };
    first_argument.then_some(size)
}

fn resolve_global_memory(
    instruction: &Instruction,
    pic: Option<(Register, usize)>,
) -> Option<usize> {
    if instruction.is_ip_rel_memory_operand() {
        return Some(instruction.ip_rel_memory_address() as usize);
    }
    let (pic_register, anchor) = pic?;
    if instruction.memory_base() != pic_register || instruction.memory_index() != Register::None {
        return None;
    }
    Some(add_x86_displacement(
        anchor,
        instruction.memory_displacement32() as i32,
    ))
}

/// Bytes searched backwards for the i686 PIC anchor. The `get_pc_thunk` call
/// sits in the prologue, a few instructions before any pattern can match.
const PIC_LOOKBACK: usize = 0x100;
/// Bytes searched forwards for the i686 PIC anchor when the site is the
/// function entry, which puts the prologue's `get_pc_thunk` call after it.
const PIC_LOOKAHEAD: usize = 0x40;

/// The i686 `call __x86.get_pc_thunk.<reg>` / `add <reg>, imm32` prologue pair
/// that establishes the GOT-relative base every global reference is taken from.
/// The nearest pair before the site is taken; a site at the function entry has
/// its pair just after it, in the prologue.
fn find_pic_anchor(code_base: usize, code: &[u8], site_offset: usize) -> Option<(Register, usize)> {
    let start = site_offset.saturating_sub(PIC_LOOKBACK);
    let end = site_offset.saturating_add(PIC_LOOKAHEAD).min(code.len());
    (start..site_offset)
        .rev()
        .chain(site_offset..end)
        .find_map(|call_offset| pic_anchor_at(code_base, code, call_offset))
}

/// The anchor pair when its call starts at `call_offset`.
fn pic_anchor_at(code_base: usize, code: &[u8], call_offset: usize) -> Option<(Register, usize)> {
    if code.get(call_offset) != Some(&0xe8) {
        return None;
    }
    let relative = read_i32(code, call_offset + 1)?;
    let after_call = (code_base as u32)
        .wrapping_add(call_offset as u32)
        .wrapping_add(5);
    let thunk_offset = (after_call.wrapping_add(relative as u32) as usize)
        .checked_sub(code_base)
        .filter(|offset| *offset < code.len())?;
    let thunk = code.get(thunk_offset..thunk_offset + 4)?;
    // mov <reg>, [esp] ; ret
    if thunk[0] != 0x8b || thunk[1] & 0xc7 != 0x04 || thunk[2] != 0x24 || thunk[3] != 0xc3 {
        return None;
    }
    let register_code = (thunk[1] >> 3) & 7;
    let add_offset = call_offset + 5;
    let immediate = if register_code == 0 && code.get(add_offset) == Some(&0x05) {
        read_u32(code, add_offset + 1)?
    } else if code.get(add_offset) == Some(&0x81)
        && code.get(add_offset + 1) == Some(&(0xc0 | register_code))
    {
        read_u32(code, add_offset + 2)?
    } else {
        return None;
    };
    let register = x86_register(register_code)?;
    Some((register, after_call.wrapping_add(immediate) as usize))
}

fn x86_register(code: u8) -> Option<Register> {
    [
        Register::EAX,
        Register::ECX,
        Register::EDX,
        Register::EBX,
        Register::ESP,
        Register::EBP,
        Register::ESI,
        Register::EDI,
    ]
    .get(code as usize)
    .copied()
}

fn add_x86_displacement(address: usize, displacement: i32) -> usize {
    (address as u32).wrapping_add(displacement as u32) as usize
}

fn read_u32(code: &[u8], offset: usize) -> Option<u32> {
    code.get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_i32(code: &[u8], offset: usize) -> Option<i32> {
    read_u32(code, offset).map(|value| value as i32)
}

/// arm64 form of [`discover`]. A producer allocates the 0x28-byte item with
/// `mov w0, #0x28; bl new`, after locking `engine + mutex` and before growing
/// `engine + queue` (a `CUtlVector` whose allocation count and size follow at
/// +8 and +0x10). The engine is loaded from its global with `adrp`/`add`/`ldr`.
pub mod arm64 {
    use std::collections::{HashMap, HashSet};

    use super::{
        DiscoveredEngineWorkItemSite, EngineWorkItemSite, MAX_ENGINE_FIELD, MIN_AGREEING_PRODUCERS,
        MIN_ENGINE_FIELD,
    };
    use crate::arm64::{decode_at, GotReader, Insn, ZR_OR_SP};

    const ITEM_SIZE: usize = 0x28;
    const BACKWARD_WINDOW: usize = 0x60;
    const FORWARD_WINDOW: usize = 0x140;
    /// `mov w0, #0x28` (clang) or `mov x0, #0x28` (GCC).
    const ALLOCATION_SIZES: [u32; 2] = [0x5280_0500, 0xD280_0500];

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Value {
        Constant(u64),
        /// The pointer loaded from this global slot.
        Global(u64),
        /// `Global(slot) + offset`.
        Field(u64, u64),
    }

    fn word_at(code: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            code.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
        ))
    }

    /// General registers `insn` writes.
    fn written(insn: Insn) -> impl Iterator<Item = u8> {
        insn.written()
            .into_iter()
            .flatten()
            .filter(|register| *register != ZR_OR_SP)
    }

    struct Walk<'a> {
        registers: [Option<Value>; 32],
        got: GotReader<'a>,
    }

    impl<'a> Walk<'a> {
        fn new(got: GotReader<'a>) -> Self {
            Self {
                registers: [None; 32],
                got,
            }
        }

        fn get(&self, register: u8) -> Option<Value> {
            if register == ZR_OR_SP {
                None
            } else {
                self.registers[usize::from(register)]
            }
        }

        fn step(&mut self, insn: Insn) {
            use Value::{Constant, Field, Global};
            let update = match insn {
                Insn::MovImm { rd, value } => Some((rd, Some(Constant(value)))),
                Insn::Adrp { rd, page } => Some((rd, Some(Constant(page as u64)))),
                Insn::MovReg { rd, rm } => Some((
                    rd,
                    if rm == ZR_OR_SP {
                        Some(Constant(0))
                    } else {
                        self.get(rm)
                    },
                )),
                Insn::AddImm { rd, rn, imm } if rn != ZR_OR_SP => Some((
                    rd,
                    match self.get(rn) {
                        Some(Constant(base)) => Some(Constant(base.wrapping_add(imm))),
                        Some(Global(slot)) => Some(Field(slot, imm)),
                        _ => None,
                    },
                )),
                Insn::AddReg {
                    rd,
                    rn,
                    rm,
                    shift: 0,
                } => Some((
                    rd,
                    match (self.get(rn), self.get(rm)) {
                        (Some(Global(slot)), Some(Constant(offset)))
                        | (Some(Constant(offset)), Some(Global(slot))) => Some(Field(slot, offset)),
                        (Some(Constant(a)), Some(Constant(b))) => Some(Constant(a.wrapping_add(b))),
                        _ => None,
                    },
                )),
                Insn::Load {
                    rt,
                    rn,
                    offset,
                    size: 8,
                    simd: false,
                    ..
                } => Some((
                    rt,
                    match self.get(rn) {
                        Some(Constant(base)) => Some(Global(base.wrapping_add(offset as u64))),
                        // The slot just loaded was a GOT entry: this reads the
                        // global it points to.
                        Some(Global(entry)) if offset == 0 => usize::try_from(entry)
                            .ok()
                            .and_then(self.got)
                            .map(|slot| Global(slot as u64)),
                        _ => None,
                    },
                )),
                _ => None,
            };
            match update {
                Some((rd, value)) if rd != ZR_OR_SP => self.registers[usize::from(rd)] = value,
                Some(_) => {}
                None => {
                    for register in written(insn) {
                        self.registers[usize::from(register)] = None;
                    }
                }
            }
        }

        fn call(&mut self) {
            self.registers[..=18].fill(None);
        }
    }

    fn producer(code: &[u8], anchor: usize, got: GotReader<'_>) -> Option<EngineWorkItemSite> {
        let Insn::Bl { target: allocate } = decode_at(code, anchor + 4)? else {
            return None;
        };
        let allocate = usize::try_from(allocate).ok()?;

        // The lock on `engine + mutex` right before the allocation.
        let mut walk = Walk::new(got);
        let mut mutex = None;
        for offset in (anchor.saturating_sub(BACKWARD_WINDOW)..anchor).step_by(4) {
            let insn = decode_at(code, offset)?;
            match insn {
                Insn::Bl { .. } => {
                    mutex = match walk.get(0) {
                        Some(Value::Field(slot, field))
                            if (MIN_ENGINE_FIELD as u64..MAX_ENGINE_FIELD as u64)
                                .contains(&field) =>
                        {
                            Some((slot, field))
                        }
                        _ => None,
                    };
                    walk.call();
                }
                Insn::B { .. } | Insn::Br { .. } | Insn::Ret => {
                    walk = Walk::new(got);
                    mutex = None;
                }
                _ => walk.step(insn),
            }
        }
        let (slot, mutex_offset) = mutex?;
        if !(19..=28).any(|register| walk.get(register) == Some(Value::Global(slot))) {
            return None;
        }

        // The queue fields and the grow call on `engine + queue` after it.
        walk.call();
        let mut fields: HashMap<u64, HashSet<u8>> = HashMap::new();
        let mut grows = Vec::new();
        let end = anchor.saturating_add(FORWARD_WINDOW);
        for offset in (anchor + 8..end).step_by(4) {
            let insn = decode_at(code, offset)?;
            match insn {
                Insn::Load {
                    rn,
                    offset: field,
                    size,
                    ..
                }
                | Insn::Store {
                    rn,
                    offset: field,
                    size,
                    ..
                } => {
                    if walk.get(rn) == Some(Value::Global(slot)) && field > 0 {
                        fields.entry(field as u64).or_default().insert(size);
                    }
                }
                Insn::Bl { target } => {
                    if let Some(Value::Field(grow_slot, queue)) = walk.get(0) {
                        if grow_slot == slot {
                            grows.push((queue, usize::try_from(target).ok()?));
                        }
                    }
                    walk.call();
                    continue;
                }
                // GCC moves the queue growth past the producer's return; the
                // engine stays in its callee-saved register, so neither the
                // return nor the epilogue's restores before it end the walk.
                Insn::Ret => {
                    walk.call();
                    continue;
                }
                Insn::LoadPair { rn: ZR_OR_SP, .. } => continue,
                _ => {}
            }
            walk.step(insn);
        }
        let has = |field: u64, size: u8| {
            fields
                .get(&field)
                .is_some_and(|sizes| sizes.contains(&size))
        };
        let mut queues = grows
            .into_iter()
            .filter(|&(queue, _)| has(queue, 8) && has(queue + 8, 4) && has(queue + 0x10, 4))
            .collect::<Vec<_>>();
        queues.sort_unstable();
        queues.dedup();
        let [(queue_offset, grow)] = queues[..] else {
            return None;
        };
        if queue_offset <= mutex_offset {
            return None;
        }
        Some(EngineWorkItemSite {
            engine_slot: slot as usize,
            mutex_offset: mutex_offset as usize,
            queue_offset: queue_offset as usize,
            grow,
            allocate,
            item_size: ITEM_SIZE,
        })
    }

    pub fn discover(
        code_base: usize,
        code: &[u8],
        got: GotReader<'_>,
    ) -> Result<DiscoveredEngineWorkItemSite, &'static str> {
        let mut layouts: HashMap<EngineWorkItemSite, usize> = HashMap::new();
        for anchor in (0..code.len().saturating_sub(8)).step_by(4) {
            if !word_at(code, anchor).is_some_and(|word| ALLOCATION_SIZES.contains(&word)) {
                continue;
            }
            if let Some(site) = producer(code, anchor, got) {
                *layouts.entry(site).or_default() += 1;
            }
        }
        let mut admitted = layouts
            .into_iter()
            .filter(|(_, count)| *count >= MIN_AGREEING_PRODUCERS);
        let Some((site, agreeing_producers)) = admitted.next() else {
            return Err("no repeated CSteamEngine work-item producer was found");
        };
        if admitted.next().is_some() {
            return Err("CSteamEngine work-item producers disagree on their layout");
        }
        Ok(DiscoveredEngineWorkItemSite {
            site: EngineWorkItemSite {
                engine_slot: code_base.wrapping_add(site.engine_slot),
                grow: code_base.wrapping_add(site.grow),
                allocate: code_base.wrapping_add(site.allocate),
                ..site
            },
            agreeing_producers,
        })
    }
    #[cfg(test)]
    mod tests {
        use super::*;

        /// `bl` from `from` to `to`.
        fn bl(from: usize, to: usize) -> u32 {
            0x9400_0000 | (((to as i64 - from as i64) / 4) as u32 & 0x03FF_FFFF)
        }

        fn bytes(words: &[u32]) -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        }

        /// A producer at word `at`: lock `engine + 0x23e8`, allocate the item,
        /// then grow `engine + 0x2438`.
        fn producer(words: &mut Vec<u32>, at: usize) {
            words.resize(at, 0xD503_201F);
            let pc = |index: usize| index * 4;
            let base = words.len();
            words.extend([
                0xB000_0008, // adrp x8, +0x1000
                0x9132_A108, // add x8, x8, #0xca8
                0xF940_0114, // ldr x20, [x8]
                0x5284_7D15, // mov w21, #0x23e8
                0x8B15_0280, // add x0, x20, x21
                bl(pc(base + 5), 0x800),
                0x5280_0500, // mov w0, #0x28
                bl(pc(base + 7), 0x900),
                0xF952_1E88, // ldr x8, [x20, #0x2438]
                0xB9A4_4A89, // ldrsw x9, [x20, #0x2448]
                0xB964_428A, // ldr w10, [x20, #0x2440]
                0x5284_870B, // mov w11, #0x2438
                0x8B0B_0280, // add x0, x20, x11
                bl(pc(base + 13), 0xA00),
                0xD65F_03C0, // ret
            ]);
        }

        #[test]
        fn agreeing_producers_give_the_queue_layout() {
            let mut words = Vec::new();
            producer(&mut words, 0x10);
            producer(&mut words, 0x40);
            words.resize(0x300, 0xD503_201F);
            let discovered = discover(0x10_0000, &bytes(&words), &|_| None).unwrap();
            assert_eq!(discovered.agreeing_producers, 2);
            assert_eq!(
                discovered.site,
                EngineWorkItemSite {
                    engine_slot: 0x10_1ca8,
                    mutex_offset: 0x23e8,
                    queue_offset: 0x2438,
                    grow: 0x10_0A00,
                    allocate: 0x10_0900,
                    item_size: ITEM_SIZE,
                }
            );
        }

        #[test]
        fn a_single_producer_is_not_enough() {
            let mut words = Vec::new();
            producer(&mut words, 0x10);
            words.resize(0x300, 0xD503_201F);
            assert!(discover(0, &bytes(&words), &|_| None).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = 0x1000;
    const ALLOCATE: usize = 0x1700;
    const GROW: usize = 0x1710;

    fn call(bytes: &mut Vec<u8>, start: usize, target: usize) {
        let next = BASE + start + bytes.len() + 5;
        bytes.push(0xe8);
        bytes.extend_from_slice(&((target as i64 - next as i64) as i32).to_le_bytes());
    }

    fn producer(bitness: u32, start: usize, allocate: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        if bitness == 64 {
            bytes.extend_from_slice(b"\x48\x8b\x2d");
            bytes.extend_from_slice(&((0x9000 - (BASE + start + 7)) as u32).to_le_bytes());
            bytes.extend_from_slice(b"\x48\x8d\x9d\xd0\x21\0\0\x48\x89\xdf");
            call(&mut bytes, start, 0x1720);
            bytes.extend_from_slice(b"\xbf\x28\0\0\0");
            call(&mut bytes, start, allocate);
            bytes.extend_from_slice(b"\x48\x89\x30\x48\x89\x50\x18\x48\x89\x48\x20");
            bytes.extend_from_slice(b"\x48\x63\xb5\x10\x22\0\0");
            bytes.extend_from_slice(b"\x48\x8b\x8d\0\x22\0\0\x3b\xb5\x08\x22\0\0");
            bytes.extend_from_slice(b"\x48\x8d\xbd\0\x22\0\0");
        } else {
            call(&mut bytes, start, BASE + 0x700);
            bytes.extend_from_slice(b"\x81\xc3");
            bytes.extend_from_slice(&((0xa000 - (BASE + start + 5)) as u32).to_le_bytes());
            bytes.extend_from_slice(b"\x8b\xb3\0\xf0\xff\xff");
            bytes.extend_from_slice(b"\x8d\xbe\xd8\x1a\0\0\x57");
            call(&mut bytes, start, 0x1720);
            bytes.extend_from_slice(b"\xc7\x04\x24\x14\0\0\0");
            call(&mut bytes, start, allocate);
            bytes.extend_from_slice(b"\x89\x10\x89\x48\x0c\x89\x78\x10");
            bytes.extend_from_slice(b"\x8b\x8e\xf4\x1a\0\0\x8b\x96\xf8\x1a\0\0");
            bytes.extend_from_slice(b"\x8b\xae\0\x1b\0\0\x8d\xbe\xf4\x1a\0\0\x57");
        }
        call(&mut bytes, start, GROW);
        bytes.push(0xc3);
        bytes
    }

    fn image(bitness: u32, second_allocator: usize) -> Vec<u8> {
        let mut code = vec![0xcc; 0x800];
        for (start, allocate) in [(0x40, ALLOCATE), (0x240, second_allocator)] {
            let bytes = producer(bitness, start, allocate);
            code[start..start + bytes.len()].copy_from_slice(&bytes);
        }
        code[0x700..0x704].copy_from_slice(b"\x8b\x1c\x24\xc3");
        code
    }

    #[test]
    fn identifies_native_allocator_and_queue_on_both_architectures() {
        for bitness in [64, 32] {
            let found = discover(bitness, BASE, &image(bitness, ALLOCATE)).unwrap();
            assert_eq!(found.agreeing_producers, 2);
            assert_eq!(found.site.allocate, ALLOCATE);
            assert_eq!(found.site.grow, GROW);
            assert_eq!(found.site.engine_slot, 0x9000);
            assert_eq!(found.site.item_size, bitness as usize / 8 * 5);
            assert_eq!(
                found.site.mutex_offset,
                if bitness == 64 { 0x21d0 } else { 0x1ad8 }
            );
            assert_eq!(
                found.site.queue_offset,
                if bitness == 64 { 0x2200 } else { 0x1af4 }
            );
        }
    }

    /// Apple clang x86_64 producers: the engine is read through the address
    /// of its global, the item is the 0x40-byte libc++ one whose functor
    /// pointer sits at 0x30, and the grow argument is copied into RDI.
    #[test]
    fn identifies_the_libcxx_x86_64_producer() {
        use iced_x86::code_asm::*;
        use iced_x86::BlockEncoderOptions;

        let mut a = CodeAssembler::new(64).unwrap();
        let mut slot = a.create_label();
        let mut name = a.create_label();
        let mut lock = a.create_label();
        let mut allocate = a.create_label();
        let mut grow = a.create_label();
        for _ in 0..2 {
            a.lea(rax, ptr(slot)).unwrap();
            a.mov(r15, qword_ptr(rax)).unwrap();
            a.lea(rbx, ptr(r15 + 0x2410)).unwrap();
            a.mov(rdi, rbx).unwrap();
            a.call(lock).unwrap();
            a.mov(edi, 0x40).unwrap();
            a.call(allocate).unwrap();
            a.lea(rcx, ptr(name)).unwrap();
            a.mov(qword_ptr(rax), rcx).unwrap();
            a.lea(rcx, ptr(rax + 0x10)).unwrap();
            a.mov(qword_ptr(rax + 0x10), rdx).unwrap();
            a.mov(qword_ptr(rax + 0x30), rcx).unwrap();
            a.movsxd(r14, dword_ptr(r15 + 0x2470)).unwrap();
            a.mov(eax, dword_ptr(r15 + 0x2468)).unwrap();
            a.lea(r12, ptr(r15 + 0x2460)).unwrap();
            a.mov(rdi, r12).unwrap();
            a.call(grow).unwrap();
            a.mov(rax, qword_ptr(r15 + 0x2460)).unwrap();
            a.ret().unwrap();
            for _ in 0..0x80 {
                a.int3().unwrap();
            }
        }
        for label in [&mut lock, &mut allocate, &mut grow] {
            a.set_label(label).unwrap();
            a.ret().unwrap();
        }
        a.set_label(&mut name).unwrap();
        a.db(b"item\0").unwrap();
        a.set_label(&mut slot).unwrap();
        a.dq(&[0]).unwrap();
        let result = a
            .assemble_options(
                BASE as u64,
                BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
            )
            .unwrap();
        let found = discover(64, BASE, &result.inner.code_buffer).unwrap();
        assert_eq!(found.agreeing_producers, 2);
        assert_eq!(
            found.site,
            EngineWorkItemSite {
                engine_slot: result.label_ip(&slot).unwrap() as usize,
                mutex_offset: 0x2410,
                queue_offset: 0x2460,
                grow: result.label_ip(&grow).unwrap() as usize,
                allocate: result.label_ip(&allocate).unwrap() as usize,
                item_size: 0x40,
            }
        );
    }

    #[test]
    fn rejects_producers_that_disagree_on_allocator_ownership() {
        for bitness in [64, 32] {
            assert!(discover(bitness, BASE, &image(bitness, ALLOCATE + 0x30)).is_err());
        }
    }

    #[test]
    fn rejects_a_single_producer_and_truncated_allocation_call() {
        for bitness in [64, 32] {
            let code = image(bitness, ALLOCATE);
            assert!(discover(bitness, BASE, &code[..0x200]).is_err());
            let anchor = if bitness == 64 {
                &b"\xbf\x28\0\0\0"[..]
            } else {
                &b"\xc7\x04\x24\x14\0\0\0"[..]
            };
            let mut code = code;
            for start in [0x40, 0x240] {
                let call =
                    start + memchr::memmem::find(&code[start..], anchor).unwrap() + anchor.len();
                code[call] = 0x90;
            }
            assert!(discover(bitness, BASE, &code).is_err());
        }
    }
}
