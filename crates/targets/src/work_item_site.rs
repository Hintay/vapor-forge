//! Runtime decode of Steam's own bare-`CWorkItem` post site.
//!
//! `CWebSocketConnection::PostDelayedCloseWorkItem` is the shortest place where
//! Steam allocates a plain `CWorkItem`, fills it in, and hands it to
//! `CWorkThreadPool::AddWorkItem`. Native injection needs the same three
//! build-specific values that site loads, so they are read back from it instead
//! of being pinned to an RVA:
//!
//! * the pointer slot holding the CNet `CWorkThreadPool`, which is the pool that
//!   owns the threads Steam's own network work runs on;
//! * the `CFastTimerCumulativeTimer` vtable, which every work item's embedded
//!   profiling sub-objects point at (their vptrs are normally written by the C++
//!   constructor, and a hand-built item has to write them itself);
//! * the item's allocation size and the non-zero fields its constructor sets,
//!   which is everything a zeroed buffer still needs before Steam sees it.
//!
//! Every value is fail-closed: a decode that does not produce all of them leaves
//! native dispatch disabled rather than posting a half-formed item.
//!
//! The runtime and the offline scan both decode through here, so what the scan
//! reports is what the hooks will use.

use std::collections::{HashMap, HashSet};

use iced_x86::{
    Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register,
};

use crate::x86::written_registers;

/// Bytes decoded forward from the match. Steam's constructor ends well inside
/// this; the surplus only ever adds candidates that the checks below reject.
const WINDOW: usize = 0x200;
/// Bytes searched backwards for the i686 PIC anchor. The `get_pc_thunk` call
/// sits in the prologue, a few instructions before any pattern can match.
const PIC_LOOKBACK: usize = 0x100;
/// Bytes searched forwards for the i686 PIC anchor when the site is the
/// function entry, which puts the prologue's `get_pc_thunk` call after it.
const PIC_LOOKAHEAD: usize = 0x40;
const MIN_ITEM_SIZE: usize = 0x40;
const MAX_ITEM_SIZE: usize = 0x1000;
/// Steam's work item embeds four cumulative timers. Requiring most of them
/// separates the timer vtable from the item's own vtable, which is stored once.
const MIN_TIMER_VPTRS: usize = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkItemSite {
    /// Pointer slot holding the CNet `CWorkThreadPool`. Dereferenced at post
    /// time, not here: the pool is published after this decode runs.
    pub pool_slot: usize,
    /// `CFastTimerCumulativeTimer` vtable shared by the item's embedded timers.
    pub timer_vtable: usize,
    /// Bytes Steam allocates for one item.
    pub item_size: usize,
    /// Offsets the timer vtable is written to, ascending.
    pub timer_vptr_offsets: Vec<usize>,
    /// The refcount, the one field the constructor initialises to 1. A caller
    /// reference is owned until the item's completion callback releases it.
    pub refcount_offset: usize,
    /// Offsets and widths, at most 8, of the "no value" sentinels set to -1.
    pub sentinel_offsets: Vec<(usize, usize)>,
    /// `CWorkThreadPool::AddWorkItem`, taken from this site's own call. Compared
    /// against the pattern-resolved address so a mis-scan of either is caught.
    pub add_work_item: usize,
}

pub fn decode(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    site: usize,
) -> Result<WorkItemSite, &'static str> {
    decode_site(bitness, code_base, code, site, false)
}

/// [`decode`] for an MSVC x64 build, which reads the pool global straight
/// through `mov reg, [rip + disp32]` instead of through a GOT entry.
pub fn decode_msvc(
    code_base: usize,
    code: &[u8],
    site: usize,
) -> Result<WorkItemSite, &'static str> {
    decode_site(64, code_base, code, site, true)
}

fn decode_site(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    site: usize,
    direct_globals: bool,
) -> Result<WorkItemSite, &'static str> {
    let pointer_size = bitness as usize / 8;
    let offset = site
        .checked_sub(code_base)
        .ok_or("site precedes the code region")?;
    let window = code.get(offset..).ok_or("site is past the code region")?;
    let window = &window[..window.len().min(WINDOW)];
    let pic = if bitness == 32 {
        Some(find_pic_anchor(code_base, code, offset).ok_or("no i686 PIC anchor at the site")?)
    } else {
        None
    };

    let mut decoder = Decoder::with_ip(bitness, window, site as u64, DecoderOptions::NONE);
    let mut factory = InstructionInfoFactory::new();
    let mut instruction = Instruction::default();
    // Resolved absolute addresses currently held in registers.
    let mut tracked: HashMap<Register, usize> = HashMap::new();
    // Per resolved address: the item offsets it was stored at, and the last
    // store's address. Keyed by value so a reused register stays separated.
    let mut stores: HashMap<usize, (Vec<usize>, usize)> = HashMap::new();
    // Direct calls: address, target and whether the item is the System V
    // second argument, as `AddWorkItem(pool, item)` takes it.
    let mut calls: Vec<(usize, usize, bool)> = Vec::new();
    // Registers holding the freshly allocated item, seeded with the allocator's
    // return register and extended through plain register copies.
    let mut item_registers: HashSet<Register> = HashSet::new();
    let mut ones: Vec<usize> = Vec::new();
    let mut sentinels: Vec<(usize, usize)> = Vec::new();
    let mut pool_slot = None;
    // MSVC: `(ip, global)` for each `mov rcx, [rip + disp32]`.
    let mut direct_loads: Vec<(usize, usize)> = Vec::new();
    let mut last_immediate = None;
    let mut item_size = None;
    let mut followed_constructor = false;

    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            break;
        }
        let ip = instruction.ip() as usize;

        if instruction.mnemonic() == Mnemonic::Call {
            if instruction.op0_kind() == OpKind::NearBranch64
                || instruction.op0_kind() == OpKind::NearBranch32
            {
                let target = instruction.near_branch_target() as usize;
                calls.push((ip, target, item_registers.contains(&Register::RSI)));
                // A base constructor the compiler kept out of line fills the
                // item it receives as `this`.
                if bitness == 64
                    && item_size.is_some()
                    && !followed_constructor
                    && item_registers.contains(&Register::RDI)
                {
                    followed_constructor = true;
                    if let Some(inner) = target.checked_sub(code_base).and_then(|at| code.get(at..))
                    {
                        let inner = &inner[..inner.len().min(WINDOW)];
                        let constructor = constructor_stores(inner, target);
                        for (address, fields) in constructor.pointers {
                            let entry = stores.entry(address).or_insert_with(|| (Vec::new(), ip));
                            entry.0.extend(fields);
                            entry.1 = ip;
                        }
                        ones.extend(constructor.ones);
                        sentinels.extend(constructor.sentinels);
                    }
                }
            }
            // The allocator call is the first one whose in-flight argument is a
            // plausible item size. Some builds load the pool global only after
            // this call, so a preceding lea does not mark it; the size does.
            if item_size.is_none()
                && last_immediate
                    .is_some_and(|size| (MIN_ITEM_SIZE..=MAX_ITEM_SIZE).contains(&size))
            {
                item_size = last_immediate;
                item_registers.clear();
                item_registers.insert(return_register(bitness));
            } else if bitness == 64 {
                // The item survives a later call only in a callee-saved
                // register.
                let caller_saved = if direct_globals {
                    &CALLER_SAVED_MSVC64[..]
                } else {
                    &CALLER_SAVED_64[..]
                };
                item_registers.retain(|register| !caller_saved.contains(register));
            }
            // Caller-saved registers do not survive; used_registers does not
            // model the ABI clobbers, so drop everything.
            tracked.clear();
            continue;
        }

        if instruction.mnemonic() == Mnemonic::Lea {
            if let Some(address) = resolve_lea(&instruction, pic) {
                tracked.insert(instruction.op0_register().full_register(), address);
                continue;
            }
        }

        if let Some(value) = immediate(&instruction) {
            last_immediate = Some(value);
        }
        if direct_globals {
            if let Some(load) = direct_global(&instruction) {
                direct_loads.push((ip, load));
            }
        } else if pool_slot.is_none() {
            pool_slot = dereferenced(&instruction, &tracked);
        }
        if let Some((address, field)) = stored_pointer(&instruction, &tracked, pointer_size) {
            let entry = stores.entry(address).or_insert_with(|| (Vec::new(), ip));
            entry.0.push(field);
            entry.1 = ip;
        }
        if let Some((field, width, value)) = stored_immediate(&instruction, &item_registers) {
            // The refcount is read back through an AtomicU32, so a wider store
            // would not be the field this code knows how to release.
            if value == 1 && width == 4 {
                ones.push(field);
            } else if value == -1 && width <= 8 {
                sentinels.push((field, width));
            }
        }
        // `mov item_reg, other` propagates the allocation; every other write to a
        // register takes it out of both sets.
        let copies_item = instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Register
            && item_registers.contains(&instruction.op1_register().full_register());

        for register in written_registers(&mut factory, &instruction) {
            tracked.remove(&register);
            item_registers.remove(&register);
        }
        if copies_item {
            item_registers.insert(instruction.op0_register().full_register());
        }
    }

    let item_size = item_size.ok_or("no allocation size at the site")?;
    if !(MIN_ITEM_SIZE..=MAX_ITEM_SIZE).contains(&item_size) || item_size % pointer_size != 0 {
        return Err("implausible work item size");
    }
    let (timer_vtable, (mut timer_vptr_offsets, last_store)) = stores
        .into_iter()
        .filter(|(_, (offsets, _))| offsets.len() >= MIN_TIMER_VPTRS)
        .max_by_key(|(_, (offsets, _))| offsets.len())
        .ok_or("no repeated vtable store at the site")?;
    timer_vptr_offsets.sort_unstable();
    timer_vptr_offsets.dedup();
    if timer_vptr_offsets.len() < MIN_TIMER_VPTRS {
        return Err("no repeated vtable store at the site");
    }
    if timer_vptr_offsets
        .iter()
        .any(|offset| offset + pointer_size > item_size)
    {
        return Err("timer vptr offset is outside the work item");
    }
    // Exactly one field is initialised to 1, and it is the refcount. Anything
    // else means the constructor changed shape and the offset is a guess.
    let [refcount_offset] = ones[..] else {
        return Err("the work item has no single field initialised to 1");
    };
    if refcount_offset % 4 != 0 {
        return Err("the refcount field is not 4-byte aligned");
    }
    sentinels.sort_unstable();
    sentinels.dedup();
    if sentinels
        .iter()
        .chain(std::iter::once(&(refcount_offset, 4)))
        .any(|(offset, width)| offset + width > item_size)
    {
        return Err("an initialised field is outside the work item");
    }
    // System V x86_64 builds may call other functions between the last store
    // and the enqueue, so there the enqueue is the call that passes the item.
    // MSVC enqueues right after the stores, and its allocation-failure path
    // writes the item register in this linear decode.
    let system_v_64 = bitness == 64 && !direct_globals;
    let (enqueue_ip, add_work_item, _) = calls
        .into_iter()
        .find(|&(ip, _, passes_item)| ip > last_store && (!system_v_64 || passes_item))
        .ok_or("no enqueue call after the work item is filled in")?;
    if direct_globals {
        // The pool is the enqueue call's `this`.
        pool_slot = direct_loads
            .iter()
            .rev()
            .find(|(ip, _)| *ip > last_store && *ip < enqueue_ip)
            .map(|&(_, global)| global);
    }
    let pool_slot = pool_slot.ok_or("no dereferenced pool global at the site")?;

    Ok(WorkItemSite {
        pool_slot,
        timer_vtable,
        item_size,
        timer_vptr_offsets,
        refcount_offset,
        sentinel_offsets: sentinels,
        add_work_item,
    })
}

/// What an out-of-line x86_64 base constructor stores into the item it
/// receives in `rdi`.
#[derive(Default)]
struct ConstructorStores {
    /// Resolved addresses and the item offsets each was stored at.
    pointers: HashMap<usize, Vec<usize>>,
    ones: Vec<usize>,
    sentinels: Vec<(usize, usize)>,
}

/// Decode the straight-line start of the constructor at `entry` until it
/// returns, jumps or calls out.
fn constructor_stores(window: &[u8], entry: usize) -> ConstructorStores {
    let mut decoder = Decoder::with_ip(64, window, entry as u64, DecoderOptions::NONE);
    let mut factory = InstructionInfoFactory::new();
    let mut tracked: HashMap<Register, usize> = HashMap::new();
    let mut item_registers = HashSet::from([Register::RDI]);
    let mut found = ConstructorStores::default();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || matches!(
                instruction.mnemonic(),
                Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Call
            )
        {
            break;
        }
        if instruction.mnemonic() == Mnemonic::Lea && instruction.is_ip_rel_memory_operand() {
            tracked.insert(
                instruction.op0_register().full_register(),
                instruction.ip_rel_memory_address() as usize,
            );
            continue;
        }
        if let Some((address, field)) = stored_pointer(&instruction, &tracked, 8) {
            if item_registers.contains(&instruction.memory_base().full_register()) {
                found.pointers.entry(address).or_default().push(field);
            }
        }
        if let Some((field, width, value)) = stored_immediate(&instruction, &item_registers) {
            if value == 1 && width == 4 {
                found.ones.push(field);
            } else if value == -1 && width <= 8 {
                found.sentinels.push((field, width));
            }
        }
        let copies_item = instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Register
            && item_registers.contains(&instruction.op1_register().full_register());
        for register in written_registers(&mut factory, &instruction) {
            tracked.remove(&register);
            item_registers.remove(&register);
        }
        if copies_item {
            item_registers.insert(instruction.op0_register().full_register());
        }
    }
    found
}

/// Registers a call may change in the x86_64 System V convention.
const CALLER_SAVED_64: [Register; 9] = [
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

/// Registers a call may change in the Microsoft x64 convention.
const CALLER_SAVED_MSVC64: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

/// Where the allocator returns the new item.
fn return_register(bitness: u32) -> Register {
    if bitness == 64 {
        Register::RAX
    } else {
        Register::EAX.full_register()
    }
}

/// `lea reg, [rip + disp32]` on x86_64, or its i686 PIC form `lea reg, [pic + disp32]`.
fn resolve_lea(instruction: &Instruction, pic: Option<(Register, usize)>) -> Option<usize> {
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

/// `mov reg, [tracked]` or `push [tracked]`, the two ways a pointer global is
/// read through its slot. i686 builds that pass the pool on the stack push it
/// straight from the slot.
fn dereferenced(instruction: &Instruction, tracked: &HashMap<Register, usize>) -> Option<usize> {
    let reads_slot = match instruction.mnemonic() {
        Mnemonic::Mov => {
            instruction.op0_kind() == OpKind::Register && instruction.op1_kind() == OpKind::Memory
        }
        Mnemonic::Push => instruction.op0_kind() == OpKind::Memory,
        _ => false,
    };
    if !reads_slot
        || instruction.memory_index() != Register::None
        || instruction.memory_displacement64() != 0
    {
        return None;
    }
    tracked
        .get(&instruction.memory_base().full_register())
        .copied()
}

/// `mov rcx, [rip + disp32]`, a pointer global read in place as the first
/// Win64 argument.
fn direct_global(instruction: &Instruction) -> Option<usize> {
    (instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register() == Register::RCX
        && instruction.op1_kind() == OpKind::Memory
        && instruction.is_ip_rel_memory_operand())
    .then(|| instruction.ip_rel_memory_address() as usize)
}

/// `mov [item + offset], tracked`, the vtable stores the constructor emits.
fn stored_pointer(
    instruction: &Instruction,
    tracked: &HashMap<Register, usize>,
    pointer_size: usize,
) -> Option<(usize, usize)> {
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op0_kind() != OpKind::Memory
        || instruction.op1_kind() != OpKind::Register
        || instruction.memory_size().size() != pointer_size
        || instruction.memory_index() != Register::None
        || !instruction.memory_base().is_gpr()
    {
        return None;
    }
    let field = usize::try_from(instruction.memory_displacement64()).ok()?;
    if field >= MAX_ITEM_SIZE {
        return None;
    }
    let address = tracked.get(&instruction.op1_register().full_register())?;
    Some((*address, field))
}

/// `mov [item + offset], imm`, the constructor's non-zero field initialisers.
/// Returns the offset, the store width, and the sign-extended value.
fn stored_immediate(
    instruction: &Instruction,
    item_registers: &HashSet<Register>,
) -> Option<(usize, usize, i64)> {
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op0_kind() != OpKind::Memory
        || instruction.memory_index() != Register::None
        || !item_registers.contains(&instruction.memory_base().full_register())
    {
        return None;
    }
    let width = instruction.memory_size().size();
    let value = match instruction.op1_kind() {
        OpKind::Immediate8 => i64::from(instruction.immediate8()),
        OpKind::Immediate16 => i64::from(instruction.immediate16()),
        OpKind::Immediate32 => i64::from(instruction.immediate32() as i32),
        OpKind::Immediate32to64 => instruction.immediate32to64(),
        _ => return None,
    };
    // A -1 stored as a 4-byte field reads back as 0xffffffff.
    let value = if width == 4 && value == i64::from(u32::MAX) {
        -1
    } else {
        value
    };
    let offset = usize::try_from(instruction.memory_displacement64()).ok()?;
    (offset < MAX_ITEM_SIZE).then_some((offset, width, value))
}

/// The immediate of a `push imm` or a `mov reg, imm`, the two ways the size
/// argument reaches the allocator on either arch.
fn immediate(instruction: &Instruction) -> Option<usize> {
    let operand = match instruction.mnemonic() {
        Mnemonic::Push => 0,
        Mnemonic::Mov if instruction.op0_kind() == OpKind::Register => 1,
        _ => return None,
    };
    match instruction.op_kind(operand) {
        OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 => {
            usize::try_from(instruction.immediate(operand)).ok()
        }
        OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
            usize::try_from(instruction.immediate(operand) as i64).ok()
        }
        _ => None,
    }
}

/// The i686 `call __x86.get_pc_thunk.<reg>` / `add <reg>, imm32` prologue pair
/// that establishes the GOT-relative base every global reference is taken from.
/// The nearest pair before the site is taken; a site at the function entry has
/// its pair just after it, in the prologue.
pub(crate) fn find_pic_anchor(
    code_base: usize,
    code: &[u8],
    site_offset: usize,
) -> Option<(Register, usize)> {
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

pub(crate) fn x86_register(code: u8) -> Option<Register> {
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

pub(crate) fn add_x86_displacement(address: usize, displacement: i32) -> usize {
    (address as u32).wrapping_add(displacement as u32) as usize
}

pub(crate) fn read_u32(code: &[u8], offset: usize) -> Option<u32> {
    code.get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub(crate) fn read_i32(code: &[u8], offset: usize) -> Option<i32> {
    read_u32(code, offset).map(|value| value as i32)
}

/// arm64 form of [`decode`]. The site allocates the item, then hands it to
/// an out-of-line `CWorkItem` base constructor that writes the refcount,
/// the timer vptrs and the sentinels; those come from that constructor. The
/// pool global is loaded with `adrp`/`add`/`ldr x0` before the enqueue call.
pub mod arm64 {
    use std::collections::{HashMap, HashSet};

    use super::{WorkItemSite, MAX_ITEM_SIZE, MIN_ITEM_SIZE, MIN_TIMER_VPTRS, WINDOW};
    use crate::arm64::{decode_at, GotReader, Insn, ZR_OR_SP};

    /// Longest base constructor walked before giving up.
    const CONSTRUCTOR_WINDOW: usize = 0x200;

    /// Known register contents of a straight-line walk. Addresses are
    /// offsets into `code`.
    struct Machine<'a> {
        code: &'a [u8],
        constants: [Option<u64>; 32],
        vectors: [Option<[u64; 2]>; 32],
    }

    impl<'a> Machine<'a> {
        fn new(code: &'a [u8]) -> Self {
            Self {
                code,
                constants: [None; 32],
                vectors: [None; 32],
            }
        }

        fn reset(&mut self) {
            self.constants = [None; 32];
            self.vectors = [None; 32];
        }

        /// The value `register` holds as a store source.
        fn value(&self, register: u8) -> Option<u64> {
            if register == ZR_OR_SP {
                Some(0)
            } else {
                self.constants[usize::from(register)]
            }
        }

        fn step(&mut self, insn: Insn) {
            let constant = match insn {
                Insn::MovImm { rd, value } => Some((rd, Some(value))),
                Insn::Movk { rd, imm, shift } => Some((
                    rd,
                    self.constants[usize::from(rd)]
                        .map(|value| (value & !(0xFFFF << shift)) | (u64::from(imm) << shift)),
                )),
                Insn::Adrp { rd, page } => Some((rd, Some(page as u64))),
                Insn::AddImm { rd, rn, imm } if rn != ZR_OR_SP => Some((
                    rd,
                    self.constants[usize::from(rn)].map(|base| base.wrapping_add(imm)),
                )),
                Insn::MovReg { rd, rm } => Some((rd, self.value(rm))),
                _ => None,
            };
            if let Insn::Load {
                rt,
                rn,
                offset,
                simd: true,
                size,
                ..
            } = insn
            {
                self.vectors[usize::from(rt)] = (size == 16)
                    .then(|| self.constants[usize::from(rn)])
                    .flatten()
                    .and_then(|base| {
                        let at = usize::try_from(base.wrapping_add(offset as u64)).ok()?;
                        let bytes = self.code.get(at..at.checked_add(16)?)?;
                        Some([
                            u64::from_le_bytes(bytes[..8].try_into().ok()?),
                            u64::from_le_bytes(bytes[8..].try_into().ok()?),
                        ])
                    });
            }
            match constant {
                Some((rd, value)) if rd != ZR_OR_SP => self.constants[usize::from(rd)] = value,
                Some(_) => {}
                None => {
                    for written in insn.written().into_iter().flatten() {
                        if written != ZR_OR_SP {
                            self.constants[usize::from(written)] = None;
                        }
                    }
                }
            }
        }

        fn call(&mut self) {
            for register in 0..=18 {
                self.constants[register] = None;
            }
            self.vectors = [None; 32];
        }
    }

    /// Record `(field, width, value)` for a store with a known value into
    /// the object held by a register in `object`. A 16-byte vector store is
    /// split into two 8-byte fields.
    fn record_store(
        machine: &Machine<'_>,
        insn: Insn,
        object: &HashSet<u8>,
        stores: &mut Vec<(usize, usize, u64)>,
    ) {
        match insn {
            Insn::Store {
                rt,
                rn,
                offset: field,
                size,
                simd,
            } if object.contains(&rn) && field >= 0 => {
                let field = field as usize;
                if simd && size == 16 {
                    if let Some([low, high]) = machine.vectors[usize::from(rt)] {
                        stores.push((field, 8, low));
                        stores.push((field + 8, 8, high));
                    }
                } else if !simd {
                    if let Some(value) = machine.value(rt) {
                        let width = usize::from(size);
                        stores.push((field, width, value & all_ones(width)));
                    }
                }
            }
            Insn::StorePair {
                rt,
                rt2,
                rn,
                offset: field,
                size: size @ (4 | 8),
                writeback: false,
            } if object.contains(&rn) && field >= 0 => {
                let field = field as usize;
                let width = usize::from(size);
                // A W-register store keeps the low half of a 64-bit constant.
                for (register, at) in [(rt, field), (rt2, field + width)] {
                    if let Some(value) = machine.value(register) {
                        stores.push((at, width, value & all_ones(width)));
                    }
                }
            }
            _ => {}
        }
    }

    /// `(field, width, value)` for every store with a known value the base
    /// constructor at `constructor` makes into the object it receives in x0.
    fn constructor_stores(code: &[u8], constructor: usize) -> Vec<(usize, usize, u64)> {
        let mut machine = Machine::new(code);
        let mut object = HashSet::from([0u8]);
        let mut stores = Vec::new();
        let end = constructor.saturating_add(CONSTRUCTOR_WINDOW);
        for offset in (constructor..end).step_by(4) {
            let Some(insn) = decode_at(code, offset) else {
                break;
            };
            record_store(&machine, insn, &object, &mut stores);
            match insn {
                Insn::Ret
                | Insn::B { .. }
                | Insn::Br { .. }
                | Insn::Bl { .. }
                | Insn::Blr { .. } => break,
                _ => {}
            }
            if let Insn::MovReg { rd, rm } = insn {
                if object.contains(&rm) {
                    object.insert(rd);
                } else {
                    object.remove(&rd);
                }
            } else {
                for written in insn.written().into_iter().flatten() {
                    object.remove(&written);
                }
            }
            machine.step(insn);
        }
        stores
    }

    fn all_ones(width: usize) -> u64 {
        if width >= 8 {
            u64::MAX
        } else {
            (1u64 << (width * 8)) - 1
        }
    }

    /// `got` reads a GOT entry: given its offset into `code`, the offset of
    /// the global it points to.
    pub fn decode(
        code_base: usize,
        code: &[u8],
        site: usize,
        got: GotReader<'_>,
    ) -> Result<WorkItemSite, &'static str> {
        let start = site
            .checked_sub(code_base)
            .ok_or("site precedes the code region")?;
        let end = code.len().min(start.saturating_add(WINDOW));
        let mut machine = Machine::new(code);
        let mut item: HashSet<u8> = HashSet::new();
        // Global slot each register holds the value of, and whether that slot
        // is a GOT entry dereferenced twice. Builds load the pool before or
        // after allocating the item.
        let mut loaded: [Option<(u64, bool)>; 32] = [None; 32];
        let mut item_size = None;
        let mut stores = None;
        // Stores into the item at the site itself, where GCC inlines the base
        // constructor.
        let mut site_stores = Vec::new();
        let mut pool_slot = None;
        let mut add_work_item = None;
        for offset in (start..end).step_by(4) {
            let Some(insn) = decode_at(code, offset) else {
                break;
            };
            match insn {
                Insn::Bl { target } => {
                    let target = usize::try_from(target).map_err(|_| "call outside the code")?;
                    if item_size.is_none() {
                        if let Some(size) = machine.constants[0]
                            .and_then(|size| usize::try_from(size).ok())
                            .filter(|size| (MIN_ITEM_SIZE..=MAX_ITEM_SIZE).contains(size))
                        {
                            item_size = Some(size);
                            machine.call();
                            loaded[..=18].fill(None);
                            item = HashSet::from([0]);
                            continue;
                        }
                    } else if stores.is_none() && item.contains(&0) {
                        stores = Some(constructor_stores(code, target));
                    } else if item.contains(&1) {
                        if stores.is_none() && !site_stores.is_empty() {
                            stores = Some(std::mem::take(&mut site_stores));
                        }
                        if let (Some(_), Some(slot)) = (&stores, loaded[0]) {
                            pool_slot = Some(slot);
                            add_work_item = Some(target);
                            break;
                        }
                    }
                    machine.call();
                    loaded[..=18].fill(None);
                    item.retain(|register| *register >= 19);
                    continue;
                }
                Insn::B { .. } | Insn::Br { .. } | Insn::Ret => {
                    machine.reset();
                    loaded = [None; 32];
                    if item_size.is_none() {
                        item.clear();
                    }
                    continue;
                }
                _ => {}
            }
            if item_size.is_some() && stores.is_none() {
                record_store(&machine, insn, &item, &mut site_stores);
            }
            let loaded_slot = match insn {
                Insn::Load {
                    rn,
                    offset: field,
                    size: 8,
                    simd: false,
                    ..
                } => match machine.constants[usize::from(rn)] {
                    Some(base) => Some((base.wrapping_add(field as u64), false)),
                    // The pointer a GOT entry yields, dereferenced.
                    None if field == 0 => match loaded[usize::from(rn)] {
                        Some((slot, false)) => Some((slot, true)),
                        _ => None,
                    },
                    None => None,
                },
                Insn::MovReg { rm, .. } if rm != ZR_OR_SP => loaded[usize::from(rm)],
                _ => None,
            };
            if let Insn::MovReg { rd, rm } = insn {
                if item.contains(&rm) {
                    item.insert(rd);
                } else {
                    item.remove(&rd);
                }
            } else {
                for written in insn.written().into_iter().flatten() {
                    item.remove(&written);
                }
            }
            for written in insn.written().into_iter().flatten() {
                if written != ZR_OR_SP {
                    loaded[usize::from(written)] = None;
                }
            }
            if let Insn::Load { rt, .. } | Insn::MovReg { rd: rt, .. } = insn {
                if rt != ZR_OR_SP && loaded_slot.is_some() {
                    loaded[usize::from(rt)] = loaded_slot;
                }
            }
            machine.step(insn);
        }

        let item_size = item_size.ok_or("no allocation size at the site")?;
        if item_size % 8 != 0 {
            return Err("implausible work item size");
        }
        let stores = stores.ok_or("no base constructor call on the new item")?;
        let (pool_slot, through_got) =
            pool_slot.ok_or("no dereferenced pool global at the site")?;
        let pool_slot = if through_got {
            got(pool_slot as usize).ok_or("the pool's GOT entry does not resolve")? as u64
        } else {
            pool_slot
        };
        let add_work_item = add_work_item.ok_or("no enqueue call after the work item is built")?;

        let mut pointers: HashMap<u64, Vec<usize>> = HashMap::new();
        for &(field, width, value) in &stores {
            if width == 8 && value != 0 && value != u64::MAX {
                pointers.entry(value).or_default().push(field);
            }
        }
        let (timer_vtable, mut timer_vptr_offsets) = pointers
            .into_iter()
            .filter(|(_, fields)| fields.len() >= MIN_TIMER_VPTRS)
            .max_by_key(|(_, fields)| fields.len())
            .ok_or("no repeated vtable store in the constructor")?;
        timer_vptr_offsets.sort_unstable();
        timer_vptr_offsets.dedup();
        let ones = stores
            .iter()
            .filter(|&&(_, width, value)| width == 4 && value == 1)
            .map(|&(field, _, _)| field)
            .collect::<Vec<_>>();
        let [refcount_offset] = ones[..] else {
            return Err("the work item has no single field initialised to 1");
        };
        if refcount_offset % 4 != 0 {
            return Err("the refcount field is not 4-byte aligned");
        }
        let mut sentinels = stores
            .iter()
            .filter(|&&(_, width, value)| width <= 8 && value == all_ones(width))
            .map(|&(field, width, _)| (field, width))
            .collect::<Vec<_>>();
        sentinels.sort_unstable();
        sentinels.dedup();
        if timer_vptr_offsets
            .iter()
            .map(|&offset| (offset, 8))
            .chain(sentinels.iter().copied())
            .chain(std::iter::once((refcount_offset, 4)))
            .any(|(offset, width)| offset + width > item_size)
        {
            return Err("an initialised field is outside the work item");
        }
        Ok(WorkItemSite {
            pool_slot: code_base.wrapping_add(pool_slot as usize),
            timer_vtable: code_base.wrapping_add(timer_vtable as usize),
            item_size,
            timer_vptr_offsets,
            refcount_offset,
            sentinel_offsets: sentinels,
            add_work_item: code_base.wrapping_add(add_work_item),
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

        #[test]
        fn reads_an_inline_constructed_item_and_a_got_pool() {
            let mut words = vec![
                0xD280_1D00, // mov x0, #0xe8
                bl(4, 0x200),
                0xAA00_03E1, // mov x1, x0
                0x5280_0034, // mov w20, #1
                0xB900_0834, // str w20, [x1, #8]
                0xB000_0000, // adrp x0, +0x1000
                0x9110_0000, // add x0, x0, #0x400
                0xA904_003F, // stp xzr, x0, [x1, #0x40]
                0xA906_003F, // stp xzr, x0, [x1, #0x60]
                0xA908_003F, // stp xzr, x0, [x1, #0x80]
                0x9280_0005, // mov x5, #-1
                0xB900_D825, // str w5, [x1, #0xd8]
                0xB000_0002, // adrp x2, +0x1000
                0xF940_2442, // ldr x2, [x2, #0x48]
                0xF940_0040, // ldr x0, [x2]
                bl(0x3c, 0x300),
                0xD65F_03C0, // ret
            ];
            words.resize(0x100, 0xD503_201F);
            let got = |entry: usize| (entry == 0x1048).then_some(0x2000);
            let site = decode(0x10_0000, &bytes(&words), 0x10_0000, &got).unwrap();
            assert_eq!(
                site,
                WorkItemSite {
                    pool_slot: 0x10_2000,
                    timer_vtable: 0x10_1400,
                    item_size: 0xe8,
                    timer_vptr_offsets: vec![0x48, 0x68, 0x88],
                    refcount_offset: 8,
                    sentinel_offsets: vec![(0xd8, 4)],
                    add_work_item: 0x10_0300,
                }
            );
        }

        #[test]
        fn reads_the_item_layout_from_the_base_constructor() {
            let mut words = vec![
                0x5280_1D00, // mov w0, #0xe8
                bl(4, 0x200),
                0xAA00_03F4, // mov x20, x0
                bl(12, 0x100),
                0xB000_0008, // adrp x8, +0x1000
                0x9101_E108, // add x8, x8, #0x78
                0xF940_0100, // ldr x0, [x8]
                0xAA14_03E1, // mov x1, x20
                bl(32, 0x300),
                0xD65F_03C0, // ret
            ];
            words.resize(0x40, 0xD503_201F);
            words.extend([
                0x5280_0028, // mov w8, #1
                0xB900_0808, // str w8, [x0, #8]
                0xB000_0008, // adrp x8, +0x1000
                0x9110_0108, // add x8, x8, #0x400
                0xF900_2008, // str x8, [x0, #0x40]
                0xF900_3008, // str x8, [x0, #0x60]
                0xF900_4008, // str x8, [x0, #0x80]
                0x1280_0008, // mov w8, #-1
                0xB900_D808, // str w8, [x0, #0xd8]
                0xD65F_03C0, // ret
            ]);
            words.resize(0x100, 0xD503_201F);
            let site = decode(0x10_0000, &bytes(&words), 0x10_0000, &|_| None).unwrap();
            assert_eq!(
                site,
                WorkItemSite {
                    pool_slot: 0x10_1078,
                    timer_vtable: 0x10_1400,
                    item_size: 0xe8,
                    timer_vptr_offsets: vec![0x40, 0x60, 0x80],
                    refcount_offset: 8,
                    sentinel_offsets: vec![(0xd8, 4)],
                    add_work_item: 0x10_0300,
                }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;
    use iced_x86::{BlockEncoderOptions, Code, MemoryOperand};

    /// Addresses the synthetic sites refer to; only their relations matter.
    const BASE: usize = 0x0200_0000;
    const ALLOCATOR: u64 = 0x0280_0000;
    const ADD_WORK_ITEM: u64 = 0x0280_1000;
    const POOL_SLOT: usize = 0x0300_0040;
    const TIMER_VTABLE: usize = 0x02f0_0100;
    const ITEM_VTABLE: usize = 0x02f0_0800;
    /// The i686 prologue's `add ebx, imm32`; globals are taken relative to the
    /// address it produces.
    const PIC_ADD: i32 = 0x0100_0000;

    struct Site {
        code: Vec<u8>,
        /// Where the decode starts: past the prologue on i686.
        site: usize,
        /// The `AddWorkItem` call.
        enqueue: usize,
    }

    /// What the inlined constructor writes, and so what the decode reads back.
    struct Item {
        size: u32,
        refcount: i32,
        timer_vptrs: [i32; 4],
        /// Offset and width of each field set to -1.
        sentinels: &'static [(i32, usize)],
    }

    const X86_ITEM: Item = Item {
        size: 0xa4,
        refcount: 0x04,
        timer_vptrs: [0x24, 0x3c, 0x54, 0x6c],
        sentinels: &[(0x84, 4), (0x88, 4), (0x98, 4)],
    };
    const X64_ITEM: Item = Item {
        size: 0xd8,
        refcount: 0x08,
        timer_vptrs: [0x30, 0x50, 0x70, 0x90],
        sentinels: &[(0xb0, 8), (0xc8, 4)],
    };
    const X64_LARGER_ITEM: Item = Item {
        size: 0xe8,
        refcount: 0x08,
        timer_vptrs: [0x40, 0x60, 0x80, 0xa0],
        sentinels: &[(0xc0, 8), (0xd8, 4)],
    };

    impl Item {
        fn decoded(&self) -> WorkItemSite {
            WorkItemSite {
                pool_slot: POOL_SLOT,
                timer_vtable: TIMER_VTABLE,
                item_size: self.size as usize,
                timer_vptr_offsets: self.timer_vptrs.map(|offset| offset as usize).to_vec(),
                refcount_offset: self.refcount as usize,
                sentinel_offsets: self
                    .sentinels
                    .iter()
                    .map(|&(offset, width)| (offset as usize, width))
                    .collect(),
                add_work_item: ADD_WORK_ITEM as usize,
            }
        }

        /// Fields after the sentinels: a copied value and a non-sentinel constant.
        fn tail(&self) -> [i32; 2] {
            [self.size as i32 - 0x0c, self.size as i32 - 0x08]
        }
    }

    /// Assemble at `BASE` and return the code with the address of each label.
    fn assemble<const N: usize>(
        bitness: u32,
        build: impl FnOnce(&mut CodeAssembler, &mut [CodeLabel; N]) -> Result<(), IcedError>,
    ) -> (Vec<u8>, [usize; N]) {
        let mut a = CodeAssembler::new(bitness).unwrap();
        let mut labels = [(); N].map(|()| a.create_label());
        build(&mut a, &mut labels).unwrap();
        let result = a
            .assemble_options(
                BASE as u64,
                BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
            )
            .unwrap();
        let ips = labels.map(|label| result.label_ip(&label).unwrap() as usize);
        (result.inner.code_buffer, ips)
    }

    /// `lea reg, [rip + target]` for an absolute target outside the code.
    fn lea_rip(
        a: &mut CodeAssembler,
        register: AsmRegister64,
        target: usize,
    ) -> Result<(), IcedError> {
        a.add_instruction(Instruction::with2(
            Code::Lea_r64_m,
            Register::from(register),
            MemoryOperand::with_base_displ(Register::RIP, target as i64),
        )?)
    }

    /// i686 PIC: a `get_pc_thunk` call in the prologue, the pool passed on the
    /// stack, and the item kept in the allocator's return register throughout.
    fn x86_site() -> Site {
        x86_site_and_entry().0
    }

    /// The i686 site and the entry of the function it is in.
    fn x86_site_and_entry() -> (Site, usize) {
        let item = &X86_ITEM;
        // Globals are addressed from the anchor, which is only known once the
        // prologue is laid out. Every displacement is a full imm32 on both
        // passes, so the layout does not move between them.
        let layout = |anchor: usize| {
            let from_anchor = |address: usize| address.wrapping_sub(anchor) as i32;
            assemble(32, |a, [entry, after_thunk, site, enqueue]| {
                // `__x86.get_pc_thunk.bx`, placed ahead of the function so a
                // truncated body still reaches it.
                let mut thunk = a.create_label();
                let mut exit = a.create_label();
                a.set_label(&mut thunk)?;
                a.mov(ebx, dword_ptr(esp))?;
                a.ret()?;
                a.set_label(entry)?;
                a.push(edi)?;
                a.push(esi)?;
                a.push(ebx)?;
                a.mov(esi, dword_ptr(esp + 0x10))?;
                a.call(thunk)?;
                a.set_label(after_thunk)?;
                a.add(ebx, PIC_ADD)?;
                a.set_label(site)?;
                a.cmp(dword_ptr(esi + 0x10), 2)?;
                a.jne(exit)?;
                a.lea(eax, ptr(ebx + from_anchor(POOL_SLOT)))?;
                a.sub(esp, 0x0c)?;
                a.mov(edi, dword_ptr(eax))?;
                a.push(item.size as i32)?;
                a.call(ALLOCATOR)?;
                a.mov(ecx, dword_ptr(esi + 0x0c))?;
                a.lea(edx, ptr(ebx + from_anchor(TIMER_VTABLE)))?;
                for offset in item.timer_vptrs {
                    a.mov(dword_ptr(eax + offset), edx)?;
                }
                a.mov(dword_ptr(eax + item.refcount), 1)?;
                a.mov(dword_ptr(eax + 0x08), 0)?;
                for &(offset, _) in item.sentinels {
                    a.mov(dword_ptr(eax + offset), -1)?;
                }
                a.lea(edx, ptr(ebx + from_anchor(ITEM_VTABLE)))?;
                a.mov(dword_ptr(eax), edx)?;
                let [copied, constant] = item.tail();
                a.mov(dword_ptr(eax + copied), ecx)?;
                a.mov(dword_ptr(eax + constant), 1000)?;
                a.pop(ecx)?;
                a.pop(esi)?;
                a.push(eax)?;
                a.push(edi)?;
                a.set_label(enqueue)?;
                a.call(ADD_WORK_ITEM)?;
                a.add(esp, 0x10)?;
                a.mov(eax, 1)?;
                a.set_label(&mut exit)?;
                a.pop(ebx)?;
                a.pop(esi)?;
                a.pop(edi)?;
                a.ret()
            })
        };
        let (_, [_, after_thunk, ..]) = layout(0);
        let (code, [entry, _, site, enqueue]) = layout(after_thunk.wrapping_add(PIC_ADD as usize));
        (
            Site {
                code,
                site,
                enqueue,
            },
            entry,
        )
    }

    /// x86_64 with the pool global read before the allocation and parked in a
    /// callee-saved register, entered at the pattern match.
    fn x64_site_pool_first() -> Site {
        let item = &X64_ITEM;
        let (code, [site, enqueue]) = assemble(64, |a, [site, enqueue]| {
            let mut exit = a.create_label();
            a.set_label(site)?;
            a.cmp(dword_ptr(rdi + 0x18), 2)?;
            a.jne(exit)?;
            lea_rip(a, rax, POOL_SLOT)?;
            a.mov(edi, item.size)?;
            a.mov(rbp, qword_ptr(rax))?;
            a.call(ALLOCATOR)?;
            x64_constructor(a, item)?;
            a.mov(rdi, rbp)?;
            a.set_label(enqueue)?;
            a.call(ADD_WORK_ITEM)?;
            a.mov(eax, 1)?;
            a.set_label(&mut exit)?;
            a.ret()
        });
        Site {
            code,
            site,
            enqueue,
        }
    }

    /// x86_64 that reads the pool global only after filling the item in, so no
    /// global load precedes the allocation size; entered at the function start.
    fn x64_site_pool_last() -> Site {
        let item = &X64_LARGER_ITEM;
        let (code, [site, enqueue]) = assemble(64, |a, [site, enqueue]| {
            let mut exit = a.create_label();
            a.set_label(site)?;
            a.push(rbx)?;
            a.cmp(dword_ptr(rdi + 0x10), 2)?;
            a.mov(rbx, rdi)?;
            a.jne(exit)?;
            a.mov(edi, item.size)?;
            a.call(ALLOCATOR)?;
            x64_constructor(a, item)?;
            lea_rip(a, rax, POOL_SLOT)?;
            a.mov(rdi, qword_ptr(rax))?;
            a.set_label(enqueue)?;
            a.call(ADD_WORK_ITEM)?;
            a.mov(eax, 1)?;
            a.set_label(&mut exit)?;
            a.pop(rbx)?;
            a.ret()
        });
        Site {
            code,
            site,
            enqueue,
        }
    }

    /// The inlined constructor: the item moves from rax to rsi, and rax is then
    /// reused for both vtables.
    /// Apple clang: the item stays in RBX, an out-of-line base constructor
    /// fills the timer part, and an unrelated call separates the last store
    /// from the enqueue.
    fn x64_site_outlined_constructor() -> Site {
        let item = &X64_LARGER_ITEM;
        let (code, [site, enqueue]) = assemble(64, |a, [site, enqueue]| {
            let mut exit = a.create_label();
            let mut constructor = a.create_label();
            let mut helper = a.create_label();
            a.set_label(&mut constructor)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.mov(dword_ptr(rdi + item.refcount), 1)?;
            lea_rip(a, rax, TIMER_VTABLE)?;
            for offset in item.timer_vptrs {
                a.mov(qword_ptr(rdi + offset), rax)?;
            }
            for &(offset, width) in item.sentinels {
                match width {
                    8 => a.mov(qword_ptr(rdi + offset), -1)?,
                    _ => a.mov(dword_ptr(rdi + offset), -1)?,
                }
            }
            a.pop(rbp)?;
            a.ret()?;
            a.set_label(&mut helper)?;
            a.ret()?;
            a.set_label(site)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.push(rbx)?;
            a.push(r14)?;
            a.mov(r14, rdi)?;
            a.cmp(dword_ptr(rdi + 0x18), 2)?;
            a.jne(exit)?;
            a.mov(edi, item.size)?;
            a.call(ALLOCATOR)?;
            a.mov(rbx, rax)?;
            a.mov(rdi, rax)?;
            a.call(constructor)?;
            lea_rip(a, rax, ITEM_VTABLE)?;
            a.mov(qword_ptr(rbx), rax)?;
            let [copied, constant] = item.tail();
            a.mov(edx, dword_ptr(r14 + 0x14))?;
            a.mov(dword_ptr(rbx + copied), edx)?;
            a.mov(dword_ptr(rbx + constant), 1000)?;
            a.lea(rdi, ptr(rbp - 0x20))?;
            a.call(helper)?;
            lea_rip(a, rax, POOL_SLOT)?;
            a.mov(rdi, qword_ptr(rax))?;
            a.mov(rsi, rbx)?;
            a.set_label(enqueue)?;
            a.call(ADD_WORK_ITEM)?;
            a.mov(eax, 1)?;
            a.set_label(&mut exit)?;
            a.pop(r14)?;
            a.pop(rbx)?;
            a.pop(rbp)?;
            a.ret()
        });
        Site {
            code,
            site,
            enqueue,
        }
    }

    fn x64_constructor(a: &mut CodeAssembler, item: &Item) -> Result<(), IcedError> {
        a.mov(edx, dword_ptr(rbx + 0x14))?;
        a.mov(rsi, rax)?;
        a.mov(dword_ptr(rax + item.refcount), 1)?;
        a.mov(qword_ptr(rax + 0x10), 0)?;
        a.xor(eax, eax)?;
        a.mov(word_ptr(rsi + 0x22), ax)?;
        lea_rip(a, rax, TIMER_VTABLE)?;
        for offset in item.timer_vptrs {
            a.mov(qword_ptr(rsi + offset), rax)?;
        }
        lea_rip(a, rax, ITEM_VTABLE)?;
        a.mov(qword_ptr(rsi), rax)?;
        for &(offset, width) in item.sentinels {
            match width {
                8 => a.mov(qword_ptr(rsi + offset), -1)?,
                _ => a.mov(dword_ptr(rsi + offset), -1)?,
            }
        }
        let [copied, constant] = item.tail();
        a.mov(dword_ptr(rsi + copied), edx)?;
        a.mov(dword_ptr(rsi + constant), 1000)
    }

    #[test]
    fn decodes_the_i686_site() {
        let site = x86_site();
        assert_eq!(
            decode(32, BASE, &site.code, site.site),
            Ok(X86_ITEM.decoded())
        );
    }

    #[test]
    fn decodes_the_i686_site_from_the_function_entry() {
        let (site, entry) = x86_site_and_entry();
        assert_eq!(decode(32, BASE, &site.code, entry), Ok(X86_ITEM.decoded()));
    }

    #[test]
    fn decodes_the_x86_64_site() {
        let site = x64_site_pool_first();
        assert_eq!(
            decode(64, BASE, &site.code, site.site),
            Ok(X64_ITEM.decoded())
        );
    }

    #[test]
    fn decodes_the_x86_64_site_with_the_pool_load_after_the_allocation() {
        let site = x64_site_pool_last();
        assert_eq!(
            decode(64, BASE, &site.code, site.site),
            Ok(X64_LARGER_ITEM.decoded())
        );
    }

    #[test]
    fn decodes_the_x86_64_site_with_an_outlined_constructor() {
        let site = x64_site_outlined_constructor();
        let decoded = decode(64, BASE, &site.code, site.site);
        assert_eq!(decoded, Ok(X64_LARGER_ITEM.decoded()));
    }

    #[test]
    fn a_truncated_site_fails_closed() {
        for (bitness, site) in [(32, x86_site()), (64, x64_site_pool_first())] {
            let cut = &site.code[..site.enqueue - BASE];
            assert_eq!(
                decode(bitness, BASE, cut, site.site),
                Err("no enqueue call after the work item is filled in")
            );
        }
    }

    #[test]
    fn a_site_outside_the_code_region_fails_closed() {
        let site = x64_site_pool_first();
        let end = BASE + site.code.len();
        assert!(decode(64, BASE, &site.code, BASE - 1).is_err());
        assert!(decode(64, BASE, &site.code, end).is_err());
    }

    #[test]
    fn an_i686_site_without_a_pic_prologue_fails_closed() {
        // Starting at the site itself puts the get_pc_thunk call out of reach,
        // which is the shape a moved prologue would present.
        let site = x86_site();
        let body = &site.code[site.site - BASE..];
        assert_eq!(
            decode(32, site.site, body, site.site),
            Err("no i686 PIC anchor at the site")
        );
    }
}
