//! Code queries: address loads and direct calls, indexed once per image,
//! and a decoded walk over a code range that reports them in order.
//!
//! An address load is how each platform's code forms a data address:
//! x86-64 RIP-relative `lea`; i686 `lea r, [reg + disp]` with `reg` holding
//! the GOT, which `__x86.get_pc_thunk.*` (or `call $+5; pop`) and an `add`
//! put there and a frame slot may keep; arm64 `adrp` followed by `add`/`sub`
//! immediates, including GCC's section anchors (`adrp; add` to the anchor,
//! a later `add` to the object), and the `adr` ld64 relaxes a pair into.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind,
    Register,
};

use super::{Abi, Arch, Image};
use crate::arm64::{self, Insn};
use crate::code_search::{functions_containing, rip_lea_target};
use crate::x86::{near_call_target, writes};

/// One fact the walk reports, in instruction order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// The instruction at `site` forms the address `target`.
    Load {
        site: u64,
        target: u64,
    },
    /// A direct call.
    Call {
        site: u64,
        target: u64,
    },
    /// A 32-bit constant: stored to memory by an x86 `mov dword [m], imm32`,
    /// or built in a register by an arm64 `movz`/`movk` pair.
    Immediate32 {
        site: u64,
        value: u32,
    },
    Return {
        site: u64,
    },
}

/// `(target, site)` pairs of the address loads and direct calls in the
/// code, sorted by target, as offsets from the image's lowest address.
/// Eight bytes per site: a few MB for a Steam client library.
///
/// x86-64 code is indexed by trying every byte offset, so sites inside
/// other instructions are included and lookups must filter by the function
/// they land in; x86 calls are found the same way. i686 and arm64 address
/// loads need register state and are decoded function by function.
pub struct References {
    /// The image's lowest address, which offsets count from.
    origin: u64,
    loads: Vec<(u32, u32)>,
    calls: Vec<(u32, u32)>,
}

impl References {
    fn build(image: &Image<'_>) -> Self {
        let code = image.code;
        let origin = image.origin();
        let base = (code.address - origin) as u32;
        let bytes = code.bytes;
        let mut loads = Vec::new();
        let mut calls = Vec::new();
        match image.arch {
            Arch::X86_64 => {
                // Counted first so the index holds no spare capacity.
                let (mut load_count, mut call_count) = (0, 0);
                x86_sites(bytes, base, true, |is_call, _, _| match is_call {
                    true => call_count += 1,
                    false => load_count += 1,
                });
                loads.reserve_exact(load_count);
                calls.reserve_exact(call_count);
                x86_sites(bytes, base, true, |is_call, target, site| match is_call {
                    true => calls.push((target, site)),
                    false => loads.push((target, site)),
                });
            }
            Arch::X86 => {
                x86_sites(bytes, base, false, |_, target, site| {
                    calls.push((target, site))
                });
                image.function_loads(&mut loads);
            }
            Arch::Arm64 => {
                for (index, chunk) in bytes.chunks_exact(4).enumerate() {
                    let word = u32::from_le_bytes(chunk.try_into().unwrap());
                    if word & 0xFC00_0000 != 0x9400_0000 {
                        continue;
                    }
                    let site = i64::from(base) + 4 * index as i64;
                    // Offsets keep page alignment: the origin is page aligned.
                    if let Some(target) = arm64::branch_imm26_target(word, site)
                        .and_then(|target| u32::try_from(target).ok())
                    {
                        calls.push((target, site as u32));
                    }
                }
                image.function_loads(&mut loads);
            }
        }
        // One 64-bit key compares faster than the pair, in the same order.
        let key = |&(target, site): &(u32, u32)| u64::from(target) << 32 | u64::from(site);
        loads.sort_unstable_by_key(key);
        calls.sort_unstable_by_key(key);
        loads.shrink_to_fit();
        calls.shrink_to_fit();
        Self {
            origin,
            loads,
            calls,
        }
    }

    fn offset(&self, address: u64) -> Option<u32> {
        u32::try_from(address.checked_sub(self.origin)?).ok()
    }

    /// Sites of address loads of one of `targets`, ascending.
    pub fn load_sites(&self, targets: &[u64]) -> Vec<u64> {
        let mut sites: Vec<u64> = targets
            .iter()
            .filter_map(|&target| self.offset(target))
            .flat_map(|target| Self::sites(&self.loads, target))
            .map(|site| site + self.origin)
            .collect();
        sites.sort_unstable();
        sites.dedup();
        sites
    }

    /// Sites of direct calls to `target`, ascending.
    pub fn call_sites(&self, target: u64) -> impl ExactSizeIterator<Item = u64> + '_ {
        let origin = self.origin;
        match self.offset(target) {
            Some(target) => Self::sites(&self.calls, target),
            None => Self::sites(&[], 0),
        }
        .map(move |site| site + origin)
    }

    /// Number of indexed address loads and calls.
    pub fn counts(&self) -> (usize, usize) {
        (self.loads.len(), self.calls.len())
    }

    fn sites(pairs: &[(u32, u32)], target: u32) -> impl ExactSizeIterator<Item = u64> + '_ {
        let start = pairs.partition_point(|&(entry, _)| entry < target);
        let end = start + pairs[start..].partition_point(|&(entry, _)| entry == target);
        pairs[start..end].iter().map(|&(_, site)| u64::from(site))
    }
}

/// Visit every `call rel32`, and with `rip_loads` every RIP-relative `lea`,
/// at each byte offset of `code` mapped at `base`, as
/// `(is_call, target, site)`.
fn x86_sites(code: &[u8], base: u32, rip_loads: bool, mut visit: impl FnMut(bool, u32, u32)) {
    // A five-byte call can start at the last five bytes.
    let end = code.len().saturating_sub(4);
    let call = |at: usize| {
        (at < end).then(|| {
            let site = base + at as u32;
            let displacement =
                i32::from_le_bytes([code[at + 1], code[at + 2], code[at + 3], code[at + 4]]);
            u32::try_from(i64::from(site) + 5 + i64::from(displacement))
                .ok()
                .map(|target| (target, site))
        })?
    };
    if !rip_loads {
        for (target, site) in memchr::memchr_iter(0xe8, code).filter_map(call) {
            visit(true, target, site);
        }
        return;
    }
    // Only offsets holding a call opcode, or followed by the `lea` opcode,
    // can start a site.
    for at in memchr::memchr2_iter(0xe8, 0x8d, code) {
        if code[at] == 0xe8 {
            if let Some((target, site)) = call(at) {
                visit(true, target, site);
            }
        } else if let Some(target) = at
            .checked_sub(1)
            .and_then(|start| rip_lea_target(code, start, u64::from(base)))
            .and_then(|target| u32::try_from(target).ok())
        {
            visit(false, target, base + at as u32 - 1);
        }
    }
}

/// i686 PIC registers that hold a known address, by register number, and
/// frame slots (`[ebp + disp]`) a function spilled one to.
#[derive(Clone, Default)]
struct PicState {
    values: [Option<u32>; 8],
    frame: Vec<(i32, u32)>,
}

#[derive(Default)]
struct PicRegisters {
    state: PicState,
    /// The address a `call $+5` pushed, for the `pop` that follows it.
    pushed: Option<u32>,
}

/// Register values where control flow joins: equal values stay, a value
/// known on one side only is kept, and disagreeing ones are dropped.
trait Join {
    fn join(&mut self, other: &Self);
}

impl<T: Copy + PartialEq, const N: usize> Join for [Option<T>; N] {
    fn join(&mut self, other: &Self) {
        for (value, incoming) in self.iter_mut().zip(other) {
            match (*value, *incoming) {
                (Some(known), Some(other)) if known != other => *value = None,
                (None, Some(other)) => *value = Some(other),
                _ => {}
            }
        }
    }
}

impl Join for PicState {
    fn join(&mut self, other: &Self) {
        self.values.join(&other.values);
        for &(slot, incoming) in &other.frame {
            match self.frame.iter().position(|&(known, _)| known == slot) {
                Some(index) if self.frame[index].1 != incoming => {
                    self.frame.swap_remove(index);
                }
                Some(_) => {}
                None => self.frame.push((slot, incoming)),
            }
        }
    }
}

/// Values of the 31 AArch64 general registers and the zero register: a
/// known mask and the values, half the size of `[Option<T>; 32]`, which
/// matters for the states saved at branch targets.
#[derive(Clone, Copy)]
struct Lanes<T> {
    known: u32,
    values: [T; 32],
}

impl<T: Copy + Default + PartialEq> Lanes<T> {
    fn new() -> Self {
        Self {
            known: 0,
            values: [T::default(); 32],
        }
    }

    fn get(&self, register: u8) -> Option<T> {
        (self.known >> register & 1 != 0).then(|| self.values[usize::from(register)])
    }

    fn set(&mut self, register: u8, value: Option<T>) {
        match value {
            Some(value) => {
                self.known |= 1 << register;
                self.values[usize::from(register)] = value;
            }
            None => self.known &= !(1 << register),
        }
    }

    /// Forget the registers in `mask`.
    fn clear(&mut self, mask: u32) {
        self.known &= !mask;
    }
}

impl<T: Copy + PartialEq> Join for Lanes<T> {
    fn join(&mut self, other: &Self) {
        let mut incoming = other.known;
        while incoming != 0 {
            let register = incoming.trailing_zeros() as usize;
            incoming &= incoming - 1;
            if self.known >> register & 1 == 0 {
                self.known |= 1 << register;
                self.values[register] = other.values[register];
            } else if self.values[register] != other.values[register] {
                self.known &= !(1 << register);
            }
        }
    }
}

impl<A: Join, B: Join> Join for (A, B) {
    fn join(&mut self, other: &Self) {
        self.0.join(&other.0);
        self.1.join(&other.1);
    }
}

/// Hashes an address key with one multiplication; the table's control
/// bytes come from the high bits, which the product mixes.
#[derive(Default)]
struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0 ^ value).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

/// Register state carried along forward branches. A straight-line walk
/// would carry an epilogue's restores into the code laid out after it;
/// instead a branch target starts from the state the branches to it had,
/// and code reached only indirectly (a switch case) from the state at the
/// last indirect jump.
struct Flow<S> {
    pending: HashMap<u64, S, BuildHasherDefault<AddressHasher>>,
    dispatch: Option<S>,
    alive: bool,
}

impl<S: Clone + Join> Flow<S> {
    fn new() -> Self {
        Self {
            pending: HashMap::default(),
            dispatch: None,
            alive: true,
        }
    }

    /// The state before the instruction at `at`.
    fn arrive(&mut self, at: u64, state: &mut S) {
        match self.pending.remove(&at) {
            Some(saved) if self.alive => state.join(&saved),
            Some(saved) => *state = saved,
            None if !self.alive => {
                if let Some(dispatch) = &self.dispatch {
                    *state = dispatch.clone();
                }
            }
            None => {}
        }
        self.alive = true;
    }

    fn branch(&mut self, from: u64, target: u64, state: &S) {
        if target > from {
            self.pending
                .entry(target)
                .and_modify(|saved| saved.join(state))
                .or_insert_with(|| state.clone());
        }
    }

    /// Control does not continue to the next instruction.
    fn stop(&mut self) {
        self.alive = false;
    }

    fn indirect(&mut self, state: &S) {
        self.dispatch = Some(state.clone());
        self.alive = false;
    }
}

fn gpr32_index(register: Register) -> Option<usize> {
    const ORDER: [Register; 8] = [
        Register::EAX,
        Register::ECX,
        Register::EDX,
        Register::EBX,
        Register::ESP,
        Register::EBP,
        Register::ESI,
        Register::EDI,
    ];
    let full = register.full_register32();
    ORDER.iter().position(|&candidate| candidate == full)
}

impl Image<'_> {
    pub fn references(&self) -> &References {
        self.references.get_or_init(|| References::build(self))
    }

    /// Sites of address loads of one of `targets`, ascending.
    pub fn load_sites(&self, targets: &[u64]) -> Vec<u64> {
        self.references().load_sites(targets)
    }

    /// Entries of the reference index, once built: address loads and calls.
    pub fn reference_counts(&self) -> Option<(usize, usize)> {
        self.references.get().map(References::counts)
    }

    /// Sites of direct calls to `target`, ascending.
    pub fn call_sites(&self, target: u64) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.references().call_sites(target)
    }

    /// Functions whose code loads one of `targets`, ascending.
    pub fn functions_referencing(&self, targets: &[u64]) -> Vec<u64> {
        functions_containing(self.load_sites(targets), |site| {
            self.function_containing(site)
        })
    }

    /// Functions whose code loads a string reading `text`.
    pub fn functions_referencing_string(&self, text: &str) -> Vec<u64> {
        self.functions_referencing(&self.strings(text))
    }

    /// Functions making a direct call to `function`, ascending.
    pub fn callers(&self, function: u64) -> Vec<u64> {
        functions_containing(self.call_sites(function), |site| {
            self.function_containing(site)
        })
    }

    /// Direct calls in `start..end` as `(site, target)`, in address order.
    /// i686 calls that only read the program counter (a
    /// `__x86.get_pc_thunk.*` or `call $+5`) are not calls to a function and
    /// are left out.
    pub fn calls_in(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut calls = Vec::new();
        self.walk(start, end, usize::MAX, |event| {
            if let Event::Call { site, target } = event {
                if !self.reads_program_counter(site, target) {
                    calls.push((site, target));
                }
            }
            true
        });
        calls
    }

    /// Whether the i686 call at `site` to `target` only loads the program
    /// counter.
    fn reads_program_counter(&self, site: u64, target: u64) -> bool {
        self.arch == Arch::X86 && (target == site + 5 || self.pc_thunk_register(target).is_some())
    }

    /// Distinct targets of the direct calls `function` makes within its
    /// bounds, in the order of their first call.
    pub fn callees(&self, function: u64) -> Vec<u64> {
        let Some(end) = self.function_end(function) else {
            return Vec::new();
        };
        let mut targets: Vec<u64> = Vec::new();
        for (_, target) in self.calls_in(function, end) {
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        targets
    }

    /// The function a vtable slot or adapter at `address` runs: a leading
    /// direct jump is followed. Itanium non-virtual thunks first move `this`
    /// by constants; those adjustments are skipped. MSVC slots are followed
    /// through a plain `jmp` only.
    pub fn thunk_target(&self, address: u64) -> u64 {
        self.thunk(address).0
    }

    /// [`Self::thunk_target`], and whether the instructions before the jump
    /// moved `this`. A plain jump passes `this` through unchanged.
    pub fn thunk(&self, address: u64) -> (u64, bool) {
        const MAX_ADJUSTMENTS: usize = 3;
        let adjusts = if self.abi() == Abi::Itanium {
            MAX_ADJUSTMENTS
        } else {
            0
        };
        match self.arch {
            Arch::Arm64 => {
                let mut moved = false;
                for index in 0..=adjusts {
                    let pc = address + 4 * index as u64;
                    let Some(word) = self.u32_at(pc) else {
                        break;
                    };
                    // `this` moves by an immediate, or by a constant first
                    // built in a scratch register.
                    match arm64::decode(word, pc as i64) {
                        Insn::B { target } => return (target as u64, moved),
                        Insn::AddImm { rd: 0, rn: 0, .. }
                        | Insn::SubImm { rd: 0, rn: 0, .. }
                        | Insn::AddReg { rd: 0, rn: 0, .. }
                        | Insn::SubReg { rd: 0, rn: 0, .. }
                            if index < adjusts =>
                        {
                            moved = true;
                        }
                        Insn::MovImm { rd: 8..=17, .. } if index < adjusts => {}
                        _ => break,
                    }
                }
                (address, false)
            }
            Arch::X86 | Arch::X86_64 => {
                let bits = if self.arch == Arch::X86 { 32 } else { 64 };
                let Some(bytes) = self.bytes_from(address, 16 * (adjusts + 1)) else {
                    return (address, false);
                };
                // Apple clang keeps the frame pointer even in thunks:
                // `push rbp; mov rbp, rsp`, the adjustments, `pop rbp`.
                let frame = if bits == 64 && adjusts > 0 { 3 } else { 0 };
                let decoder = Decoder::with_ip(bits, bytes, address, DecoderOptions::NONE);
                let mut adjustments = 0;
                for instruction in decoder.into_iter().take(adjusts + frame + 1) {
                    if instruction.mnemonic() == Mnemonic::Jmp
                        && matches!(
                            instruction.op0_kind(),
                            OpKind::NearBranch32 | OpKind::NearBranch64
                        )
                    {
                        return (instruction.near_branch_target(), adjustments > 0);
                    }
                    if frame > 0 && crate::x86::trace::is_frame_step(&instruction) {
                        continue;
                    }
                    if adjustments >= adjusts || !adjusts_this(&instruction, bits) {
                        break;
                    }
                    adjustments += 1;
                }
                (address, false)
            }
        }
    }

    /// Decode `start..end` (limited to its segment) for at most
    /// `max_instructions` instructions, stopping at undecodable bytes or
    /// when `visit` returns false.
    pub fn walk(
        &self,
        start: u64,
        end: u64,
        max_instructions: usize,
        mut visit: impl FnMut(Event) -> bool,
    ) {
        let length = usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX);
        let Some(bytes) = self.bytes_from(start, length) else {
            return;
        };
        match self.arch {
            Arch::Arm64 => walk_arm64(bytes, start, max_instructions, &mut visit),
            Arch::X86_64 => walk_x86(self, 64, bytes, start, max_instructions, &mut visit),
            Arch::X86 => walk_x86(self, 32, bytes, start, max_instructions, &mut visit),
        }
    }

    /// Address loads of every function, as offsets from the image's origin,
    /// for the reference index.
    fn function_loads(&self, loads: &mut Vec<(u32, u32)>) {
        let origin = self.origin();
        let offset = |address: u64| u32::try_from(address.checked_sub(origin)?).ok();
        for (start, end) in self.function_spans() {
            self.walk(start, end, usize::MAX, |event| {
                if let Event::Load { site, target } = event {
                    if let (Some(target), Some(site)) = (offset(target), offset(site)) {
                        loads.push((target, site));
                    }
                }
                true
            });
        }
    }

    /// The register `__x86.get_pc_thunk.<reg>` at `target` loads with its
    /// return address: `mov reg, [esp]; ret`.
    fn pc_thunk_register(&self, target: u64) -> Option<usize> {
        match self.read(target, 4)? {
            &[0x8b, modrm, 0x24, 0xc3] if modrm & 0xc7 == 0x04 => Some(usize::from(modrm >> 3 & 7)),
            _ => None,
        }
    }
}

/// `this` moved by a constant: `add/sub rdi, imm` or `lea rdi, [rdi + d]`
/// on x86-64, `add/sub dword [esp + 4], imm` on i686.
fn adjusts_this(instruction: &Instruction, bits: u32) -> bool {
    let arithmetic = matches!(instruction.mnemonic(), Mnemonic::Add | Mnemonic::Sub)
        && matches!(
            instruction.op1_kind(),
            OpKind::Immediate8to32
                | OpKind::Immediate32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
        );
    if bits == 64 {
        let register = instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == Register::RDI;
        let lea = instruction.mnemonic() == Mnemonic::Lea
            && instruction.op0_register() == Register::RDI
            && instruction.memory_base() == Register::RDI
            && instruction.memory_index() == Register::None;
        (arithmetic && register) || lea
    } else {
        arithmetic
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_base() == Register::ESP
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement32() == 4
    }
}

fn walk_x86(
    image: &Image<'_>,
    bits: u32,
    bytes: &[u8],
    start: u64,
    max_instructions: usize,
    visit: &mut dyn FnMut(Event) -> bool,
) {
    let mut decoder = Decoder::with_ip(bits, bytes, start, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut pic = PicTracker::new();
    for _ in 0..max_instructions {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            break;
        }
        let site = instruction.ip();
        if bits == 32 {
            pic.arrive(site);
        }
        let event = if instruction.mnemonic() == Mnemonic::Ret {
            Some(Event::Return { site })
        } else if let Some(target) = near_call_target(&instruction) {
            Some(Event::Call { site, target })
        } else if instruction.mnemonic() == Mnemonic::Lea {
            if bits == 64 {
                instruction.is_ip_rel_memory_operand().then(|| Event::Load {
                    site,
                    target: instruction.ip_rel_memory_address(),
                })
            } else {
                pic.value(instruction.memory_base())
                    .filter(|_| instruction.memory_index() == Register::None)
                    .map(|value| Event::Load {
                        site,
                        target: u64::from(value.wrapping_add(instruction.memory_displacement32())),
                    })
            }
        } else if instruction.mnemonic() == Mnemonic::Mov
            && instruction.op_count() == 2
            && instruction.op0_kind() == OpKind::Memory
            && instruction.op1_kind() == OpKind::Immediate32
            && instruction.memory_size().size() == 4
        {
            Some(Event::Immediate32 {
                site,
                value: instruction.immediate32(),
            })
        } else {
            None
        };
        if let Some(event) = event {
            if !visit(event) {
                return;
            }
        }
        if bits == 32 {
            pic.step(image, &instruction);
        }
    }
}

/// The i686 registers and frame slots holding a PIC base, followed through
/// a function's instructions in address order.
pub(super) struct PicTracker {
    registers: PicRegisters,
    flow: Flow<PicState>,
    factory: InstructionInfoFactory,
}

impl PicTracker {
    pub(super) fn new() -> Self {
        Self {
            registers: PicRegisters::default(),
            flow: Flow::new(),
            factory: InstructionInfoFactory::new(),
        }
    }

    /// Take the state the branches to `site` carried.
    pub(super) fn arrive(&mut self, site: u64) {
        self.flow.arrive(site, &mut self.registers.state);
    }

    /// The address a 32-bit general register holds, when known.
    pub(super) fn value(&self, register: Register) -> Option<u32> {
        gpr32_index(register).and_then(|index| self.registers.state.values[index])
    }

    /// Follow `instruction`, which ran after [`Self::arrive`] at its address.
    pub(super) fn step(&mut self, image: &Image<'_>, instruction: &Instruction) {
        track_pic(image, instruction, &mut self.factory, &mut self.registers);
        let state = &self.registers.state;
        let site = instruction.ip();
        match instruction.flow_control() {
            FlowControl::ConditionalBranch => {
                self.flow
                    .branch(site, instruction.near_branch_target(), state);
            }
            FlowControl::UnconditionalBranch => {
                self.flow
                    .branch(site, instruction.near_branch_target(), state);
                self.flow.stop();
            }
            FlowControl::IndirectBranch => self.flow.indirect(state),
            FlowControl::Return | FlowControl::Interrupt => self.flow.stop(),
            _ => {}
        }
    }
}

/// Follow the registers holding a PIC base through one instruction.
fn track_pic(
    image: &Image<'_>,
    instruction: &Instruction,
    factory: &mut InstructionInfoFactory,
    pic: &mut PicRegisters,
) {
    let next = instruction.next_ip() as u32;
    let pushed = pic.pushed.take();
    let state = &mut pic.state;
    if let Some(target) = near_call_target(instruction) {
        // Calls clobber eax, ecx and edx.
        state.values[..3].fill(None);
        if let Some(register) = image.pc_thunk_register(target) {
            state.values[register] = Some(next);
        } else if target as u32 == next {
            pic.pushed = Some(next);
        }
        return;
    }
    let destination = (instruction.op_count() > 0
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().size() == 4)
        .then(|| gpr32_index(instruction.op0_register()))
        .flatten();
    let frame_slot = |operand: u32| {
        (instruction.op_kind(operand) == OpKind::Memory
            && instruction.memory_base() == Register::EBP
            && instruction.memory_index() == Register::None)
            .then(|| instruction.memory_displacement32() as i32)
    };
    let mov = instruction.mnemonic() == Mnemonic::Mov;
    match (instruction.mnemonic(), destination) {
        (Mnemonic::Pop, Some(register)) if pushed.is_some() => {
            state.values[register] = pushed;
            return;
        }
        (Mnemonic::Add, Some(register))
            if state.values[register].is_some()
                && matches!(
                    instruction.op1_kind(),
                    OpKind::Immediate32 | OpKind::Immediate8to32
                ) =>
        {
            let addend = instruction.immediate(1) as u32;
            state.values[register] = state.values[register].map(|value| value.wrapping_add(addend));
            return;
        }
        (Mnemonic::Mov, Some(register)) if instruction.op1_kind() == OpKind::Register => {
            state.values[register] =
                gpr32_index(instruction.op1_register()).and_then(|source| state.values[source]);
            return;
        }
        (Mnemonic::Mov, Some(register)) if frame_slot(1).is_some() => {
            let slot = frame_slot(1);
            state.values[register] = state
                .frame
                .iter()
                .find(|&&(known, _)| Some(known) == slot)
                .map(|&(_, value)| value);
            return;
        }
        _ => {}
    }
    if let Some(slot) = frame_slot(0) {
        state.frame.retain(|&(known, _)| known != slot);
        let spilled = (mov && instruction.op1_kind() == OpKind::Register)
            .then(|| gpr32_index(instruction.op1_register()))
            .flatten()
            .and_then(|source| state.values[source]);
        if let Some(value) = spilled.filter(|_| instruction.memory_size().size() == 4) {
            state.frame.push((slot, value));
        }
        return;
    }
    let live = state
        .values
        .iter()
        .enumerate()
        .filter(|(_, value)| value.is_some())
        .fold(0u8, |mask, (index, _)| mask | 1 << index);
    if live == 0 {
        return;
    }
    if let Some(bound) = write_bound(instruction) {
        debug_assert!(
            writes(factory, instruction)
                .filter_map(gpr32_index)
                .all(|index| bound >> index & 1 != 0),
            "{:?} writes outside its bound",
            instruction.code()
        );
        if bound & live == 0 {
            return;
        }
    }
    for register in writes(factory, instruction) {
        if let Some(index) = gpr32_index(register) {
            state.values[index] = None;
        }
    }
}

/// The general registers a common instruction may write, as a mask in
/// [`gpr32_index`] order, without asking the instruction info factory: its
/// register operands, and the stack pointer (and frame pointer for `leave`)
/// it moves. `None` when the instruction may write registers it does not
/// name.
fn write_bound(instruction: &Instruction) -> Option<u8> {
    const ESP: u8 = 1 << 4;
    const EBP: u8 = 1 << 5;
    let implicit = match instruction.mnemonic() {
        Mnemonic::Mov
        | Mnemonic::Movzx
        | Mnemonic::Movsx
        | Mnemonic::Lea
        | Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::Adc
        | Mnemonic::Sbb
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Cmp
        | Mnemonic::Test
        | Mnemonic::Inc
        | Mnemonic::Dec
        | Mnemonic::Neg
        | Mnemonic::Not
        | Mnemonic::Shl
        | Mnemonic::Shr
        | Mnemonic::Sar
        | Mnemonic::Jmp
        | Mnemonic::Nop => 0,
        // One-operand IMUL writes EDX:EAX.
        Mnemonic::Imul if instruction.op_count() >= 2 => 0,
        Mnemonic::Push | Mnemonic::Pop | Mnemonic::Ret => ESP,
        Mnemonic::Leave => ESP | EBP,
        _ if instruction.is_jcc_short_or_near() => 0,
        _ => return None,
    };
    Some((0..instruction.op_count()).fold(implicit, |mask, operand| {
        if instruction.op_kind(operand) != OpKind::Register {
            return mask;
        }
        gpr32_index(instruction.op_register(operand)).map_or(mask, |index| mask | 1 << index)
    }))
}

fn walk_arm64(
    bytes: &[u8],
    start: u64,
    max_instructions: usize,
    visit: &mut dyn FnMut(Event) -> bool,
) {
    // Addresses formed from `adrp`, and low halves of 32-bit `movz`.
    let mut state = (Lanes::<u64>::new(), Lanes::<u32>::new());
    let mut flow = Flow::new();
    for (index, chunk) in bytes.chunks_exact(4).take(max_instructions).enumerate() {
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        let site = start + 4 * index as u64;
        flow.arrive(site, &mut state);
        let (values, halves) = &mut state;
        // A load or store gives no value, event or branch, and writes only
        // registers named by its Rt, Rn, Rt2 or Rs field: when none of them
        // holds a value, it changes nothing.
        if word & 0x0A00_0000 == 0x0800_0000 {
            let fields = [0, 5, 10, 16]
                .into_iter()
                .fold(0u32, |mask, shift| mask | 1 << (word >> shift & 0x1F));
            if (values.known | halves.known) & fields == 0 {
                continue;
            }
        }
        let insn = arm64::decode(word, site as i64);
        let wide = word >> 31 != 0;
        let mut event = None;
        let mut value = None;
        let mut half = None;
        match insn {
            Insn::Adrp { page, .. } => value = Some(page as u64),
            Insn::AddImm { rn, imm, .. } if wide => {
                value = values.get(rn).map(|base| base.wrapping_add(imm));
            }
            Insn::SubImm { rn, imm, .. } if wide => {
                value = values.get(rn).map(|base| base.wrapping_sub(imm));
            }
            Insn::MovReg { rm, .. } => value = values.get(rm),
            Insn::Bl { target } => {
                event = Some(Event::Call {
                    site,
                    target: target as u64,
                })
            }
            Insn::Ret => event = Some(Event::Return { site }),
            // MOVZ w, #imm16, then MOVK w, #imm16, lsl #16.
            Insn::MovImm { value: low, .. } if word & 0xFFE0_0000 == 0x5280_0000 => {
                half = Some(low as u32);
            }
            Insn::Movk { rd, imm, shift: 16 } if word & 0xFFE0_0000 == 0x72A0_0000 => {
                if let Some(low) = halves.get(rd) {
                    event = Some(Event::Immediate32 {
                        site,
                        value: low | u32::from(imm) << 16,
                    });
                }
            }
            // ADR: a PC-relative address within 1 MB.
            Insn::Other(word) if word & 0x9F00_0000 == 0x1000_0000 => {
                let immediate = (word >> 3 & 0x1F_FFFC | word >> 29 & 3) as i64;
                let offset = immediate << 43 >> 43;
                value = Some(site.wrapping_add_signed(offset));
            }
            _ => {}
        }
        let is_address = matches!(
            insn,
            Insn::AddImm { .. } | Insn::SubImm { .. } | Insn::Other(_)
        );
        if let (Some(target), true) = (value, is_address) {
            event = Some(Event::Load { site, target });
        }
        if insn.is_call() {
            // x0-x18 and the link register.
            values.clear(0x7_FFFF | 1 << 30);
            halves.clear(0x7_FFFF);
        }
        let written = match insn {
            Insn::Other(word) if word & 0x9F00_0000 == 0x1000_0000 => {
                [Some((word & 0x1F) as u8), None, None]
            }
            _ => insn.written(),
        };
        for register in written.into_iter().flatten() {
            values.set(register, None);
            halves.set(register, None);
        }
        if let Some(destination) = written[0] {
            values.set(destination, value);
            halves.set(destination, half);
        }
        match insn {
            Insn::BCond { target } | Insn::Cbz { target, .. } | Insn::Tbz { target, .. } => {
                flow.branch(site, target as u64, &state);
            }
            Insn::B { target } => {
                flow.branch(site, target as u64, &state);
                flow.stop();
            }
            Insn::Br { .. } => flow.indirect(&state),
            Insn::Ret => flow.stop(),
            _ => {}
        }
        if let Some(event) = event {
            if !visit(event) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_ending_the_code_is_found() {
        let code = [0x90, 0xe8, 0x00, 0x00, 0x00, 0x00];
        let mut found = Vec::new();
        x86_sites(&code, 0x1000, true, |is_call, target, site| {
            found.push((is_call, target, site))
        });
        assert_eq!(found, vec![(true, 0x1006, 0x1001)]);
    }
}
