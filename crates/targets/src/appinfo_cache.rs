#![forbid(unsafe_code)]

//! Steam's app-info cache lookup. 32-bit Linux builds read it from the
//! license cache rebuild; 64-bit builds from `MarkUnknownEntries`
//! ([`locate_by_scopes`], [`arm64::locate_by_scopes`]).
//!
//! `CUser::RemoveSiteLicenses` ends with `RebuildLicensesCache(this)` followed
//! by the license notice call and `return 1`. The rebuild looks each licensed
//! app up through `GetAppInfo(cache, app_id)`, where the cache is a fixed
//! member of the engine object. `GetAppInfo` is an inlined red-black tree
//! search (`left` at node offset 0, `right` at 4) followed by checks on the
//! found record; its last byte check is the flag the app-info response parser
//! sets for app IDs the server reported as unknown. The tree layout and that
//! flag are read from its body.
//!
//! The runtime and the offline scan both decode through here.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::code_search::functions_containing;
use crate::image::Image;
use crate::x86::{is_immediate32, near_call_target, written_registers};

const SITE_LICENSE_WINDOW: usize = 0x240;
const REBUILD_WINDOW: usize = 0x1800;
const LOOKUP_WINDOW: usize = 0xa0;
const ARGUMENT_LOOKBACK: usize = 12;
pub(crate) const MIN_CACHE_OFFSET: usize = 0x100;
pub(crate) const MAX_CACHE_OFFSET: usize = 0x10000;
const MAX_FIELD_OFFSET: usize = 0x100;
/// A tree node holds a key, three links and a pointer.
const MAX_STRIDE: usize = 0x100;

/// Red-black tree node layout of the app-info cache.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeLayout {
    /// Root node index (`i32`, `-1` when empty) in the cache.
    pub root: usize,
    /// Node array pointer in the cache.
    pub nodes: usize,
    /// Node size in bytes.
    pub stride: usize,
    /// App ID (`u32`) in a node.
    pub key: usize,
    /// Record pointer in a node.
    pub value: usize,
}

impl TreeLayout {
    /// Left and right child indices (`i32`) in a node.
    pub const LEFT: usize = 0;
    pub const RIGHT: usize = 4;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppInfoLookup {
    /// The function the lookup was read from: the license cache rebuild on
    /// 32-bit Linux, `MarkUnknownEntries` elsewhere.
    pub rebuild: usize,
    pub get_app_info: usize,
    /// Cache offset in the engine object.
    pub cache_offset: usize,
    /// Engine pointer slot the rebuild reads, when it is addressed directly.
    pub engine_slot: Option<usize>,
    pub tree: TreeLayout,
    /// Record byte that is nonzero for an app ID the server reported unknown.
    pub unknown_flag: usize,
}

pub fn decode(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    remove_site_licenses: usize,
) -> Result<AppInfoLookup, &'static str> {
    let rebuild = rebuild_call(bitness, code_base, code, remove_site_licenses)?;
    let instructions = decode_window(bitness, code_base, code, rebuild, REBUILD_WINDOW)
        .ok_or("license cache rebuild is outside the code region")?;
    let mut tried = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        let Some(target) = near_call_target(instruction).map(|target| target as usize) else {
            continue;
        };
        if tried.contains(&target) {
            continue;
        }
        tried.push(target);
        let Some((tree, unknown_flag)) = decode_lookup(bitness, code_base, code, target) else {
            continue;
        };
        let lookback = &instructions[index.saturating_sub(ARGUMENT_LOOKBACK)..index];
        let cache_offset = cache_offset(lookback).ok_or("app-info lookup has no cache operand")?;
        return Ok(AppInfoLookup {
            rebuild,
            get_app_info: target,
            cache_offset,
            engine_slot: engine_slot(lookback),
            tree,
            unknown_flag,
        });
    }
    Err("license cache rebuild makes no app-info lookup")
}

/// The call before the notice call that precedes `mov eax, 1`.
fn rebuild_call(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    entry: usize,
) -> Result<usize, &'static str> {
    let instructions = decode_window(bitness, code_base, code, entry, SITE_LICENSE_WINDOW)
        .ok_or("site-license removal is outside the code region")?;
    let mut calls = Vec::new();
    for instruction in &instructions {
        if let Some(target) = near_call_target(instruction).map(|target| target as usize) {
            calls.push(target);
        }
        let returns_one = instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == Register::EAX
            && is_immediate32(instruction, 1, 1);
        if returns_one {
            let [.., rebuild, notify] = calls[..] else {
                return Err("site-license removal returns 1 without rebuilding");
            };
            if rebuild == notify {
                return Err("site-license removal rebuild and notice calls coincide");
            }
            return Ok(rebuild);
        }
    }
    Err("site-license removal has no rebuilt return")
}

fn decode_lookup(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    entry: usize,
) -> Option<(TreeLayout, usize)> {
    let instructions = decode_window(bitness, code_base, code, entry, LOOKUP_WINDOW)?;
    let (tree, value_index) = tree_search(bitness, &instructions, Frame::Pointer)?;
    let unknown_flag = instructions
        .iter()
        .skip(value_index + 1)
        .find_map(|instruction| {
            let offset = node_field(instruction, 1, Frame::Pointer)?;
            matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Movzx).then_some(offset)
        })?;
    Some((tree, unknown_flag))
}

/// The tree layout of the search a lookup function at `entry` makes within
/// `window` bytes, for builds whose lookup does not check the record.
pub fn decode_tree(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    entry: usize,
    window: usize,
) -> Option<TreeLayout> {
    let instructions = decode_window(bitness, code_base, code, entry, window)?;
    // These lookups keep no frame pointer, so RBP holds ordinary values.
    tree_search(bitness, &instructions, Frame::None).map(|(tree, _)| tree)
}

/// Whether RBP addresses the stack frame.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    Pointer,
    None,
}

/// The tree layout, and the index of the record pointer load.
fn tree_search(
    bitness: u32,
    instructions: &[Instruction],
    frame: Frame,
) -> Option<(TreeLayout, usize)> {
    let pointer_size = bitness as usize / 8;

    // The root index is loaded from the cache and compared with -1.
    let root_check = instructions.iter().position(|instruction| {
        instruction.mnemonic() == Mnemonic::Cmp
            && instruction.op0_kind() == OpKind::Register
            && is_immediate32(instruction, 1, u64::from(u32::MAX))
    })?;
    let compared = instructions[root_check].op0_register().full_register();
    let root_load = (0..root_check)
        .rev()
        .find(|&index| writes_register(&instructions[index], compared))?;
    let (cache_register, root) = field_load(&instructions[root_load], 4, frame)?;
    let nodes_load =
        cache_field_load(instructions, root_load, cache_register, pointer_size, frame)?;
    let (_, nodes) = field_load(&instructions[nodes_load], pointer_size, frame)?;
    if nodes == root {
        return None;
    }

    // Node address arithmetic up to the key comparison gives the node size.
    let mut stride = 1usize;
    let mut scaled = false;
    let mut key = None;
    let mut key_index = 0;
    for (index, instruction) in instructions.iter().enumerate().skip(nodes_load + 1) {
        match instruction.mnemonic() {
            Mnemonic::Shl
                if instruction.op0_kind() == OpKind::Register
                    && instruction.op1_kind() == OpKind::Immediate8 =>
            {
                stride = stride.checked_shl(u32::from(instruction.immediate8()))?;
                scaled = true;
            }
            Mnemonic::Lea if instruction.memory_index() != Register::None => {
                let scale = instruction.memory_index_scale() as usize;
                stride = stride.checked_mul(
                    if instruction.memory_base() == instruction.memory_index() {
                        scale + 1
                    } else {
                        scale
                    },
                )?;
                scaled = true;
            }
            _ => {}
        }
        if let Some(offset) = node_field(instruction, 4, frame) {
            if offset > TreeLayout::RIGHT {
                key = Some(offset);
                key_index = index;
                break;
            }
        }
    }
    let key = key?;
    if !scaled || stride < key + 4 || stride > MAX_STRIDE {
        return None;
    }
    // A child is read at its offset, or through a pointer to it: `lea child,
    // [nodes + offset]`, or the node address summed with the nodes and then
    // `add child, offset`.
    let nodes_register = instructions[nodes_load].op0_register().full_register();
    let adds_nodes = |instruction: &Instruction, register: Register| {
        instruction.mnemonic() == Mnemonic::Add
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == register
            && instruction.op1_kind() == OpKind::Register
            && instruction.op1_register().full_register() == nodes_register
    };
    let has_child = |offset| {
        instructions.iter().enumerate().any(|(index, instruction)| {
            node_field(instruction, 4, frame) == Some(offset)
                || (instruction.mnemonic() == Mnemonic::Lea
                    && instruction.memory_base().full_register() == nodes_register
                    && instruction.memory_index() == Register::None
                    && instruction.memory_displacement64() == offset as u64)
                || (instruction.mnemonic() == Mnemonic::Add
                    && instruction.op0_kind() == OpKind::Register
                    && matches!(
                        instruction.op1_kind(),
                        OpKind::Immediate8to64 | OpKind::Immediate32to64
                    )
                    && instruction.immediate(1) == offset as u64
                    && index.checked_sub(1).is_some_and(|previous| {
                        adds_nodes(
                            &instructions[previous],
                            instruction.op0_register().full_register(),
                        )
                    }))
        })
    };
    if !has_child(TreeLayout::LEFT) || !has_child(TreeLayout::RIGHT) {
        return None;
    }

    let (value_index, value) = instructions
        .iter()
        .enumerate()
        .skip(key_index + 1)
        .find_map(|(index, instruction)| {
            let offset = node_field(instruction, pointer_size, frame)?;
            (instruction.mnemonic() == Mnemonic::Mov
                && offset >= key + 4
                && offset + pointer_size <= stride)
                .then_some((index, offset))
        })?;

    Some((
        TreeLayout {
            root,
            nodes,
            stride,
            key,
            value,
        },
        value_index,
    ))
}

/// The cache operand: the last `lea reg, [reg + offset]` or `add reg, offset`
/// in the engine-member range before the lookup call. Frame and stack
/// arithmetic is not an engine member.
fn cache_offset(lookback: &[Instruction]) -> Option<usize> {
    lookback.iter().rev().find_map(|instruction| {
        let offset = match instruction.mnemonic() {
            Mnemonic::Lea
                if instruction.memory_index() == Register::None
                    && instruction.memory_base().is_gpr()
                    && !is_stack(instruction.memory_base().full_register()) =>
            {
                usize::try_from(instruction.memory_displacement64()).ok()?
            }
            Mnemonic::Add
                if instruction.op0_kind() == OpKind::Register
                    && !is_stack(instruction.op0_register().full_register()) =>
            {
                match instruction.op1_kind() {
                    OpKind::Immediate32 | OpKind::Immediate8to32 | OpKind::Immediate32to64 => {
                        usize::try_from(instruction.immediate(1)).ok()?
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        (MIN_CACHE_OFFSET..MAX_CACHE_OFFSET)
            .contains(&offset)
            .then_some(offset)
    })
}

fn engine_slot(lookback: &[Instruction]) -> Option<usize> {
    lookback
        .iter()
        .rev()
        .find(|instruction| {
            matches!(instruction.mnemonic(), Mnemonic::Lea | Mnemonic::Mov)
                && instruction.is_ip_rel_memory_operand()
        })
        .map(|instruction| instruction.ip_rel_memory_address() as usize)
}

/// `(base, offset)` of `mov reg, [base + offset]` reading `width` bytes from
/// a field of a register-held object.
/// The first pointer-sized field load after `root_load` whose base holds the
/// same value `cache_register` held at `root_load`. Values are followed in
/// order through plain register copies; any other write gives a register a
/// new value.
fn cache_field_load(
    instructions: &[Instruction],
    root_load: usize,
    cache_register: Register,
    pointer_size: usize,
    frame: Frame,
) -> Option<usize> {
    let mut factory = iced_x86::InstructionInfoFactory::new();
    let mut values = RegisterValues::default();
    let mut cache = None;
    for (index, instruction) in instructions.iter().enumerate() {
        if index == root_load {
            cache = Some(values.of(cache_register));
        } else if index > root_load {
            if let Some((base, _)) = field_load(instruction, pointer_size, frame) {
                if cache == Some(values.of(base)) {
                    return Some(index);
                }
            }
        }
        let copy = instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Register
            && instruction.op0_register().size() == pointer_size;
        if copy {
            values.copy(instruction.op0_register(), instruction.op1_register());
            continue;
        }
        for register in written_registers(&mut factory, instruction) {
            values.overwrite(register);
        }
    }
    None
}

/// Which registers hold the same value: equal numbers, equal values.
#[derive(Default)]
struct RegisterValues {
    values: std::collections::HashMap<Register, usize>,
    next: usize,
}

impl RegisterValues {
    fn of(&mut self, register: Register) -> usize {
        let next = &mut self.next;
        *self
            .values
            .entry(register.full_register())
            .or_insert_with(|| {
                *next += 1;
                *next
            })
    }

    fn copy(&mut self, destination: Register, source: Register) {
        let value = self.of(source);
        self.values.insert(destination.full_register(), value);
    }

    fn overwrite(&mut self, register: Register) {
        self.next += 1;
        self.values.insert(register.full_register(), self.next);
    }
}

fn field_load(instruction: &Instruction, width: usize, frame: Frame) -> Option<(Register, usize)> {
    if !matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
        || instruction.op0_kind() != OpKind::Register
        || instruction.op1_kind() != OpKind::Memory
        || instruction.memory_index() != Register::None
        || instruction.memory_size().size() != width
    {
        return None;
    }
    let base = instruction.memory_base().full_register();
    if !base.is_gpr() || is_frame(base, frame) {
        return None;
    }
    let offset = usize::try_from(instruction.memory_displacement64()).ok()?;
    (offset < MAX_FIELD_OFFSET).then_some((base, offset))
}

/// Offset of a `width`-byte memory operand on a register-held node or record.
fn node_field(instruction: &Instruction, width: usize, frame: Frame) -> Option<usize> {
    if instruction.mnemonic() == Mnemonic::Lea
        || instruction.memory_size().size() != width
        || !(0..instruction.op_count())
            .any(|operand| instruction.op_kind(operand) == OpKind::Memory)
    {
        return None;
    }
    let base = instruction.memory_base().full_register();
    if !base.is_gpr() || is_frame(base, frame) {
        return None;
    }
    let offset = usize::try_from(instruction.memory_displacement64()).ok()?;
    (offset < MAX_FIELD_OFFSET).then_some(offset)
}

fn writes_register(instruction: &Instruction, register: Register) -> bool {
    instruction.op_count() > 0
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().full_register() == register
}

fn is_frame(register: Register, frame: Frame) -> bool {
    register == Register::RSP || (frame == Frame::Pointer && register == Register::RBP)
}

fn is_stack(register: Register) -> bool {
    matches!(register, Register::RSP | Register::RBP)
}

/// Scope names `MarkUnknownEntries` and its lookup open in 64-bit builds.
pub const MARK_UNKNOWN_SCOPE: &str = "MarkUnknownEntries";
pub const GET_OR_ADD_SCOPE: &str = "GetOrAddAppData";
/// The flag store follows the lookup within this many instructions.
const FLAG_STORE_WINDOW: usize = 8;

/// What a register holds while `MarkUnknownEntries` builds the cache pointer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Held {
    /// The address of the engine pointer slot.
    Slot(u64),
    /// The engine pointer read from that slot.
    Engine(u64),
    /// The engine pointer plus the cache offset.
    Cache(u64, u64),
    /// A constant, such as a cache offset hoisted out of a loop.
    Constant(u64),
}

/// Locate the app-info cache in an x86-64 ELF module through
/// `MarkUnknownEntries`. For each app the server reports unknown it calls
/// `GetOrAddAppData(cache, app_id)`, with the cache at `*engine_slot +
/// cache_offset`, and sets the unknown flag byte in the record returned. Both
/// functions are found by the profiling scope names they open; of the
/// functions opening `GetOrAddAppData`, the lookup is the one whose result is
/// flagged. The tree layout is read from that lookup. Addresses are the
/// image's.
pub fn locate_by_scopes(image: &Image<'_>) -> Result<AppInfoLookup, String> {
    let code = image.code();
    let opening = |scope: &str| {
        functions_containing(image.load_sites(&image.strings(scope)), |site| {
            image.function_bounds(site)
        })
    };
    let (mark, mark_end) = match opening(MARK_UNKNOWN_SCOPE)[..] {
        [function] => function,
        ref found => {
            return Err(format!(
                "{} functions open the {MARK_UNKNOWN_SCOPE} scope",
                found.len()
            ))
        }
    };
    let lookups = opening(GET_OR_ADD_SCOPE);
    let instructions = decode_window(
        64,
        code.address as usize,
        code.bytes,
        mark as usize,
        (mark_end - mark) as usize,
    )
    .ok_or("MarkUnknownEntries is outside the code segment")?;

    let mut factory = iced_x86::InstructionInfoFactory::new();
    let mut held: std::collections::HashMap<Register, Held> = std::collections::HashMap::new();
    let mut sites: Vec<((u64, u64), u64, u64, usize)> = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        if instruction.flow_control() == FlowControl::Call {
            if let (Some(target), Some(Held::Cache(slot, offset))) = (
                near_call_target(instruction).map(|target| target as usize),
                held.get(&Register::RDI).copied(),
            ) {
                let offset_valid =
                    (MIN_CACHE_OFFSET as u64..MAX_CACHE_OFFSET as u64).contains(&offset);
                let lookup = lookups
                    .iter()
                    .copied()
                    .find(|&(start, _)| start == target as u64);
                if let (true, Some(lookup)) = (offset_valid, lookup) {
                    if let Some(flag) = flag_store(&instructions[index + 1..]) {
                        sites.push((lookup, slot, offset, flag));
                    }
                }
            }
            for register in [
                Register::RAX,
                Register::RCX,
                Register::RDX,
                Register::RSI,
                Register::RDI,
                Register::R8,
                Register::R9,
                Register::R10,
                Register::R11,
            ] {
                held.remove(&register);
            }
            continue;
        }
        let next = held_after(instruction, &held);
        for register in written_registers(&mut factory, instruction) {
            held.remove(&register);
        }
        if let Some((register, value)) = next {
            held.insert(register, value);
        }
    }
    sites.sort_unstable();
    sites.dedup();
    let (lookup, engine_slot, cache_offset, unknown_flag) = match sites[..] {
        [site] => site,
        [] => return Err("MarkUnknownEntries flags no looked-up record".to_owned()),
        _ => return Err("MarkUnknownEntries flags records of different lookups".to_owned()),
    };
    let (lookup, lookup_end) = lookup;
    let tree = decode_tree(
        64,
        code.address as usize,
        code.bytes,
        lookup as usize,
        (lookup_end - lookup) as usize,
    )
    .ok_or_else(|| format!("GetOrAddAppData at 0x{lookup:x} has no tree search"))?;
    Ok(AppInfoLookup {
        rebuild: mark as usize,
        get_app_info: lookup as usize,
        cache_offset: cache_offset as usize,
        engine_slot: Some(engine_slot as usize),
        tree,
        unknown_flag,
    })
}

/// The value `instruction` puts in a register, if it builds the cache pointer.
fn held_after(
    instruction: &Instruction,
    held: &std::collections::HashMap<Register, Held>,
) -> Option<(Register, Held)> {
    if instruction.op_count() != 2 || instruction.op0_kind() != OpKind::Register {
        return None;
    }
    let destination = instruction.op0_register().full_register();
    let constant = match instruction.op1_kind() {
        OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate8to32 => {
            Some(instruction.immediate(1))
        }
        _ => None,
    };
    if instruction.mnemonic() == Mnemonic::Mov && instruction.op0_register().size() >= 4 {
        if let Some(value) = constant {
            return Some((destination, Held::Constant(value)));
        }
    }
    if instruction.op0_register().size() != 8 {
        return None;
    }
    let memory = instruction.op1_kind() == OpKind::Memory;
    let plain = memory && instruction.memory_index() == Register::None;
    match instruction.mnemonic() {
        Mnemonic::Lea if instruction.is_ip_rel_memory_operand() => {
            Some((destination, Held::Slot(instruction.ip_rel_memory_address())))
        }
        Mnemonic::Mov if memory && instruction.is_ip_rel_memory_operand() => Some((
            destination,
            Held::Engine(instruction.ip_rel_memory_address()),
        )),
        Mnemonic::Mov if plain && instruction.memory_displacement64() == 0 => {
            match held.get(&instruction.memory_base()) {
                Some(&Held::Slot(slot)) => Some((destination, Held::Engine(slot))),
                _ => None,
            }
        }
        Mnemonic::Lea if plain => match held.get(&instruction.memory_base()) {
            Some(&Held::Engine(slot)) => Some((
                destination,
                Held::Cache(slot, instruction.memory_displacement64()),
            )),
            _ => None,
        },
        Mnemonic::Mov if instruction.op1_kind() == OpKind::Register => held
            .get(&instruction.op1_register())
            .map(|&value| (destination, value)),
        // `add engine, offset`, the offset an immediate or a constant register.
        Mnemonic::Add => {
            let offset = match instruction.op1_kind() {
                OpKind::Register => match held.get(&instruction.op1_register().full_register()) {
                    Some(&Held::Constant(value)) => value,
                    _ => return None,
                },
                _ => constant?,
            };
            match held.get(&destination) {
                Some(&Held::Engine(slot)) => Some((destination, Held::Cache(slot, offset))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// `mov byte [rax + flag], 1` within the first instructions after a call,
/// before anything else writes `rax`.
fn flag_store(after: &[Instruction]) -> Option<usize> {
    let mut factory = iced_x86::InstructionInfoFactory::new();
    for instruction in after.iter().take(FLAG_STORE_WINDOW) {
        if instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_base() == Register::RAX
            && instruction.memory_index() == Register::None
            && instruction.memory_size().size() == 1
            && is_immediate32(instruction, 1, 1)
        {
            let flag = instruction.memory_displacement64() as usize;
            return (flag < MAX_FIELD_OFFSET).then_some(flag);
        }
        if written_registers(&mut factory, instruction).contains(&Register::RAX) {
            return None;
        }
    }
    None
}

fn decode_window(
    bitness: u32,
    code_base: usize,
    code: &[u8],
    entry: usize,
    length: usize,
) -> Option<Vec<Instruction>> {
    let offset = entry.checked_sub(code_base)?;
    let window = code.get(offset..)?;
    let window = &window[..window.len().min(length)];
    Some(
        Decoder::with_ip(bitness, window, entry as u64, DecoderOptions::NONE)
            .into_iter()
            .take_while(|instruction| !instruction.is_invalid())
            .collect(),
    )
}

/// arm64 form of [`locate_by_scopes`]. The scope names are found through
/// ADRP-based string addresses and function bounds through the image's
/// function starts. GCC reaches the engine slot through the GOT; clang
/// addresses it directly.
pub mod arm64 {
    use super::{
        AppInfoLookup, TreeLayout, FLAG_STORE_WINDOW, GET_OR_ADD_SCOPE, MARK_UNKNOWN_SCOPE,
        MAX_CACHE_OFFSET, MAX_FIELD_OFFSET, MAX_STRIDE, MIN_CACHE_OFFSET,
    };
    use crate::arm64::{decode_at, trace, GotReader, Insn, Origin, ZR_OR_SP};
    use crate::code_search::{functions_containing, whole_string_offsets};
    use crate::function_starts::FunctionStarts;

    /// An ADRP is followed by the ADD that completes a string address within
    /// this many instructions.
    const ADRP_REACH: usize = 64;

    /// Offsets of the ADDs completing an `adrp; add` address of one of
    /// `targets`.
    fn address_references(code: &[u8], targets: &[usize]) -> Vec<usize> {
        let mut found = Vec::new();
        for offset in (0..code.len().saturating_sub(3)).step_by(4) {
            let word = u32::from_le_bytes([
                code[offset],
                code[offset + 1],
                code[offset + 2],
                code[offset + 3],
            ]);
            if word & 0x9F00_0000 != 0x9000_0000 {
                continue;
            }
            let Some(Insn::Adrp { rd, page }) = decode_at(code, offset) else {
                continue;
            };
            if !targets.iter().any(|&target| target as i64 & !0xFFF == page) {
                continue;
            }
            for next in (1..=ADRP_REACH).map(|step| offset + step * 4) {
                let Some(insn) = decode_at(code, next) else {
                    break;
                };
                if let Insn::AddImm { rn, imm, .. } = insn {
                    if rn == rd && targets.contains(&(page.wrapping_add(imm as i64) as usize)) {
                        found.push(next);
                        break;
                    }
                }
                if insn.written().contains(&Some(rd)) {
                    break;
                }
            }
        }
        found
    }

    /// Functions opening each scope, by the scope name's references.
    fn opening(code: &[u8], starts: &FunctionStarts<'_>, scope: &str) -> Vec<(usize, usize)> {
        functions_containing(
            address_references(code, &whole_string_offsets(code, scope)),
            |reference| {
                let (start, end) = starts.bounds(reference)?;
                Some((start, end.min(code.len())))
            },
        )
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Value {
        Constant(u64),
        /// The address a GOT entry holds: the global's slot.
        GotEntry(u64),
        Global(u64),
        Field(u64, u64),
    }

    /// A call whose first argument is `global + field`.
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    struct MemberCall {
        target: usize,
        slot: u64,
        field: u64,
    }

    /// Calls in `start..end` whose first argument is `global + field`, each
    /// with the byte offset of `strb #1` into the returned record that
    /// follows it. A linear walk: the loop reloads the engine right before
    /// each lookup.
    fn flagged_member_calls(
        code: &[u8],
        start: usize,
        end: usize,
        got: GotReader<'_>,
    ) -> Vec<(MemberCall, usize)> {
        let mut registers: [Option<Value>; 32] = [None; 32];
        let mut pending: Option<(MemberCall, usize)> = None;
        let mut flagged = Vec::new();
        for offset in (start..end.min(code.len())).step_by(4) {
            let Some(insn) = decode_at(code, offset) else {
                break;
            };
            let get = |register: u8| {
                (register != ZR_OR_SP)
                    .then(|| registers[usize::from(register)])
                    .flatten()
            };
            if let Some((call, remaining)) = pending.take() {
                match insn {
                    Insn::Store {
                        rt,
                        rn: 0,
                        offset,
                        size: 1,
                        simd: false,
                    } if get(rt) == Some(Value::Constant(1)) => {
                        if let Some(flag) = usize::try_from(offset)
                            .ok()
                            .filter(|&flag| flag < MAX_FIELD_OFFSET)
                        {
                            flagged.push((call, flag));
                        }
                    }
                    Insn::Bl { .. } | Insn::Blr { .. } | Insn::Ret | Insn::B { .. } => {}
                    _ if insn.written().contains(&Some(0)) => {}
                    _ if remaining > 1 => pending = Some((call, remaining - 1)),
                    _ => {}
                }
            }
            let update = match insn {
                Insn::Bl { target } => {
                    if let (Some(Value::Field(slot, field)), Ok(target)) =
                        (get(0), usize::try_from(target))
                    {
                        pending = Some((
                            MemberCall {
                                target,
                                slot,
                                field,
                            },
                            FLAG_STORE_WINDOW,
                        ));
                    }
                    registers[..=18].fill(None);
                    continue;
                }
                // Early exits sit before later blocks of the body.
                Insn::Ret => {
                    registers = [None; 32];
                    continue;
                }
                Insn::MovImm { rd, value } => Some((rd, Some(Value::Constant(value)))),
                Insn::Adrp { rd, page } => Some((rd, Some(Value::Constant(page as u64)))),
                Insn::MovReg { rd, rm } => Some((rd, get(rm))),
                Insn::AddImm { rd, rn, imm } if rn != ZR_OR_SP => Some((
                    rd,
                    match get(rn) {
                        Some(Value::Constant(base)) => {
                            Some(Value::Constant(base.wrapping_add(imm)))
                        }
                        Some(Value::Global(slot)) => Some(Value::Field(slot, imm)),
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
                    match (get(rn), get(rm)) {
                        (Some(Value::Global(slot)), Some(Value::Constant(field)))
                        | (Some(Value::Constant(field)), Some(Value::Global(slot))) => {
                            Some(Value::Field(slot, field))
                        }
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
                    match (get(rn), offset) {
                        (Some(Value::Constant(slot)), 0) => Some(Value::Global(slot)),
                        // `ldr x, [page, #entry]`: a GOT entry, holding the
                        // engine slot's address.
                        (Some(Value::Constant(page)), _) => {
                            usize::try_from(page.wrapping_add(offset as u64))
                                .ok()
                                .and_then(got)
                                .map(|slot| Value::GotEntry(slot as u64))
                        }
                        (Some(Value::GotEntry(slot)), 0) => Some(Value::Global(slot)),
                        _ => None,
                    },
                )),
                _ => None,
            };
            match update {
                Some((rd, value)) if rd != ZR_OR_SP => registers[usize::from(rd)] = value,
                Some(_) => {}
                None => {
                    for register in insn.written().into_iter().flatten() {
                        if register != ZR_OR_SP {
                            registers[usize::from(register)] = None;
                        }
                    }
                }
            }
        }
        flagged
    }

    /// The tree search of `GetOrAddAppData(cache, app_id)`: the root index
    /// (compared with -1) and the node array are cache fields; nodes are
    /// walked with a shifted index, keyed by a dword compared with the app
    /// ID, and hold the record pointer.
    fn decode_tree(code: &[u8], entry: usize, length: usize) -> Option<TreeLayout> {
        let steps = trace(code, entry, length);
        let steps = steps
            .iter()
            .filter(|step| step.reachable)
            .collect::<Vec<_>>();
        let from_cache =
            |step: &crate::arm64::Step, rn: u8| step.origin(rn) == Some(Origin::Argument(0));
        let root_index = steps.iter().position(|step| {
            matches!(step.insn, Insn::Load { rn, size: 4, simd: false, .. } if from_cache(step, rn))
        })?;
        let Insn::Load { offset: root, .. } = steps[root_index].insn else {
            return None;
        };
        if !steps
            .iter()
            .skip(root_index + 1)
            .take(2)
            .any(|step| matches!(step.insn, Insn::CmpImm { imm: -1, .. }))
        {
            return None;
        }
        let nodes_index = root_index
            + 1
            + steps[root_index + 1..].iter().position(|step| {
                matches!(step.insn, Insn::Load { rn, size: 8, simd: false, .. } if from_cache(step, rn))
            })?;
        let Insn::Load { offset: nodes, .. } = steps[nodes_index].insn else {
            return None;
        };
        let stride = steps[nodes_index..]
            .iter()
            .find_map(|step| match step.insn {
                Insn::AddReg { shift, .. } if shift > 0 => 1usize.checked_shl(shift.into()),
                Insn::Lsl { shift, .. } => 1usize.checked_shl(shift.into()),
                _ => None,
            })
            .filter(|&stride| stride <= MAX_STRIDE)?;
        let key_index = nodes_index
            + steps[nodes_index..].iter().position(|step| {
                matches!(step.insn, Insn::Load { offset, size: 4, simd: false, .. }
                    if offset > TreeLayout::RIGHT as i64)
            })?;
        let Insn::Load { offset: key, .. } = steps[key_index].insn else {
            return None;
        };
        let compares_app = steps[key_index..].iter().take(4).any(|step| {
            matches!(step.insn, Insn::CmpReg { rn, rm }
                if step.origin(rn) == Some(Origin::Argument(1))
                    || step.origin(rm) == Some(Origin::Argument(1)))
        });
        // The right child index, through `add #RIGHT` or (GCC) a load at it.
        let right_child = steps.iter().any(|step| match step.insn {
            Insn::AddImm { imm, .. } => imm == TreeLayout::RIGHT as u64,
            Insn::Load {
                offset,
                size: 4,
                simd: false,
                ..
            } => offset == TreeLayout::RIGHT as i64,
            _ => false,
        });
        // `ldr w, [nodes, index]` or, after adding the child offset, `ldr w, [x]`.
        let child_load = steps.iter().any(|step| {
            matches!(
                step.insn,
                Insn::LoadIndexed { size: 4, .. }
                    | Insn::Load {
                        offset: 0,
                        size: 4,
                        simd: false,
                        ..
                    }
            )
        });
        if !compares_app || !right_child || !child_load {
            return None;
        }
        let value = steps
            .iter()
            .skip(key_index + 1)
            .find_map(|step| match step.insn {
                Insn::Load {
                    offset,
                    size: 8,
                    simd: false,
                    ..
                } if offset >= key + 4 && (offset as usize) + 8 <= stride => Some(offset as usize),
                _ => None,
            })?;
        let (root, nodes, key) = (
            usize::try_from(root).ok()?,
            usize::try_from(nodes).ok()?,
            usize::try_from(key).ok()?,
        );
        (root != nodes && stride >= key + 4).then_some(TreeLayout {
            root,
            nodes,
            stride,
            key,
            value,
        })
    }

    /// Locate the app-info cache through `MarkUnknownEntries`, as
    /// [`super::locate_by_scopes`] does on x86-64. `starts` is the function
    /// table of `code`, which starts on a page boundary so ADRP pages line up
    /// with offsets into it.
    pub fn locate_by_scopes(
        code_base: usize,
        code: &[u8],
        starts: &FunctionStarts<'_>,
        got: GotReader<'_>,
    ) -> Result<AppInfoLookup, String> {
        let (mark, mark_end) = match opening(code, starts, MARK_UNKNOWN_SCOPE)[..] {
            [function] => function,
            ref found => {
                return Err(format!(
                    "{} functions open the {MARK_UNKNOWN_SCOPE} scope",
                    found.len()
                ))
            }
        };
        let lookups = opening(code, starts, GET_OR_ADD_SCOPE);
        let mut sites: Vec<((usize, usize), MemberCall, usize)> =
            flagged_member_calls(code, mark, mark_end, got)
                .into_iter()
                .filter(|(call, _)| {
                    (MIN_CACHE_OFFSET as u64..MAX_CACHE_OFFSET as u64).contains(&call.field)
                })
                .filter_map(|(call, flag)| {
                    let lookup = lookups
                        .iter()
                        .copied()
                        .find(|&(start, _)| start == call.target)?;
                    Some((lookup, call, flag))
                })
                .collect();
        sites.sort_unstable();
        sites.dedup();
        let ((lookup, lookup_end), call, unknown_flag) = match sites[..] {
            [site] => site,
            [] => return Err("MarkUnknownEntries flags no looked-up record".to_owned()),
            _ => return Err("MarkUnknownEntries flags records of different lookups".to_owned()),
        };
        let tree = decode_tree(code, lookup, lookup_end - lookup).ok_or_else(|| {
            format!(
                "GetOrAddAppData at 0x{:x} has no tree search",
                code_base + lookup
            )
        })?;
        Ok(AppInfoLookup {
            rebuild: code_base + mark,
            get_app_info: code_base + lookup,
            cache_offset: call.field as usize,
            engine_slot: Some(code_base.wrapping_add(call.slot as usize)),
            tree,
            unknown_flag,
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

        /// `MarkUnknownEntries` at 0x40 and `GetOrAddAppData` at 0xc0, with
        /// their scope names at 0x1000 and 0x1020. `engine` builds the cache
        /// pointer in x27 + x24 from the engine slot.
        fn image(engine: &[u32]) -> (Vec<u8>, FunctionStarts<'static>) {
            let mut words = vec![0xD503_201F; 0x10];
            // MarkUnknownEntries.
            words.extend([
                0xB000_0000, // adrp x0, +0x1000
                0x9100_0000, // add x0, x0, #0
                0x5280_0039, // mov w25, #1
            ]);
            words.extend_from_slice(engine);
            let call = (words.len() + 2) * 4;
            words.extend([
                0x8B18_0360, // add x0, x27, x24
                0x2A15_03E1, // mov w1, w21
                bl(call, 0xC0),
                0xB400_0060, // cbz x0, +0xc
                0xB940_0288, // ldr w8, [x20]
                0x3900_5019, // strb w25, [x0, #0x14]
                0xD65F_03C0, // ret
            ]);
            assert!(words.len() <= 0x30);
            words.resize(0x30, 0xD503_201F);
            // GetOrAddAppData(cache, app_id).
            words.extend([
                0xB000_0008, // adrp x8, +0x1000
                0x9100_8108, // add x8, x8, #0x20
                0xB940_280A, // ldr w10, [x0, #0x28]
                0x3100_055F, // cmn w10, #1
                0x5400_0140, // b.eq +0x28
                0xF940_2008, // ldr x8, [x0, #0x40]
                0x9100_1109, // add x9, x8, #4
                0x8B0A_150B, // add x11, x8, x10, lsl #5
                0xB940_116D, // ldr w13, [x11, #0x10]
                0x6B01_01BF, // cmp w13, w1
                0xB86A_698A, // ldr w10, [x12, x10]
                0xF940_0D60, // ldr x0, [x11, #0x18]
                0xD65F_03C0, // ret
            ]);
            let mut code = bytes(&words);
            code.resize(0x1000, 0);
            code.extend(b"MarkUnknownEntries\0");
            code.resize(0x1020, 0);
            code.extend(b"GetOrAddAppData\0");
            code.resize(0x2000, 0);
            (code, vec![0, 0x40, 0xC0, 0x100].into())
        }

        const TREE: TreeLayout = TreeLayout {
            root: 0x28,
            nodes: 0x40,
            stride: 0x20,
            key: 0x10,
            value: 0x18,
        };

        #[test]
        fn locates_a_directly_addressed_engine() {
            let (code, starts) = image(&[
                0xB000_0016, // adrp x22, +0x1000
                0x9132_A2D6, // add x22, x22, #0xca8
                0x5282_B918, // mov w24, #0x15c8
                0xF940_02DB, // ldr x27, [x22]
            ]);
            let lookup = locate_by_scopes(0x10_0000, &code, &starts, &|_| None).unwrap();
            assert_eq!(lookup.rebuild, 0x10_0040);
            assert_eq!(lookup.get_app_info, 0x10_00C0);
            assert_eq!(lookup.cache_offset, 0x15c8);
            assert_eq!(lookup.engine_slot, Some(0x10_1CA8));
            assert_eq!(lookup.tree, TREE);
            assert_eq!(lookup.unknown_flag, 0x14);
        }

        #[test]
        fn locates_an_engine_reached_through_the_got() {
            let (code, starts) = image(&[
                0xB000_0016, // adrp x22, +0x1000
                0xF947_FED6, // ldr x22, [x22, #0xff8]
                0xD282_8B18, // mov x24, #0x1458
                0xF940_02DB, // ldr x27, [x22]
            ]);
            let got = |entry: usize| (entry == 0x1FF8).then_some(0x1CA8);
            let lookup = locate_by_scopes(0, &code, &starts, &got).unwrap();
            assert_eq!(lookup.cache_offset, 0x1458);
            assert_eq!(lookup.engine_slot, Some(0x1CA8));
            assert_eq!(lookup.tree, TREE);
            assert_eq!(lookup.unknown_flag, 0x14);
        }

        #[test]
        fn requires_the_flag_store() {
            let (mut code, starts) = image(&[
                0xB000_0016, // adrp x22, +0x1000
                0x9132_A2D6, // add x22, x22, #0xca8
                0x5282_B918, // mov w24, #0x15c8
                0xF940_02DB, // ldr x27, [x22]
            ]);
            // strb w25 -> strb wzr.
            let store = code
                .chunks(4)
                .position(|word| word == &0x3900_5019u32.to_le_bytes()[..])
                .unwrap()
                * 4;
            code[store..store + 4].copy_from_slice(&0x3900_501Fu32.to_le_bytes());
            assert_eq!(
                locate_by_scopes(0, &code, &starts, &|_| None).unwrap_err(),
                "MarkUnknownEntries flags no looked-up record"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;
    use iced_x86::BlockEncoderOptions;

    const BASE: u64 = 0x10_0000;

    struct Assembled {
        code: Vec<u8>,
        remove: u64,
        rebuild: u64,
        lookup: u64,
    }

    /// Site-license removal, rebuild and the current x86_64 lookup shape.
    fn current64(cache_offset: i32) -> Assembled {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut remove = a.create_label();
        let mut rebuild = a.create_label();
        let mut notify = a.create_label();
        let mut block = a.create_label();
        let mut lookup = a.create_label();
        let mut other = a.create_label();
        let mut slot = a.create_label();
        let mut walk_left = a.create_label();
        let mut node = a.create_label();
        let mut found = a.create_label();
        let mut none = a.create_label();
        let mut empty = a.create_label();

        a.set_label(&mut remove).unwrap();
        a.push(rbx).unwrap();
        a.mov(rbx, rdi).unwrap();
        a.xor(edx, edx).unwrap();
        a.call(other).unwrap();
        a.mov(rdi, rbx).unwrap();
        a.call(rebuild).unwrap();
        a.mov(rdi, rbx).unwrap();
        a.call(notify).unwrap();
        a.mov(eax, 1).unwrap();
        a.pop(rbx).unwrap();
        a.ret().unwrap();

        a.set_label(&mut rebuild).unwrap();
        a.push(rbx).unwrap();
        a.call(other).unwrap();
        a.lea(rax, ptr(slot)).unwrap();
        a.mov(rax, qword_ptr(rax)).unwrap();
        a.lea(rbx, qword_ptr(rax + cache_offset)).unwrap();
        a.mov(rdi, rbx).unwrap();
        a.call(block).unwrap();
        a.mov(esi, ebp).unwrap();
        a.mov(rdi, rbx).unwrap();
        a.call(lookup).unwrap();
        a.pop(rbx).unwrap();
        a.ret().unwrap();

        a.set_label(&mut lookup).unwrap();
        a.movsxd(rax, dword_ptr(rdi + 0x28)).unwrap();
        a.cmp(eax, -1).unwrap();
        a.je(none).unwrap();
        a.mov(r8, qword_ptr(rdi + 0x40)).unwrap();
        a.jmp(node).unwrap();
        a.set_label(&mut walk_left).unwrap();
        a.movsxd(rax, dword_ptr(rdx)).unwrap();
        a.cmp(eax, -1).unwrap();
        a.je(none).unwrap();
        a.set_label(&mut node).unwrap();
        a.shl(rax, 5).unwrap();
        a.lea(rdx, qword_ptr(r8 + rax)).unwrap();
        a.mov(ecx, dword_ptr(rdx + 0x10)).unwrap();
        a.cmp(esi, ecx).unwrap();
        a.jb(walk_left).unwrap();
        a.jae(found).unwrap();
        a.movsxd(rax, dword_ptr(rdx + 4)).unwrap();
        a.cmp(eax, -1).unwrap();
        a.jne(node).unwrap();
        a.set_label(&mut none).unwrap();
        a.xor(eax, eax).unwrap();
        a.ret().unwrap();
        a.set_label(&mut found).unwrap();
        a.mov(rax, qword_ptr(r8 + rax + 0x18)).unwrap();
        a.test(rax, rax).unwrap();
        a.je(none).unwrap();
        a.mov(rdi, qword_ptr(empty)).unwrap();
        a.cmp(qword_ptr(rax + 0x20), rdi).unwrap();
        a.cmp(byte_ptr(rax + 0x14), 0).unwrap();
        a.jne(none).unwrap();
        a.ret().unwrap();

        a.set_label(&mut notify).unwrap();
        a.ret().unwrap();
        a.set_label(&mut block).unwrap();
        a.ret().unwrap();
        a.set_label(&mut other).unwrap();
        a.ret().unwrap();
        a.set_label(&mut slot).unwrap();
        a.dq(&[0]).unwrap();
        a.set_label(&mut empty).unwrap();
        a.dq(&[0]).unwrap();

        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        Assembled {
            remove: result.label_ip(&remove).unwrap(),
            rebuild: result.label_ip(&rebuild).unwrap(),
            lookup: result.label_ip(&lookup).unwrap(),
            code: result.inner.code_buffer,
        }
    }

    struct ScopeModule {
        code: Vec<u8>,
        data_start: u64,
        functions: Vec<(u64, u64)>,
        mark: u64,
        lookup: u64,
        slot: u64,
    }

    /// `MarkUnknownEntries`, the `GetOrAddAppData` it flags the result of, a
    /// second function opening that scope, and the scope names and engine slot.
    /// `apple` gives the Apple clang shapes: the cache offset hoisted into a
    /// register and added to the engine, and a lookup that selects the right
    /// child through `lea child, [nodes + 4]` and indexed loads.
    fn scope_module(flags_result: bool, apple: bool) -> ScopeModule {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut labels: Vec<CodeLabel> = (0..14).map(|_| a.create_label()).collect();
        let [mark, mark_end, lookup, lookup_end, other, other_end, profile, lock, mark_scope, get_scope, slot, data, none, done] =
            &mut labels[..]
        else {
            unreachable!()
        };
        let mut node = a.create_label();
        let mut walk_left = a.create_label();
        let mut found = a.create_label();
        let mut lookup_profile = a.create_label();

        a.set_label(mark).unwrap();
        a.push(rbx).unwrap();
        a.push(r12).unwrap();
        a.push(r13).unwrap();
        if apple {
            a.mov(r14d, 0x13d8).unwrap();
            a.lea(rax, ptr(*slot)).unwrap();
            a.mov(r13, qword_ptr(rax)).unwrap();
            a.add(r13, r14).unwrap();
        } else {
            a.lea(r12, ptr(*slot)).unwrap();
            a.mov(rax, qword_ptr(r12)).unwrap();
            a.lea(r13, qword_ptr(rax + 0x13d8)).unwrap();
        }
        a.mov(rdi, r13).unwrap();
        a.call(*lock).unwrap();
        a.mov(esi, ebx).unwrap();
        a.mov(rdi, r13).unwrap();
        a.call(*lookup).unwrap();
        a.test(rax, rax).unwrap();
        a.je(*done).unwrap();
        if flags_result {
            a.mov(byte_ptr(rax + 0x14), 1).unwrap();
        }
        a.set_label(done).unwrap();
        a.pop(r13).unwrap();
        a.pop(r12).unwrap();
        a.pop(rbx).unwrap();
        a.ret().unwrap();
        // The profiling scope is opened out of line, after the body.
        a.lea(rdi, ptr(*mark_scope)).unwrap();
        a.call(*profile).unwrap();
        a.jmp(*done).unwrap();
        a.set_label(mark_end).unwrap();
        a.int3().unwrap();

        a.set_label(lookup).unwrap();
        a.push(rbp).unwrap();
        a.mov(rbp, rdi).unwrap();
        if apple {
            let mut right = a.create_label();
            a.mov(edx, dword_ptr(rdi + 0x28)).unwrap();
            a.cmp(edx, -1).unwrap();
            a.je(*none).unwrap();
            a.mov(rax, qword_ptr(rdi + 0x40)).unwrap();
            a.lea(rcx, ptr(rax + 4)).unwrap();
            a.set_label(&mut node).unwrap();
            a.movsxd(rdx, edx).unwrap();
            a.shl(rdx, 5).unwrap();
            a.mov(rsi, rax).unwrap();
            a.cmp(dword_ptr(rax + rdx + 0x10), r14d).unwrap();
            a.ja(right).unwrap();
            a.mov(rsi, rcx).unwrap();
            a.jae(found).unwrap();
            a.set_label(&mut right).unwrap();
            a.mov(edx, dword_ptr(rsi + rdx)).unwrap();
            a.cmp(edx, -1).unwrap();
            a.jne(node).unwrap();
            a.jmp(*none).unwrap();
            a.set_label(&mut found).unwrap();
            a.mov(rax, qword_ptr(rax + rdx + 0x18)).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
            a.set_label(none).unwrap();
            a.xor(eax, eax).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
        } else {
            a.movsxd(rax, dword_ptr(rdi + 0x28)).unwrap();
            a.cmp(eax, -1).unwrap();
            a.je(*none).unwrap();
            a.mov(r8, qword_ptr(rbp + 0x40)).unwrap();
            a.jmp(node).unwrap();
            a.set_label(&mut walk_left).unwrap();
            a.movsxd(rax, dword_ptr(rdx)).unwrap();
            a.cmp(eax, -1).unwrap();
            a.je(*none).unwrap();
            a.set_label(&mut node).unwrap();
            a.shl(rax, 5).unwrap();
            a.lea(rdx, qword_ptr(r8 + rax)).unwrap();
            a.mov(ecx, dword_ptr(rdx + 0x10)).unwrap();
            a.cmp(esi, ecx).unwrap();
            a.jb(walk_left).unwrap();
            a.jae(found).unwrap();
            a.movsxd(rax, dword_ptr(rdx + 4)).unwrap();
            a.cmp(eax, -1).unwrap();
            a.jne(node).unwrap();
            a.set_label(none).unwrap();
            a.xor(eax, eax).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
            a.set_label(&mut found).unwrap();
            a.mov(rax, qword_ptr(r8 + rax + 0x18)).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
        }
        a.set_label(&mut lookup_profile).unwrap();
        a.lea(rdi, ptr(*get_scope)).unwrap();
        a.call(*profile).unwrap();
        a.jmp(*none).unwrap();
        a.set_label(lookup_end).unwrap();
        a.int3().unwrap();

        // Another function opening the same scope, whose result nobody flags.
        a.set_label(other).unwrap();
        a.lea(rdi, ptr(*get_scope)).unwrap();
        a.call(*profile).unwrap();
        a.xor(eax, eax).unwrap();
        a.ret().unwrap();
        a.set_label(other_end).unwrap();
        a.int3().unwrap();

        a.set_label(profile).unwrap();
        a.ret().unwrap();
        a.set_label(lock).unwrap();
        a.ret().unwrap();
        a.int3().unwrap();

        a.set_label(data).unwrap();
        a.db(b"\0").unwrap();
        a.set_label(mark_scope).unwrap();
        a.db(b"MarkUnknownEntries\0").unwrap();
        a.set_label(get_scope).unwrap();
        a.db(b"GetOrAddAppData\0").unwrap();
        a.set_label(slot).unwrap();
        a.dq(&[0]).unwrap();

        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let ip = |label: &CodeLabel| result.label_ip(label).unwrap();
        ScopeModule {
            data_start: ip(data),
            functions: vec![
                (ip(mark), ip(mark_end)),
                (ip(lookup), ip(lookup_end)),
                (ip(other), ip(other_end)),
            ],
            mark: ip(mark),
            lookup: ip(lookup),
            slot: ip(slot),
            code: result.inner.code_buffer,
        }
    }

    fn image(assembled: &ScopeModule) -> Image<'_> {
        let split = (assembled.data_start - BASE) as usize;
        let starts: Vec<u64> = assembled
            .functions
            .iter()
            .map(|&(start, _)| start)
            .collect();
        Image::x86_64_for_tests(
            &assembled.code[..split],
            BASE,
            &[(assembled.data_start, &assembled.code[split..])],
            &starts,
        )
    }

    #[test]
    fn scopes_locate_the_flagged_lookup_and_its_cache() {
        for apple in [false, true] {
            let assembled = scope_module(true, apple);
            let lookup = locate_by_scopes(&image(&assembled)).unwrap();
            assert_eq!(lookup.rebuild, assembled.mark as usize);
            assert_eq!(lookup.get_app_info, assembled.lookup as usize);
            assert_eq!(lookup.engine_slot, Some(assembled.slot as usize));
            assert_eq!(lookup.cache_offset, 0x13d8);
            assert_eq!(lookup.unknown_flag, 0x14);
            assert_eq!(
                lookup.tree,
                TreeLayout {
                    root: 0x28,
                    nodes: 0x40,
                    stride: 0x20,
                    key: 0x10,
                    value: 0x18,
                }
            );
        }
    }

    #[test]
    fn scopes_require_a_flagged_lookup() {
        let assembled = scope_module(false, false);
        let error = locate_by_scopes(&image(&assembled)).unwrap_err();
        assert!(error.contains("flags no looked-up record"), "{error}");
    }

    /// The i686 shape: 24-byte nodes, a byte flag read with `movzx`, and the
    /// cache operand built with `add`.
    fn current32() -> Assembled {
        let mut a = CodeAssembler::new(32).unwrap();
        let mut remove = a.create_label();
        let mut rebuild = a.create_label();
        let mut notify = a.create_label();
        let mut block = a.create_label();
        let mut lookup = a.create_label();
        let mut compare = a.create_label();
        let mut walk_left = a.create_label();
        let mut node = a.create_label();
        let mut found = a.create_label();
        let mut none = a.create_label();

        a.set_label(&mut remove).unwrap();
        a.push(ebx).unwrap();
        a.mov(ebx, dword_ptr(esp + 8)).unwrap();
        a.push(ebx).unwrap();
        a.call(rebuild).unwrap();
        a.mov(dword_ptr(esp), ebx).unwrap();
        a.call(notify).unwrap();
        a.add(esp, 4).unwrap();
        a.mov(eax, 1).unwrap();
        a.pop(ebx).unwrap();
        a.ret().unwrap();

        a.set_label(&mut rebuild).unwrap();
        a.push(esi).unwrap();
        a.mov(eax, dword_ptr(ebp - 0x98)).unwrap();
        a.mov(eax, dword_ptr(eax)).unwrap();
        a.mov(esi, eax).unwrap();
        a.add(esi, 0xf28).unwrap();
        a.push(esi).unwrap();
        a.call(block).unwrap();
        a.pop(ecx).unwrap();
        a.push(edi).unwrap();
        a.push(esi).unwrap();
        a.call(lookup).unwrap();
        a.add(esp, 8).unwrap();
        a.pop(esi).unwrap();
        a.ret().unwrap();

        a.set_label(&mut lookup).unwrap();
        a.push(esi).unwrap();
        a.push(ebx).unwrap();
        a.mov(ecx, dword_ptr(esp + 0xc)).unwrap();
        a.mov(edx, dword_ptr(esp + 0x10)).unwrap();
        a.mov(eax, dword_ptr(ecx + 0x1c)).unwrap();
        a.cmp(eax, -1).unwrap();
        a.je(none).unwrap();
        a.mov(ecx, dword_ptr(ecx + 0x30)).unwrap();
        a.jmp(node).unwrap();
        a.set_label(&mut walk_left).unwrap();
        a.mov(eax, dword_ptr(eax)).unwrap();
        a.cmp(eax, -1).unwrap();
        a.je(none).unwrap();
        a.set_label(&mut node).unwrap();
        a.lea(eax, dword_ptr(eax + eax * 2)).unwrap();
        a.lea(eax, dword_ptr(ecx + eax * 8)).unwrap();
        a.cmp(dword_ptr(eax + 0x10), edx).unwrap();
        a.ja(walk_left).unwrap();
        a.jae(found).unwrap();
        a.mov(eax, dword_ptr(eax + 4)).unwrap();
        a.cmp(eax, -1).unwrap();
        a.jne(node).unwrap();
        a.set_label(&mut none).unwrap();
        a.xor(esi, esi).unwrap();
        a.mov(eax, esi).unwrap();
        a.pop(ebx).unwrap();
        a.pop(esi).unwrap();
        a.ret().unwrap();
        a.set_label(&mut found).unwrap();
        a.mov(esi, dword_ptr(eax + 0x14)).unwrap();
        a.test(esi, esi).unwrap();
        a.je(none).unwrap();
        a.push(0x14).unwrap();
        a.lea(eax, dword_ptr(esi + 0x1c)).unwrap();
        a.push(eax).unwrap();
        a.call(compare).unwrap();
        a.movzx(edx, byte_ptr(esi + 0x10)).unwrap();
        a.add(esp, 8).unwrap();
        a.pop(ebx).unwrap();
        a.mov(eax, esi).unwrap();
        a.pop(esi).unwrap();
        a.ret().unwrap();

        a.set_label(&mut notify).unwrap();
        a.ret().unwrap();
        a.set_label(&mut block).unwrap();
        a.ret().unwrap();
        a.set_label(&mut compare).unwrap();
        a.ret().unwrap();

        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        Assembled {
            remove: result.label_ip(&remove).unwrap(),
            rebuild: result.label_ip(&rebuild).unwrap(),
            lookup: result.label_ip(&lookup).unwrap(),
            code: result.inner.code_buffer,
        }
    }

    #[test]
    fn decodes_the_x86_64_lookup() {
        let assembled = current64(0x13d8);
        let lookup = decode(
            64,
            BASE as usize,
            &assembled.code,
            assembled.remove as usize,
        )
        .expect("lookup decodes");
        assert_eq!(lookup.rebuild, assembled.rebuild as usize);
        assert_eq!(lookup.get_app_info, assembled.lookup as usize);
        assert_eq!(lookup.cache_offset, 0x13d8);
        assert!(lookup.engine_slot.is_some());
        assert_eq!(
            lookup.tree,
            TreeLayout {
                root: 0x28,
                nodes: 0x40,
                stride: 0x20,
                key: 0x10,
                value: 0x18,
            }
        );
        assert_eq!(lookup.unknown_flag, 0x14);
    }

    #[test]
    fn decodes_the_i686_lookup() {
        let assembled = current32();
        let lookup = decode(
            32,
            BASE as usize,
            &assembled.code,
            assembled.remove as usize,
        )
        .expect("lookup decodes");
        assert_eq!(lookup.rebuild, assembled.rebuild as usize);
        assert_eq!(lookup.get_app_info, assembled.lookup as usize);
        assert_eq!(lookup.cache_offset, 0xf28);
        assert_eq!(lookup.engine_slot, None);
        assert_eq!(
            lookup.tree,
            TreeLayout {
                root: 0x1c,
                nodes: 0x30,
                stride: 0x18,
                key: 0x10,
                value: 0x14,
            }
        );
        assert_eq!(lookup.unknown_flag, 0x10);
    }

    /// Older Apple clang builds form the child pointer from the node offset
    /// with `add node, nodes` and `add node, 4`.
    #[test]
    fn decodes_a_tree_whose_right_child_is_added() {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut walk = a.create_label();
        let mut right = a.create_label();
        let mut load = a.create_label();
        let mut found = a.create_label();
        let mut missing = a.create_label();
        a.mov(ecx, dword_ptr(rbx + 0x68)).unwrap();
        a.cmp(ecx, -1).unwrap();
        a.je(missing).unwrap();
        a.mov(rax, qword_ptr(rbx + 0x80)).unwrap();
        a.xor(r12d, r12d).unwrap();
        a.set_label(&mut walk).unwrap();
        a.movsxd(rcx, ecx).unwrap();
        a.shl(rcx, 5).unwrap();
        a.cmp(dword_ptr(rax + rcx + 0x10), r14d).unwrap();
        a.jbe(right).unwrap();
        a.add(rcx, rax).unwrap();
        a.jmp(load).unwrap();
        a.set_label(&mut right).unwrap();
        a.jae(found).unwrap();
        a.add(rcx, rax).unwrap();
        a.add(rcx, 4).unwrap();
        a.set_label(&mut load).unwrap();
        a.mov(ecx, dword_ptr(rcx)).unwrap();
        a.cmp(ecx, -1).unwrap();
        a.jne(walk).unwrap();
        let mut done = a.create_label();
        a.jmp(done).unwrap();
        a.set_label(&mut missing).unwrap();
        a.xor(r12d, r12d).unwrap();
        a.jmp(done).unwrap();
        a.set_label(&mut found).unwrap();
        a.mov(r12, qword_ptr(rax + rcx + 0x18)).unwrap();
        a.set_label(&mut done).unwrap();
        a.mov(rax, r12).unwrap();
        a.ret().unwrap();
        let code = a.assemble(BASE).unwrap();
        assert_eq!(
            decode_tree(64, BASE as usize, &code, BASE as usize, code.len()),
            Some(TreeLayout {
                root: 0x68,
                nodes: 0x80,
                stride: 0x20,
                key: 0x10,
                value: 0x18,
            })
        );
    }

    #[test]
    fn ignores_stack_arithmetic_next_to_the_cache_operand() {
        let mut a = CodeAssembler::new(64).unwrap();
        a.lea(rbx, qword_ptr(rax + 0x13d8)).unwrap();
        a.lea(rsi, qword_ptr(rsp + 0x120)).unwrap();
        a.add(rsp, 0x200).unwrap();
        let code = a.assemble(BASE).unwrap();
        let lookback: Vec<_> = Decoder::with_ip(64, &code, BASE, DecoderOptions::NONE)
            .into_iter()
            .collect();
        assert_eq!(cache_offset(&lookback), Some(0x13d8));
    }

    #[test]
    fn rejects_a_cache_operand_outside_the_engine_member_range() {
        let assembled = current64(0x40);
        assert!(decode(
            64,
            BASE as usize,
            &assembled.code,
            assembled.remove as usize
        )
        .is_err());
    }
}
