//! Resolution of `CUser` implementations behind IClientUser vtable entries.
//!
//! Steam exposes `IClientUser` as a secondary base of `CUser`, so a vtable
//! entry is usually a `this`-adjusting thunk that tail-jumps into the
//! implementation. The runtime hook installer and the offline pattern scan
//! share these helpers so both resolve and validate the same target.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, MemorySize, Mnemonic, OpKind, Register,
};

const THUNK_SCAN: usize = 0x20;
const IMPLEMENTATION_SCAN: usize = 0x80;

fn bounded(code: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = code.len().min(offset.checked_add(len)?);
    code.get(offset..end)
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32
            | OpKind::Immediate32to64
    )
}

/// A secondary-base thunk rewrites the object pointer before jumping: `sub rdi`
/// on x86_64, `sub dword [esp+4]` on x86.
fn adjusts_this(instruction: &Instruction) -> bool {
    match instruction.mnemonic() {
        Mnemonic::Sub | Mnemonic::Add => {
            let object_pointer = match instruction.op0_kind() {
                OpKind::Register => instruction.op0_register() == Register::RDI,
                OpKind::Memory => {
                    instruction.memory_base() == Register::ESP
                        && instruction.memory_displacement64() == 4
                }
                _ => false,
            };
            object_pointer && is_immediate(instruction.op1_kind())
        }
        Mnemonic::Lea => {
            instruction.op0_register() == Register::RDI
                && instruction.memory_base() == Register::RDI
        }
        _ => false,
    }
}

/// Offset of the implementation behind a `this`-adjusting adapter thunk at
/// `offset`, or `None` when the bytes there are not such a thunk.
pub fn adapter_thunk_target(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    bitness: u32,
) -> Option<usize> {
    let bytes = bounded(code, offset, THUNK_SCAN)?;
    let ip = text_vaddr.checked_add(offset as u64)?;
    let mut decoder = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
    let adjust = decoder.decode();
    if adjust.is_invalid() || !adjusts_this(&adjust) {
        return None;
    }
    let jump = decoder.decode();
    if jump.is_invalid()
        || jump.mnemonic() != Mnemonic::Jmp
        || jump.flow_control() != FlowControl::UnconditionalBranch
    {
        return None;
    }
    let target = usize::try_from(jump.near_branch_target().checked_sub(text_vaddr)?).ok()?;
    (target < code.len()).then_some(target)
}

/// `CUser::RequiresLegacyCDKey(AppId_t, bool *pbHasKey)` clears `*pbHasKey`
/// through a register before its first early return. That byte store is the
/// evidence that the out-parameter contract assumed by the hook still holds.
pub fn validate_requires_legacy_cdkey(code: &[u8], offset: usize, bitness: u32) -> bool {
    let Some(bytes) = bounded(code, offset, IMPLEMENTATION_SCAN) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(bitness, bytes, offset as u64, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return false;
        }
        let clears_flag = instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_size() == MemorySize::UInt8
            && instruction.memory_displacement64() == 0
            && !matches!(
                instruction.memory_base(),
                Register::None | Register::RSP | Register::RBP | Register::ESP | Register::EBP
            )
            && instruction.op1_kind() == OpKind::Immediate8
            && instruction.immediate8() == 0;
        if clears_flag {
            return true;
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
        ) {
            return false;
        }
    }
    false
}

/// Resolve the `CUser::RequiresLegacyCDKey` implementation behind the
/// IClientUser vtable entry at `offset`. The entry is either an adapter thunk
/// or the implementation itself; the result is validated either way.
pub fn resolve_requires_legacy_cdkey_implementation(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    bitness: u32,
) -> Option<usize> {
    let target = adapter_thunk_target(code, text_vaddr, offset, bitness).unwrap_or(offset);
    validate_requires_legacy_cdkey(code, target, bitness).then_some(target)
}

/// `CUser::GetSteamID` returns the account's CSteamID member and nothing else:
/// `mov rax, qword [rdi + disp]; ret` on x86_64. On x86 the result is written
/// through the hidden return pointer as two dword copies from adjacent
/// members, and `ret 4` pops that pointer. The hook relies on this shape for
/// its return convention and for the absence of side effects.
pub fn validate_get_steam_id(code: &[u8], offset: usize, bitness: u32) -> bool {
    let Some(bytes) = bounded(code, offset, THUNK_SCAN) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(bitness, bytes, offset as u64, DecoderOptions::NONE);
    match bitness {
        64 => validate_get_steam_id64(&mut decoder),
        32 => validate_get_steam_id32(&mut decoder),
        _ => false,
    }
}

fn validate_get_steam_id64(decoder: &mut Decoder<'_>) -> bool {
    let load = decoder.decode();
    let loads_member = !load.is_invalid()
        && load.mnemonic() == Mnemonic::Mov
        && load.op0_kind() == OpKind::Register
        && load.op0_register() == Register::RAX
        && load.op1_kind() == OpKind::Memory
        && load.memory_size() == MemorySize::UInt64
        && load.memory_base() == Register::RDI
        && load.memory_index() == Register::None;
    let ret = decoder.decode();
    loads_member && !ret.is_invalid() && ret.mnemonic() == Mnemonic::Ret && ret.op_count() == 0
}

fn validate_get_steam_id32(decoder: &mut Decoder<'_>) -> bool {
    let mut loads = Vec::new();
    let mut stores = Vec::new();
    let mut wide_load = None;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return false;
        }
        match instruction.flow_control() {
            FlowControl::Return => {
                let pops_result_pointer = instruction.op_count() == 1
                    && instruction.op0_kind() == OpKind::Immediate16
                    && instruction.immediate16() == 4;
                return pops_result_pointer && copies_steam_id32(&loads, &stores);
            }
            FlowControl::Next => {}
            _ => return false,
        }
        if instruction.mnemonic() == Mnemonic::Movq {
            if instruction.op0_kind() == OpKind::Register
                && instruction.op0_register().is_xmm()
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_size() == MemorySize::UInt64
                && instruction.memory_base().is_gpr32()
                && instruction.memory_base() != Register::ESP
                && instruction.memory_index() == Register::None
            {
                wide_load = Some((
                    instruction.op0_register(),
                    instruction.memory_base(),
                    instruction.memory_displacement32(),
                ));
                continue;
            }
            if let Some((register, base, member)) = wide_load {
                if instruction.op0_kind() == OpKind::Memory
                    && instruction.memory_size() == MemorySize::UInt64
                    && instruction.memory_base().is_gpr32()
                    && instruction.memory_base() != Register::ESP
                    && instruction.memory_index() == Register::None
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == register
                {
                    loads.extend([(base, member), (base, member.wrapping_add(4))]);
                    stores.extend([
                        (
                            instruction.memory_base(),
                            instruction.memory_displacement32(),
                        ),
                        (
                            instruction.memory_base(),
                            instruction.memory_displacement32().wrapping_add(4),
                        ),
                    ]);
                    wide_load = None;
                    continue;
                }
            }
            return false;
        }
        if wide_load.is_some_and(|(register, _, _)| instruction.op0_register() == register) {
            return false;
        }
        if instruction.mnemonic() != Mnemonic::Mov {
            continue;
        }
        let member = |base: Register| !matches!(base, Register::None | Register::ESP);
        if instruction.op1_kind() == OpKind::Memory
            && instruction.memory_size() == MemorySize::UInt32
            && member(instruction.memory_base())
            && instruction.memory_index() == Register::None
        {
            loads.push((
                instruction.memory_base(),
                instruction.memory_displacement32(),
            ));
        } else if instruction.op0_kind() == OpKind::Memory
            && instruction.memory_size() == MemorySize::UInt32
            && member(instruction.memory_base())
            && instruction.memory_index() == Register::None
        {
            stores.push((
                instruction.memory_base(),
                instruction.memory_displacement32(),
            ));
        }
    }
    false
}

/// Two loads from adjacent dwords of one object, stored to offsets 0 and 4 of
/// the result.
fn copies_steam_id32(loads: &[(Register, u32)], stores: &[(Register, u32)]) -> bool {
    let [(load_base_a, member_a), (load_base_b, member_b)] = loads else {
        return false;
    };
    let [(store_base_a, out_a), (store_base_b, out_b)] = stores else {
        return false;
    };
    let adjacent = member_a.wrapping_sub(*member_b) == 4 || member_b.wrapping_sub(*member_a) == 4;
    load_base_a == load_base_b
        && adjacent
        && store_base_a == store_base_b
        && store_base_a != load_base_a
        && (*out_a).min(*out_b) == 0
        && (*out_a).max(*out_b) == 4
}

/// Resolve the `CUser::GetSteamID` implementation behind the IClientUser
/// vtable entry at `offset`. Current builds read the member straight through
/// the adjusted `this`, so the entry is usually the implementation itself.
pub fn resolve_get_steam_id_implementation(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    bitness: u32,
) -> Option<usize> {
    let target = adapter_thunk_target(code, text_vaddr, offset, bitness).unwrap_or(offset);
    validate_get_steam_id(code, target, bitness).then_some(target)
}

fn has_seq(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

/// Whether `bytes` holds `prefix`, any four bytes, then `suffix`.
fn has_seq_around_dword(bytes: &[u8], prefix: &[u8], suffix: &[u8]) -> bool {
    let width = prefix.len() + 4 + suffix.len();
    bytes
        .windows(width)
        .any(|window| window.starts_with(prefix) && window.ends_with(suffix))
}

/// `CUser::GetAppOwnershipTicketExtendedData` looks the app's ticket up,
/// returns 0 when there is none, and compares the ticket's size, a dword of
/// the record found, with the caller's buffer size before copying: a call,
/// `test` of its result and a conditional jump, a load through the result and
/// a `cmp` of the loaded size followed by a signed branch.
pub fn validate_ticket_ext_data(code: &[u8], offset: usize, bitness: u32) -> bool {
    let Some(bytes) = bounded(code, offset, 0x100) else {
        return false;
    };
    let instructions: Vec<Instruction> =
        Decoder::with_ip(bitness, bytes, offset as u64, DecoderOptions::NONE)
            .into_iter()
            .take_while(|instruction| !instruction.is_invalid())
            .collect();
    let result = if bitness == 64 {
        Register::RAX
    } else {
        Register::EAX
    };
    // x86 callers pop the stack arguments right after the call.
    let pops_arguments = |instruction: &Instruction| {
        instruction.mnemonic() == Mnemonic::Add
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == Register::ESP
    };
    instructions.iter().enumerate().any(|(index, call)| {
        if call.flow_control() != FlowControl::Call {
            return false;
        }
        let after = &instructions[index + 1..];
        let after = match after.split_first() {
            Some((first, rest)) if pops_arguments(first) => rest,
            _ => after,
        };
        let [test, branch, rest @ ..] = after else {
            return false;
        };
        let rest = &rest[..rest.len().min(7)];
        let found = test.mnemonic() == Mnemonic::Test
            && test.op0_kind() == OpKind::Register
            && test.op0_register() == result
            && test.op1_kind() == OpKind::Register
            && test.op1_register() == result
            && branch.flow_control() == FlowControl::ConditionalBranch;
        found && compares_record_size(rest, result)
    })
}

/// A dword load through `record` followed by a `cmp` of the loaded register
/// and a signed conditional branch.
fn compares_record_size(instructions: &[Instruction], record: Register) -> bool {
    let Some((index, size)) = instructions.iter().enumerate().find_map(|(index, load)| {
        (matches!(load.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
            && load.op0_kind() == OpKind::Register
            && load.op1_kind() == OpKind::Memory
            && load.memory_base() == record
            && load.memory_index() == Register::None
            && (0x8..0x40).contains(&load.memory_displacement64()))
        .then(|| (index, load.op0_register().full_register32()))
    }) else {
        return false;
    };
    instructions[index + 1..].windows(2).any(|pair| {
        let [compare, branch] = pair else {
            return false;
        };
        compare.mnemonic() == Mnemonic::Cmp
            && (0..compare.op_count()).any(|operand| {
                compare.op_kind(operand) == OpKind::Register
                    && compare.op_register(operand).full_register32() == size
            })
            && matches!(
                branch.mnemonic(),
                Mnemonic::Jle | Mnemonic::Jg | Mnemonic::Jl | Mnemonic::Jge
            )
    })
}

/// `CUser::BUpdateAppOwnershipTicket(this, app, only_if_stale)` tests the
/// stale flag, compares the logon state with 4 and marks a request id unset
/// (-1). The state field moves with the `this` the function receives, so only
/// the comparison is pinned, not its offset.
pub fn validate_update_ticket(code: &[u8], offset: usize, bitness: u32) -> bool {
    if bitness == 64 {
        let Some(bytes) = bounded(code, offset, 0x330) else {
            return false;
        };
        // test dl, dl; cmp dword [rbx + disp], 4; mov dword [rsp + disp8], -1
        has_seq(bytes, &[0x84, 0xd2])
            && has_seq_around_dword(bytes, &[0x83, 0xbb], &[0x04])
            && bytes
                .windows(8)
                .any(|window| window.starts_with(&[0xc7, 0x44, 0x24]) && window[4..] == [0xff; 4])
    } else {
        let Some(bytes) = bounded(code, offset, 0x280) else {
            return false;
        };
        // cmp byte [ebp + 0x10], 0; mov dword [ebp + disp8], -1
        has_seq(bytes, &[0x80, 0x7d, 0x10, 0x00])
            && bytes
                .windows(7)
                .any(|window| window[..2] == [0xc7, 0x45] && window[3..] == [0xff; 4])
    }
}

/// `CUser::GetEncryptedAppTicket` looks the app up in the encrypted-ticket
/// map: it reads the map's root and storage, `distance` apart, then indexes
/// the node storage and takes the ticket payload.
pub fn validate_get_encrypted_ticket(code: &[u8], offset: usize, bitness: u32) -> bool {
    let Some(bytes) = bounded(code, offset, 0x160) else {
        return false;
    };
    if bitness != 64 {
        return reads_encrypted_ticket_map32(bytes, offset);
    }
    // movsxd rdx, [r13 + root]; mov rcx, [r13 + root + 0x18];
    // lea rdx, [rdx + rdx * 2]; shl rdx, 5; lea r13, [rdx + 0x20]
    let reachable = reachable_offsets(bytes, offset, bitness);
    ticket_map_reads(bytes, &[0x49, 0x63, 0x95], &[0x49, 0x8b, 0x8d], 0x18)
        .iter()
        .any(|(root, storage)| {
            ordered_reachable(
                bytes,
                &reachable,
                &[
                    root,
                    storage,
                    &[0x48, 0x8d, 0x14, 0x52, 0x48, 0xc1, 0xe2, 0x05],
                    &[0x4c, 0x8d, 0x6a, 0x20],
                ],
            )
        })
}

/// The x86 lookup reads the map's root and, 0x14 further, its storage
/// through one base register, then scales an index by the 0x44-byte node.
fn reads_encrypted_ticket_map32(bytes: &[u8], offset: usize) -> bool {
    let instructions: Vec<Instruction> =
        Decoder::with_ip(32, bytes, offset as u64, DecoderOptions::NONE)
            .into_iter()
            .take_while(|instruction| !instruction.is_invalid())
            .collect();
    let field_load = |instruction: &Instruction| {
        (instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Memory
            && instruction.memory_index() == Register::None
            && instruction.memory_base() != Register::ESP)
            .then(|| {
                (
                    instruction.memory_base(),
                    instruction.memory_displacement32(),
                )
            })
    };
    instructions.iter().enumerate().any(|(index, root)| {
        let Some((base, root)) =
            field_load(root).filter(|&(_, root)| (0x1000..0x10000).contains(&root))
        else {
            return false;
        };
        let rest = &instructions[index + 1..];
        let Some(storage) = rest
            .iter()
            .position(|load| field_load(load) == Some((base, root + 0x14)))
        else {
            return false;
        };
        rest[storage + 1..].iter().any(|scale| {
            scale.mnemonic() == Mnemonic::Imul
                && scale.op_count() == 3
                && scale.immediate32() == 0x44
        })
    })
}

/// The ticket check behind `IClientUser::IsUserSubscribedAppInTicket`
/// filters the ticket status with `and edx, ~2; cmp edx, 1` and returns the
/// license result 0, 1 or 2; it writes no `CUser` state.
pub fn validate_ticket_check(code: &[u8], offset: usize, bitness: u32) -> bool {
    let status_filter = [0x83, 0xe2, 0xfd, 0x83, 0xfa, 0x01];
    if bitness == 64 {
        let Some(bytes) = bounded(code, offset, 0x140) else {
            return false;
        };
        let old_returns = has_seq(bytes, &[0xbe, 0x02, 0x00, 0x00, 0x00])
            && has_seq(bytes, &[0xbe, 0x01, 0x00, 0x00, 0x00])
            && has_seq(bytes, &[0x31, 0xf6]);
        let current_returns = has_seq(bytes, &[0x41, 0xb8, 0x02, 0x00, 0x00, 0x00])
            && has_seq(bytes, &[0x41, 0xb8, 0x01, 0x00, 0x00, 0x00])
            && has_seq(bytes, &[0x45, 0x31, 0xc0]);
        has_seq(bytes, &status_filter)
            && (old_returns || current_returns)
            && !has_seq(bytes, &[0x41, 0x89, 0x95, 0x60, 0x1f, 0x00, 0x00])
    } else {
        let Some(bytes) = bounded(code, offset, 0x1f0) else {
            return false;
        };
        // mov dword [esp + disp8], result
        let stores_result = |value: u8| {
            bytes.windows(8).any(|window| {
                window[..3] == [0xc7, 0x44, 0x24] && window[4] == value && window[5..] == [0, 0, 0]
            })
        };
        has_seq(bytes, &status_filter)
            && [0u8, 1, 2].into_iter().all(stores_result)
            && !has_seq(bytes, &[0x89, 0x81, 0x84, 0x18, 0x00, 0x00])
    }
}

/// The encrypted-ticket map's root and storage reads, `distance` apart.
/// Builds move the map inside `CUser` but keep that distance, so each root
/// read found in the body yields the storage read that has to follow it.
fn ticket_map_reads(
    bytes: &[u8],
    root_prefix: &[u8],
    storage_prefix: &[u8],
    distance: u32,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let width = root_prefix.len() + 4;
    let mut roots = bytes
        .windows(width)
        .filter(|window| window.starts_with(root_prefix))
        .filter_map(|window| {
            let root = u32::from_le_bytes(window[root_prefix.len()..].try_into().ok()?);
            (0x1000..0x10000).contains(&root).then_some(root)
        })
        .collect::<Vec<_>>();
    roots.sort_unstable();
    roots.dedup();
    roots
        .into_iter()
        .map(|root| {
            (
                [root_prefix, &root.to_le_bytes()].concat(),
                [storage_prefix, &(root + distance).to_le_bytes()].concat(),
            )
        })
        .collect()
}

/// Whether `needles` occur in order, each at a reachable instruction.
fn ordered_reachable(
    bytes: &[u8],
    reachable: &std::collections::HashSet<usize>,
    needles: &[&[u8]],
) -> bool {
    let mut cursor = 0usize;
    for &needle in needles {
        let Some(position) = bytes
            .windows(needle.len())
            .enumerate()
            .skip(cursor)
            .find_map(|(position, window)| {
                (window == needle && reachable.contains(&position)).then_some(position)
            })
        else {
            return false;
        };
        cursor = position.saturating_add(needle.len());
    }
    true
}

/// Offsets into `bytes` of the instructions reachable from its start.
fn reachable_offsets(bytes: &[u8], ip: usize, bitness: u32) -> std::collections::HashSet<usize> {
    let mut pending = vec![0usize];
    let mut reachable = std::collections::HashSet::new();
    while let Some(offset) = pending.pop() {
        if offset >= bytes.len() || !reachable.insert(offset) {
            continue;
        }
        let mut decoder = Decoder::with_ip(
            bitness,
            &bytes[offset..],
            ip.saturating_add(offset) as u64,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        let next = offset.saturating_add(instruction.len());
        let branch = instruction
            .near_branch_target()
            .checked_sub(ip as u64)
            .and_then(|target| usize::try_from(target).ok())
            .filter(|&target| target < bytes.len());
        match instruction.flow_control() {
            FlowControl::Return | FlowControl::IndirectBranch => {}
            FlowControl::UnconditionalBranch => pending.extend(branch),
            FlowControl::ConditionalBranch => {
                pending.push(next);
                pending.extend(branch);
            }
            _ => pending.push(next),
        }
    }
    reachable
}

/// arm64 forms of the adapter resolution. A secondary-base thunk is
/// `mov xN, #-adjust; add x0, x0, xN; b implementation` (or `sub x0, x0,
/// #adjust; b implementation`).
pub mod arm64 {
    use crate::arm64::{decode_at, trace, Insn, Origin, ZR_OR_SP};

    const THUNK_SCAN: usize = 0x10;
    const IMPLEMENTATION_SCAN: usize = 0x80;

    /// The `this` adjustment at `offset` and the offset after it: `sub x0,
    /// x0, #adj`, or the adjustment in a scratch register, added negative
    /// (clang) or subtracted (GCC).
    fn this_adjustment(code: &[u8], offset: usize) -> Option<usize> {
        match decode_at(code, offset)? {
            Insn::SubImm { rd: 0, rn: 0, .. } => Some(offset + 4),
            Insn::MovImm { rd, value } if rd != 0 => match decode_at(code, offset + 4)? {
                Insn::AddReg {
                    rd: 0,
                    rn: 0,
                    rm,
                    shift: 0,
                } if rm == rd && (value as i64) < 0 => Some(offset + 8),
                Insn::SubReg {
                    rd: 0,
                    rn: 0,
                    rm,
                    shift: 0,
                } if rm == rd && (value as i64) > 0 => Some(offset + 8),
                _ => None,
            },
            _ => None,
        }
    }

    /// The implementation an IClientUser entry runs: the target of a
    /// `this`-adjusting thunk, or the entry itself where GCC emits the body
    /// there (adjusting `this` inside it, or not at all).
    fn implementation(code: &[u8], entry: usize) -> usize {
        adapter_thunk_target(code, entry).unwrap_or(entry)
    }

    /// Offset of the implementation behind a `this`-adjusting adapter thunk at
    /// `offset`, or `None` when the code there is not such a thunk.
    pub fn adapter_thunk_target(code: &[u8], offset: usize) -> Option<usize> {
        let jump = this_adjustment(code, offset)?;
        if jump >= offset + THUNK_SCAN {
            return None;
        }
        match decode_at(code, jump)? {
            Insn::B { target } => usize::try_from(target)
                .ok()
                .filter(|&target| target < code.len()),
            _ => None,
        }
    }

    /// `CUser::RequiresLegacyCDKey(this, app, has_key)` clears `*has_key`
    /// before it can return.
    pub fn validate_requires_legacy_cdkey(code: &[u8], offset: usize) -> bool {
        trace(code, offset, IMPLEMENTATION_SCAN)
            .iter()
            .filter(|step| step.reachable)
            .any(|step| {
                matches!(step.insn, Insn::Store { rt: ZR_OR_SP, rn, offset: 0, size: 1, simd: false }
                    if step.origin(rn) == Some(Origin::Argument(2)))
            })
    }

    /// `CUser::GetSteamID` returns one 64-bit member read through `this`:
    /// `ldr x0, [x0, #disp]; ret`, or with the secondary-base adjustment
    /// folded in, `mov xN, #disp; ldr x0, [x0, xN]; ret` (clang) or
    /// `mov xN, #adj; add x0, x0, xN; ldur x0, [x0, #disp]; ret` (GCC).
    pub fn validate_get_steam_id(code: &[u8], offset: usize) -> bool {
        let (load, ret) = match decode_at(code, offset) {
            Some(Insn::MovImm { rd, .. }) if rd != 0 => match decode_at(code, offset + 4) {
                Some(Insn::LoadIndexed {
                    rt: 0,
                    rn: 0,
                    rm,
                    size: 8,
                    ..
                }) if rm == rd => (true, offset + 8),
                Some(Insn::AddReg {
                    rd: 0,
                    rn: 0,
                    rm,
                    shift: 0,
                }) if rm == rd => match decode_at(code, offset + 8) {
                    Some(Insn::Load {
                        rt: 0,
                        rn: 0,
                        size: 8,
                        simd: false,
                        ..
                    }) => (true, offset + 12),
                    _ => (false, 0),
                },
                _ => (false, 0),
            },
            Some(Insn::Load {
                rt: 0,
                rn: 0,
                size: 8,
                simd: false,
                ..
            }) => (true, offset + 4),
            _ => (false, 0),
        };
        load && matches!(decode_at(code, ret), Some(Insn::Ret))
    }

    /// Resolve the `CUser::RequiresLegacyCDKey` implementation behind the
    /// IClientUser vtable entry at `offset`.
    pub fn resolve_requires_legacy_cdkey_implementation(
        code: &[u8],
        offset: usize,
    ) -> Option<usize> {
        let target = implementation(code, offset);
        validate_requires_legacy_cdkey(code, target).then_some(target)
    }

    /// Resolve the `CUser::GetSteamID` implementation behind the IClientUser
    /// vtable entry at `offset`.
    pub fn resolve_get_steam_id_implementation(code: &[u8], offset: usize) -> Option<usize> {
        let target = implementation(code, offset);
        validate_get_steam_id(code, target).then_some(target)
    }

    /// Entry argument `argument` copied into a callee-saved register.
    fn retains(steps: &[crate::arm64::Step], argument: u8) -> bool {
        steps.iter().filter(|step| step.reachable).any(|step| {
            matches!(step.insn, Insn::MovReg { rd, rm }
                if (19..=28).contains(&rd) && step.origin(rm) == Some(Origin::Argument(argument)))
        })
    }

    fn calls(steps: &[crate::arm64::Step]) -> impl Iterator<Item = (&crate::arm64::Step, usize)> {
        steps
            .iter()
            .filter(|step| step.reachable)
            .filter_map(|step| match step.insn {
                Insn::Bl { target } => usize::try_from(target).ok().map(|target| (step, target)),
                _ => None,
            })
    }

    /// `CUser::GetAppOwnershipTicketExtendedData(this, app, ticket, size,
    /// app_offset, steam_id_offset, signature_offset, signature_size)` behind
    /// the adapter thunk at `entry`: it keeps the buffer, its size and all
    /// four out-parameters.
    pub fn resolve_ticket_ext_data(code: &[u8], entry: usize) -> Option<usize> {
        let target = implementation(code, entry);
        validate_ticket_ext_data(code, target).then_some(target)
    }

    /// See [`resolve_ticket_ext_data`].
    pub fn validate_ticket_ext_data(code: &[u8], offset: usize) -> bool {
        let steps = trace(code, offset, 0x100);
        (2..=7).all(|argument| retains(&steps, argument))
    }

    /// `CUser::BUpdateAppOwnershipTicket(this, app, only_if_stale)` keeps the
    /// app and tests the stale flag.
    pub fn validate_update_ticket(code: &[u8], offset: usize) -> bool {
        let steps = trace(code, offset, 0x200);
        retains(&steps, 1) && tests_stale_flag(&steps)
    }

    fn tests_stale_flag(steps: &[crate::arm64::Step]) -> bool {
        steps.iter().filter(|step| step.reachable).any(|step| {
            matches!(step.insn, Insn::Cbz { rt, .. } | Insn::Tbz { rt, .. } | Insn::TstImm { rn: rt, .. }
                if step.origin(rt) == Some(Origin::Argument(2)))
        })
    }

    /// The ticket check behind `IClientUser::IsUserSubscribedAppInTicket`
    /// accepts a ticket status of 1 or 3, `and w, w, #~2; cmp w, #1` (GCC)
    /// or `orr w, w, #2; cmp w, #3` (clang), and returns the license result
    /// 1 or 2 (or 0).
    pub fn validate_ticket_check(code: &[u8], offset: usize) -> bool {
        let steps = trace(code, offset, 0x200);
        let reachable = || steps.iter().filter(|step| step.reachable);
        let filtered = reachable().filter_map(|step| match step.insn {
            Insn::AndImm { rd, imm, .. } if imm as u32 == !2 => Some((rd, 1)),
            Insn::OrrImm { rd, imm: 2, .. } => Some((rd, 3)),
            _ => None,
        });
        let status_filter = filtered.into_iter().any(|(status, accepted)| {
            reachable().any(
                |step| matches!(step.insn, Insn::CmpImm { rn, imm } if rn == status && imm == accepted),
            )
        });
        let returns = |value: u64| {
            reachable().any(
                |step| matches!(step.insn, Insn::MovImm { value: moved, .. } if moved == value),
            )
        };
        status_filter && returns(1) && returns(2)
    }

    /// `CUser::GetEncryptedAppTicket(this, ticket, max, used)` rejects a null
    /// `used` pointer first and keeps all three arguments.
    pub fn validate_get_encrypted_ticket(code: &[u8], offset: usize) -> bool {
        let steps = trace(code, offset, 0x100);
        let null_check = steps
            .iter()
            .filter(|step| step.reachable)
            .take(8)
            .any(|step| {
                matches!(step.insn, Insn::Cbz { rt, nonzero: false, .. }
                if step.origin(rt) == Some(Origin::Argument(3)))
            });
        null_check && (1..=3).all(|argument| retains(&steps, argument))
    }

    /// `CUser::BUpdateAppOwnershipTicket(this, app, only_if_stale)` behind the
    /// adapter thunk at `entry`: it tests the stale flag and asks
    /// `CUser::CheckAppOwnership` (at `check_ownership`) about the app, on
    /// macOS through a helper.
    pub fn resolve_update_ticket(
        code: &[u8],
        entry: usize,
        check_ownership: usize,
    ) -> Option<usize> {
        let target = implementation(code, entry);
        let steps = trace(code, target, 0x200);
        let tests_flag = tests_stale_flag(&steps);
        // Asks CheckAppOwnership directly or through a helper it passes
        // `(this, app)` to.
        let checks_ownership = calls(&steps).any(|(step, callee)| {
            callee == check_ownership
                || (step.origin(0) == Some(Origin::Argument(0))
                    && step.origin(1) == Some(Origin::Argument(1))
                    && calls(&trace(code, callee, 0x200))
                        .any(|(_, inner)| inner == check_ownership))
        });
        (retains(&steps, 1) && tests_flag && checks_ownership).then_some(target)
    }

    /// `CUser::GetEncryptedAppTicket(this, ticket, max, used)` behind the
    /// adapter thunk at `entry`: it rejects a null `used` pointer first and
    /// keeps all three arguments.
    pub fn resolve_get_encrypted_ticket(code: &[u8], entry: usize) -> Option<usize> {
        let target = implementation(code, entry);
        validate_get_encrypted_ticket(code, target).then_some(target)
    }

    /// `CUser::IsUserSubscribedAppInTicket(this, steam_id, app)` behind the
    /// adapter thunk at `entry` builds the caller's game ID on the stack and
    /// forwards to `(this, steam_id, &game_id, app)`; that callee is the hook
    /// target, as on x86_64.
    pub fn resolve_is_subscribed(code: &[u8], entry: usize) -> Option<usize> {
        let wrapper = implementation(code, entry);
        let steps = trace(code, wrapper, 0x100);
        let mut targets = calls(&steps)
            .filter(|(step, _)| {
                // `this`, or (GCC, wrapper body in the adapter) `this`
                // adjusted to the CUser.
                matches!(
                    step.origin(0),
                    Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
                ) && step.origin(1) == Some(Origin::Argument(1))
                    && step.origin(3) == Some(Origin::Argument(2))
                    && matches!(step.origin(2), Some(Origin::Stack(_)))
            })
            .map(|(_, target)| target)
            .collect::<Vec<_>>();
        targets.sort_unstable();
        targets.dedup();
        match targets.as_slice() {
            [target] if *target < code.len() => Some(*target),
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn code(words: &[u32]) -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        }

        // mov x8, #-0x1fb0; add x0, x0, x8; b +0x10
        const THUNK: [u32; 3] = [0x9283_F5E8, 0x8B08_0000, 0x1400_0004];

        #[test]
        fn follows_the_secondary_base_thunk() {
            let mut words = THUNK.to_vec();
            words.extend([0xD503_201F; 3]); // nop
            words.extend([0x3900_005F, 0xD65F_03C0]); // strb wzr, [x2]; ret
            let code = code(&words);
            assert_eq!(adapter_thunk_target(&code, 0), Some(0x18));
            assert_eq!(
                resolve_requires_legacy_cdkey_implementation(&code, 0),
                Some(0x18)
            );
        }

        #[test]
        fn follows_gcc_subtracting_thunks() {
            let mut words = vec![
                0xD283_F30D, // mov x13, #0x1f98
                0xCB0D_0000, // sub x0, x0, x13
                0x1400_0004, // b +0x10
            ];
            words.extend([0xD503_201F; 3]); // nop
            words.extend([0x3900_005F, 0xD65F_03C0]); // strb wzr, [x2]; ret
            assert_eq!(adapter_thunk_target(&code(&words), 0), Some(0x18));
        }

        #[test]
        fn takes_gcc_adapter_bodies_as_the_implementation() {
            // strb wzr, [x2]; ret
            let cdkey = code(&[0x3900_005F, 0xD65F_03C0]);
            assert_eq!(
                resolve_requires_legacy_cdkey_implementation(&cdkey, 0),
                Some(0)
            );
            // mov x1, #-0x1d48; add x0, x0, x1; ldur x0, [x0, #-0xe]; ret
            let steam_id = code(&[0x9283_A8E1, 0x8B01_0000, 0xF85F_2000, 0xD65F_03C0]);
            assert_eq!(resolve_get_steam_id_implementation(&steam_id, 0), Some(0));
        }

        #[test]
        fn rejects_a_cdkey_body_without_the_flag_clear() {
            let mut words = THUNK.to_vec();
            words.extend([0xD503_201F; 3]);
            words.extend([0x3900_003F, 0xD65F_03C0]); // strb wzr, [x1]; ret
            assert_eq!(
                resolve_requires_legacy_cdkey_implementation(&code(&words), 0),
                None
            );
        }

        #[test]
        fn accepts_both_steam_id_member_reads() {
            // mov x8, #-0x1d6e; ldr x0, [x0, x8]; ret
            let folded = code(&[0x9283_ADA8, 0xF868_6800, 0xD65F_03C0]);
            assert_eq!(resolve_get_steam_id_implementation(&folded, 0), Some(0));
            // ldr x0, [x0, #0x10]; ret
            let direct = code(&[0xF940_0800, 0xD65F_03C0]);
            assert_eq!(resolve_get_steam_id_implementation(&direct, 0), Some(0));
            // ldr x0, [x0, #0x10]; add x0, x0, #1; ret
            let extra = code(&[0xF940_0800, 0x9100_0400, 0xD65F_03C0]);
            assert_eq!(resolve_get_steam_id_implementation(&extra, 0), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        resolve_get_steam_id_implementation, resolve_requires_legacy_cdkey_implementation,
    };
    use iced_x86::code_asm::*;
    use iced_x86::BlockEncoderOptions;

    const TEXT_VADDR: u64 = 0x10_0000;
    const IMPL_OFFSET: usize = 0x40;

    // sub rdi, 0x1fd0
    const ADJUST_THIS_X64: &[u8] = &[0x48, 0x81, 0xef, 0xd0, 0x1f, 0x00, 0x00];
    // sub dword [esp + 4], 0x18d4
    const ADJUST_THIS_X86: &[u8] = &[0x81, 0x6c, 0x24, 0x04, 0xd4, 0x18, 0x00, 0x00];

    const IMPLEMENTATION_X64: &[u8] = &[
        0x41, 0x55, // push r13
        0x49, 0x89, 0xfd, // mov r13, rdi
        0x49, 0x89, 0xd4, // mov r12, rdx
        0xc6, 0x02, 0x00, // mov byte [rdx], 0
        0xc3, // ret
    ];
    const IMPLEMENTATION_X86: &[u8] = &[
        0x55, // push ebp
        0x8b, 0x44, 0x24, 0x0c, // mov eax, [esp + 0xc]
        0xc6, 0x00, 0x00, // mov byte [eax], 0
        0xc3, // ret
    ];
    const UNRELATED_X64: &[u8] = &[
        0x41, 0x55, // push r13
        0xc6, 0x44, 0x24, 0x24, 0x00, // mov byte [rsp + 0x24], 0
        0xc3, // ret
    ];
    const UNRELATED_X86: &[u8] = &[
        0x55, // push ebp
        0xc6, 0x44, 0x24, 0x10, 0x00, // mov byte [esp + 0x10], 0
        0xc3, // ret
    ];

    fn thunk_image(prefix: &[u8], implementation: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xcc; IMPL_OFFSET + implementation.len()];
        bytes[..prefix.len()].copy_from_slice(prefix);
        let opcode = prefix.len();
        bytes[opcode] = 0xe9;
        let displacement = IMPL_OFFSET as i32 - (opcode as i32 + 5);
        bytes[opcode + 1..opcode + 5].copy_from_slice(&displacement.to_le_bytes());
        bytes[IMPL_OFFSET..].copy_from_slice(implementation);
        bytes
    }

    #[test]
    fn resolves_x64_implementation_behind_thunk() {
        let code = thunk_image(ADJUST_THIS_X64, IMPLEMENTATION_X64);
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(&code, TEXT_VADDR, 0, 64),
            Some(IMPL_OFFSET)
        );
    }

    #[test]
    fn resolves_x86_implementation_behind_thunk() {
        let code = thunk_image(ADJUST_THIS_X86, IMPLEMENTATION_X86);
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(&code, TEXT_VADDR, 0, 32),
            Some(IMPL_OFFSET)
        );
    }

    #[test]
    fn accepts_direct_implementation_entry() {
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(IMPLEMENTATION_X64, TEXT_VADDR, 0, 64),
            Some(0)
        );
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(IMPLEMENTATION_X86, TEXT_VADDR, 0, 32),
            Some(0)
        );
    }

    #[test]
    fn rejects_implementation_without_flag_reset() {
        let code = thunk_image(ADJUST_THIS_X64, UNRELATED_X64);
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(&code, TEXT_VADDR, 0, 64),
            None
        );
        let code = thunk_image(ADJUST_THIS_X86, UNRELATED_X86);
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(&code, TEXT_VADDR, 0, 32),
            None
        );
    }

    fn assemble(
        bitness: u32,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(bitness).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(TEXT_VADDR).unwrap()
    }

    /// x86_64 secondary-base entry reading the member through the adjusted
    /// `this`.
    fn steam_id_member_read64() -> Vec<u8> {
        assemble(64, |a| {
            a.mov(rax, qword_ptr(rdi - 0x1d56))?;
            a.ret()
        })
    }

    /// i686 entry copying the member through the hidden result pointer.
    fn steam_id_sret_copy32(result_pop: u32, high: i32) -> Vec<u8> {
        assemble(32, |a| {
            a.push(ebx)?;
            a.mov(edx, dword_ptr(esp + 0x0c))?;
            a.mov(eax, dword_ptr(esp + 0x08))?;
            a.mov(ebx, dword_ptr(edx + high))?;
            a.mov(ecx, dword_ptr(edx - 0x1752))?;
            a.mov(dword_ptr(eax + 4), ebx)?;
            a.mov(dword_ptr(eax), ecx)?;
            a.pop(ebx)?;
            if result_pop == 0 {
                a.ret()
            } else {
                a.ret_1(result_pop)
            }
        })
    }

    #[test]
    fn get_steam_id_accepts_direct_member_read() {
        assert_eq!(
            resolve_get_steam_id_implementation(&steam_id_member_read64(), TEXT_VADDR, 0, 64),
            Some(0)
        );
        assert_eq!(
            resolve_get_steam_id_implementation(
                &steam_id_sret_copy32(4, -0x174e),
                TEXT_VADDR,
                0,
                32
            ),
            Some(0)
        );
    }

    #[test]
    fn get_steam_id_accepts_an_sse_copy_and_rejects_a_clobbered_value() {
        for (clobber, stack_write) in [(false, false), (true, false), (false, true)] {
            let code = assemble(32, |a| {
                a.mov(edx, dword_ptr(esp + 8))?;
                a.mov(eax, dword_ptr(esp + 4))?;
                a.movq(xmm0, qword_ptr(edx - 0x1756))?;
                if clobber {
                    a.pxor(xmm0, xmm0)?;
                }
                if stack_write {
                    a.movq(qword_ptr(esp), xmm0)?;
                } else {
                    a.movq(qword_ptr(eax), xmm0)?;
                }
                a.ret_1(4)
            });
            assert_eq!(
                resolve_get_steam_id_implementation(&code, TEXT_VADDR, 0, 32),
                (!clobber && !stack_write).then_some(0)
            );
        }
    }

    #[test]
    fn get_steam_id_follows_this_adjusting_thunk() {
        let implementation;
        let code = {
            let mut assembler = CodeAssembler::new(64).unwrap();
            let mut target = assembler.create_label();
            assembler.sub(rdi, 0x1fd0).unwrap();
            assembler.jmp(target).unwrap();
            assembler.int3().unwrap();
            assembler.set_label(&mut target).unwrap();
            assembler.mov(rax, qword_ptr(rdi + 0x27a)).unwrap();
            assembler.ret().unwrap();
            let result = assembler
                .assemble_options(
                    TEXT_VADDR,
                    BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
                )
                .unwrap();
            implementation = (result.label_ip(&target).unwrap() - TEXT_VADDR) as usize;
            result.inner.code_buffer
        };
        assert_ne!(implementation, 0);
        assert_eq!(
            resolve_get_steam_id_implementation(&code, TEXT_VADDR, 0, 64),
            Some(implementation)
        );
    }

    #[test]
    fn get_steam_id_rejects_other_shapes() {
        let narrow_read = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x27a))?;
            a.ret()
        });
        let side_effect = assemble(64, |a| {
            a.mov(rax, qword_ptr(rdi + 0x27a))?;
            a.mov(qword_ptr(rdi + 0x280), rax)?;
            a.ret()
        });
        assert_eq!(
            resolve_get_steam_id_implementation(&narrow_read, TEXT_VADDR, 0, 64),
            None
        );
        assert_eq!(
            resolve_get_steam_id_implementation(&side_effect, TEXT_VADDR, 0, 64),
            None
        );
        // Plain `ret` would leave the hidden result pointer on the stack.
        assert_eq!(
            resolve_get_steam_id_implementation(
                &steam_id_sret_copy32(0, -0x174e),
                TEXT_VADDR,
                0,
                32
            ),
            None
        );
        // The two halves must come from adjacent dwords.
        assert_eq!(
            resolve_get_steam_id_implementation(
                &steam_id_sret_copy32(4, -0x1740),
                TEXT_VADDR,
                0,
                32
            ),
            None
        );
    }

    #[test]
    fn rejects_thunk_leaving_the_code_region() {
        let mut code = thunk_image(ADJUST_THIS_X64, IMPLEMENTATION_X64);
        code.truncate(IMPL_OFFSET);
        assert_eq!(
            resolve_requires_legacy_cdkey_implementation(&code, TEXT_VADDR, 0, 64),
            None
        );
    }
}
