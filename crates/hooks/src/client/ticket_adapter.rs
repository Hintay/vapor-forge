//! The `CUser` implementations behind the `IClientUser` adapter entries of the
//! ticket hooks, resolved from the adapters' code on Linux and macOS. Windows
//! locates the implementations directly in its target table.

use crate::module_targets::CodeRegion;

use super::ticket::{IS_SUBSCRIBED_IN_TICKET_NAME, TICKET_EXT_DATA_NAME, UPDATE_TICKET_NAME};

/// `this_adjust` is the IClientUser secondary base offset inside `CUser`, the
/// negated offset-to-top of the vtable the entry came from. Builds move that
/// base (0x18d8, 0x18d4 and 0x18b0 on x86; 0x1fd0 and 0x1f88 on x86_64), so the
/// adapter checks take it from the vtable instead of a fixed list.
pub(crate) fn resolve_adapter_implementation(
    code: &crate::module_targets::CodeRegion,
    name: &str,
    entry: usize,
    check_ownership: Option<usize>,
    this_adjust: usize,
) -> Option<usize> {
    if cfg!(target_arch = "aarch64") {
        resolve_arm64_adapter_implementation(code, name, entry, check_ownership)
    } else {
        resolve_x86_adapter_implementation(code, name, entry, check_ownership, this_adjust)
    }
}

/// arm64 adapters are bare `this`-adjusting thunks; each hook goes on the
/// `CUser` implementation behind it, like the x86 hooks, after checking how
/// that implementation uses its arguments.
#[cfg(not(target_arch = "aarch64"))]
fn resolve_arm64_adapter_implementation(
    _code: &CodeRegion,
    _name: &str,
    _entry: usize,
    _check_ownership: Option<usize>,
) -> Option<usize> {
    None
}

/// arm64 adapters are bare `this`-adjusting thunks; each hook goes on the
/// `CUser` implementation behind it, like the x86 hooks, after checking how
/// that implementation uses its arguments.
#[cfg(target_arch = "aarch64")]
fn resolve_arm64_adapter_implementation(
    code: &CodeRegion,
    name: &str,
    entry: usize,
    check_ownership: Option<usize>,
) -> Option<usize> {
    use vapor_forge_patterns::cuser_adapter::arm64;

    if name == super::legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME {
        return super::legacy_cdkey::resolve_implementation(code, entry);
    }
    if name == super::user::CUSER_GET_STEAM_ID_NAME {
        return super::user::resolve_cuser_implementation(code, entry);
    }
    let offset = entry.checked_sub(code.base)?;
    let implementation = match name {
        TICKET_EXT_DATA_NAME => arm64::resolve_ticket_ext_data(code.bytes, offset),
        UPDATE_TICKET_NAME => {
            let check = check_ownership?.checked_sub(code.base)?;
            arm64::resolve_update_ticket(code.bytes, offset, check)
        }
        IS_SUBSCRIBED_IN_TICKET_NAME => arm64::resolve_is_subscribed(code.bytes, offset),
        super::eticket::GET_ENCRYPTED_NAME => {
            arm64::resolve_get_encrypted_ticket(code.bytes, offset)
        }
        _ => None,
    }?;
    code.base.checked_add(implementation)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn resolve_x86_adapter_implementation(
    code: &CodeRegion,
    name: &str,
    entry: usize,
    check_ownership: Option<usize>,
    this_adjust: usize,
) -> Option<usize> {
    if name == IS_SUBSCRIBED_IN_TICKET_NAME
        && !validate_is_subscribed_wrapper_abi(code, entry, this_adjust)
    {
        return None;
    }
    if name == super::eticket::GET_ENCRYPTED_NAME {
        return resolve_get_enc_implementation(code, entry, this_adjust);
    }
    if name == super::legacy_cdkey::REQUIRES_LEGACY_CDKEY_NAME {
        return super::legacy_cdkey::resolve_implementation(code, entry);
    }
    if name == super::user::CUSER_GET_STEAM_ID_NAME {
        return super::user::resolve_cuser_implementation(code, entry);
    }
    if name != IS_SUBSCRIBED_IN_TICKET_NAME
        && validate_direct_adapter_entry(code, name, entry, check_ownership, this_adjust)
    {
        return Some(entry);
    }
    let mut targets = direct_branch_targets(code, entry, 0x180)
        .into_iter()
        .filter(|&target| {
            validate_direct_adapter_entry(code, name, target, check_ownership, this_adjust)
        })
        .collect::<Vec<_>>();
    targets.sort_unstable();
    targets.dedup();
    if targets.len() == 1 {
        targets.first().copied()
    } else {
        None
    }
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn resolve_get_enc_implementation(
    code: &CodeRegion,
    entry: usize,
    this_adjust: usize,
) -> Option<usize> {
    let target = get_enc_thunk_target(code, entry, this_adjust)?;
    let offset = target.checked_sub(code.base)?;
    validate_get_enc(code.bytes, offset).then_some(target)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
/// Little-endian `this_adjust`, as the immediate of a `sub`.
fn adjust_imm(this_adjust: usize) -> [u8; 4] {
    (this_adjust as u32).to_le_bytes()
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
/// Little-endian `-this_adjust`, as the displacement of a `lea`.
#[cfg(target_pointer_width = "64")]
fn adjust_disp(this_adjust: usize) -> [u8; 4] {
    (this_adjust as u32).wrapping_neg().to_le_bytes()
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
/// `sub eax, this_adjust` (x86) or `lea rdi, [r12/rbx - this_adjust]`
/// (x86_64): the adapter rewriting the IClientUser pointer into `CUser`.
fn this_adjustments(this_adjust: usize) -> Vec<Vec<u8>> {
    #[cfg(target_pointer_width = "32")]
    {
        vec![[&[0x2d][..], &adjust_imm(this_adjust)].concat()]
    }
    #[cfg(target_pointer_width = "64")]
    {
        let disp = adjust_disp(this_adjust);
        vec![
            [&[0x49, 0x8d, 0xbc, 0x24][..], &disp].concat(),
            [&[0x48, 0x8d, 0xbb][..], &disp].concat(),
        ]
    }
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn has_this_adjustment(bytes: &[u8], this_adjust: usize) -> bool {
    this_adjustments(this_adjust)
        .iter()
        .any(|needle| has_seq(bytes, needle))
}

#[cfg(target_pointer_width = "32")]
fn get_enc_thunk_target(code: &CodeRegion, entry: usize, this_adjust: usize) -> Option<usize> {
    // sub dword [esp + 4], this_adjust
    let adjust_this = [&[0x81, 0x6c, 0x24, 0x04][..], &adjust_imm(this_adjust)].concat();
    relative_tail_jump_after(code, entry, &adjust_this)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
#[cfg(target_pointer_width = "64")]
fn get_enc_thunk_target(code: &CodeRegion, entry: usize, this_adjust: usize) -> Option<usize> {
    // sub rdi, this_adjust
    let adjust_this = [&[0x48, 0x81, 0xef][..], &adjust_imm(this_adjust)].concat();
    relative_tail_jump_after(code, entry, &adjust_this)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn relative_tail_jump_after(code: &CodeRegion, entry: usize, prefix: &[u8]) -> Option<usize> {
    let offset = entry.checked_sub(code.base)?;
    let jump = offset.checked_add(prefix.len())?;
    let bytes = code.bytes.get(offset..jump.checked_add(5)?)?;
    if !bytes.starts_with(prefix) || bytes.get(prefix.len()) != Some(&0xe9) {
        return None;
    }
    let displacement = i32::from_le_bytes(
        bytes
            .get(prefix.len() + 1..prefix.len() + 5)?
            .try_into()
            .ok()?,
    );
    let target = entry
        .checked_add(prefix.len() + 5)?
        .checked_add_signed(displacement as isize)?;
    (target >= code.base && target < code.base.checked_add(code.bytes.len())?).then_some(target)
}

#[cfg(target_pointer_width = "32")]
fn validate_is_subscribed_wrapper_abi(code: &CodeRegion, entry: usize, this_adjust: usize) -> bool {
    let Some(offset) = entry.checked_sub(code.base) else {
        return false;
    };
    let Some(bytes) = code
        .bytes
        .get(offset..code.bytes.len().min(offset.saturating_add(0x180)))
    else {
        return false;
    };
    // sub esi, this_adjust | sub eax, this_adjust
    let sub_esi = [&[0x81, 0xee][..], &adjust_imm(this_adjust)].concat();
    (has_seq(bytes, &sub_esi) || has_this_adjustment(bytes, this_adjust))
        && bytes
            .windows(4)
            .any(|window| window[0..3] == [0x8d, 0x44, 0x24])
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
#[cfg(target_pointer_width = "64")]
fn validate_is_subscribed_wrapper_abi(code: &CodeRegion, entry: usize, this_adjust: usize) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let Some(offset) = entry.checked_sub(code.base) else {
        return false;
    };
    let Some(bytes) = code
        .bytes
        .get(offset..code.bytes.len().min(offset.saturating_add(0x180)))
    else {
        return false;
    };
    let mut decoder = Decoder::with_ip(64, bytes, entry as u64, DecoderOptions::NONE);
    let mut app_id_aliases = std::collections::HashSet::from([Register::EDX]);
    let mut forwards_app_id = false;
    let mut constructs_game_id = false;
    let mut adjusts_this = false;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        if instruction.mnemonic() == Mnemonic::Mov && instruction.op0_kind() == OpKind::Register {
            let destination = instruction.op0_register();
            if instruction.op1_kind() == OpKind::Register
                && app_id_aliases.contains(&instruction.op1_register())
            {
                app_id_aliases.insert(destination);
            } else if destination != Register::ECX {
                app_id_aliases.remove(&destination);
            }
            if destination == Register::ECX
                && instruction.op1_kind() == OpKind::Register
                && app_id_aliases.contains(&instruction.op1_register())
            {
                forwards_app_id = true;
            }
        }
        if instruction.mnemonic() == Mnemonic::Lea
            && instruction.op0_register() == Register::RDX
            && instruction.memory_base() == Register::RSP
        {
            constructs_game_id = true;
        }
        if instruction.mnemonic() == Mnemonic::Lea
            && instruction.op0_register() == Register::RDI
            && instruction.memory_displacement64() as i64 == -(this_adjust as i64)
        {
            adjusts_this = true;
        }
    }
    forwards_app_id && constructs_game_id && adjusts_this
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
pub(crate) fn validate_direct_adapter_entry(
    code: &CodeRegion,
    name: &str,
    target: usize,
    check_ownership: Option<usize>,
    this_adjust: usize,
) -> bool {
    let Some(offset) = target.checked_sub(code.base) else {
        return false;
    };
    match name {
        TICKET_EXT_DATA_NAME => {
            validate_ticket_ext_data(code.bytes, offset, this_adjust)
                && ticket_ext_semantics_are_reachable(code, target, this_adjust)
        }
        UPDATE_TICKET_NAME => check_ownership
            .and_then(|address| address.checked_sub(code.base))
            .is_some_and(|check| validate_update_ticket(code.bytes, offset, check, this_adjust)),
        IS_SUBSCRIBED_IN_TICKET_NAME => validate_is_subscribed(code.bytes, offset),
        _ => false,
    }
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn ticket_ext_semantics_are_reachable(
    code: &CodeRegion,
    target: usize,
    this_adjust: usize,
) -> bool {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

    let Some(offset) = target.checked_sub(code.base) else {
        return false;
    };
    let Some(bytes) = code
        .bytes
        .get(offset..code.bytes.len().min(offset.saturating_add(0x160)))
    else {
        return false;
    };
    let reachable = reachable_instruction_offsets(bytes, target);
    let has_adjustment = this_adjustments(this_adjust).iter().any(|needle| {
        bytes
            .windows(needle.len())
            .enumerate()
            .any(|(index, window)| window == needle.as_slice() && reachable.contains(&index))
    });
    let bitness = if cfg!(target_pointer_width = "64") {
        64
    } else {
        32
    };
    let mut has_mode4 = false;
    let mut has_call_after_mode4 = false;
    let mut has_high_stack_argument = false;
    let mut register_self_tests = 0usize;
    for &offset in &reachable {
        let mut decoder = Decoder::with_ip(
            bitness,
            &bytes[offset..],
            target.saturating_add(offset) as u64,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        if bytes.get(offset..offset + 2) == Some(&[0x6a, 0x04]) {
            has_mode4 = true;
        }
        if instruction.flow_control() == FlowControl::Call
            && reachable.iter().any(|&push| {
                bytes.get(push..push + 2) == Some(&[0x6a, 0x04])
                    && offset > push
                    && offset <= push + 0x30
            })
        {
            has_call_after_mode4 = true;
        }
        if matches!(instruction.memory_base(), Register::RSP | Register::ESP) {
            has_high_stack_argument |=
                (0x30..=0x100).contains(&(instruction.memory_displacement64() as usize));
        }
        if instruction.mnemonic() == Mnemonic::Test
            && instruction.op0_kind() == OpKind::Register
            && instruction.op1_kind() == OpKind::Register
            && instruction.op0_register() == instruction.op1_register()
        {
            register_self_tests += 1;
        }
    }
    has_adjustment
        && has_mode4
        && has_call_after_mode4
        && has_high_stack_argument
        && register_self_tests >= 2
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn reachable_instruction_offsets(bytes: &[u8], ip: usize) -> std::collections::HashSet<usize> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl};

    let bitness = if cfg!(target_pointer_width = "64") {
        64
    } else {
        32
    };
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
        let branch_offset = instruction
            .near_branch_target()
            .checked_sub(ip as u64)
            .and_then(|target| usize::try_from(target).ok())
            .filter(|&target| target < bytes.len());
        match instruction.flow_control() {
            FlowControl::Return | FlowControl::IndirectBranch => {}
            FlowControl::UnconditionalBranch => {
                if let Some(target) = branch_offset {
                    pending.push(target);
                }
            }
            FlowControl::ConditionalBranch => {
                pending.push(next);
                if let Some(target) = branch_offset {
                    pending.push(target);
                }
            }
            _ => pending.push(next),
        }
    }
    reachable
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn direct_branch_targets(code: &CodeRegion, entry: usize, max_len: usize) -> Vec<usize> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl};

    let Some(offset) = entry.checked_sub(code.base) else {
        return Vec::new();
    };
    let Some(bytes) = code
        .bytes
        .get(offset..code.bytes.len().min(offset.saturating_add(max_len)))
    else {
        return Vec::new();
    };
    let bitness = if cfg!(target_pointer_width = "64") {
        64
    } else {
        32
    };
    let mut decoder = Decoder::with_ip(bitness, bytes, entry as u64, DecoderOptions::NONE);
    let mut targets = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::UnconditionalBranch
        ) {
            let target = instruction.near_branch_target() as usize;
            if target >= code.base && target < code.base.saturating_add(code.bytes.len()) {
                targets.push(target);
            }
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Return | FlowControl::UnconditionalBranch
        ) {
            break;
        }
    }
    targets
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn validate_ticket_ext_data(code: &[u8], offset: usize, this_adjust: usize) -> bool {
    let window = if cfg!(target_pointer_width = "64") {
        0x100
    } else {
        0x160
    };
    let Some(bytes) = bounded_tail(code, offset, window) else {
        return false;
    };
    has_seq(bytes, &[0x6a, 0x04])
        && has_this_adjustment(bytes, this_adjust)
        && has_call_after_mode4_push(bytes)
}

#[cfg(target_pointer_width = "32")]
fn validate_update_ticket(
    code: &[u8],
    offset: usize,
    check_ownership: usize,
    this_adjust: usize,
) -> bool {
    let Some(bytes) = bounded_tail(code, offset, 0x280) else {
        return false;
    };
    let receiver = has_this_adjustment(bytes, this_adjust)
        || has_seq(bytes, &[0x83, 0xb8, 0xf8, 0x00, 0x00, 0x00, 0x04]);
    has_seq(bytes, &[0x80, 0x7d, 0x10, 0x00])
        && bytes
            .windows(7)
            .any(|window| window[0] == 0xc7 && window[1] == 0x45 && window[3..] == [0xff; 4])
        && receiver
        && has_relative_call_to(code, offset, bytes.len(), check_ownership)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
#[cfg(target_pointer_width = "64")]
fn validate_update_ticket(
    code: &[u8],
    offset: usize,
    check_ownership: usize,
    _this_adjust: usize,
) -> bool {
    let Some(bytes) = bounded_tail(code, offset, 0x330) else {
        return false;
    };
    let old_shape = has_seq(bytes, &[0x83, 0xbb, 0xe8, 0x01, 0x00, 0x00, 0x04])
        && has_seq(bytes, &[0xc7, 0x44, 0x24, 0x70, 0xff, 0xff, 0xff, 0xff])
        && has_seq(bytes, &[0xb9, 0x06, 0x00, 0x00, 0x00]);
    let current_shape = has_seq(bytes, &[0x83, 0xbb, 0x18, 0xe2, 0xff, 0xff, 0x04])
        && has_seq(bytes, &[0xc7, 0x44, 0x24, 0x20, 0xff, 0xff, 0xff, 0xff])
        && has_seq(bytes, &[0xb9, 0x07, 0x00, 0x00, 0x00]);
    has_seq(bytes, &[0x84, 0xd2])
        && (old_shape || current_shape)
        && has_relative_call_to(code, offset, bytes.len(), check_ownership)
}

#[cfg(target_pointer_width = "32")]
fn validate_is_subscribed(code: &[u8], offset: usize) -> bool {
    let Some(bytes) = bounded_tail(code, offset, 0x1f0) else {
        return false;
    };
    let status_filter = has_seq(bytes, &[0x83, 0xe2, 0xfd, 0x83, 0xfa, 0x01]);
    status_filter
        && [0u8, 1, 2]
            .into_iter()
            .all(|value| x86_has_stack_return_code(bytes, value))
        && !has_seq(bytes, &[0x89, 0x81, 0x84, 0x18, 0x00, 0x00])
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
#[cfg(target_pointer_width = "64")]
fn validate_is_subscribed(code: &[u8], offset: usize) -> bool {
    let Some(bytes) = bounded_tail(code, offset, 0x140) else {
        return false;
    };
    let status_filter = has_seq(bytes, &[0x83, 0xe2, 0xfd, 0x83, 0xfa, 0x01]);
    let old_returns = has_seq(bytes, &[0xbe, 0x02, 0x00, 0x00, 0x00])
        && has_seq(bytes, &[0xbe, 0x01, 0x00, 0x00, 0x00])
        && has_seq(bytes, &[0x31, 0xf6]);
    let current_returns = has_seq(bytes, &[0x41, 0xb8, 0x02, 0x00, 0x00, 0x00])
        && has_seq(bytes, &[0x41, 0xb8, 0x01, 0x00, 0x00, 0x00])
        && has_seq(bytes, &[0x45, 0x31, 0xc0]);
    status_filter
        && (old_returns || current_returns)
        && !has_seq(bytes, &[0x41, 0x89, 0x95, 0x60, 0x1f, 0x00, 0x00])
}

#[cfg(target_pointer_width = "32")]
fn validate_get_enc(code: &[u8], offset: usize) -> bool {
    let Some(bytes) = bounded_tail(code, offset, 0x160) else {
        return false;
    };
    // mov edx, [edi + root]; mov ecx, [edi + root + 0x14]
    ticket_map_reads(bytes, &[0x8b, 0x97], &[0x8b, 0x8f], 0x14)
        .iter()
        .any(|(root, storage)| {
            ordered_reachable_sequences(
                bytes,
                offset,
                &[root, storage, &[0x6b, 0xd2, 0x44], &[0x8d, 0x7a, 0x18]],
            )
        })
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
#[cfg(target_pointer_width = "64")]
fn validate_get_enc(code: &[u8], offset: usize) -> bool {
    let Some(bytes) = bounded_tail(code, offset, 0x160) else {
        return false;
    };
    // movsxd rdx, [r13 + root]; mov rcx, [r13 + root + 0x18]
    ticket_map_reads(bytes, &[0x49, 0x63, 0x95], &[0x49, 0x8b, 0x8d], 0x18)
        .iter()
        .any(|(root, storage)| {
            ordered_reachable_sequences(
                bytes,
                offset,
                &[
                    root,
                    storage,
                    &[0x48, 0x8d, 0x14, 0x52, 0x48, 0xc1, 0xe2, 0x05],
                    &[0x4c, 0x8d, 0x6a, 0x20],
                ],
            )
        })
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
/// The encrypted-ticket map's root and storage reads, `distance` apart. Builds
/// move the map inside `CUser` (x86 0x4814, 0x4950, 0x49b0; x86_64 0x6140,
/// 0x62d0, 0x6370 so far) but keep that distance, so each root read found in
/// the body yields the storage read that has to follow it.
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

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn ordered_reachable_sequences(bytes: &[u8], ip: usize, needles: &[&[u8]]) -> bool {
    let reachable = reachable_instruction_offsets(bytes, ip);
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

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn bounded_tail(code: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    code.get(offset..code.len().min(offset.saturating_add(len)))
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn has_seq(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn has_call_after_mode4_push(bytes: &[u8]) -> bool {
    bytes.windows(2).enumerate().any(|(index, window)| {
        window == [0x6a, 0x04] && bytes[index + 2..bytes.len().min(index + 0x30)].contains(&0xe8)
    })
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn has_relative_call_to(
    code: &[u8],
    function_offset: usize,
    max_len: usize,
    target_offset: usize,
) -> bool {
    let end = code.len().min(function_offset.saturating_add(max_len));
    (function_offset..end.saturating_sub(4)).any(|cursor| {
        if code[cursor] != 0xe8 {
            return false;
        }
        let Some(displacement) = code
            .get(cursor + 1..cursor + 5)
            .and_then(|bytes| bytes.try_into().ok())
            .map(i32::from_le_bytes)
        else {
            return false;
        };
        cursor
            .checked_add(5)
            .map(|next| next.wrapping_add_signed(displacement as isize))
            == Some(target_offset)
    })
}

#[cfg(target_pointer_width = "32")]
fn x86_has_stack_return_code(bytes: &[u8], value: u8) -> bool {
    bytes.windows(8).any(|window| {
        window[0] == 0xc7
            && window[1] == 0x44
            && window[2] == 0x24
            && window[4] == value
            && window[5..8] == [0, 0, 0]
    })
}

#[cfg(test)]
mod eticket_lowering_tests {
    use super::{resolve_x86_adapter_implementation, validate_get_enc};
    use crate::module_targets::CodeRegion;

    const BASE: usize = 0x10_0000;
    const IMPL_OFFSET: usize = 0x80;

    fn body(chunks: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for chunk in chunks {
            bytes.extend_from_slice(chunk);
            bytes.extend_from_slice(&[0x90; 6]);
        }
        bytes.resize(0x180, 0x90);
        bytes
    }

    fn code_region(bytes: Vec<u8>) -> CodeRegion {
        CodeRegion {
            base: BASE,
            bytes: Box::leak(bytes.into_boxed_slice()),
        }
    }

    fn write_relative_branch(bytes: &mut [u8], opcode_offset: usize, target_offset: usize) {
        bytes[opcode_offset] = 0xe9;
        let next = opcode_offset + 5;
        let displacement = i32::try_from(target_offset as isize - next as isize).expect("rel32");
        bytes[opcode_offset + 1..opcode_offset + 5].copy_from_slice(&displacement.to_le_bytes());
    }

    fn get_thunk_region(prefix: &[u8], implementation: &[u8]) -> CodeRegion {
        let mut bytes = vec![0xcc; IMPL_OFFSET + implementation.len()];
        for entry in [0usize, 0x20] {
            bytes[entry..entry + prefix.len()].copy_from_slice(prefix);
            write_relative_branch(&mut bytes, entry + prefix.len(), IMPL_OFFSET);
        }
        bytes[IMPL_OFFSET..].copy_from_slice(implementation);
        code_region(bytes)
    }

    fn call_region(implementation: &[u8]) -> CodeRegion {
        let mut bytes = vec![0xcc; IMPL_OFFSET + implementation.len()];
        write_relative_branch(&mut bytes, 0, IMPL_OFFSET);
        bytes[0] = 0xe8;
        bytes[5] = 0xc3;
        bytes[IMPL_OFFSET..].copy_from_slice(implementation);
        code_region(bytes)
    }

    #[cfg(target_pointer_width = "64")]
    mod x64 {
        use super::{
            body, call_region, get_thunk_region, resolve_x86_adapter_implementation,
            validate_get_enc, BASE, IMPL_OFFSET,
        };

        const NODE_STRIDE: &[u8] = &[0x48, 0x8d, 0x14, 0x52, 0x48, 0xc1, 0xe2, 0x05];
        const TICKET_PAYLOAD: &[u8] = &[0x4c, 0x8d, 0x6a, 0x20];
        const GET_THUNK_ADJUST: &[u8] = &[0x48, 0x81, 0xef, 0xd0, 0x1f, 0x00, 0x00];
        const GET_THUNK_THIS_ADJUST: usize = 0x1fd0;

        fn public_get_body() -> Vec<u8> {
            body(&[
                &[0x49, 0x63, 0x95, 0xd0, 0x62, 0x00, 0x00],
                &[0x49, 0x8b, 0x8d, 0xe8, 0x62, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ])
        }

        #[test]
        fn get_enc_accepts_public_and_publicbeta_offsets() {
            let public = public_get_body();
            let publicbeta = body(&[
                &[0x49, 0x63, 0x95, 0x40, 0x61, 0x00, 0x00],
                &[0x49, 0x8b, 0x8d, 0x58, 0x61, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ]);
            assert!(validate_get_enc(&public, 0));
            assert!(validate_get_enc(&publicbeta, 0));
        }

        #[test]
        fn get_enc_follows_a_moved_map() {
            let moved = body(&[
                &[0x49, 0x63, 0x95, 0x70, 0x63, 0x00, 0x00],
                &[0x49, 0x8b, 0x8d, 0x88, 0x63, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ]);
            assert!(validate_get_enc(&moved, 0));
        }

        #[test]
        fn get_enc_rejects_cross_build_offset_pair() {
            // public root + publicbeta storage is not a real build; must reject.
            let mixed = body(&[
                &[0x49, 0x63, 0x95, 0xd0, 0x62, 0x00, 0x00],
                &[0x49, 0x8b, 0x8d, 0x58, 0x61, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ]);
            assert!(!validate_get_enc(&mixed, 0));
        }

        #[test]
        fn get_enc_rejects_missing_stride() {
            let bytes = body(&[
                &[0x49, 0x63, 0x95, 0xd0, 0x62, 0x00, 0x00],
                &[0x49, 0x8b, 0x8d, 0xe8, 0x62, 0x00, 0x00],
                TICKET_PAYLOAD,
            ]);
            assert!(!validate_get_enc(&bytes, 0));
        }

        #[test]
        fn get_enc_rejects_reordered_map_operations() {
            let bytes = body(&[
                NODE_STRIDE,
                &[0x49, 0x63, 0x95, 0xd0, 0x62, 0x00, 0x00],
                &[0x49, 0x8b, 0x8d, 0xe8, 0x62, 0x00, 0x00],
                TICKET_PAYLOAD,
            ]);
            assert!(!validate_get_enc(&bytes, 0));
        }

        #[test]
        fn get_resolver_accepts_only_adjusting_tail_thunk() {
            let implementation = public_get_body();
            let code = get_thunk_region(GET_THUNK_ADJUST, &implementation);
            assert_eq!(
                resolve_x86_adapter_implementation(
                    &code,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE,
                    None,
                    GET_THUNK_THIS_ADJUST,
                ),
                Some(BASE + IMPL_OFFSET)
            );
            assert_eq!(
                resolve_x86_adapter_implementation(
                    &code,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE + 0x20,
                    None,
                    GET_THUNK_THIS_ADJUST,
                ),
                Some(BASE + IMPL_OFFSET)
            );

            let call = call_region(&implementation);
            assert_eq!(
                resolve_x86_adapter_implementation(
                    &call,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE,
                    None,
                    GET_THUNK_THIS_ADJUST,
                ),
                None
            );
        }

        #[test]
        fn get_resolver_follows_the_vtable_adjustment() {
            // A build that moved the IClientUser base; the thunk subtracts the
            // vtable's offset-to-top, whatever it is.
            let implementation = public_get_body();
            let code =
                get_thunk_region(&[0x48, 0x81, 0xef, 0x88, 0x1f, 0x00, 0x00], &implementation);
            let resolve = |this_adjust| {
                resolve_x86_adapter_implementation(
                    &code,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE,
                    None,
                    this_adjust,
                )
            };
            assert_eq!(resolve(0x1f88), Some(BASE + IMPL_OFFSET));
            assert_eq!(resolve(GET_THUNK_THIS_ADJUST), None);
        }
    }

    #[cfg(target_pointer_width = "32")]
    mod x86 {
        use super::{
            body, call_region, get_thunk_region, resolve_x86_adapter_implementation,
            validate_get_enc, BASE, IMPL_OFFSET,
        };

        const NODE_STRIDE: &[u8] = &[0x6b, 0xd2, 0x44];
        const TICKET_PAYLOAD: &[u8] = &[0x8d, 0x7a, 0x18];
        const GET_THUNK_ADJUST: &[u8] = &[0x81, 0x6c, 0x24, 0x04, 0xd4, 0x18, 0x00, 0x00];
        const GET_THUNK_THIS_ADJUST: usize = 0x18d4;

        fn public_get_body() -> Vec<u8> {
            body(&[
                &[0x8b, 0x97, 0x50, 0x49, 0x00, 0x00],
                &[0x8b, 0x8f, 0x64, 0x49, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ])
        }

        #[test]
        fn get_enc_accepts_public_and_publicbeta_offsets() {
            let public = public_get_body();
            let publicbeta = body(&[
                &[0x8b, 0x97, 0x14, 0x48, 0x00, 0x00],
                &[0x8b, 0x8f, 0x28, 0x48, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ]);
            assert!(validate_get_enc(&public, 0));
            assert!(validate_get_enc(&publicbeta, 0));
        }

        #[test]
        fn get_enc_follows_a_moved_map() {
            let moved = body(&[
                &[0x8b, 0x97, 0xb0, 0x49, 0x00, 0x00],
                &[0x8b, 0x8f, 0xc4, 0x49, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ]);
            assert!(validate_get_enc(&moved, 0));
        }

        #[test]
        fn get_enc_rejects_cross_build_offset_pair() {
            let mixed = body(&[
                &[0x8b, 0x97, 0x50, 0x49, 0x00, 0x00],
                &[0x8b, 0x8f, 0x28, 0x48, 0x00, 0x00],
                NODE_STRIDE,
                TICKET_PAYLOAD,
            ]);
            assert!(!validate_get_enc(&mixed, 0));
        }

        #[test]
        fn get_enc_rejects_missing_stride() {
            let bytes = body(&[
                &[0x8b, 0x97, 0x50, 0x49, 0x00, 0x00],
                &[0x8b, 0x8f, 0x64, 0x49, 0x00, 0x00],
                TICKET_PAYLOAD,
            ]);
            assert!(!validate_get_enc(&bytes, 0));
        }

        #[test]
        fn get_enc_rejects_reordered_map_operations() {
            let bytes = body(&[
                NODE_STRIDE,
                &[0x8b, 0x97, 0x50, 0x49, 0x00, 0x00],
                &[0x8b, 0x8f, 0x64, 0x49, 0x00, 0x00],
                TICKET_PAYLOAD,
            ]);
            assert!(!validate_get_enc(&bytes, 0));
        }

        #[test]
        fn get_resolver_accepts_only_adjusting_tail_thunk() {
            let implementation = public_get_body();
            let code = get_thunk_region(GET_THUNK_ADJUST, &implementation);
            assert_eq!(
                resolve_x86_adapter_implementation(
                    &code,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE,
                    None,
                    GET_THUNK_THIS_ADJUST,
                ),
                Some(BASE + IMPL_OFFSET)
            );
            assert_eq!(
                resolve_x86_adapter_implementation(
                    &code,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE + 0x20,
                    None,
                    GET_THUNK_THIS_ADJUST,
                ),
                Some(BASE + IMPL_OFFSET)
            );

            let call = call_region(&implementation);
            assert_eq!(
                resolve_x86_adapter_implementation(
                    &call,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE,
                    None,
                    GET_THUNK_THIS_ADJUST,
                ),
                None
            );
        }

        #[test]
        fn get_resolver_follows_the_vtable_adjustment() {
            // A build that moved the IClientUser base; the thunk subtracts the
            // vtable's offset-to-top, whatever it is.
            let implementation = public_get_body();
            let code = get_thunk_region(
                &[0x81, 0x6c, 0x24, 0x04, 0xb0, 0x18, 0x00, 0x00],
                &implementation,
            );
            let resolve = |this_adjust| {
                resolve_x86_adapter_implementation(
                    &code,
                    super::super::super::eticket::GET_ENCRYPTED_NAME,
                    BASE,
                    None,
                    this_adjust,
                )
            };
            assert_eq!(resolve(0x18b0), Some(BASE + IMPL_OFFSET));
            assert_eq!(resolve(GET_THUNK_THIS_ADJUST), None);
        }
    }
}
