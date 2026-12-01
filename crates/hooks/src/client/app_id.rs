//! `IClientUtils::GetAppID` as answered to IPC callers.
//!
//! `CSteamEngine` implements `IClientUtils` as a secondary base, and the IPC
//! dispatcher reaches `GetAppID` only through that vtable entry. A game's
//! in-process networking takes its local AppId from this call and checks peer
//! relay certificates against it, so an avatared app reports its avatar here.

use core::ffi::c_void;
use std::collections::HashMap;
use std::sync::Mutex;

use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind, Register};
use tracing::{error, info, warn};
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_hook_engine::original::original_detour;

use crate::pattern_resolver::CodeRegion;

pub(crate) const GET_APP_ID_NAME: &str = "CSteamEngine::GetAppID";

pub(crate) type GetAppIdFn = unsafe extern "C" fn(*mut c_void) -> u32;

pub(crate) static mut GET_APP_ID_DETOUR: Option<Detour<GetAppIdFn>> = None;

/// Bytes decoded when checking the implementation's shape.
const SHAPE_SCAN: usize = 0x80;

/// Avatar reported for each real AppId, so each mapping is logged once.
static LOGGED: Mutex<Option<HashMap<u32, u32>>> = Mutex::new(None);

fn original_get_app_id() -> Option<GetAppIdFn> {
    // SAFETY: installation stores the detour before enabling it.
    unsafe { original_detour(GET_APP_ID_NAME, std::ptr::addr_of!(GET_APP_ID_DETOUR)) }
}

pub(crate) unsafe extern "C" fn hk_get_app_id(this: *mut c_void) -> u32 {
    let Some(original) = original_get_app_id() else {
        warn!("CSteamEngine::GetAppID original function is unavailable");
        return 0;
    };
    // SAFETY: forwarding the dispatcher's own object pointer.
    let real = unsafe { original(this) };
    if real == 0 {
        return real;
    }
    let runtime = super::install::runtime_snapshot();
    let presented = presented_app_id(real, &runtime.avatar_map);
    if presented != real {
        log_mapping(real, presented);
    }
    presented
}

fn presented_app_id(real: u32, avatar_map: &HashMap<AppId, AppId>) -> u32 {
    match vapor_forge_features::app_avatar::get_avatar(AppId(real), avatar_map) {
        Some(avatar) if avatar.0 != 0 => avatar.0,
        _ => real,
    }
}

fn log_mapping(real: u32, avatar: u32) {
    let mut logged = LOGGED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if logged.get_or_insert_with(HashMap::new).insert(real, avatar) != Some(avatar) {
        info!(real, avatar, "app-avatar: GetAppID reports avatar");
    }
}

/// Address of `CSteamEngine`'s `IClientUtils::GetAppID` implementation.
pub(crate) fn resolve_address(code: &CodeRegion) -> Option<usize> {
    let slots = crate::vtable_scan::slots_of("IClientUtils", "GetAppID");
    let [slot] = slots[..] else {
        error!(
            hook = GET_APP_ID_NAME,
            found = slots.len(),
            "IClientUtils::GetAppID slot lookup failed"
        );
        return None;
    };
    let Some(width) = crate::vtable_scan::interface_slot_count("IClientUtils") else {
        error!(
            hook = GET_APP_ID_NAME,
            "IClientUtils interface width unknown"
        );
        return None;
    };
    let candidates = crate::vtable_scan::class_method_candidates("CSteamEngine")
        .into_iter()
        .filter(|candidate| candidate.offset_to_top < 0)
        .collect::<Vec<_>>();
    let mut targets = candidates
        .iter()
        .filter(|candidate| candidate.slot == slot)
        .filter(|candidate| vtable_width(&candidates, candidate.vtable_va) == width)
        .map(|candidate| candidate.func_va)
        .collect::<Vec<_>>();
    targets.sort_unstable();
    targets.dedup();
    let [target] = targets[..] else {
        error!(
            hook = GET_APP_ID_NAME,
            slot,
            width,
            found = targets.len(),
            "CSteamEngine IClientUtils vtable did not give a unique GetAppID"
        );
        return None;
    };
    let shape_ok = target.checked_sub(code.base).is_some_and(|offset| {
        if cfg!(target_arch = "aarch64") {
            is_member_lookup_arm64(code.bytes, offset)
        } else {
            is_member_lookup(code.bytes, offset, bitness())
        }
    });
    if !shape_ok {
        error!(
            hook = GET_APP_ID_NAME,
            target = format_args!("0x{target:x}"),
            "CSteamEngine::GetAppID is not the expected member lookup"
        );
        return None;
    }
    info!(
        hook = GET_APP_ID_NAME,
        slot,
        target = format_args!("0x{target:x}"),
        "CSteamEngine::GetAppID resolved from vtable"
    );
    Some(target)
}

fn vtable_width(candidates: &[crate::vtable_scan::MethodCandidate], vtable_va: usize) -> usize {
    candidates
        .iter()
        .filter(|candidate| candidate.vtable_va == vtable_va)
        .map(|candidate| candidate.slot + 1)
        .max()
        .unwrap_or(0)
}

/// The arm64 entry is a `this`-adjusting thunk into the lookup the engine
/// also calls directly, so the hook stays on the entry and only the IPC
/// dispatcher's calls see the avatar. The thunk's target, or the entry when it
/// is not one, must be a leaf that reads through `this` and returns.
fn is_member_lookup_arm64(code: &[u8], offset: usize) -> bool {
    use vapor_forge_patterns::arm64::{trace, Insn, Origin};

    /// Fixed-width instructions make the lookup longer than on x86.
    const ARM64_SHAPE_SCAN: usize = 0x100;
    let target = vapor_forge_patterns::cuser_adapter::arm64::adapter_thunk_target(code, offset)
        .unwrap_or(offset);
    let steps = trace(code, target, ARM64_SHAPE_SCAN);
    let reachable = || steps.iter().filter(|step| step.reachable);
    let leaf = !reachable().any(|step| matches!(step.insn, Insn::Bl { .. } | Insn::Blr { .. }));
    let reads_this = reachable().any(|step| {
        matches!(step.insn, Insn::Load { rn, .. } if step.origin(rn) == Some(Origin::Argument(0)))
    });
    let returns = reachable().any(|step| matches!(step.insn, Insn::Ret));
    leaf && reads_this && returns
}

/// A leaf that reads through `this` and returns: no calls, and a return
/// within [`SHAPE_SCAN`] bytes. `this` is `rdi` on x64 and `[esp + 4]` on x86.
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn is_member_lookup(code: &[u8], offset: usize, bitness: u32) -> bool {
    let end = code.len().min(offset.saturating_add(SHAPE_SCAN));
    let Some(bytes) = code.get(offset..end) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(bitness, bytes, offset as u64, DecoderOptions::NONE);
    let mut reads_this = false;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return false;
        }
        match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall | FlowControl::Interrupt => {
                return false;
            }
            FlowControl::Return => return reads_this,
            _ => {}
        }
        reads_this |= (0..instruction.op_count()).any(|operand| {
            instruction.op_kind(operand) == OpKind::Memory
                && match bitness {
                    64 => instruction.memory_base() == Register::RDI,
                    _ => {
                        instruction.memory_base() == Register::ESP
                            && instruction.memory_displacement32() == 4
                    }
                }
        });
    }
    false
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
const fn bitness() -> u32 {
    if cfg!(target_pointer_width = "64") {
        64
    } else {
        32
    }
}

#[cfg(test)]
mod tests {
    use super::{is_member_lookup, is_member_lookup_arm64, presented_app_id};
    use iced_x86::code_asm::*;
    use std::collections::HashMap;
    use vapor_forge_config::AppId;

    #[test]
    fn avatared_apps_report_the_avatar() {
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);
        assert_eq!(presented_app_id(4_370_210, &map), 480);
        assert_eq!(presented_app_id(570, &map), 570);
    }

    fn assemble(bitness: u32, build: impl FnOnce(&mut CodeAssembler)) -> Vec<u8> {
        let mut asm = CodeAssembler::new(bitness).unwrap();
        build(&mut asm);
        asm.assemble(0).unwrap()
    }

    #[test]
    fn member_lookup_shape_x64() {
        let leaf = assemble(64, |a| {
            a.movsxd(rax, dword_ptr(rdi + 0x40)).unwrap();
            a.mov(esi, dword_ptr(rdi - 0x200)).unwrap();
            a.xor(eax, eax).unwrap();
            a.ret().unwrap();
        });
        assert!(is_member_lookup(&leaf, 0, 64));

        let calls = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x10)).unwrap();
            a.call(0x1000u64).unwrap();
            a.ret().unwrap();
        });
        assert!(!is_member_lookup(&calls, 0, 64));

        let no_this = assemble(64, |a| {
            a.xor(eax, eax).unwrap();
            a.ret().unwrap();
        });
        assert!(!is_member_lookup(&no_this, 0, 64));
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn member_lookup_shape_arm64() {
        // mov x8, #-0x12c8; add x0, x0, x8; b +0x10; nop
        let mut code = vec![0x9282_58E8, 0x8B08_0000, 0x1400_0004, 0xD503_201F];
        // Target at 0x18 after padding: ldr w8, [x0, #0x130]; ...; ret
        code.extend([0xD503_201F, 0xD503_201F]);
        let leaf = [0xB941_3008, 0xB940_1500, 0xD65F_03C0];
        let calls = [0xB941_3008, 0x9400_0000, 0xD65F_03C0];
        let mut thunk_to_leaf = code.clone();
        thunk_to_leaf.extend(leaf);
        assert!(is_member_lookup_arm64(&words(&thunk_to_leaf), 0));
        assert!(is_member_lookup_arm64(&words(&leaf), 0));
        let mut thunk_to_call = code;
        thunk_to_call.extend(calls);
        assert!(!is_member_lookup_arm64(&words(&thunk_to_call), 0));
        // ret without reading through `this`.
        assert!(!is_member_lookup_arm64(
            &words(&[0x5280_0000, 0xD65F_03C0]),
            0
        ));
    }

    #[test]
    fn member_lookup_shape_x86() {
        let leaf = assemble(32, |a| {
            a.mov(eax, dword_ptr(esp + 4)).unwrap();
            a.mov(eax, dword_ptr(eax + 0x10)).unwrap();
            a.ret().unwrap();
        });
        assert!(is_member_lookup(&leaf, 0, 32));
    }
}
