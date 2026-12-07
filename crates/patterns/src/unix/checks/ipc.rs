//! Validators of IPC proxy wrappers and of the interface methods the IPC
//! dispatcher reaches, for x86, x64 and arm64 builds.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

use super::Evidence;
use crate::arg_flow;
use crate::arm64::{self, Insn, Origin};
use crate::unix::vtable_scan::{
    config_store_uint64_wrapper_evidence, config_store_uint64_wrapper_evidence_arm64,
    ConfigStoreUint64Method, ElfClass,
};

/// Bytes read from a proxy wrapper, as when its method is named.
const WRAPPER_WINDOW: usize = 0x800;
/// Bytes read from an interface method for its arguments.
const ARGUMENT_WINDOW: usize = 0x400;
/// Bytes read from `GetAppID`, a short member lookup.
const LOOKUP_WINDOW: usize = 0x80;
/// Bytes read from `GetAppID` on arm64, where instructions are fixed-width.
const ARM64_LOOKUP_WINDOW: usize = 0x100;
/// Bytes read from a config-store wrapper for its ABI.
const CONFIG_STORE_WINDOW: usize = 0x240;

/// A steamclient check list for one x86 bitness, followed by the IPC
/// wrappers and interface methods.
macro_rules! with_ipc_checks_x86 {
    ($bits:literal; $($check:expr),* $(,)?) => {
        &[
            $($check,)*
            SemanticCheck::new(
                "IClientUserMap::GetSteamID",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientConfigStoreMap::GetUint64",
                |code, offset| {
                    $crate::unix::checks::ipc::config_store_x86(
                        $bits,
                        code,
                        offset,
                        $crate::unix::vtable_scan::ConfigStoreUint64Method::Get,
                    )
                },
                "store/key/value arguments + uint64 serialization",
            ),
            SemanticCheck::new(
                "IClientConfigStoreMap::SetUint64",
                |code, offset| {
                    $crate::unix::checks::ipc::config_store_x86(
                        $bits,
                        code,
                        offset,
                        $crate::unix::vtable_scan::ConfigStoreUint64Method::Set,
                    )
                },
                "store/key/value arguments + uint64 serialization",
            ),
            SemanticCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForApp",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientRemoteStorageMap::SetCloudEnabledForApp",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForAccount",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientAppManager::IsAppDlcInstalled",
                |code, offset| $crate::unix::checks::ipc::app_argument_x86($bits, code, offset),
                "reads the app id argument",
            ),
            SemanticCheck::new(
                "IClientAppManager::BIsDlcEnabled",
                |code, offset| $crate::unix::checks::ipc::app_argument_x86($bits, code, offset),
                "reads the app id argument",
            ),
            SemanticCheck::new(
                "CSteamEngine::GetAppID",
                |code, offset| $crate::unix::checks::ipc::member_lookup_x86($bits, code, offset),
                "leaf member lookup through this",
            ),
            SemanticCheck::new(
                "CUser::GetSteamID",
                |code, offset| $crate::unix::checks::ipc::get_steam_id_x86($bits, code, offset),
                "member copy + return",
            ),
            SemanticCheck::new(
                "IClientUser::RequiresLegacyCDKey",
                |code, offset| $crate::unix::checks::ipc::requires_legacy_cdkey_x86($bits, code, offset),
                "clears the has-key flag",
            ),
            SemanticCheck::new(
                "IClientUser::GetAppOwnershipTicketExtendedData",
                |code, offset| $crate::unix::checks::ipc::ticket_ext_data_x86($bits, code, offset),
                "ticket lookup + size check",
            ),
            SemanticCheck::new(
                "IClientUser::BUpdateAppOwnershipTicket",
                |code, offset| $crate::unix::checks::ipc::update_ticket_x86($bits, code, offset),
                "stale flag + logon state + unset request",
            ),
            SemanticCheck::new(
                "IClientUser::GetEncryptedAppTicket",
                |code, offset| $crate::unix::checks::ipc::get_encrypted_ticket_x86($bits, code, offset),
                "encrypted-ticket map lookup",
            ),
            SemanticCheck::new(
                "CUser::IsUserSubscribedAppInTicket",
                |code, offset| $crate::unix::checks::ipc::ticket_check_x86($bits, code, offset),
                "status filter + license results",
            ),
        ]
    };
}

/// An arm64 steamclient check list, followed by the IPC wrappers and
/// interface methods.
macro_rules! with_ipc_checks_arm64 {
    ($($check:expr),* $(,)?) => {
        &[
            $($check,)*
            SemanticCheck::new(
                "IClientUserMap::GetSteamID",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientConfigStoreMap::GetUint64",
                |code, offset| {
                    $crate::unix::checks::ipc::config_store_arm64(
                        code,
                        offset,
                        $crate::unix::vtable_scan::ConfigStoreUint64Method::Get,
                    )
                },
                "store/key/value arguments + uint64 serialization",
            ),
            SemanticCheck::new(
                "IClientConfigStoreMap::SetUint64",
                |code, offset| {
                    $crate::unix::checks::ipc::config_store_arm64(
                        code,
                        offset,
                        $crate::unix::vtable_scan::ConfigStoreUint64Method::Set,
                    )
                },
                "store/key/value arguments + uint64 serialization",
            ),
            SemanticCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForApp",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientRemoteStorageMap::SetCloudEnabledForApp",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForAccount",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            SemanticCheck::new(
                "IClientAppManager::IsAppDlcInstalled",
                $crate::unix::checks::ipc::app_argument_arm64,
                "reads the app id argument",
            ),
            SemanticCheck::new(
                "IClientAppManager::BIsDlcEnabled",
                $crate::unix::checks::ipc::app_argument_arm64,
                "reads the app id argument",
            ),
            SemanticCheck::new(
                "CSteamEngine::GetAppID",
                $crate::unix::checks::ipc::member_lookup_arm64,
                "leaf member lookup through this",
            ),
            SemanticCheck::new(
                "CUser::GetSteamID",
                $crate::unix::checks::ipc::get_steam_id_arm64,
                "member copy + return",
            ),
            SemanticCheck::new(
                "IClientUser::RequiresLegacyCDKey",
                $crate::unix::checks::ipc::requires_legacy_cdkey_arm64,
                "clears the has-key flag",
            ),
            SemanticCheck::new(
                "IClientUser::GetAppOwnershipTicketExtendedData",
                $crate::unix::checks::ipc::ticket_ext_data_arm64,
                "keeps the buffer and out-parameters",
            ),
            SemanticCheck::new(
                "IClientUser::BUpdateAppOwnershipTicket",
                $crate::unix::checks::ipc::update_ticket_arm64,
                "keeps the app + tests the stale flag",
            ),
            SemanticCheck::new(
                "IClientUser::GetEncryptedAppTicket",
                $crate::unix::checks::ipc::get_encrypted_ticket_arm64,
                "null check + keeps the arguments",
            ),
            SemanticCheck::new(
                "CUser::IsUserSubscribedAppInTicket",
                $crate::unix::checks::ipc::ticket_check_arm64,
                "status filter + license results",
            ),
        ]
    };
}

/// A proxy wrapper reads `this` (the IPC object) and, before it returns,
/// stores the method's 32-bit hash and calls into the serializer.
pub(crate) fn proxy_wrapper_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = code.get(offset..code.len().min(offset.saturating_add(WRAPPER_WINDOW)))?;
    let mut hash = false;
    let mut calls = false;
    for instruction in Decoder::with_ip(bits, bytes, offset as u64, DecoderOptions::NONE) {
        if instruction.is_invalid() {
            break;
        }
        match instruction.flow_control() {
            FlowControl::Return => break,
            FlowControl::Call | FlowControl::IndirectCall => calls = true,
            _ => {}
        }
        hash |= instruction.mnemonic() == Mnemonic::Mov
            && (0..instruction.op_count()).any(|operand| {
                matches!(
                    instruction.op_kind(operand),
                    OpKind::Immediate32 | OpKind::Immediate32to64
                ) && instruction.immediate(operand) as u32 > 0xFFFF
            });
    }
    let reads_this = arg_flow::trace(bits, code, offset, WRAPPER_WINDOW)
        .arguments_read
        .contains(&0);
    Some(Evidence::required([
        ("this read", reads_this),
        ("method hash", hash),
        ("serializing call", calls),
    ]))
}

pub(crate) fn proxy_wrapper_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let mut hash = false;
    let mut calls = false;
    for step in arm64::trace(code, offset, WRAPPER_WINDOW) {
        if !step.reachable {
            continue;
        }
        if matches!(step.insn, Insn::Ret) {
            break;
        }
        calls |= step.insn.is_call();
        // MOVK w, #imm16, lsl #16 completes a 32-bit constant.
        hash |= matches!(step.insn, Insn::Movk { shift: 16, .. });
    }
    let reads_this = arm64::arguments_read(code, offset, WRAPPER_WINDOW).contains(&0);
    Some(Evidence::required([
        ("this read", reads_this),
        ("method hash", hash),
        ("serializing call", calls),
    ]))
}

pub(crate) fn config_store_x86(
    bits: u32,
    code: &[u8],
    offset: usize,
    method: ConfigStoreUint64Method,
) -> Option<Evidence> {
    let bytes = code.get(offset..code.len().min(offset.saturating_add(CONFIG_STORE_WINDOW)))?;
    let class = if bits == 64 {
        ElfClass::Elf64
    } else {
        ElfClass::Elf32
    };
    let complete = config_store_uint64_wrapper_evidence(bytes, class, method).is_complete();
    Some(Evidence::required([("config-store uint64 ABI", complete)]))
}

pub(crate) fn config_store_arm64(
    code: &[u8],
    offset: usize,
    method: ConfigStoreUint64Method,
) -> Option<Evidence> {
    let bytes = code.get(offset..code.len().min(offset.saturating_add(CONFIG_STORE_WINDOW)))?;
    let complete = config_store_uint64_wrapper_evidence_arm64(bytes, method).is_complete();
    Some(Evidence::required([("config-store uint64 ABI", complete)]))
}

/// The DLC checks take `(this, app id, …)`. i686 builds that keep a frame
/// pointer read the app id at `[ebp + 0xc]`, where argument tracing does not
/// follow it.
pub(crate) fn app_argument_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let traced = arg_flow::trace(bits, code, offset, ARGUMENT_WINDOW)
        .arguments_read
        .contains(&1);
    let framed = bits == 32 && {
        let bytes = code.get(offset..code.len().min(offset.saturating_add(ARGUMENT_WINDOW)))?;
        Decoder::with_ip(32, bytes, offset as u64, DecoderOptions::NONE)
            .into_iter()
            .take_while(|instruction| !instruction.is_invalid())
            .any(|instruction| {
                (0..instruction.op_count()).any(|operand| {
                    instruction.op_kind(operand) == OpKind::Memory
                        && instruction.memory_base() == Register::EBP
                        && instruction.memory_index() == Register::None
                        && instruction.memory_displacement32() == 0xC
                })
            })
    };
    Some(Evidence::required([("app id argument", traced || framed)]))
}

pub(crate) fn app_argument_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let read = arm64::arguments_read(code, offset, ARGUMENT_WINDOW).contains(&1);
    Some(Evidence::required([("app id argument", read)]))
}

/// A leaf that reads through `this` and returns: no calls, and a return
/// within [`LOOKUP_WINDOW`] bytes. On x64 `this` is `rdi`; on x86 it is the
/// first stack argument, wherever pushes in the prologue move it.
pub(crate) fn member_lookup_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = code.get(offset..code.len().min(offset.saturating_add(LOOKUP_WINDOW)))?;
    let mut reads_rdi = false;
    let mut leaf = true;
    let mut returns = false;
    for instruction in Decoder::with_ip(bits, bytes, offset as u64, DecoderOptions::NONE) {
        if instruction.is_invalid() {
            break;
        }
        match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall | FlowControl::Interrupt => {
                leaf = false;
                break;
            }
            FlowControl::Return => {
                returns = true;
                break;
            }
            _ => {}
        }
        reads_rdi |= (0..instruction.op_count()).any(|operand| {
            instruction.op_kind(operand) == OpKind::Memory
                && instruction.memory_base() == Register::RDI
        });
    }
    let reads_this = match bits {
        64 => reads_rdi,
        _ => arg_flow::trace(32, code, offset, LOOKUP_WINDOW)
            .arguments_read
            .contains(&0),
    };
    Some(Evidence::required([
        ("this read", reads_this),
        ("leaf", leaf),
        ("return", returns),
    ]))
}

/// The arm64 entry is a `this`-adjusting thunk into the lookup the engine
/// also calls directly. The thunk's target, or the entry when it is not one,
/// must be a leaf that reads through `this` and returns.
pub(crate) fn member_lookup_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let target =
        crate::unix::cuser_adapter::arm64::adapter_thunk_target(code, offset).unwrap_or(offset);
    let steps = arm64::trace(code, target, ARM64_LOOKUP_WINDOW);
    let reachable = || steps.iter().filter(|step| step.reachable);
    let leaf = !reachable().any(|step| step.insn.is_call());
    let reads_this = reachable().any(|step| {
        matches!(step.insn, Insn::Load { rn, .. } if step.origin(rn) == Some(Origin::Argument(0)))
    });
    let returns = reachable().any(|step| matches!(step.insn, Insn::Ret));
    Some(Evidence::required([
        ("this read", reads_this),
        ("leaf", leaf),
        ("return", returns),
    ]))
}

/// `CUser::GetSteamID` copies the account's CSteamID member and returns it.
pub(crate) fn get_steam_id_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::validate_get_steam_id(code, offset, bits);
    Some(Evidence::required([("member copy and return", shape)]))
}

pub(crate) fn get_steam_id_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::arm64::validate_get_steam_id(code, offset);
    Some(Evidence::required([("member copy and return", shape)]))
}

/// `CUser::RequiresLegacyCDKey(this, app, has_key)` clears `*has_key` before
/// it can return.
pub(crate) fn requires_legacy_cdkey_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let clears = crate::unix::cuser_adapter::validate_requires_legacy_cdkey(code, offset, bits);
    Some(Evidence::required([("has-key flag cleared", clears)]))
}

pub(crate) fn requires_legacy_cdkey_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let clears = crate::unix::cuser_adapter::arm64::validate_requires_legacy_cdkey(code, offset);
    Some(Evidence::required([("has-key flag cleared", clears)]))
}

/// The ticket functions of `CUser`'s `IClientUser` implementation, checked
/// whichever `this` they receive.
pub(crate) fn ticket_ext_data_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::validate_ticket_ext_data(code, offset, bits);
    Some(Evidence::required([("ticket lookup + size check", shape)]))
}

pub(crate) fn ticket_ext_data_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::arm64::validate_ticket_ext_data(code, offset);
    Some(Evidence::required([("ticket lookup + size check", shape)]))
}

pub(crate) fn update_ticket_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::validate_update_ticket(code, offset, bits);
    Some(Evidence::required([("update ticket shape", shape)]))
}

pub(crate) fn update_ticket_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::arm64::validate_update_ticket(code, offset);
    Some(Evidence::required([("update ticket shape", shape)]))
}

pub(crate) fn get_encrypted_ticket_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::validate_get_encrypted_ticket(code, offset, bits);
    Some(Evidence::required([("encrypted-ticket lookup", shape)]))
}

pub(crate) fn get_encrypted_ticket_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::arm64::validate_get_encrypted_ticket(code, offset);
    Some(Evidence::required([("encrypted-ticket lookup", shape)]))
}

pub(crate) fn ticket_check_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::validate_ticket_check(code, offset, bits);
    Some(Evidence::required([(
        "status filter and license results",
        shape,
    )]))
}

pub(crate) fn ticket_check_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let shape = crate::unix::cuser_adapter::arm64::validate_ticket_check(code, offset);
    Some(Evidence::required([(
        "status filter and license results",
        shape,
    )]))
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;

    use super::*;

    fn assemble(
        bits: u32,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Vec<u8> {
        let mut asm = CodeAssembler::new(bits).unwrap();
        build(&mut asm).unwrap();
        asm.assemble(0).unwrap()
    }

    fn complete(evidence: Option<Evidence>) -> bool {
        evidence.is_some_and(|evidence| evidence.is_complete())
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn proxy_wrapper_x64_needs_this_hash_and_call() {
        let wrapper = assemble(64, |a| {
            a.push(rbx)?;
            a.mov(rbx, rdi)?;
            a.mov(dword_ptr(rsp + 8), 0x1556_397E)?;
            a.mov(rdi, qword_ptr(rbx + 8))?;
            a.call(0x1000u64)?;
            a.pop(rbx)?;
            a.ret()
        });
        assert!(complete(proxy_wrapper_x86(64, &wrapper, 0)));

        let no_hash = assemble(64, |a| {
            a.mov(rdi, qword_ptr(rdi + 8))?;
            a.mov(esi, 0x10)?;
            a.call(0x1000u64)?;
            a.ret()
        });
        assert!(!complete(proxy_wrapper_x86(64, &no_hash, 0)));

        let leaf = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 8))?;
            a.mov(dword_ptr(rsp - 8), 0x1556_397E)?;
            a.ret()
        });
        assert!(!complete(proxy_wrapper_x86(64, &leaf, 0)));
    }

    #[test]
    fn proxy_wrapper_x86_reads_this_from_the_stack() {
        let wrapper = assemble(32, |a| {
            a.push(ebx)?;
            a.mov(eax, dword_ptr(esp + 8))?;
            a.mov(dword_ptr(esp - 8), 0x34BC_5CA3)?;
            a.push(dword_ptr(eax + 4))?;
            a.call(0x1000u64)?;
            a.add(esp, 4)?;
            a.pop(ebx)?;
            a.ret()
        });
        assert!(complete(proxy_wrapper_x86(32, &wrapper, 0)));
    }

    #[test]
    fn proxy_wrapper_arm64_needs_this_hash_and_call() {
        // ldr x8, [x0, #8]; movz w1, #0x397e; movk w1, #0x1556, lsl #16;
        // mov x0, x8; bl +0x100; ret
        let wrapper = words(&[
            0xF940_0408,
            0x5287_2FC1,
            0x72A2_AAC1,
            0xAA08_03E0,
            0x9400_0040,
            0xD65F_03C0,
        ]);
        assert!(complete(proxy_wrapper_arm64(&wrapper, 0)));
        // The same without the hash's upper half.
        let no_hash = words(&[
            0xF940_0408,
            0x5287_2FC1,
            0xAA08_03E0,
            0x9400_0040,
            0xD65F_03C0,
        ]);
        assert!(!complete(proxy_wrapper_arm64(&no_hash, 0)));
    }

    #[test]
    fn app_argument_x64_and_framed_x86() {
        let x64 = assemble(64, |a| {
            a.cmp(esi, 0)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(complete(app_argument_x86(64, &x64, 0)));
        let ignores = assemble(64, |a| {
            a.xor(eax, eax)?;
            a.ret()
        });
        assert!(!complete(app_argument_x86(64, &ignores, 0)));

        let framed = assemble(32, |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.cmp(dword_ptr(ebp + 0xC), edi)?;
            a.sete(al)?;
            a.pop(ebp)?;
            a.ret()
        });
        assert!(complete(app_argument_x86(32, &framed, 0)));
    }

    #[test]
    fn app_argument_on_arm64() {
        // cmp w1, #0; cset w0, eq; ret
        assert!(complete(app_argument_arm64(
            &words(&[0x7100_003F, 0x1A9F_17E0, 0xD65F_03C0]),
            0
        )));
        // mov w0, #0; ret
        assert!(!complete(app_argument_arm64(
            &words(&[0x5280_0000, 0xD65F_03C0]),
            0
        )));
    }

    #[test]
    fn member_lookup_x64() {
        let leaf = assemble(64, |a| {
            a.movsxd(rax, dword_ptr(rdi + 0x40))?;
            a.mov(esi, dword_ptr(rdi - 0x200))?;
            a.xor(eax, eax)?;
            a.ret()
        });
        assert!(complete(member_lookup_x86(64, &leaf, 0)));
        let calls = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x10))?;
            a.call(0x1000u64)?;
            a.ret()
        });
        assert!(!complete(member_lookup_x86(64, &calls, 0)));
        let no_this = assemble(64, |a| {
            a.xor(eax, eax)?;
            a.ret()
        });
        assert!(!complete(member_lookup_x86(64, &no_this, 0)));
    }

    #[test]
    fn member_lookup_x86_after_a_push() {
        let direct = assemble(32, |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(eax + 0x10))?;
            a.ret()
        });
        assert!(complete(member_lookup_x86(32, &direct, 0)));
        let pushed = assemble(32, |a| {
            a.push(ebx)?;
            a.mov(edx, dword_ptr(esp + 8))?;
            a.mov(eax, dword_ptr(edx + 0xD8))?;
            a.pop(ebx)?;
            a.ret()
        });
        assert!(complete(member_lookup_x86(32, &pushed, 0)));
    }

    #[test]
    fn member_lookup_arm64_through_a_thunk() {
        // mov x8, #-0x12c8; add x0, x0, x8; b +0x10; nop; nop; nop
        let mut code = vec![
            0x9282_58E8,
            0x8B08_0000,
            0x1400_0004,
            0xD503_201F,
            0xD503_201F,
            0xD503_201F,
        ];
        // ldr w8, [x0, #0x130]; ldr w0, [x8, #0x14]; ret
        let leaf = [0xB941_3008, 0xB940_1500, 0xD65F_03C0];
        code.extend(leaf);
        assert!(complete(member_lookup_arm64(&words(&code), 0)));
        assert!(complete(member_lookup_arm64(&words(&leaf), 0)));
        // ldr w8, [x0, #0x130]; bl; ret
        assert!(!complete(member_lookup_arm64(
            &words(&[0xB941_3008, 0x9400_0000, 0xD65F_03C0]),
            0
        )));
    }
}
