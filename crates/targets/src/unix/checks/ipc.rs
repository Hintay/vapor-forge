//! Checks of IPC proxy wrappers and of the interface methods the IPC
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
            BodyCheck::new(
                "IClientUserMap::GetSteamID",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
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
            BodyCheck::new(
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
            BodyCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForApp",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::SetCloudEnabledForApp",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForAccount",
                |code, offset| $crate::unix::checks::ipc::proxy_wrapper_x86($bits, code, offset),
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientAppManager::IsAppDlcInstalled",
                |code, offset| $crate::unix::checks::ipc::dlc_installed_x86($bits, code, offset),
                "reads the app and DLC ids",
            ),
            BodyCheck::new(
                "IClientAppManager::BIsDlcEnabled",
                |code, offset| $crate::unix::checks::ipc::dlc_enabled_x86($bits, code, offset),
                "clears the out flag + compares the app and DLC ids",
            ),
            BodyCheck::new(
                "CSteamEngine::GetAppID",
                |code, offset| $crate::unix::checks::ipc::member_lookup_x86($bits, code, offset),
                "leaf pipe lookup through this, -1 for a free slot",
            ),
            BodyCheck::new(
                "CUser::GetSteamID",
                |code, offset| $crate::unix::checks::ipc::get_steam_id_x86($bits, code, offset),
                "member copy + return",
            ),
            BodyCheck::new(
                "IClientUser::RequiresLegacyCDKey",
                |code, offset| $crate::unix::checks::ipc::requires_legacy_cdkey_x86($bits, code, offset),
                "clears the has-key flag",
            ),
            BodyCheck::new(
                "IClientUser::GetAppOwnershipTicketExtendedData",
                |code, offset| $crate::unix::checks::ipc::ticket_ext_data_x86($bits, code, offset),
                "ticket lookup + size check",
            ),
            BodyCheck::new(
                "IClientUser::BUpdateAppOwnershipTicket",
                |code, offset| $crate::unix::checks::ipc::update_ticket_x86($bits, code, offset),
                "stale flag + logon state + unset request",
            ),
            BodyCheck::new(
                "IClientUser::GetEncryptedAppTicket",
                |code, offset| $crate::unix::checks::ipc::get_encrypted_ticket_x86($bits, code, offset),
                "encrypted-ticket map lookup",
            ),
            BodyCheck::new(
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
            BodyCheck::new(
                "IClientUserMap::GetSteamID",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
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
            BodyCheck::new(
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
            BodyCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForApp",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::SetCloudEnabledForApp",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientRemoteStorageMap::IsCloudEnabledForAccount",
                $crate::unix::checks::ipc::proxy_wrapper_arm64,
                "this + method hash + serializing call",
            ),
            BodyCheck::new(
                "IClientAppManager::IsAppDlcInstalled",
                $crate::unix::checks::ipc::dlc_installed_arm64,
                "reads the app and DLC ids",
            ),
            BodyCheck::new(
                "IClientAppManager::BIsDlcEnabled",
                $crate::unix::checks::ipc::dlc_enabled_arm64,
                "clears the out flag + compares the app and DLC ids",
            ),
            BodyCheck::new(
                "CSteamEngine::GetAppID",
                $crate::unix::checks::ipc::member_lookup_arm64,
                "leaf pipe lookup through this, -1 for a free slot",
            ),
            BodyCheck::new(
                "CUser::GetSteamID",
                $crate::unix::checks::ipc::get_steam_id_arm64,
                "member copy + return",
            ),
            BodyCheck::new(
                "IClientUser::RequiresLegacyCDKey",
                $crate::unix::checks::ipc::requires_legacy_cdkey_arm64,
                "clears the has-key flag",
            ),
            BodyCheck::new(
                "IClientUser::GetAppOwnershipTicketExtendedData",
                $crate::unix::checks::ipc::ticket_ext_data_arm64,
                "keeps the buffer and out-parameters",
            ),
            BodyCheck::new(
                "IClientUser::BUpdateAppOwnershipTicket",
                $crate::unix::checks::ipc::update_ticket_arm64,
                "keeps the app + tests the stale flag",
            ),
            BodyCheck::new(
                "IClientUser::GetEncryptedAppTicket",
                $crate::unix::checks::ipc::get_encrypted_ticket_arm64,
                "null check + keeps the arguments",
            ),
            BodyCheck::new(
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

/// Bytes read from a DLC gate for its argument facts.
const DLC_WINDOW: usize = 0x80;

/// `IsAppDlcInstalled(this, app, dlc)` reads both ids.
pub(crate) fn dlc_installed_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let traced = arg_flow::trace(bits, code, offset, ARGUMENT_WINDOW).arguments_read;
    let framed = framed_x86_arguments(bits, code, offset)?;
    let reads = |argument: u8| traced.contains(&argument) || framed.contains(&argument);
    Some(Evidence::required([
        ("app id argument", reads(1)),
        ("DLC id argument", reads(2)),
    ]))
}

/// `BIsDlcEnabled(this, app, dlc, out)` clears `*out` and compares the two
/// ids before anything else.
pub(crate) fn dlc_enabled_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let facts = X86ArgumentFacts::trace(bits, code, offset, DLC_WINDOW)?;
    Some(Evidence::required([
        ("out flag cleared", facts.cleared_bytes.contains(&3)),
        ("app and DLC ids compared", facts.compares(1, 2)),
    ]))
}

pub(crate) fn dlc_installed_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let read = arm64::arguments_read(code, offset, ARGUMENT_WINDOW);
    Some(Evidence::required([
        ("app id argument", read.contains(&1)),
        ("DLC id argument", read.contains(&2)),
    ]))
}

pub(crate) fn dlc_enabled_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let steps = arm64::trace(code, offset, DLC_WINDOW);
    let from = |step: &arm64::Step, register: u8, argument: u8| {
        step.origin(register) == Some(Origin::Argument(argument))
    };
    let cleared = steps.iter().any(|step| match step.insn {
        Insn::Store {
            rt,
            rn,
            offset: 0,
            size: 1,
            simd: false,
        } => from(step, rn, 3) && (rt == ZERO_REGISTER || step.constant(rt) == Some(0)),
        _ => false,
    });
    let compared = steps.iter().any(|step| match step.insn {
        Insn::CmpReg { rn, rm } => {
            (from(step, rn, 1) && from(step, rm, 2)) || (from(step, rn, 2) && from(step, rm, 1))
        }
        _ => false,
    });
    Some(Evidence::required([
        ("out flag cleared", cleared),
        ("app and DLC ids compared", compared),
    ]))
}

/// The zero register, as a store's source.
const ZERO_REGISTER: u8 = 31;

/// Stack arguments an i686 body with a frame pointer reads as
/// `[ebp + 8 + 4n]`, which argument tracing does not follow; empty on x64.
fn framed_x86_arguments(bits: u32, code: &[u8], offset: usize) -> Option<Vec<u8>> {
    if bits != 32 {
        return Some(Vec::new());
    }
    let bytes = code.get(offset..code.len().min(offset.saturating_add(ARGUMENT_WINDOW)))?;
    let mut read = Vec::new();
    for instruction in Decoder::with_ip(32, bytes, offset as u64, DecoderOptions::NONE) {
        if instruction.is_invalid() {
            break;
        }
        for operand in 0..instruction.op_count() {
            if instruction.op_kind(operand) == OpKind::Memory
                && instruction.memory_base() == Register::EBP
                && instruction.memory_index() == Register::None
            {
                let displacement = i64::from(instruction.memory_displacement32() as i32);
                if displacement >= 8 && displacement % 4 == 0 {
                    let argument = ((displacement - 8) / 4) as u8;
                    if !read.contains(&argument) {
                        read.push(argument);
                    }
                }
            }
        }
    }
    Some(read)
}

/// What straight-line x86 code does with its arguments: which pairs it
/// compares and which it clears a byte through. Arguments are followed
/// through register copies and through stack slots addressed from `esp` or
/// a frame pointer; a call forgets the registers it may change.
#[derive(Default)]
struct X86ArgumentFacts {
    compared: Vec<(u8, u8)>,
    cleared_bytes: Vec<u8>,
}

impl X86ArgumentFacts {
    fn compares(&self, first: u8, second: u8) -> bool {
        self.compared
            .iter()
            .any(|&pair| pair == (first, second) || pair == (second, first))
    }

    fn trace(bits: u32, code: &[u8], offset: usize, window: usize) -> Option<Self> {
        const SYSV: [Register; 4] = [Register::RDI, Register::RSI, Register::RDX, Register::RCX];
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
        let bytes = code.get(offset..code.len().min(offset.saturating_add(window)))?;
        let mut state = X86ArgumentState {
            bits,
            registers: if bits == 64 {
                SYSV.iter().copied().zip(0..).collect()
            } else {
                Vec::new()
            },
            depth: 0,
            frame: None,
        };
        let mut facts = Self::default();
        for instruction in Decoder::with_ip(bits, bytes, offset as u64, DecoderOptions::NONE) {
            if instruction.is_invalid() || instruction.flow_control() == FlowControl::Return {
                break;
            }
            let destination = (instruction.op_count() > 0
                && instruction.op0_kind() == OpKind::Register)
                .then(|| instruction.op0_register().full_register());
            match instruction.mnemonic() {
                Mnemonic::Cmp => {
                    if let (Some(first), Some(second)) =
                        (state.value(&instruction, 0), state.value(&instruction, 1))
                    {
                        facts.compared.push((first, second));
                    }
                }
                Mnemonic::Test => {}
                Mnemonic::Mov if instruction.op0_kind() == OpKind::Memory => {
                    let clears_byte = instruction.memory_size().size() == 1
                        && instruction.memory_index() == Register::None
                        && instruction.memory_displacement64() == 0
                        && instruction.op1_kind() == OpKind::Immediate8
                        && instruction.immediate(1) == 0;
                    if let Some(argument) = clears_byte
                        .then(|| state.held(instruction.memory_base().full_register()))
                        .flatten()
                    {
                        facts.cleared_bytes.push(argument);
                    }
                }
                Mnemonic::Push => state.depth += i64::from(bits / 8),
                Mnemonic::Pop => {
                    state.depth -= i64::from(bits / 8);
                    state.forget(destination);
                }
                Mnemonic::Sub | Mnemonic::Add if destination == Some(Register::RSP) => {
                    let amount = instruction.immediate(1) as u32 as i32 as i64;
                    state.depth += if instruction.mnemonic() == Mnemonic::Sub {
                        amount
                    } else {
                        -amount
                    };
                }
                Mnemonic::Mov
                    if destination == Some(Register::RBP)
                        && instruction.op1_kind() == OpKind::Register
                        && instruction.op1_register().full_register() == Register::RSP =>
                {
                    state.frame = Some(state.depth);
                    state.forget(destination);
                }
                _ if matches!(
                    instruction.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                ) =>
                {
                    let caller_saved = if bits == 64 {
                        &CALLER_SAVED[..]
                    } else {
                        &CALLER_SAVED[..3]
                    };
                    state
                        .registers
                        .retain(|(held, _)| !caller_saved.contains(held));
                }
                mnemonic => {
                    let copied = (mnemonic == Mnemonic::Mov)
                        .then(|| state.value(&instruction, 1))
                        .flatten();
                    state.forget(destination);
                    if let (Some(register), Some(argument)) = (destination, copied) {
                        state.registers.push((register, argument));
                    }
                }
            }
        }
        Some(facts)
    }
}

/// Where [`X86ArgumentFacts::trace`] has the arguments.
struct X86ArgumentState {
    bits: u32,
    /// Full registers holding an argument.
    registers: Vec<(Register, u8)>,
    /// Bytes pushed or reserved below the return address.
    depth: i64,
    /// The depth the frame pointer was set at.
    frame: Option<i64>,
}

impl X86ArgumentState {
    fn held(&self, register: Register) -> Option<u8> {
        self.registers
            .iter()
            .find(|(held, _)| *held == register)
            .map(|&(_, argument)| argument)
    }

    fn forget(&mut self, register: Option<Register>) {
        if let Some(register) = register {
            self.registers.retain(|(held, _)| *held != register);
        }
    }

    /// The argument operand `operand` of `instruction` holds or addresses.
    fn value(&self, instruction: &iced_x86::Instruction, operand: u32) -> Option<u8> {
        match instruction.op_kind(operand) {
            OpKind::Register => self.held(instruction.op_register(operand).full_register()),
            OpKind::Memory if self.bits == 32 && instruction.memory_index() == Register::None => {
                let word = 4;
                let displacement = i64::from(instruction.memory_displacement32() as i32);
                let above_return = match instruction.memory_base() {
                    Register::ESP => displacement - self.depth - word,
                    Register::EBP => displacement - self.frame? - word,
                    _ => return None,
                };
                (above_return >= 0 && above_return % word == 0)
                    .then(|| u8::try_from(above_return / word).ok())
                    .flatten()
            }
            _ => None,
        }
    }
}

/// `GetAppID` looks the calling pipe up in an engine map whose free slots
/// hold -1: a leaf that reads through `this`, compares with -1 and returns
/// within [`LOOKUP_WINDOW`] bytes. On x64 `this` is `rdi`; on x86 it is the
/// first stack argument, wherever pushes in the prologue move it.
pub(crate) fn member_lookup_x86(bits: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = code.get(offset..code.len().min(offset.saturating_add(LOOKUP_WINDOW)))?;
    let mut reads_rdi = false;
    let mut leaf = true;
    let mut returns = false;
    let mut free_slot = false;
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
        free_slot |= instruction.mnemonic() == Mnemonic::Cmp
            && instruction.op_count() == 2
            && matches!(
                instruction.op1_kind(),
                OpKind::Immediate8to32 | OpKind::Immediate32 | OpKind::Immediate8to64
            )
            && instruction.immediate(1) as u32 == u32::MAX;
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
        ("free slot compare", free_slot),
        ("return", returns),
    ]))
}

/// The arm64 entry is a `this`-adjusting thunk into the lookup the engine
/// also calls directly. The thunk's target, or the entry when it is not one,
/// must be a leaf that reads through `this`, compares with -1 and returns.
pub(crate) fn member_lookup_arm64(code: &[u8], offset: usize) -> Option<Evidence> {
    let target =
        crate::unix::cuser_adapter::arm64::adapter_thunk_target(code, offset).unwrap_or(offset);
    let steps = arm64::trace(code, target, ARM64_LOOKUP_WINDOW);
    let reachable = || steps.iter().filter(|step| step.reachable);
    let leaf = !reachable().any(|step| step.insn.is_call());
    let reads_this = reachable().any(|step| {
        matches!(step.insn, Insn::Load { rn, .. } if step.origin(rn) == Some(Origin::Argument(0)))
    });
    let free_slot = reachable().any(|step| matches!(step.insn, Insn::CmpImm { imm: -1, .. }));
    let returns = reachable().any(|step| matches!(step.insn, Insn::Ret));
    Some(Evidence::required([
        ("this read", reads_this),
        ("leaf", leaf),
        ("free slot compare", free_slot),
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
    fn dlc_installed_reads_both_ids() {
        let x64 = assemble(64, |a| {
            a.cmp(esi, edx)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(complete(dlc_installed_x86(64, &x64, 0)));
        let app_only = assemble(64, |a| {
            a.cmp(esi, 0)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(!complete(dlc_installed_x86(64, &app_only, 0)));

        let framed = assemble(32, |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.mov(eax, dword_ptr(ebp + 0x10))?;
            a.cmp(dword_ptr(ebp + 0xC), eax)?;
            a.sete(al)?;
            a.pop(ebp)?;
            a.ret()
        });
        assert!(complete(dlc_installed_x86(32, &framed, 0)));
    }

    #[test]
    fn dlc_enabled_clears_the_flag_and_compares_the_ids() {
        let x64 = assemble(64, |a| {
            a.push(rbx)?;
            a.mov(ebx, edx)?;
            a.test(rcx, rcx)?;
            a.mov(rbp, rcx)?;
            a.mov(byte_ptr(rcx), 0)?;
            a.cmp(esi, ebx)?;
            a.pop(rbx)?;
            a.ret()
        });
        assert!(complete(dlc_enabled_x86(64, &x64, 0)));
        // IsAppDlcInstalled compares the ids but has no flag to clear.
        let installed = assemble(64, |a| {
            a.cmp(esi, edx)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(!complete(dlc_enabled_x86(64, &installed, 0)));

        let framed = assemble(32, |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.push(edi)?;
            a.mov(eax, dword_ptr(ebp + 0x14))?;
            a.mov(edi, dword_ptr(ebp + 0x10))?;
            a.mov(byte_ptr(eax), 0)?;
            a.cmp(dword_ptr(ebp + 0xC), edi)?;
            a.pop(edi)?;
            a.pop(ebp)?;
            a.ret()
        });
        assert!(complete(dlc_enabled_x86(32, &framed, 0)));

        let frameless = assemble(32, |a| {
            a.push(ebx)?;
            a.sub(esp, 0x10)?;
            a.mov(eax, dword_ptr(esp + 0x24))?;
            a.mov(byte_ptr(eax), 0)?;
            a.mov(edx, dword_ptr(esp + 0x1C))?;
            a.cmp(edx, dword_ptr(esp + 0x20))?;
            a.add(esp, 0x10)?;
            a.pop(ebx)?;
            a.ret()
        });
        assert!(complete(dlc_enabled_x86(32, &frameless, 0)));
    }

    #[test]
    fn dlc_gates_on_arm64() {
        // cmp w1, w2; cset w0, eq; ret
        let installed = words(&[0x6B02_003F, 0x1A9F_17E0, 0xD65F_03C0]);
        assert!(complete(dlc_installed_arm64(&installed, 0)));
        assert!(!complete(dlc_enabled_arm64(&installed, 0)));
        // cmp w1, #0; cset w0, eq; ret
        assert!(!complete(dlc_installed_arm64(
            &words(&[0x7100_003F, 0x1A9F_17E0, 0xD65F_03C0]),
            0
        )));
        // strb wzr, [x3]; cmp w1, w2; cset w0, eq; ret
        let enabled = words(&[0x3900_007F, 0x6B02_003F, 0x1A9F_17E0, 0xD65F_03C0]);
        assert!(complete(dlc_enabled_arm64(&enabled, 0)));
    }

    #[test]
    fn member_lookup_x64() {
        let leaf = assemble(64, |a| {
            a.movsxd(rax, dword_ptr(rdi + 0x40))?;
            a.mov(esi, dword_ptr(rdi - 0x200))?;
            a.cmp(eax, -1)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        assert!(complete(member_lookup_x86(64, &leaf, 0)));
        let getter = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x40))?;
            a.ret()
        });
        assert!(!complete(member_lookup_x86(64, &getter, 0)));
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
            a.cmp(eax, -1)?;
            a.ret()
        });
        assert!(complete(member_lookup_x86(32, &direct, 0)));
        let pushed = assemble(32, |a| {
            a.push(ebx)?;
            a.mov(edx, dword_ptr(esp + 8))?;
            a.mov(eax, dword_ptr(edx + 0xD8))?;
            a.cmp(eax, -1)?;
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
        // ldr w8, [x0, #0x130]; cmn w8, #1; ldr w0, [x8, #0x14]; ret
        let leaf = [0xB941_3008, 0x3100_051F, 0xB940_1500, 0xD65F_03C0];
        code.extend(leaf);
        assert!(complete(member_lookup_arm64(&words(&code), 0)));
        assert!(complete(member_lookup_arm64(&words(&leaf), 0)));
        // ldr w8, [x0, #0x130]; cmn w8, #1; bl; ret
        assert!(!complete(member_lookup_arm64(
            &words(&[0xB941_3008, 0x3100_051F, 0x9400_0000, 0xD65F_03C0]),
            0
        )));
        // ldr w0, [x0, #0x130]; ret
        assert!(!complete(member_lookup_arm64(
            &words(&[0xB941_3000, 0xD65F_03C0]),
            0
        )));
    }
}
