//! IPC interface slot layouts of a Steam client library, read offline from
//! its file through [`crate::image`]: ELF (i686, x86_64, arm64) and Mach-O
//! arm64. The `IClientConfigStore` uint64 wrapper checks are shared with
//! the runtime scan.

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
use std::path::Path;

pub use crate::elf::ElfClass;

pub const DEFAULT_INTERFACES: &[&str] = &[
    "IClientAppManager",
    "IClientApps",
    "IClientConfigStore",
    "IClientRemoteStorage",
    "IClientUser",
    "IClientUserStats",
    "IClientUtils",
];

#[derive(Clone, Debug)]
pub struct VtableScanReport {
    pub path: String,
    /// "ELF32", "ELF64", "Mach-O" or "PE64".
    pub format: &'static str,
    /// Interfaces whose proxy vtable was found.
    pub candidate_count: usize,
    pub interfaces: Vec<Interface>,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub vtable_va: u64,
    /// Primary vtables of the proxy class; one in a well-formed image.
    pub candidate_count: usize,
    /// Every proxy slot; a slot whose wrapper does not name a method has an
    /// empty name.
    pub methods: Vec<Method>,
}

#[derive(Clone, Debug)]
pub struct Method {
    pub slot: usize,
    pub name: String,
    pub func_va: u64,
    pub func_hash: u32,
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigStoreUint64Method {
    Get,
    Set,
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
impl ConfigStoreUint64Method {
    pub fn name(self) -> &'static str {
        match self {
            Self::Get => "GetUint64",
            Self::Set => "SetUint64",
        }
    }

    pub fn slot(self) -> usize {
        match self {
            Self::Get => 3,
            Self::Set => 11,
        }
    }
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConfigStoreUint64AbiEvidence {
    pub this_argument: bool,
    pub store_argument: bool,
    pub key_argument: bool,
    pub value_argument: bool,
    pub dword_serialization: bool,
    pub qword_serialization: bool,
    pub return_value: bool,
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigStoreUint64AbiSummary {
    pub get_slot: usize,
    pub set_slot: usize,
    pub get_hash: u32,
    pub set_hash: u32,
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
impl ConfigStoreUint64AbiEvidence {
    pub fn is_complete(self) -> bool {
        self.this_argument
            && self.store_argument
            && self.key_argument
            && self.value_argument
            && self.dword_serialization
            && self.qword_serialization
            && self.return_value
    }

    pub fn describe(self) -> String {
        let missing = [
            ("this argument", self.this_argument),
            ("store argument", self.store_argument),
            ("key argument", self.key_argument),
            ("uint64 argument", self.value_argument),
            ("32-bit serialization", self.dword_serialization),
            ("64-bit serialization", self.qword_serialization),
            ("return value", self.return_value),
        ]
        .into_iter()
        .filter_map(|(name, present)| (!present).then_some(name))
        .collect::<Vec<_>>();
        if missing.is_empty() {
            "complete".to_owned()
        } else {
            format!("missing {}", missing.join(", "))
        }
    }
}

/// The proxy slot layouts of `interfaces`, or of every `IClient*Map` proxy
/// class the image names.
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn scan_file(path: &Path, interfaces: Option<&[String]>) -> Result<VtableScanReport, String> {
    let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let image = crate::image::Image::parse(&data)?;
    Ok(scan_image(&image, &path.display().to_string(), interfaces))
}

/// [`scan_file`] for an image already parsed; `path` only labels the report.
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn scan_image(
    image: &crate::image::Image<'_>,
    path: &str,
    interfaces: Option<&[String]>,
) -> VtableScanReport {
    let names = match interfaces {
        Some(names) => names.to_vec(),
        None => proxy_interfaces(image),
    };
    let mut found = Vec::new();
    for name in names {
        let proxies: Vec<_> = image
            .vtables_of(&format!("{name}Map"))
            .into_iter()
            .filter(|vtable| vtable.offset_to_top == 0)
            .collect();
        let Some(proxy) = proxies.first() else {
            continue;
        };
        let layout = image.interface(&name).ok();
        let methods = proxy
            .slots
            .iter()
            .enumerate()
            .map(|(slot, &func_va)| {
                let named = layout
                    .as_ref()
                    .and_then(|layout| layout.methods.iter().find(|method| method.slot == slot));
                Method {
                    slot,
                    name: named.map(|method| method.name.clone()).unwrap_or_default(),
                    func_va,
                    func_hash: named.map_or(0, |method| method.func_hash),
                }
            })
            .collect();
        found.push(Interface {
            name,
            vtable_va: proxy.address,
            candidate_count: proxies.len(),
            methods,
        });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    VtableScanReport {
        path: path.to_owned(),
        format: image.format_label(),
        candidate_count: found.len(),
        interfaces: found,
    }
}

/// Interfaces with an Itanium-named proxy class, `<len>IClient<Name>Map`.
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
fn proxy_interfaces(image: &crate::image::Image<'_>) -> Vec<String> {
    let mut names = Vec::new();
    for segment in image.segments() {
        let bytes = segment.bytes;
        for at in memchr::memmem::find_iter(bytes, b"IClient") {
            let Some(length) = bytes[at..].iter().position(|&byte| byte == 0) else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(&bytes[at..at + length]) else {
                continue;
            };
            let digits = bytes[..at]
                .iter()
                .rev()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let declared = std::str::from_utf8(&bytes[at - digits..at])
                .ok()
                .and_then(|digits| digits.parse::<usize>().ok());
            if let (Some(interface), Some(declared)) = (name.strip_suffix("Map"), declared) {
                if declared == name.len() && !names.iter().any(|known| known == interface) {
                    names.push(interface.to_owned());
                }
            }
        }
    }
    names
}

/// arm64 form of [`config_store_uint64_wrapper_evidence`]: the IPC wrapper
/// keeps `this`, serializes the store handle as a dword and the value as a
/// qword, passes the key to the string writer, and returns the decoded
/// uint64 (`GetUint64`) or the success bit (`SetUint64`).
#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn config_store_uint64_wrapper_evidence_arm64(
    bytes: &[u8],
    method: ConfigStoreUint64Method,
) -> ConfigStoreUint64AbiEvidence {
    use crate::arm64::{trace, Insn, Origin};

    let from = |step: &crate::arm64::Step, register: u8, argument: u8| {
        step.origin(register) == Some(Origin::Argument(argument))
    };
    let mut evidence = ConfigStoreUint64AbiEvidence::default();
    // Registers holding a bool: a 0/1 constant, a CSET, an `and #1` or a
    // byte load.
    let mut booleans = std::collections::HashSet::new();
    for step in trace(bytes, 0, bytes.len())
        .iter()
        .filter(|step| step.reachable)
    {
        let boolean = match step.insn {
            Insn::MovImm { rd, value: 0 | 1 } => Some(rd),
            Insn::AndImm { rd, imm: 1, .. } => Some(rd),
            Insn::Load {
                rt,
                size: 1,
                simd: false,
                ..
            } => Some(rt),
            // CSET: CSINC rd, zr, zr, cond.
            Insn::Other(word) if word & 0x7FFF_0FE0 == 0x1A9F_07E0 => Some((word & 0x1F) as u8),
            _ => None,
        };
        if let Insn::MovReg { rd, rm } = step.insn {
            if booleans.contains(&rm) {
                booleans.insert(rd);
            } else {
                booleans.remove(&rd);
            }
        } else {
            for written in step.insn.written().into_iter().flatten() {
                booleans.remove(&written);
            }
        }
        if let Some(register) = boolean {
            booleans.insert(register);
        }
        match step.insn {
            Insn::MovReg { rd, rm } => {
                evidence.this_argument |= (19..=28).contains(&rd) && from(step, rm, 0);
                evidence.key_argument |= rd == 1 && from(step, rm, 2);
                // The result copied into the return register after the value
                // was serialized: the value for Get, a bool for Set.
                let is_bool = booleans.contains(&rm);
                evidence.return_value |= rd == 0
                    && evidence.qword_serialization
                    && match method {
                        ConfigStoreUint64Method::Get => !is_bool,
                        ConfigStoreUint64Method::Set => is_bool,
                    };
            }
            Insn::Store { rt, size, .. } => {
                evidence.store_argument |= size == 4 && from(step, rt, 1);
                evidence.value_argument |= size == 8 && from(step, rt, 3);
            }
            Insn::MovImm { rd: 2, value: 4 } => evidence.dword_serialization = true,
            Insn::MovImm { rd: 2, value: 8 } => evidence.qword_serialization = true,
            Insn::AndImm { rd: 0, imm: 1, .. } => {
                evidence.return_value |=
                    method == ConfigStoreUint64Method::Set && evidence.qword_serialization;
            }
            Insn::Ret => break,
            _ => {}
        }
    }
    evidence
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn config_store_uint64_wrapper_evidence(
    bytes: &[u8],
    class: ElfClass,
    method: ConfigStoreUint64Method,
) -> ConfigStoreUint64AbiEvidence {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

    let mut decoder = Decoder::with_ip(class.bits().into(), bytes, 0, DecoderOptions::NONE);
    let mut evidence = ConfigStoreUint64AbiEvidence::default();
    let mut before_first_call = true;
    let mut x86_value_low = false;
    let mut x86_value_high = false;
    let mut x86_return_low = false;
    let mut x86_return_high = false;

    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }

        if class == ElfClass::Elf64 && before_first_call {
            let source = (instruction.mnemonic() == Mnemonic::Mov
                && instruction.op1_kind() == OpKind::Register)
                .then(|| instruction.op1_register());
            evidence.this_argument |= source == Some(Register::RDI);
            evidence.store_argument |= source == Some(Register::ESI);
            evidence.key_argument |= source == Some(Register::RDX);
            evidence.value_argument |= source == Some(Register::RCX);
        }

        if class == ElfClass::Elf32 && instruction.memory_base() == Register::EBP {
            match instruction.memory_displacement64() {
                0x08 => evidence.this_argument = true,
                0x0c => evidence.store_argument = true,
                0x10 => evidence.key_argument = true,
                0x14 => {
                    x86_value_low = true;
                    x86_value_high |= instruction.memory_size().size() == 8;
                }
                0x18 => x86_value_high = true,
                _ => {}
            }
        }

        let width = match class {
            ElfClass::Elf32 if instruction.mnemonic() == Mnemonic::Push => {
                instruction_immediate(&instruction, 0)
            }
            ElfClass::Elf64
                if instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Register
                    && instruction.op0_register() == Register::EDX =>
            {
                instruction_immediate(&instruction, 1)
            }
            _ => None,
        };
        evidence.dword_serialization |= width == Some(4);
        evidence.qword_serialization |= width == Some(8);

        if evidence.qword_serialization {
            evidence.return_value |= match (class, method) {
                (ElfClass::Elf64, ConfigStoreUint64Method::Get) => {
                    instruction.mnemonic() == Mnemonic::Mov
                        && instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == Register::RAX
                        && instruction.op1_kind() == OpKind::Register
                }
                (ElfClass::Elf64, ConfigStoreUint64Method::Set) => {
                    instruction.mnemonic() == Mnemonic::Mov
                        && instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == Register::EAX
                        && instruction.op1_kind() == OpKind::Register
                }
                (ElfClass::Elf32, ConfigStoreUint64Method::Get) => {
                    let writes_return_register =
                        matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Movd)
                            && instruction.op0_kind() == OpKind::Register
                            && matches!(instruction.op0_register(), Register::EAX | Register::EDX);
                    if writes_return_register {
                        x86_return_low |= instruction.op0_register() == Register::EAX;
                        x86_return_high |= instruction.op0_register() == Register::EDX;
                    }
                    x86_return_low && x86_return_high
                }
                (ElfClass::Elf32, ConfigStoreUint64Method::Set) => {
                    instruction.mnemonic() == Mnemonic::Movzx
                        && instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == Register::EAX
                        && instruction.op1_kind() == OpKind::Memory
                }
            };
        }

        if matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            before_first_call = false;
        }
        if instruction.flow_control() == FlowControl::Return {
            break;
        }
    }

    if class == ElfClass::Elf32 {
        evidence.value_argument = x86_value_low && x86_value_high;
        if method == ConfigStoreUint64Method::Get {
            evidence.return_value = x86_return_low && x86_return_high;
        }
    }

    evidence
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
pub fn validate_config_store_uint64_abi(
    image: &crate::image::Image<'_>,
    report: &VtableScanReport,
) -> Result<ConfigStoreUint64AbiSummary, String> {
    let interface = report
        .interfaces
        .iter()
        .find(|interface| interface.name == "IClientConfigStore")
        .ok_or_else(|| "IClientConfigStore vtable was not found".to_owned())?;
    if interface.candidate_count != 1 {
        return Err(format!(
            "IClientConfigStore produced {} RTTI vtables",
            interface.candidate_count
        ));
    }

    let mut slots = [0usize; 2];
    let mut hashes = [0u32; 2];
    for (index, method_kind) in [ConfigStoreUint64Method::Get, ConfigStoreUint64Method::Set]
        .into_iter()
        .enumerate()
    {
        let methods = interface
            .methods
            .iter()
            .filter(|method| method.name == method_kind.name())
            .collect::<Vec<_>>();
        if methods.len() != 1 {
            return Err(format!(
                "IClientConfigStore::{} produced {} slots",
                method_kind.name(),
                methods.len()
            ));
        }
        let method = methods[0];
        if method.slot != method_kind.slot() {
            return Err(format!(
                "IClientConfigStore::{} is slot {}, expected {}",
                method_kind.name(),
                method.slot,
                method_kind.slot()
            ));
        }
        if method.func_hash == 0 {
            return Err(format!(
                "IClientConfigStore::{} IPC hash was not decoded",
                method_kind.name()
            ));
        }
        let bytes = image.bytes_from(method.func_va, 0x240).ok_or_else(|| {
            format!(
                "IClientConfigStore::{} wrapper is outside the file image",
                method_kind.name()
            )
        })?;
        let evidence = match image.arch() {
            crate::image::Arch::Arm64 => {
                config_store_uint64_wrapper_evidence_arm64(bytes, method_kind)
            }
            crate::image::Arch::X86 => {
                config_store_uint64_wrapper_evidence(bytes, ElfClass::Elf32, method_kind)
            }
            crate::image::Arch::X86_64 => {
                config_store_uint64_wrapper_evidence(bytes, ElfClass::Elf64, method_kind)
            }
        };
        if !evidence.is_complete() {
            return Err(format!(
                "IClientConfigStore::{} ABI validation failed: {}",
                method_kind.name(),
                evidence.describe()
            ));
        }
        slots[index] = method.slot;
        hashes[index] = method.func_hash;
    }
    if hashes[0] == hashes[1] {
        return Err("GetUint64 and SetUint64 share an IPC hash".to_owned());
    }

    Ok(ConfigStoreUint64AbiSummary {
        get_slot: slots[0],
        set_slot: slots[1],
        get_hash: hashes[0],
        set_hash: hashes[1],
    })
}

#[cfg(any(feature = "tools", feature = "runtime-semantic"))]
fn instruction_immediate(instruction: &iced_x86::Instruction, operand: u32) -> Option<u64> {
    use iced_x86::OpKind;

    Some(match instruction.op_kind(operand) {
        OpKind::Immediate8 => u64::from(instruction.immediate8()),
        OpKind::Immediate8to16 => instruction.immediate8to16() as u64,
        OpKind::Immediate8to32 => instruction.immediate8to32() as u64,
        OpKind::Immediate8to64 => instruction.immediate8to64() as u64,
        OpKind::Immediate16 => u64::from(instruction.immediate16()),
        OpKind::Immediate32 => u64::from(instruction.immediate32()),
        OpKind::Immediate32to64 => instruction.immediate32to64() as u64,
        OpKind::Immediate64 => instruction.immediate64(),
        _ => return None,
    })
}

#[cfg(all(test, any(feature = "tools", feature = "runtime-semantic")))]
mod tests {
    use iced_x86::code_asm::*;

    use super::*;

    /// A synthetic arm64 IPC wrapper with the config-store uint64 ABI.
    fn wrapper_arm64(method: ConfigStoreUint64Method, include_key: bool) -> Vec<u8> {
        let mut words = vec![
            0xAA00_03F3, // mov x19, x0
            0xAA01_03F6, // mov x22, x1
            0xAA02_03F5, // mov x21, x2
            0xAA03_03F4, // mov x20, x3
            0xB81D_83B6, // stur w22, [x29, #-0x28]
            0x5280_0082, // mov w2, #4
            0x9400_0000, // bl
        ];
        if include_key {
            words.extend([0xAA15_03E1, 0x9400_0000]); // mov x1, x21; bl
        }
        words.extend([
            0xF81D_83B4, // stur x20, [x29, #-0x28]
            0x5280_0102, // mov w2, #8
            0x9400_0000, // bl
        ]);
        words.push(match method {
            ConfigStoreUint64Method::Get => 0xAA13_03E0, // mov x0, x19
            ConfigStoreUint64Method::Set => 0x1200_0260, // and w0, w19, #1
        });
        words.push(0xD65F_03C0); // ret
        words
            .iter()
            .flat_map(|word: &u32| word.to_le_bytes())
            .collect()
    }

    #[test]
    fn arm64_config_store_wrappers_match_their_abi() {
        for method in [ConfigStoreUint64Method::Get, ConfigStoreUint64Method::Set] {
            let evidence =
                config_store_uint64_wrapper_evidence_arm64(&wrapper_arm64(method, true), method);
            assert!(
                evidence.is_complete(),
                "{method:?}: {}",
                evidence.describe()
            );
        }
    }

    #[test]
    fn arm64_config_store_wrapper_rejects_missing_key_and_wrong_return() {
        let set = ConfigStoreUint64Method::Set;
        let get = ConfigStoreUint64Method::Get;
        assert!(
            !config_store_uint64_wrapper_evidence_arm64(&wrapper_arm64(set, false), set)
                .key_argument
        );
        assert!(
            !config_store_uint64_wrapper_evidence_arm64(&wrapper_arm64(set, true), get)
                .return_value
        );
        assert!(
            !config_store_uint64_wrapper_evidence_arm64(&wrapper_arm64(get, true), set)
                .return_value
        );
    }

    fn wrapper64(method: ConfigStoreUint64Method, include_key: bool) -> Vec<u8> {
        let mut asm = CodeAssembler::new(64).unwrap();
        asm.mov(rbx, rdi).unwrap();
        asm.mov(r14d, esi).unwrap();
        if include_key {
            asm.mov(r13, rdx).unwrap();
        }
        asm.mov(r12, rcx).unwrap();
        asm.mov(edx, 4).unwrap();
        asm.mov(edx, 8).unwrap();
        match method {
            ConfigStoreUint64Method::Get => asm.mov(rax, r12).unwrap(),
            ConfigStoreUint64Method::Set => asm.mov(eax, r12d).unwrap(),
        }
        asm.ret().unwrap();
        asm.assemble(0).unwrap()
    }

    fn wrapper32(method: ConfigStoreUint64Method, valid_return: bool) -> Vec<u8> {
        let mut asm = CodeAssembler::new(32).unwrap();
        asm.mov(eax, dword_ptr(ebp + 8)).unwrap();
        asm.mov(ecx, dword_ptr(ebp + 0x0c)).unwrap();
        asm.push(dword_ptr(ebp + 0x10)).unwrap();
        asm.mov(eax, dword_ptr(ebp + 0x14)).unwrap();
        asm.mov(edx, dword_ptr(ebp + 0x18)).unwrap();
        asm.push(4).unwrap();
        asm.push(8).unwrap();
        match method {
            ConfigStoreUint64Method::Get => {
                asm.mov(eax, dword_ptr(ebp - 8)).unwrap();
                asm.mov(edx, dword_ptr(ebp - 4)).unwrap();
            }
            ConfigStoreUint64Method::Set if valid_return => {
                asm.movzx(eax, byte_ptr(ebp - 1)).unwrap();
            }
            ConfigStoreUint64Method::Set => {
                asm.mov(ecx, dword_ptr(ebp - 4)).unwrap();
            }
        }
        asm.ret().unwrap();
        asm.assemble(0).unwrap()
    }

    #[test]
    fn validates_config_store_uint64_abis() {
        for method in [ConfigStoreUint64Method::Get, ConfigStoreUint64Method::Set] {
            assert!(config_store_uint64_wrapper_evidence(
                &wrapper64(method, true),
                ElfClass::Elf64,
                method
            )
            .is_complete());
            assert!(config_store_uint64_wrapper_evidence(
                &wrapper32(method, true),
                ElfClass::Elf32,
                method
            )
            .is_complete());
        }
    }

    #[test]
    fn validates_x86_packed_uint64_argument_load() {
        for method in [ConfigStoreUint64Method::Get, ConfigStoreUint64Method::Set] {
            let mut bytes = wrapper32(method, true);
            let low_load = asm_bytes32(|asm| asm.mov(eax, dword_ptr(ebp + 0x14))).unwrap();
            let high_load = asm_bytes32(|asm| asm.mov(edx, dword_ptr(ebp + 0x18))).unwrap();
            let low_offset = bytes
                .windows(low_load.len())
                .position(|window| window == low_load)
                .unwrap();
            bytes.drain(low_offset..low_offset + low_load.len());
            let high_offset = bytes
                .windows(high_load.len())
                .position(|window| window == high_load)
                .unwrap();
            bytes.splice(
                high_offset..high_offset + high_load.len(),
                asm_bytes32(|asm| asm.movq(xmm0, qword_ptr(ebp + 0x14))).unwrap(),
            );

            assert!(
                config_store_uint64_wrapper_evidence(&bytes, ElfClass::Elf32, method).is_complete()
            );
        }
    }

    #[test]
    fn rejects_incomplete_config_store_uint64_abis() {
        let missing_key = config_store_uint64_wrapper_evidence(
            &wrapper64(ConfigStoreUint64Method::Get, false),
            ElfClass::Elf64,
            ConfigStoreUint64Method::Get,
        );
        assert!(!missing_key.is_complete());
        assert!(!missing_key.key_argument);

        let missing_return = config_store_uint64_wrapper_evidence(
            &wrapper32(ConfigStoreUint64Method::Set, false),
            ElfClass::Elf32,
            ConfigStoreUint64Method::Set,
        );
        assert!(!missing_return.is_complete());
        assert!(!missing_return.return_value);

        let mut missing_high_return = wrapper32(ConfigStoreUint64Method::Get, true);
        let high_return = asm_bytes32(|asm| asm.mov(edx, dword_ptr(ebp - 4))).unwrap();
        let offset = missing_high_return
            .windows(high_return.len())
            .position(|window| window == high_return)
            .unwrap();
        missing_high_return.drain(offset..offset + high_return.len());
        let missing_high_return = config_store_uint64_wrapper_evidence(
            &missing_high_return,
            ElfClass::Elf32,
            ConfigStoreUint64Method::Get,
        );
        assert!(!missing_high_return.is_complete());
        assert!(!missing_high_return.return_value);
    }

    fn asm_bytes32(
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>,
    ) -> Option<Vec<u8>> {
        let mut asm = CodeAssembler::new(32).ok()?;
        build(&mut asm).ok()?;
        asm.assemble(0).ok()
    }
}
