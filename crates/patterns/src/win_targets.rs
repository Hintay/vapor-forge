//! Hook targets in Windows `steamclient64.dll`, located by anchors that do not
//! depend on code generation: RTTI and IPC interface slots, the profiling
//! scope names Steam's functions load at entry, and calls between targets.
//! Every candidate is then checked against the facts the hooks rely on.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::arg_flow::{self, Abi, Value};
use crate::cnet_packet::{self, PacketFields};
use crate::depot_key_loader::{self, KeyBufferCalls};
use crate::msvc_vtable::{
    implementation_vtable, interface_layout, rtti_vtables, FunctionIndex, PeImage, RttiVtable,
};

/// A self-named function loads its scope name within this many bytes of entry.
const SCOPE_NAME_WINDOW: u32 = 0x100;
const TRACE_WINDOW: usize = 0x400;
const BODY_WINDOW: usize = 0x800;

pub const RECV_PKT_SCOPE: &str = "CCMInterface::RecvPkt";
pub const SEND_FRAME_SCOPE: &str = "CWebSocketConnection::BBuildAndAsyncSendFrame";
pub const BUILD_DEPOT_DEPENDENCY_SCOPE: &str = "CUserAppManager::BuildDepotDependency";
const PACKET_DATA_ASSERT: &str = "pubData";
const DEPOT_KEY_FORMAT: &str = "Software\\Valve\\Steam\\Depots\\%u\\DecryptionKey";

/// `.text` of the image as the analyzers see it: offsets are RVAs minus
/// `base`.
struct Text<'a> {
    base: u32,
    bytes: &'a [u8],
}

impl Text<'_> {
    fn offset(&self, rva: u32) -> Option<usize> {
        let offset = rva.checked_sub(self.base)? as usize;
        (offset < self.bytes.len()).then_some(offset)
    }

    fn rva(&self, offset: usize) -> u32 {
        self.base + offset as u32
    }

    fn trace(&self, rva: u32) -> Option<arg_flow::Trace> {
        Some(arg_flow::trace_with(
            Abi::Win64,
            self.bytes,
            self.offset(rva)?,
            TRACE_WINDOW,
        ))
    }

    fn decode(&self, rva: u32, window: usize) -> Vec<Instruction> {
        let Some(offset) = self.offset(rva) else {
            return Vec::new();
        };
        let code = &self.bytes[offset..self.bytes.len().min(offset + window)];
        Decoder::with_ip(64, code, u64::from(rva), DecoderOptions::NONE)
            .into_iter()
            .take_while(|instruction| !instruction.is_invalid())
            .collect()
    }

    /// Follow a `jmp rel32` thunk to its target.
    fn through_thunk(&self, rva: u32) -> u32 {
        match self.decode(rva, 16).first() {
            Some(first)
                if first.mnemonic() == Mnemonic::Jmp
                    && first.op0_kind() == OpKind::NearBranch64 =>
            {
                first.near_branch_target() as u32
            }
            _ => rva,
        }
    }
}

/// Hook targets as RVAs, each with the reason it could not be resolved.
#[derive(Debug)]
pub struct WindowsTargets {
    pub check_app_ownership: Result<u32, String>,
    pub get_subscribed_apps: Result<u32, String>,
    pub recv_pkt: Result<u32, String>,
    pub send_frame: Result<u32, String>,
    pub cnet_packet_init: Result<(u32, PacketFields), String>,
    pub build_depot_dependency: Result<u32, String>,
    /// The loader and its buffer helpers, all as RVAs.
    pub load_depot_key: Result<(u32, KeyBufferCalls), String>,
}

pub fn resolve(image: &PeImage<'_>) -> Result<WindowsTargets, String> {
    let text = image.section(".text").copied().ok_or("no .text section")?;
    let text = Text {
        base: text.rva,
        bytes: image
            .slice(text.rva, text.virtual_size as usize)
            .ok_or(".text is not readable")?,
    };
    let functions = image.function_index();
    let vtables = rtti_vtables(image);
    let context = Context {
        image,
        text: &text,
        functions: &functions,
        vtables: &vtables,
    };

    let check_app_ownership = context.check_app_ownership();
    let build_depot_dependency = match &check_app_ownership {
        Ok(ownership) => context.build_depot_dependency(*ownership),
        Err(_) => Err("CheckAppOwnership is unresolved".to_owned()),
    };
    Ok(WindowsTargets {
        get_subscribed_apps: context.get_subscribed_apps(),
        recv_pkt: context.recv_pkt(),
        send_frame: context.send_frame(),
        cnet_packet_init: context.cnet_packet_init(),
        load_depot_key: context.load_depot_key(),
        check_app_ownership,
        build_depot_dependency,
    })
}

struct Context<'c, 'a> {
    image: &'c PeImage<'a>,
    text: &'c Text<'a>,
    functions: &'c FunctionIndex,
    vtables: &'c [RttiVtable],
}

impl Context<'_, '_> {
    /// `class`'s implementation of `interface::method`, and the offset of the
    /// interface subobject its `this` points at.
    fn implementation(
        &self,
        class: &str,
        interface: &str,
        method: &str,
    ) -> Result<(u32, u32), String> {
        let layout = interface_layout(self.image, self.vtables, interface)
            .ok_or_else(|| format!("{interface} proxy vtable not found"))?;
        let slot = match layout.slots_of(method)[..] {
            [slot] => slot,
            ref slots => return Err(format!("{interface}::{method} has {} slots", slots.len())),
        };
        let vtable = implementation_vtable(self.image, self.vtables, class, interface)
            .ok_or_else(|| format!("{class} vtable for {interface} not found"))?;
        let entry = *vtable
            .slots
            .get(slot)
            .ok_or_else(|| format!("{class} vtable has no slot {slot}"))?;
        Ok((self.text.through_thunk(entry), vtable.subobject_offset))
    }

    /// `CUser::GetAppOwnershipInfo` moves `this` back to the `CUser` object and
    /// hands the AppID to `CheckAppOwnership` as its first call.
    fn check_app_ownership(&self) -> Result<u32, String> {
        let (adapter, subobject) =
            self.implementation("CUser", "IClientUser", "GetAppOwnershipInfo")?;
        let adjusts_this = self.text.decode(adapter, 0x80).iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Add
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::RCX
                && matches!(
                    instruction.op1_kind(),
                    OpKind::Immediate32to64 | OpKind::Immediate8to64
                )
                && instruction.immediate(1) as i64 == -i64::from(subobject)
        });
        if !adjusts_this {
            return Err("GetAppOwnershipInfo does not adjust this to CUser".to_owned());
        }
        let trace = self
            .text
            .trace(adapter)
            .ok_or("GetAppOwnershipInfo is outside .text")?;
        let call = trace
            .calls
            .iter()
            .find(|call| call.target.is_some())
            .ok_or("GetAppOwnershipInfo makes no direct call")?;
        if call.args[1] != Some(Value::Arg(1)) {
            return Err("GetAppOwnershipInfo does not pass the AppID on".to_owned());
        }
        Ok(self.text.rva(call.target.unwrap_or_default()))
    }

    fn get_subscribed_apps(&self) -> Result<u32, String> {
        let (function, _) = self.implementation("CUser", "IClientUser", "GetSubscribedApps")?;
        let trace = self
            .text
            .trace(function)
            .ok_or("GetSubscribedApps is outside .text")?;
        if !(1..=3).all(|argument| trace.arguments_read.contains(&argument)) {
            return Err("GetSubscribedApps does not take the list, size and flag".to_owned());
        }
        Ok(function)
    }

    /// The one function that loads `scope` once, near its entry.
    fn self_named(&self, scope: &str) -> Result<u32, String> {
        let references = self.image.lea_references(&self.image.string_rvas(scope));
        let mut by_function: Vec<(u32, Vec<u32>)> = Vec::new();
        for reference in references {
            let Some(function) = self.functions.function_containing(self.image, reference) else {
                continue;
            };
            match by_function.iter_mut().find(|(entry, _)| *entry == function) {
                Some((_, list)) => list.push(reference),
                None => by_function.push((function, vec![reference])),
            }
        }
        let mut matches = by_function.iter().filter(|(function, list)| {
            matches!(list[..], [reference] if reference - function < SCOPE_NAME_WINDOW)
        });
        match (matches.next(), matches.next()) {
            (Some((function, _)), None) => Ok(*function),
            (None, _) => Err(format!("no function opens the {scope:?} scope")),
            (Some(_), Some(_)) => Err(format!("several functions open the {scope:?} scope")),
        }
    }

    fn recv_pkt(&self) -> Result<u32, String> {
        let function = self.self_named(RECV_PKT_SCOPE)?;
        let trace = self
            .text
            .trace(function)
            .ok_or("RecvPkt is outside .text")?;
        if !trace.arguments_read.contains(&1) {
            return Err("RecvPkt does not take the packet".to_owned());
        }
        Ok(function)
    }

    /// The frame builder refuses to send unless the connection is open
    /// (state 2), checked right after the scope opens.
    fn send_frame(&self) -> Result<u32, String> {
        let function = self.self_named(SEND_FRAME_SCOPE)?;
        let checks_open = self
            .text
            .decode(function, SCOPE_NAME_WINDOW as usize)
            .iter()
            .any(|instruction| {
                instruction.mnemonic() == Mnemonic::Cmp
                    && instruction.op0_kind() == OpKind::Memory
                    && instruction.memory_displacement64() == 0x10
                    && instruction.memory_size().size() == 4
                    && matches!(
                        instruction.op1_kind(),
                        OpKind::Immediate8to32 | OpKind::Immediate32
                    )
                    && instruction.immediate(1) == 2
            });
        if !checks_open {
            return Err("BBuildAndAsyncSendFrame does not check the open state".to_owned());
        }
        Ok(function)
    }

    fn build_depot_dependency(&self, check_app_ownership: u32) -> Result<u32, String> {
        let function = self.self_named(BUILD_DEPOT_DEPENDENCY_SCOPE)?;
        let calls_ownership = self
            .text
            .decode(function, BODY_WINDOW)
            .iter()
            .any(|instruction| {
                instruction.flow_control() == FlowControl::Call
                    && instruction.op0_kind() == OpKind::NearBranch64
                    && instruction.near_branch_target() == u64::from(check_app_ownership)
            });
        if !calls_ownership {
            return Err("BuildDepotDependency does not check app ownership".to_owned());
        }
        Ok(function)
    }

    /// Functions whose code loads `literal`.
    fn functions_loading(&self, literal: &str) -> Vec<u32> {
        let mut functions: Vec<u32> = self
            .image
            .lea_references(&self.image.string_rvas(literal))
            .into_iter()
            .filter_map(|reference| self.functions.function_containing(self.image, reference))
            .collect();
        functions.sort_unstable();
        functions.dedup();
        functions
    }

    /// `CNetPacket::Init` asserts its data pointer; of the functions carrying
    /// that assertion it is the one that stores its arguments as packet fields.
    fn cnet_packet_init(&self) -> Result<(u32, PacketFields), String> {
        let mut decoded = self
            .functions_loading(PACKET_DATA_ASSERT)
            .into_iter()
            .filter_map(|function| {
                let offset = self.text.offset(function)?;
                cnet_packet::decode_init_with(Abi::Win64, self.text.bytes, offset)
                    .ok()
                    .map(|fields| (function, fields))
            });
        match (decoded.next(), decoded.next()) {
            (Some(found), None) => Ok(found),
            (None, _) => Err("no CNetPacket::Init candidate decodes".to_owned()),
            (Some(_), Some(_)) => Err("several CNetPacket::Init candidates decode".to_owned()),
        }
    }

    /// The loader takes the output buffer as its third argument and fills it
    /// through the reserve, config-store read and put-position sequence.
    fn load_depot_key(&self) -> Result<(u32, KeyBufferCalls), String> {
        let mut decoded = self
            .functions_loading(DEPOT_KEY_FORMAT)
            .into_iter()
            .filter_map(|function| {
                let calls = depot_key_loader::decode_with(
                    Abi::Win64,
                    self.text.base as usize,
                    self.text.bytes,
                    function as usize,
                )
                .ok()?;
                let trace = self.text.trace(function)?;
                let reserves_argument = trace.calls.iter().any(|call| {
                    call.target.map(|target| self.text.rva(target))
                        == Some(calls.ensure_capacity as u32)
                        && call.args[0] == Some(Value::Arg(2))
                });
                reserves_argument.then_some((function, calls))
            });
        match (decoded.next(), decoded.next()) {
            (Some(found), None) => Ok(found),
            (None, _) => Err("no depot key loader candidate decodes".to_owned()),
            (Some(_), Some(_)) => Err("several depot key loader candidates decode".to_owned()),
        }
    }
}
