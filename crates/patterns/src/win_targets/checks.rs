//! Semantic checks a Windows target's address must pass, whether a recipe or
//! a hotfix pattern located it. A check reads the function's own code
//! and never the anchor the resolver finds it by, so it still holds when that
//! anchor changes.

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};

use super::{names, Abi, Analysis, Value, FILE_WRITE_LIMIT, PACKAGE_INFO_ALLOCATION};
use crate::cnet_packet::{self, PacketFields};
use crate::depot_key_loader;
use crate::x86::{has_immediate, near_call_target};

/// The frame builder checks the connection state within this many bytes of
/// its entry.
const ENTRY_WINDOW: usize = 0x100;

impl Analysis<'_> {
    /// Check that `function` is the target `name`.
    pub(super) fn check(&self, name: &str, function: u32) -> Result<(), String> {
        self.checked(name, function)
            .unwrap_or_else(|| Err(format!("{name} has no check")))
    }

    /// [`Self::check`] for a target that has a check; `None` otherwise.
    pub(super) fn checked(&self, name: &str, function: u32) -> Option<Result<(), String>> {
        let shape: fn(&Self, u32) -> bool = match name {
            names::REMOVE_SITE_LICENSES => Self::is_remove_site_licenses,
            names::CNET_PACKET_INIT => {
                |analysis, function| analysis.packet_init_fields(function).is_some()
            }
            names::LOAD_DEPOT_KEY => {
                |analysis, function| analysis.depot_key_calls(function).is_some()
            }
            names::GET_PACKAGE_INFO => Self::is_package_lookup,
            names::GROW_VECTOR_U32 => Self::is_grow_vector_u32,
            names::WRITE_VDF_FILE => Self::is_file_write,
            names::BUILD_COMPLETE => Self::is_build_complete,
            names::REPEATED_FIELD_ADD => {
                |analysis, function| analysis.repeated_field_add_shape(function).is_some()
            }
            names::SEND_FRAME => Self::is_send_frame,
            names::USER_INTERFACE_INIT => Self::is_user_interface_init,
            names::MARK_LICENSE_AS_CHANGED => Self::is_mark_license_as_changed,
            names::CHECK_APP_OWNERSHIP => Self::is_check_app_ownership,
            names::GET_SUBSCRIBED_APPS => Self::is_get_subscribed_apps,
            names::RECV_PKT => Self::is_recv_pkt,
            names::BUILD_DEPOT_DEPENDENCY => Self::is_build_depot_dependency,
            names::USER_RUN_FRAME => Self::is_user_run_frame,
            names::REGISTER_INTERNAL_CALLBACK => Self::is_register_internal_callback,
            names::USER_INTERFACE_DESTRUCTOR => Self::is_user_interface_destructor,
            names::SET_API_CALL_RESULT => Self::is_set_api_call_result,
            names::GET_SHADER_CACHE_DEPOT => Self::is_get_shader_cache_depot,
            names::GET_LOCKING_ACCOUNT => Self::is_get_locking_account,
            names::HTTP_START => Self::is_http_start,
            names::SPAWN_PROCESS => Self::is_spawn_process,
            names::IPC_DISPATCH => Self::is_ipc_dispatch,
            names::IS_VISIBLE_IN_GAMES_LIST => Self::is_visible_in_games_list_shape,
            names::FILL_IN_APP_OVERVIEW => Self::is_fill_in_app_overview,
            names::GET_APP_BY_ID => Self::is_get_app_by_id,
            names::UI_RUN_FRAME => Self::is_app_controller_run_frame,
            names::MARK_APP_CHANGE => Self::is_mark_app_change,
            _ => return None,
        };
        Some(self.check_entry(function).and_then(|()| {
            if shape(self, function) {
                Ok(())
            } else {
                Err(format!("0x{function:x} is not {name}"))
            }
        }))
    }

    /// `RemoveSiteLicenses` marks each site license (payment method 0x50 at
    /// +0x14 of a license entry) as changed, then ends with
    /// `RebuildLicensesCache(this); SendLicenseUpdates(this); return true`.
    pub(super) fn is_remove_site_licenses(&self, function: u32) -> bool {
        let body = self.code(function, 0x200);
        let site_license_filter = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_displacement64() == 0x14
                && instruction.memory_index() != Register::None
                && has_immediate(instruction, 0x50)
        });
        site_license_filter && Self::rebuilds_and_notifies(&body)
    }

    /// `function` is a function entry, as every target is.
    pub(super) fn check_entry(&self, function: u32) -> Result<(), String> {
        if self.function_containing(function) == Some(function) {
            Ok(())
        } else {
            Err(format!("0x{function:x} is not a function entry"))
        }
    }

    /// `function` does not start inside another function's code. A leaf
    /// function has no `.pdata` entry, so not being in the table is allowed.
    pub(super) fn check_not_inside(&self, function: u32) -> Result<(), String> {
        match self.function_containing(function) {
            Some(start) if start != function => Err(format!(
                "0x{function:x} is inside the function at 0x{start:x}"
            )),
            _ => Ok(()),
        }
    }

    /// `CNetPacket::Init` stores its arguments as the packet fields; returns
    /// their offsets.
    pub(super) fn packet_init_fields(&self, function: u32) -> Option<PacketFields> {
        let offset = self.text.offset(function)?;
        cnet_packet::decode_init_with(Abi::Win64, self.text.bytes, offset).ok()
    }

    /// The loader reserves its third argument and fills it through the
    /// config-store read and put-position sequence.
    pub(super) fn depot_key_calls(
        &self,
        function: u32,
    ) -> Option<depot_key_loader::KeyBufferCalls> {
        let calls = depot_key_loader::decode_with(
            Abi::Win64,
            self.text.base as usize,
            self.text.bytes,
            function as usize,
        )
        .ok()?;
        let trace = self.text.trace(function)?;
        let reserves_argument = trace.calls.iter().any(|call| {
            call.target.map(|target| self.text.rva(target)) == Some(calls.ensure_capacity as u32)
                && call.args[0] == Some(Value::Arg(2))
        });
        reserves_argument.then_some(calls)
    }

    /// A tree lookup over 0x20-byte nodes keyed at +0x10 that allocates a
    /// missing package entry.
    pub(super) fn is_package_lookup(&self, function: u32) -> bool {
        let body = self.code(function, 0x100);
        let field = |instruction: &Instruction, displacement: u64, size: usize| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_base() == Register::RCX
                && instruction.memory_displacement64() == displacement
                && instruction.memory_size().size() == size
        };
        let tree_root = body.iter().any(|instruction| field(instruction, 0x20, 4));
        let tree_nodes = body.iter().any(|instruction| field(instruction, 0x38, 8));
        let node_stride = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Shl
                && instruction.op1_kind() == OpKind::Immediate8
                && instruction.immediate8() == 5
        });
        let key_compare = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_displacement64() == 0x10
        });
        let allocation = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::ECX
                && matches!(instruction.op1_kind(), OpKind::Immediate32)
                && instruction.immediate(1) == PACKAGE_INFO_ALLOCATION
        });
        tree_root && tree_nodes && node_stride && key_compare && allocation
    }

    /// The 4-byte element instance of `CUtlVector::GrowVector`: sizes the
    /// allocation for 4-byte elements, adds the count to the vector size at
    /// +0x10 and makes one direct call, to the allocation size calculation.
    pub(super) fn is_grow_vector_u32(&self, function: u32) -> bool {
        let body = self.code(function, 0x200);
        let element_size = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::R9D
                && matches!(instruction.op1_kind(), OpKind::Immediate32)
                && instruction.immediate(1) == 4
        });
        // The vector argument is kept in the register rcx is copied to.
        let vector = body.iter().take(12).find_map(|instruction| {
            (instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == Register::RCX
                && instruction.op0_register().size() == 8)
                .then(|| instruction.op0_register())
        });
        let adds_count = vector.is_some_and(|vector| {
            body.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Add
                    && instruction.op0_kind() == OpKind::Memory
                    && instruction.memory_base() == vector
                    && instruction.memory_displacement64() == 0x10
                    && instruction.memory_size().size() == 4
                    && instruction.op1_kind() == OpKind::Register
            })
        });
        let direct_calls = body
            .iter()
            .filter(|instruction| near_call_target(instruction).is_some())
            .count();
        element_size && adds_count && direct_calls == 1
    }

    /// `FileWrite(app, root, file, data, size)` refuses data over 100 MB.
    fn is_file_write(&self, function: u32) -> bool {
        let limited = self.code(function, 0x100).iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp && has_immediate(instruction, FILE_WRITE_LIMIT)
        });
        limited
            && self.text.trace(function).is_some_and(|trace| {
                (1..=3).all(|argument| trace.arguments_read.contains(&argument))
            })
    }

    /// The change arrives as argument 1; the body marks its `overview` field
    /// present and sets `full_update`.
    pub(super) fn is_build_complete(&self, function: u32) -> bool {
        let body = self.code(function, 0x200);
        let Some(change) = body
            .iter()
            .find(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Register
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == Register::RDX
            })
            .map(Instruction::op0_register)
        else {
            return false;
        };
        let on_change = |instruction: &Instruction, displacement: u64| {
            instruction.memory_base() == change
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == displacement
        };
        let has_bits = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Or
                && on_change(instruction, super::CHANGE_HAS_BITS)
                && has_immediate(instruction, 1)
        });
        let overview = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Lea
                && on_change(instruction, super::CHANGE_OVERVIEW)
        });
        let full_update = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && on_change(instruction, super::CHANGE_FULL_UPDATE)
                && has_immediate(instruction, 1)
        });
        has_bits && overview && full_update
    }

    /// The frame builder refuses to send unless the connection is open
    /// (state 2 at +0x10), checked near its entry.
    pub(super) fn is_send_frame(&self, function: u32) -> bool {
        // The payload length is encoded inline below 126, else as the 126 or
        // 127 marker followed by a 16- or 64-bit length.
        let body = self.code(function, 0x800);
        let length_markers = [0x7e, 0x7f].into_iter().all(|marker| {
            body.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Or && has_immediate(instruction, marker)
            })
        }) && Self::compares_with(&body, 0x7e);
        // Client frames are masked: payload bytes are XORed with the key.
        let masked = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Xor
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_index() != Register::None
                && instruction.memory_size().size() == 1
        });
        // The first byte is the caller's opcode (argument 1) with FIN set.
        let opcode = body.iter().take(16).find_map(|instruction| {
            (instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == Register::EDX)
                .then(|| instruction.op0_register().full_register())
        });
        let on_opcode = |instruction: &Instruction, mnemonic: Mnemonic, value: u64| {
            instruction.mnemonic() == mnemonic
                && instruction.op0_kind() == OpKind::Register
                && Some(instruction.op0_register().full_register()) == opcode
                && has_immediate(instruction, value)
        };
        let header = body
            .iter()
            .any(|instruction| on_opcode(instruction, Mnemonic::And, 0xf))
            && body
                .iter()
                .any(|instruction| on_opcode(instruction, Mnemonic::Or, 0x80));
        length_markers
            && masked
            && header
            && self
                .text
                .decode(function, ENTRY_WINDOW)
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
                })
    }

    /// `CUserInterface::Init(owner, user, pipe)` stores the user and pipe at
    /// +4 and +8.
    pub(super) fn is_user_interface_init(&self, function: u32) -> bool {
        let stores = |displacement: u64, source: Register| {
            self.text.decode(function, 0x40).iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Memory
                    && instruction.memory_base() == Register::RCX
                    && instruction.memory_displacement64() == displacement
                    && instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == source
            })
        };
        stores(4, Register::EDX) && stores(8, Register::R8D)
    }

    /// Instructions of `function`, within its `.pdata` extent and `window`.
    pub(super) fn code(&self, function: u32, window: usize) -> Vec<Instruction> {
        let end = self
            .image
            .function_end(u64::from(function))
            .map_or(function, |end| end as u32);
        let length = (end.saturating_sub(function) as usize).min(window);
        self.text.decode(function, length)
    }

    pub(super) fn reads_arguments(&self, function: u32, arguments: &[u8]) -> bool {
        self.text.trace(function).is_some_and(|trace| {
            arguments
                .iter()
                .all(|argument| trace.arguments_read.contains(argument))
        })
    }

    /// Direct call targets in `body`.
    fn direct_callees(body: &[Instruction]) -> Vec<u32> {
        let mut callees: Vec<u32> = body
            .iter()
            .filter_map(near_call_target)
            .map(|target| target as u32)
            .collect();
        callees.sort_unstable();
        callees.dedup();
        callees
    }

    fn compares_with(body: &[Instruction], value: u64) -> bool {
        body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp && has_immediate(instruction, value)
        })
    }

    fn has_memory_operand(instruction: &Instruction) -> bool {
        (0..instruction.op_count()).any(|operand| instruction.op_kind(operand) == OpKind::Memory)
    }

    /// `mnemonic` with a memory operand at `displacement` and immediate `value`.
    fn memory_immediate(
        body: &[Instruction],
        mnemonic: Mnemonic,
        displacement: u64,
        value: u64,
    ) -> bool {
        body.iter().any(|instruction| {
            instruction.mnemonic() == mnemonic
                && Self::has_memory_operand(instruction)
                && instruction.memory_displacement64() == displacement
                && has_immediate(instruction, value)
        })
    }

    /// Whether `function` is a slot of the primary vtable of `type_name`.
    fn is_virtual_of(&self, type_name: &str, function: u32) -> bool {
        self.vtables().iter().any(|vtable| {
            vtable.type_name == type_name
                && vtable.subobject_offset == 0
                && vtable
                    .slots
                    .iter()
                    .any(|&slot| self.through_thunk(slot) == function)
        })
    }

    /// Adds the package to the changed-license set, hashed with the murmur3
    /// finaliser, records the flag in the set's 12-byte entry, and marks every
    /// app of the package (+0x40 IDs, +0x50 count).
    fn is_mark_license_as_changed(&self, function: u32) -> bool {
        let body = self.code(function, 0x400);
        let hashed = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Imul && has_immediate(instruction, 0x85eb_ca6b)
        }) && body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Imul && has_immediate(instruction, 0xc2b2_ae35)
        });
        let flag = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index_scale() == 4
                && instruction.memory_displacement64() == 4
                && instruction.memory_size().size() == 1
        });
        let apps = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && Self::has_memory_operand(instruction)
                && instruction.memory_displacement64() == 0x50
        });
        hashed && flag && apps && self.reads_arguments(function, &[0, 1, 2])
    }

    /// Fills the ownership result (argument 2): both "owned through site
    /// licenses" flags start set, site licenses (payment 0x50) update them,
    /// and licenses before 2005-08-31 count as legacy.
    fn is_check_app_ownership(&self, function: u32) -> bool {
        let body = self.code(function, 0x1000);
        Self::memory_immediate(&body, Mnemonic::Mov, 0x33, 0x101)
            && Self::memory_immediate(&body, Mnemonic::Cmp, 0x14, 0x50)
            && Self::compares_with(&body, 0x4316_a6f0)
    }

    /// Walks the licenses through the package lookup, skipping packages whose
    /// info is still pending (status 3) and licenses of type 7.
    fn is_get_subscribed_apps(&self, function: u32) -> bool {
        let body = self.code(function, 0x600);
        // Timed licenses expire after 31 days.
        Self::memory_immediate(&body, Mnemonic::Cmp, 0x18, 3)
            && Self::memory_immediate(&body, Mnemonic::Cmp, 0x24, 7)
            && Self::compares_with(&body, 0x28_de80)
            && Self::direct_callees(&body)
                .into_iter()
                .any(|callee| self.is_package_lookup(callee))
            && self.reads_arguments(function, &[1, 2, 3])
    }

    /// The `CCMConnection` virtual that parses the packet (`Parse(packet,
    /// true)`) and hands it to the interface's own `RecvPkt` (slot 3).
    fn is_recv_pkt(&self, function: u32) -> bool {
        let body = self.code(function, 0x100);
        let parses = body.windows(2).any(|pair| {
            pair[0].mnemonic() == Mnemonic::Mov
                && pair[0].op0_register() == Register::DL
                && has_immediate(&pair[0], 1)
                && near_call_target(&pair[1]).is_some()
        });
        let forwards = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Call
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_base() != Register::RIP
                && instruction.memory_displacement64() == 0x18
        });
        parses
            && forwards
            && self.reads_arguments(function, &[1])
            && self.is_virtual_of(".?AVCCMConnection@@", function)
    }

    /// Checks the app's ownership twice while building the depot list, whose
    /// 0x20-byte entries it clears field by field (+0x1c word, +0x1e byte).
    fn is_build_depot_dependency(&self, function: u32) -> bool {
        let body = self.code(function, 0x2000);
        let ownership_checks = body
            .iter()
            .filter_map(near_call_target)
            .map(|target| target as u32)
            .filter(|&callee| self.is_check_app_ownership(callee))
            .count();
        let clears_entry = |displacement: u64, size: usize| {
            body.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_kind() == OpKind::Memory
                    && instruction.memory_index() != Register::None
                    && instruction.memory_displacement64() == displacement
                    && instruction.memory_size().size() == size
                    && instruction.op1_kind() == OpKind::Register
            })
        };
        ownership_checks >= 2 && clears_entry(0x1c, 2) && clears_entry(0x1e, 1)
    }

    /// The `CUser` virtual that, while logged on (state 4 at +0x178), builds
    /// EMsg 5517 and bounds its reply by 32 KiB.
    fn is_user_run_frame(&self, function: u32) -> bool {
        let body = self.code(function, 0x1000);
        Self::memory_immediate(&body, Mnemonic::Cmp, 0x178, 4)
            && body.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_register() == Register::EDX
                    && has_immediate(instruction, 0x158d)
            })
            && Self::compares_with(&body, 0x8000)
            && self.is_virtual_of(".?AVCUser@@", function)
    }

    /// Asserts the callback is unregistered (+0x10) with a valid ID (+0x18),
    /// appends it to the manager's list and records the manager in it.
    fn is_register_internal_callback(&self, function: u32) -> bool {
        let body = self.code(function, 0x200);
        let Some(callback) = body.iter().take(8).find_map(|instruction| {
            (instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == Register::RCX
                && instruction.op0_register().size() == 8)
                .then(|| instruction.op0_register())
        }) else {
            return false;
        };
        let on_callback = |instruction: &Instruction, displacement: u64| {
            instruction.memory_base() == callback
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == displacement
        };
        let unregistered = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && on_callback(instruction, 0x10)
                && instruction.memory_size().size() == 8
                && has_immediate(instruction, 0)
        });
        let valid_id = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && on_callback(instruction, 0x18)
                && instruction.memory_size().size() == 4
                && has_immediate(instruction, 0)
        });
        let appended = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index_scale() == 8
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register() == callback
        });
        let recorded = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && on_callback(instruction, 0x10)
                && instruction.op1_kind() == OpKind::Register
        });
        unregistered && valid_id && appended && recorded
    }

    /// Asserts the reference count at +0 is zero, then frees the interface
    /// members one after another through the same function.
    fn is_user_interface_destructor(&self, function: u32) -> bool {
        let body = self.code(function, 0x400);
        let refcount = body.iter().take(4).any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && instruction.memory_base() == Register::RCX
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == 0
                && instruction.memory_size().size() == 4
                && has_immediate(instruction, 0)
        });
        if !refcount {
            return false;
        }
        // `mov rcx, [this + member]; ...; call free; mov [this + member], 0`
        // for consecutive members.
        let mut freed: Vec<u64> = Vec::new();
        let mut loaded: Option<u64> = None;
        let mut called: Option<u64> = None;
        for instruction in &body {
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::RCX
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
            {
                loaded = Some(instruction.memory_displacement64());
                called = None;
            } else if near_call_target(instruction).is_some() {
                called = loaded.take();
            } else if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
                && instruction.op1_kind() == OpKind::Register
                && called == Some(instruction.memory_displacement64())
            {
                freed.push(instruction.memory_displacement64());
                called = None;
            }
        }
        freed.sort_unstable();
        freed.dedup();
        freed.len() >= 6
            && freed
                .windows(2)
                .take(5)
                .all(|pair| pair[1] - pair[0] <= 0x10)
    }

    /// Stores the result in a 0x38-byte call record and posts
    /// `SteamAPICallCompleted_t` (703).
    fn is_set_api_call_result(&self, function: u32) -> bool {
        let body = self.code(function, 0x800);
        let posts_completion = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Register
                && has_immediate(instruction, super::API_CALL_COMPLETED)
        });
        let record = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Imul && has_immediate(instruction, 0x38)
        });
        posts_completion && record && self.reads_arguments(function, &[1, 2, 3])
    }

    /// Two app-info reads of the AppID at +0xC: the type in the common
    /// section (2) must be 1 (game) before the config section (7) is read.
    fn is_get_shader_cache_depot(&self, function: u32) -> bool {
        let body = self.code(function, 0x100);
        // The section each app-info read passes in r8d since the previous call.
        let mut sections: Vec<u64> = Vec::new();
        let mut section = None;
        for instruction in &body {
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::R8D
                && instruction.op1_kind() == OpKind::Immediate32
            {
                section = Some(instruction.immediate(1));
            } else if instruction.flow_control() == FlowControl::Call {
                sections.extend(section.take());
            }
        }
        let app_id_reads = body
            .iter()
            .filter(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op0_register() == Register::EDX
                    && instruction.op1_kind() == OpKind::Memory
                    && instruction.memory_displacement64() == 0xc
            })
            .count();
        sections == [2, 7] && app_id_reads >= 2 && Self::compares_with(&body, 1)
    }

    /// The lock owner lookup: a tree of 0x38-byte nodes keyed by AppID at
    /// +0x10, whose result is cleared when it is this account.
    pub(super) fn is_get_locking_account(&self, function: u32) -> bool {
        let Ok(account_member) = self.account_member() else {
            return false;
        };
        let body = self.code(function, 0x200);
        let stride = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Imul && has_immediate(instruction, 0x38)
        });
        let key = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_displacement64() == 0x10
        });
        let own_account = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Cmp
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_displacement64() == account_member
        });
        stride && key && own_account
    }

    /// The `CUser` member holding the account SteamID, as `CUser::GetSteamID`
    /// reads it.
    pub(super) fn account_member(&self) -> Result<u64, String> {
        let (get_steam_id, subobject) =
            self.implementation("CUser", "IClientUser", "GetSteamID")?;
        self.text
            .decode(get_steam_id, 0x10)
            .first()
            .filter(|load| load.op1_kind() == OpKind::Memory && load.memory_base() == Register::RCX)
            .map(|load| (i64::from(subobject) + load.memory_displacement64() as i64) as u64)
            .ok_or_else(|| "GetSteamID does not read a member".to_owned())
    }

    /// Counts the job start, ORs the caller's flag (argument 3) into the
    /// handle at +0x52 and builds a work item with four cumulative timers.
    fn is_http_start(&self, function: u32) -> bool {
        let body = self.code(function, 0x800);
        let counted = body.iter().take(12).any(|instruction| {
            instruction.mnemonic() == Mnemonic::Inc
                && instruction.memory_base() == Register::RCX
                && instruction.memory_displacement64() == 0x40
                && instruction.memory_size().size() == 8
        });
        let flag = body.iter().any(|instruction| {
            instruction.mnemonic() == Mnemonic::Or
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_displacement64() == 0x52
                && instruction.memory_size().size() == 1
        });
        let mut timers: Vec<(Register, Vec<u64>)> = Vec::new();
        for instruction in &body {
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_kind() == OpKind::Memory
                && instruction.memory_index() == Register::None
                && instruction.op1_kind() == OpKind::Register
                && instruction.op1_register().size() == 8
            {
                let source = instruction.op1_register();
                let offset = instruction.memory_displacement64();
                match timers.iter_mut().find(|(register, _)| *register == source) {
                    Some((_, offsets)) => offsets.push(offset),
                    None => timers.push((source, vec![offset])),
                }
            }
        }
        let timer_slots = timers.iter().any(|(_, offsets)| {
            [0x40, 0x60, 0x80, 0xa0]
                .iter()
                .all(|offset| offsets.contains(offset))
        });
        counted && flag && timer_slots && self.reads_arguments(function, &[1, 2, 3])
    }

    /// Launches special-case a few AppIDs by number.
    fn is_spawn_process(&self, function: u32) -> bool {
        let body = self.code(function, 0x2000);
        [0xf168, 0xf22f, 0xa546]
            .into_iter()
            .all(|app| Self::compares_with(&body, app))
            && self.reads_arguments(function, &[2, 3])
    }

    /// The `CIPCServer` virtual that checks the pipe, reads the command byte
    /// and switches on commands 1, 2, 5, 6 and 9.
    fn is_ipc_dispatch(&self, function: u32) -> bool {
        let body = self.code(function, 0x400);
        let steps: Vec<u64> = body
            .iter()
            .filter(|instruction| {
                matches!(instruction.mnemonic(), Mnemonic::Sub | Mnemonic::Cmp)
                    && instruction.op0_kind() == OpKind::Register
                    && matches!(
                        instruction.op1_kind(),
                        OpKind::Immediate8to32 | OpKind::Immediate32
                    )
            })
            .map(|instruction| instruction.immediate(1))
            .collect();
        let switch = steps.windows(5).any(|window| window == [1, 1, 3, 1, 3]);
        switch
            && self.is_virtual_of(super::IPC_SERVER_TYPE, function)
            && self.reads_arguments(function, &[1, 2, 3])
    }

    /// Hides a few AppIDs by number and tests the app's type bits at +0x14.
    fn is_visible_in_games_list_shape(&self, function: u32) -> bool {
        let body = self.code(function, 0x400);
        [0xf168, 0xf22f, 0xa546]
            .into_iter()
            .all(|app| Self::compares_with(&body, app))
            && Self::memory_immediate(&body, Mnemonic::Test, 0x14, 2)
    }

    /// Sets the overview's has-bits for its later fields (+0x14) and its
    /// boolean fields at +0xfc..+0xff.
    fn is_fill_in_app_overview(&self, function: u32) -> bool {
        let body = self.code(function, 0x2000);
        [0x800, 0x4000, 0x8000]
            .into_iter()
            .all(|bit| Self::memory_immediate(&body, Mnemonic::Or, 0x14, bit))
            && [0xfc, 0xfe, 0xff]
                .into_iter()
                .all(|field| Self::memory_immediate(&body, Mnemonic::Mov, field, 1))
            && self.reads_arguments(function, &[1, 2])
    }

    /// Looks the AppID up and tests the high bit of the entry at +0x58.
    fn is_get_app_by_id(&self, function: u32) -> bool {
        let body = self.code(function, 0x200);
        Self::memory_immediate(&body, Mnemonic::Test, 0x58, 0x8000_0000)
            && self.reads_arguments(function, &[1, 2])
    }

    /// The one `CSteamUIAppController` virtual that calls `GetAppByID`.
    fn is_app_controller_run_frame(&self, function: u32) -> bool {
        self.is_virtual_of(super::APP_CONTROLLER_TYPE, function)
            && Self::direct_callees(&self.code(function, 0x2000))
                .into_iter()
                .any(|callee| self.is_get_app_by_id(callee))
    }

    /// Queues an app change: bounds the pending list at 32 entries (+0x3c),
    /// counts the change (+0x58) and stores both flags as one word.
    fn is_mark_app_change(&self, function: u32) -> bool {
        let body = self.code(function, 0x400);
        Self::memory_immediate(&body, Mnemonic::Cmp, 0x3c, 0x20)
            && body.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Inc
                    && Self::has_memory_operand(instruction)
                    && instruction.memory_displacement64() == 0x58
                    && instruction.memory_size().size() == 8
            })
            && self.reads_arguments(function, &[1, 2])
    }
}
