//! Body validators for x86 and x86_64 Linux builds.
//!
//! Each validator re-encodes the instructions it expects with iced and looks
//! for their bytes in the function body.

use iced_x86::code_asm::*;

use super::{Evidence, SemanticCheck};

mod api_call_result;
#[cfg(feature = "tools")]
pub mod report;

/// Instruction set a validator table is written for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SemanticArch {
    X86,
    X86_64,
}

const STEAMCLIENT32_SEMANTIC_CHECKS: &[SemanticCheck] = with_ipc_checks_x86!(32;
    SemanticCheck::new(
        "CSteamEngine::SetAPICallResult",
        set_api_call_result32_evidence,
        "stack args + result map stride=0x30 + 703 gate",
    ),
    SemanticCheck::new(
        "CSteamEngine::RegisterInternalCallback",
        register_internal_callback32_evidence,
        "one-argument wrapper + callback fields + global manager assignment",
    )
    .labelled("CSteamEngine::RegisterInternalCallback wrapper"),
    SemanticCheck::new(
        "CUserInterface::Init",
        user_interface_init32_evidence,
        "user/pipe arguments + interface construction + owner stores",
    )
    .labelled("CUserInterface::Init owner setup"),
    SemanticCheck::new(
        "CUserInterface::~CUserInterface",
        user_interface_destructor32_evidence,
        "owner refcount gate + interface release + member clearing",
    )
    .labelled("CUserInterface destructor owner cleanup"),
    SemanticCheck::new(
        "CUser::CheckAppOwnership",
        check_app_ownership32_evidence,
        "ownership result + license state",
    ),
    SemanticCheck::new(
        "CUser::GetSubscribedApps",
        get_subscribed_apps32_evidence,
        "args=appid-list flags",
    ),
    SemanticCheck::new(
        "LoadDepotDecryptionKey",
        load_depot_key32_evidence,
        "depot key loader",
    ),
    SemanticCheck::new(
        "BuildDepotDependency",
        build_depot_dependency32_evidence,
        "args=depot dependency",
    ),
    SemanticCheck::new(
        "CShaderCacheManager::GetShaderCacheDepot",
        get_shader_cache_depot32_evidence,
        "local app-info shader depot accessor",
    )
    .labelled("CShaderCacheManager::GetShaderCacheDepot accessor"),
    SemanticCheck::new(
        "CFamilySharing::GetLockingAccount",
        |code, offset| get_locking_account_evidence(32, code, offset),
        "family library lock lookup",
    ),
    SemanticCheck::new(
        "CWebSocketConnection::BBuildAndAsyncSendFrame",
        websocket_send_frame32_evidence,
        "websocket frame builder",
    ),
    SemanticCheck::new(
        "CCMConnection::RecvPkt",
        ccm_recv_pkt32_evidence,
        "packet wrapper + downstream dispatch",
    ),
    SemanticCheck::new(
        "CNetPacket::Alloc",
        |code, offset| cnet_packet_alloc_evidence(32, code, offset),
        "allocator call + constructed packet",
    ),
    SemanticCheck::new(
        "CNetPacket::Init",
        |code, offset| cnet_packet_init_evidence(32, code, offset),
        "argument stores into packet fields",
    ),
    SemanticCheck::new(
        "CNetPacket::Release",
        |code, offset| cnet_packet_release_evidence(32, code, offset),
        "refcount decrement",
    ),
    SemanticCheck::new(
        "CWorkThreadPool::AddWorkItem",
        work_thread_pool_add_work_item32_evidence,
        "pool state + item enqueue",
    ),
    SemanticCheck::new(
        "CWebSocketConnection::PostDelayedCloseWorkItem",
        websocket_delayed_close32_evidence,
        "CNet pool global + work item allocation",
    ),
    SemanticCheck::new(
        "CHTTPRequestJob::Start",
        http_request_job_start32_evidence,
        "start boundary + download consumer layout",
    ),
    SemanticCheck::new(
        "CUser::MarkLicenseAsChanged",
        mark_license_changed32_evidence,
        "license change map update",
    ),
    SemanticCheck::new(
        "CUser::RemoveSiteLicenses",
        remove_site_licenses32_evidence,
        "site-license removal",
    ),
    SemanticCheck::new(
        "CUtlMemory::Grow",
        cutl_memory_grow32_evidence,
        "cutlmemory<u32> grow",
    ),
    SemanticCheck::new(
        "CConfigStore::WriteVdfFile",
        write_vdf_file32_evidence,
        "vdf write path",
    ),
    SemanticCheck::new(
        "CUser::SpawnProcess",
        spawn_process32_evidence,
        "spawn process args",
    ),
    SemanticCheck::new(
        "CUser::BuildSpawnEnvBlock",
        build_spawn_env_block32_evidence,
        "spawn env builder",
    ),
    SemanticCheck::new(
        "SetEnvString",
        set_env_string32_evidence,
        "env map insertion",
    ),
);

const STEAMCLIENT64_SEMANTIC_CHECKS: &[SemanticCheck] = with_ipc_checks_x86!(64;
    SemanticCheck::new(
        "CSteamEngine::SetAPICallResult",
        set_api_call_result64_evidence,
        "SysV args + result map stride=0x38 + 703 gate",
    ),
    SemanticCheck::new(
        "CSteamEngine::RegisterInternalCallback",
        register_internal_callback64_evidence,
        "one-argument wrapper + callback fields + global manager assignment",
    )
    .labelled("CSteamEngine::RegisterInternalCallback wrapper"),
    SemanticCheck::new(
        "CUserInterface::Init",
        user_interface_init64_evidence,
        "SysV user/pipe arguments + interface construction + owner stores",
    )
    .labelled("CUserInterface::Init owner setup"),
    SemanticCheck::new(
        "CUserInterface::~CUserInterface",
        user_interface_destructor64_evidence,
        "owner refcount gate + interface release + member clearing",
    )
    .labelled("CUserInterface destructor owner cleanup"),
    SemanticCheck::new(
        "CUser::CheckAppOwnership",
        check_app_ownership64_evidence,
        "ownership result + license state",
    ),
    SemanticCheck::new(
        "CUser::GetSubscribedApps",
        get_subscribed_apps64_evidence,
        "args=appid-list flags",
    ),
    SemanticCheck::new(
        "LoadDepotDecryptionKey",
        load_depot_key64_evidence,
        "depot key loader",
    ),
    SemanticCheck::new(
        "BuildDepotDependency",
        build_depot_dependency64_evidence,
        "args=depot dependency",
    ),
    SemanticCheck::new(
        "CShaderCacheManager::GetShaderCacheDepot",
        get_shader_cache_depot64_evidence,
        "local app-info shader depot accessor",
    )
    .labelled("CShaderCacheManager::GetShaderCacheDepot accessor"),
    SemanticCheck::new(
        "CFamilySharing::GetLockingAccount",
        |code, offset| get_locking_account_evidence(64, code, offset),
        "family library lock lookup",
    ),
    SemanticCheck::new(
        "CWebSocketConnection::BBuildAndAsyncSendFrame",
        websocket_send_frame64_evidence,
        "websocket frame builder",
    ),
    SemanticCheck::new(
        "CCMConnection::RecvPkt",
        ccm_recv_pkt64_evidence,
        "packet wrapper + downstream dispatch",
    ),
    SemanticCheck::new(
        "CNetPacket::Alloc",
        |code, offset| cnet_packet_alloc_evidence(64, code, offset),
        "allocator call + constructed packet",
    ),
    SemanticCheck::new(
        "CNetPacket::Init",
        |code, offset| cnet_packet_init_evidence(64, code, offset),
        "argument stores into packet fields",
    ),
    SemanticCheck::new(
        "CNetPacket::Release",
        |code, offset| cnet_packet_release_evidence(64, code, offset),
        "refcount decrement",
    ),
    SemanticCheck::new(
        "CWorkThreadPool::AddWorkItem",
        work_thread_pool_add_work_item64_evidence,
        "pool state + item enqueue",
    ),
    SemanticCheck::new(
        "CWebSocketConnection::PostDelayedCloseWorkItem",
        websocket_delayed_close64_evidence,
        "CNet pool global + work item allocation",
    ),
    SemanticCheck::new(
        "CHTTPRequestJob::Start",
        http_request_job_start64_evidence,
        "start boundary + download consumer layout",
    ),
    SemanticCheck::new(
        "CUser::MarkLicenseAsChanged",
        mark_license_changed64_evidence,
        "license change map update",
    ),
    SemanticCheck::new(
        "CUser::RemoveSiteLicenses",
        remove_site_licenses64_evidence,
        "site-license removal",
    ),
    SemanticCheck::new(
        "CUtlMemory::Grow",
        cutl_memory_grow64_evidence,
        "cutlmemory grow",
    ),
    SemanticCheck::new(
        "CConfigStore::WriteVdfFile",
        write_vdf_file64_evidence,
        "vdf write path",
    ),
    SemanticCheck::new(
        "CUser::SpawnProcess",
        spawn_process64_evidence,
        "spawn process args",
    ),
    SemanticCheck::new(
        "CUser::BuildSpawnEnvBlock",
        build_spawn_env_block64_evidence,
        "spawn env builder",
    ),
    SemanticCheck::new(
        "SetEnvString",
        set_env_string64_evidence,
        "env map insertion",
    ),
);

const STEAMUI32_SEMANTIC_CHECKS: &[SemanticCheck] = &[
    SemanticCheck::new(
        "CSteamUIAppController::RunFrame",
        steamui_run_frame32_evidence,
        "ui frame tick",
    ),
    SemanticCheck::new(
        "CSteamUIAppController::FillInAppOverview",
        fill_in_app_overview32_evidence,
        "steam app layout fill",
    ),
    SemanticCheck::new(
        "CSteamApp::IsVisibleInGamesList",
        is_visible_in_games_list32_evidence,
        "Steam library visibility predicate",
    ),
    SemanticCheck::new(
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
        build_complete_app_overview_change32_evidence,
        "overview change layout",
    ),
    SemanticCheck::new(
        "CSteamUIAppController::GetAppByID",
        get_app_by_id32_evidence,
        "app lookup",
    ),
    SemanticCheck::new(
        "CUpdateManager::MarkAppChange",
        mark_app_change32_evidence,
        "library change mark",
    ),
    SemanticCheck::new(
        "google::protobuf::RepeatedField<uint32>::Add",
        repeated_field_add32_evidence,
        "repeated-field add abi",
    ),
    SemanticCheck::new(
        "google::protobuf::RepeatedField<uint32>::Reserve",
        repeated_field_reserve32_evidence,
        "repeated-field reserve",
    ),
];

const STEAMUI64_SEMANTIC_CHECKS: &[SemanticCheck] = &[
    SemanticCheck::new(
        "CSteamUIAppController::RunFrame",
        steamui_run_frame64_evidence,
        "ui frame tick",
    ),
    SemanticCheck::new(
        "CSteamUIAppController::FillInAppOverview",
        fill_in_app_overview64_evidence,
        "steam app layout fill",
    ),
    SemanticCheck::new(
        "CSteamApp::IsVisibleInGamesList",
        is_visible_in_games_list64_evidence,
        "Steam library visibility predicate",
    ),
    SemanticCheck::new(
        "CSteamUIAppController::BuildCompleteAppOverviewChange",
        build_complete_app_overview_change64_evidence,
        "overview change layout",
    ),
    SemanticCheck::new(
        "CSteamUIAppController::GetAppByID",
        get_app_by_id64_evidence,
        "app lookup",
    ),
    SemanticCheck::new(
        "CUpdateManager::MarkAppChange",
        mark_app_change64_evidence,
        "library change mark",
    ),
    SemanticCheck::new(
        "google::protobuf::RepeatedField<uint32>::Add",
        repeated_field_add64_evidence,
        "repeated-field add abi",
    ),
    SemanticCheck::new(
        "google::protobuf::RepeatedField<uint32>::Reserve",
        repeated_field_reserve64_evidence,
        "repeated-field reserve",
    ),
];

pub(super) fn checks(module: &str, arch: SemanticArch) -> &'static [SemanticCheck] {
    match (module, arch) {
        ("steamclient", SemanticArch::X86) => STEAMCLIENT32_SEMANTIC_CHECKS,
        ("steamclient", SemanticArch::X86_64) => STEAMCLIENT64_SEMANTIC_CHECKS,
        ("steamui", SemanticArch::X86) => STEAMUI32_SEMANTIC_CHECKS,
        ("steamui", SemanticArch::X86_64) => STEAMUI64_SEMANTIC_CHECKS,
        _ => &[],
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SteamAppLayout {
    game_id_off: usize,
    app_id_off: usize,
    purchased_time_off: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AppOverviewChangeLayout {
    app_overview_off: usize,
    removed_appid_off: usize,
}

fn discover_steam_app64_layout(
    code: &[u8],
    fill_in_app_overview_offset: usize,
) -> Option<SteamAppLayout> {
    let bytes = bounded_tail(code, fill_in_app_overview_offset, 0x900)?;

    let game_id_off = find_x64_rbp_dword_or_qword_load(bytes, 0x08)?;
    let app_id_off = find_x64_rbp_dword_or_qword_load(bytes, 0x10)?;
    let purchased_time_off = find_x64_rbp_dword_or_qword_load(bytes, 0x2c)?;

    Some(SteamAppLayout {
        game_id_off,
        app_id_off,
        purchased_time_off,
    })
}

fn discover_steam_app32_layout(
    code: &[u8],
    fill_in_app_overview_offset: usize,
) -> Option<SteamAppLayout> {
    let bytes = bounded_tail(code, fill_in_app_overview_offset, 0x900)?;

    let game_id_off = find_x86_steam_app_game_id_load(bytes)?;
    let app_id_off = find_x86_any_reg_disp8_load(bytes, 0x0c)?;
    let purchased_time_off = find_x86_any_reg_disp8_load(bytes, 0x28)?;

    Some(SteamAppLayout {
        game_id_off,
        app_id_off,
        purchased_time_off,
    })
}

fn discover_app_overview_change64_layout(
    code: &[u8],
    build_complete_offset: usize,
) -> Option<AppOverviewChangeLayout> {
    let bytes = bounded_tail(code, build_complete_offset, 0x200)?;
    // Both register allocations operate on the same change argument. Keep the
    // repeated field and both flags tied to that register.
    if ![rbx, rbp].into_iter().any(|change| {
        has_asm64(bytes, |a| a.lea(rdi, qword_ptr(change + 0x18)))
            && has_asm64(bytes, |a| a.mov(byte_ptr(change + 0x40), 1))
            && has_asm64(bytes, |a| a.or(dword_ptr(change + 0x10), 1))
    }) {
        return None;
    }
    // app_overview is a 24-byte RepeatedPtrField; removed_appid follows it
    // and ends at the first flag.
    Some(AppOverviewChangeLayout {
        app_overview_off: 0x18,
        removed_appid_off: 0x30,
    })
}

/// The app map's offset inside `CSteamUIAppController`, which differs between
/// builds.
const APP_MAP_OFFSETS64: [i32; 2] = [0xB58, 0xF80];

fn decode_x86(bytes: &[u8]) -> Vec<iced_x86::Instruction> {
    let mut decoder = iced_x86::Decoder::new(32, bytes, iced_x86::DecoderOptions::NONE);
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        instructions.push(instruction);
    }
    instructions
}

/// A PIC/GOT load followed by dereferencing and testing the diagnostic flag.
/// The GOT slot is a linker detail, not an offset in the app map.
fn has_x86_diagnostic_flag_read(bytes: &[u8]) -> bool {
    use iced_x86::{FlowControl, Mnemonic, OpKind, Register};

    let instructions = decode_x86(bytes);
    instructions.iter().enumerate().any(|(index, load)| {
        if load.mnemonic() != Mnemonic::Mov
            || load.op0_register() != Register::EAX
            || load.op1_kind() != OpKind::Memory
            || load.memory_base() != Register::EAX
            || load.memory_index() != Register::None
            || !(0x100..0x8000).contains(&load.memory_displacement64())
            || load.memory_displacement64() % 4 != 0
        {
            return false;
        }
        let mut dereferenced = false;
        for instruction in instructions.iter().skip(index + 1).take(12) {
            if instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::EAX
                && instruction.op1_kind() == OpKind::Memory
                && instruction.memory_base() == Register::EAX
                && instruction.memory_index() == Register::None
                && instruction.memory_displacement64() == 0
            {
                dereferenced = true;
            } else if instruction.mnemonic() == Mnemonic::Test
                && instruction.op0_register() == Register::EAX
                && instruction.op1_register() == Register::EAX
            {
                return dereferenced;
            } else if instruction.flow_control() != FlowControl::Next
                || (instruction.op0_kind() == OpKind::Register
                    && instruction.op0_register() == Register::EAX)
            {
                return false;
            }
        }
        false
    })
}

/// Read a tree's root, check its -1 sentinel, then read its node vector from
/// the same object. The root and vector are always 0x14 bytes apart.
fn has_x86_package_tree_lookup(bytes: &[u8]) -> bool {
    use iced_x86::{FlowControl, Mnemonic, OpKind, Register};

    decode_x86(bytes).windows(4).any(|window| {
        let [root, sentinel, branch, nodes] = window else {
            return false;
        };
        root.mnemonic() == Mnemonic::Mov
            && root.op0_register().is_gpr32()
            && root.op1_kind() == OpKind::Memory
            && root.memory_base().is_gpr32()
            && root.memory_index() == Register::None
            && (0x400..0x8000).contains(&root.memory_displacement64())
            && sentinel.mnemonic() == Mnemonic::Cmp
            && sentinel.op0_register() == root.op0_register()
            && sentinel
                .try_immediate(1)
                .is_ok_and(|value| value as u32 == u32::MAX)
            && branch.flow_control() == FlowControl::ConditionalBranch
            && nodes.mnemonic() == Mnemonic::Mov
            && nodes.op0_register().is_gpr32()
            && nodes.op1_kind() == OpKind::Memory
            && nodes.memory_base() == root.memory_base()
            && nodes.memory_index() == Register::None
            && nodes.memory_displacement64() == root.memory_displacement64() + 0x14
    })
}

fn has_x86_subobject_call(bytes: &[u8]) -> bool {
    use iced_x86::{FlowControl, Mnemonic, OpKind, Register};

    decode_x86(bytes).windows(3).any(|window| {
        let [add, push, call] = window else {
            return false;
        };
        add.mnemonic() == Mnemonic::Add
            && add.op0_kind() == OpKind::Register
            && add.op0_register() == Register::EDI
            && add
                .try_immediate(1)
                .is_ok_and(|field| (0x400..0x8000).contains(&field))
            && push.mnemonic() == Mnemonic::Push
            && push.op0_register() == add.op0_register()
            && call.flow_control() == FlowControl::Call
    })
}

fn has_app_map_load64(bytes: &[u8]) -> bool {
    APP_MAP_OFFSETS64
        .iter()
        .any(|&offset| has_asm64(bytes, |a| a.mov(rdi, qword_ptr(rax + offset))))
}

/// `mov byte ptr [reg + disp], imm` on any base register.
fn has_byte_store_imm32(bytes: &[u8], disp: u8, imm: u8) -> bool {
    bytes.windows(4).any(|window| {
        window[0] == 0xc6
            && (0x40..=0x47).contains(&window[1])
            && window[1] & 0x07 != 0x04
            && window[2] == disp
            && window[3] == imm
    })
}

/// `or dword ptr [reg + disp], imm8` on any base register.
fn has_or_dword_imm32(bytes: &[u8], disp: u8, imm: u8) -> bool {
    bytes.windows(4).any(|window| {
        window[0] == 0x83
            && (0x48..=0x4f).contains(&window[1])
            && window[1] & 0x07 != 0x04
            && window[2] == disp
            && window[3] == imm
    })
}

/// The change pointer stepped on by `disp`, as `add reg, disp` or
/// `lea reg, [reg + disp]`. Builds differ in which of the two they emit.
fn has_pointer_step32(bytes: &[u8], disp: u8) -> bool {
    let added = bytes
        .windows(3)
        .any(|window| window[0] == 0x83 && (0xc0..=0xc7).contains(&window[1]) && window[2] == disp);
    let leaed = bytes.windows(3).any(|window| {
        window[0] == 0x8d
            && (0x40..=0x7f).contains(&window[1])
            && window[1] & 0x07 != 0x04
            && window[2] == disp
    });
    added || leaed
}

fn discover_app_overview_change32_layout(
    code: &[u8],
    build_complete_offset: usize,
) -> Option<AppOverviewChangeLayout> {
    let bytes = bounded_tail(code, build_complete_offset, 0x120)?;
    // Register-agnostic: the layout returned below is unchanged across builds,
    // but which register holds the change object is not.
    if !has_pointer_step32(bytes, 0x10)
        || !has_byte_store_imm32(bytes, 0x2c, 1)
        || !has_or_dword_imm32(bytes, 0x08, 1)
    {
        return None;
    }
    // app_overview is a 16-byte RepeatedPtrField; removed_appid follows it
    // and ends at the first flag.
    Some(AppOverviewChangeLayout {
        app_overview_off: 0x10,
        removed_appid_off: 0x20,
    })
}

fn bounded_tail(bytes: &[u8], offset: usize, max_len: usize) -> Option<&[u8]> {
    let tail = bytes.get(offset..)?;
    Some(&tail[..tail.len().min(max_len)])
}

fn has_seq(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && bytes.windows(needle.len()).any(|w| w == needle)
}

fn has_asm32(
    bytes: &[u8],
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> bool {
    has_asm(bytes, 32, build)
}

fn asm_bytes32(
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> Option<Vec<u8>> {
    asm_bytes(32, build)
}

fn has_asm64(
    bytes: &[u8],
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> bool {
    has_asm(bytes, 64, build)
}

fn asm_bytes64(
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> Option<Vec<u8>> {
    asm_bytes(64, build)
}

fn has_asm(
    bytes: &[u8],
    bitness: u32,
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> bool {
    let Some(needle) = asm_bytes(bitness, build) else {
        return false;
    };
    has_seq(bytes, &needle)
}

fn asm_bytes(
    bitness: u32,
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
) -> Option<Vec<u8>> {
    let Ok(mut asm) = iced_x86::code_asm::CodeAssembler::new(bitness) else {
        return None;
    };
    if build(&mut asm).is_err() {
        return None;
    }
    let Ok(needle) = asm.assemble(0) else {
        return None;
    };
    Some(needle)
}

/// `lea eax, [ebx + imm32]`, the i686 PIC form of taking a global's address.
fn has_x86_lea_ebx_disp32(bytes: &[u8]) -> bool {
    bytes
        .windows(6)
        .any(|window| window[0] == 0x8D && window[1] == 0x83)
}

/// `lea rax, [rip + disp32]`.
fn has_x64_lea_rip_rel(bytes: &[u8]) -> bool {
    bytes
        .windows(7)
        .any(|window| window[0] == 0x48 && window[1] == 0x8D && window[2] == 0x05)
}

fn has_x86_mov_from_esi_disp8(bytes: &[u8], disp: u8) -> bool {
    bytes.windows(3).any(|w| {
        w[0] == 0x8b && (0x40..=0x7f).contains(&w[1]) && (w[1] & 0x07) == 0x06 && w[2] == disp
    })
}

fn has_x86_mov_from_any_disp8(bytes: &[u8], disp: u8) -> bool {
    bytes
        .windows(3)
        .any(|w| w[0] == 0x8b && (0x40..=0x7f).contains(&w[1]) && w[2] == disp)
}

fn has_x86_lea_eax_from_esi_disp32(bytes: &[u8], accepted_disps: &[u32]) -> bool {
    bytes.windows(6).any(|w| {
        if w[0] != 0x8d || w[1] != 0x86 {
            return false;
        }
        let disp = u32::from_le_bytes([w[2], w[3], w[4], w[5]]);
        accepted_disps.is_empty() || accepted_disps.contains(&disp)
    })
}

/// `lea eax, [esi + base]` on the license block found by `find_field_group`,
/// so the check follows the block wherever a build places it in `CUser`.
fn has_x86_license_vector_base32(bytes: &[u8], base: Option<u64>) -> bool {
    base.and_then(|base| u32::try_from(base).ok())
        .is_some_and(|base| has_x86_lea_eax_from_esi_disp32(bytes, &[base]))
}

fn has_x86_shl_rm32_by_2(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| w[0] == 0xc1 && (0xe0..=0xe7).contains(&w[1]) && w[2] == 0x02)
}

fn has_x86_and_eax_imm8(bytes: &[u8], imm: u8) -> bool {
    has_seq(bytes, &[0x83, 0xe0, imm])
}

fn has_x86_or_al_imm8(bytes: &[u8], imm: u8) -> bool {
    has_seq(bytes, &[0x0c, imm])
}

fn has_x86_sub_eax_imm8(bytes: &[u8], imm: u8) -> bool {
    has_seq(bytes, &[0x83, 0xe8, imm])
}

fn has_x86_cmp_eax_imm32(bytes: &[u8], imm: u32) -> bool {
    let imm = imm.to_le_bytes();
    bytes.windows(5).any(|w| w[0] == 0x3d && w[1..5] == imm)
}

fn has_x86_fstp_esp_disp8(bytes: &[u8], disp: u8) -> bool {
    has_seq(bytes, &[0xd9, 0x5c, 0x24, disp])
}

fn has_x86_test_ebp_disp8_imm8(bytes: &[u8], disp: u8, imm: u8) -> bool {
    has_seq(bytes, &[0xf6, 0x45, disp, imm])
}

fn has_x86_ebp_store_i32(bytes: &[u8], value: i32) -> bool {
    let value = value.to_le_bytes();
    bytes.windows(7).any(|w| {
        w[0] == 0xc7
            && matches!(w[1], 0x40..=0x7f)
            && w[3] == value[0]
            && w[4] == value[1]
            && w[5] == value[2]
            && w[6] == value[3]
    }) || bytes.windows(10).any(|w| {
        w[0] == 0xc7
            && matches!(w[1], 0x80..=0xbf)
            && w[6] == value[0]
            && w[7] == value[1]
            && w[8] == value[2]
            && w[9] == value[3]
    })
}

fn has_x86_call_after(bytes: &[u8], marker: &[u8], max_distance: usize) -> bool {
    bytes.windows(marker.len()).enumerate().any(|(idx, w)| {
        w == marker
            && bytes[idx + marker.len()..bytes.len().min(idx + marker.len() + max_distance)]
                .contains(&0xe8)
    })
}

fn has_asm32_call_after(
    bytes: &[u8],
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
    max_distance: usize,
) -> bool {
    let Some(marker) = asm_bytes32(build) else {
        return false;
    };
    has_x86_call_after(bytes, &marker, max_distance)
}

fn has_asm64_call_after(
    bytes: &[u8],
    build: impl FnOnce(&mut iced_x86::code_asm::CodeAssembler) -> Result<(), iced_x86::IcedError>,
    max_distance: usize,
) -> bool {
    let Some(marker) = asm_bytes64(build) else {
        return false;
    };
    has_x86_call_after(bytes, &marker, max_distance)
}

fn has_x86_push_edx_call_after(bytes: &[u8], max_distance: usize) -> bool {
    has_x86_call_after(bytes, &[0x52], max_distance)
}

fn has_x64_rsp_store_cl(bytes: &[u8]) -> bool {
    bytes
        .windows(4)
        .any(|w| w[0] == 0x88 && w[1] == 0x4c && w[2] == 0x24)
}

fn has_x64_stack_spill_r32(bytes: &[u8], reg: u8) -> bool {
    let modrm = 0x44 | ((reg & 0x07) << 3);
    bytes
        .windows(4)
        .any(|w| w[0] == 0x89 && w[1] == modrm && w[2] == 0x24)
}

fn has_x64_push_rbp_negative_local_before_call(bytes: &[u8]) -> bool {
    bytes.windows(7).enumerate().any(|(idx, w)| {
        if w[0] != 0x48
            || w[1] != 0x8d
            || w[2] != 0x85
            || i32::from_le_bytes([w[3], w[4], w[5], w[6]]) >= 0
        {
            return false;
        }
        let after_lea = &bytes[idx + 7..bytes.len().min(idx + 0x50)];
        let Some(push_rax_at) = after_lea.iter().position(|&byte| byte == 0x50) else {
            return false;
        };
        after_lea[push_rax_at + 1..].contains(&0xe8)
    })
}

fn has_x64_rip_lea(bytes: &[u8], modrm: u8) -> bool {
    bytes
        .windows(7)
        .any(|w| w[0] == 0x48 && w[1] == 0x8d && w[2] == modrm)
}

/// `CSteamEngine::RegisterInternalCallback`: the one-argument global wrapper.
/// steamrt adds a stack canary and keeps the handler in a local slot.
fn register_internal_callback32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let manager_field_read = has_x86_mov_disp8(bytes, 0x08, 0x8b);
    let callback_field_read = find_x86_mov_disp8(bytes, 0x0c, 0x8b);
    let manager_field_write = has_x86_mov_disp8(bytes, 0x08, 0x89);
    let pic_global_manager = bytes
        .windows(6)
        .any(|window| window[0] == 0x8d && window[1] & 0xc7 == 0x86);
    Some(Evidence::required([
        (
            "handler from first stack argument",
            has_seq(bytes, &[0x8b, 0x7d, 0x08]) || has_seq(bytes, &[0x8b, 0x45, 0x08]),
        ),
        (
            "no manager argument",
            !has_x86_ebp_memory_access(bytes, 0x0c),
        ),
        ("null manager field check", manager_field_read),
        (
            "nonnegative callback ID check",
            callback_field_read
                .is_some_and(|offset| has_signed_branch_after(32, bytes, offset.saturating_add(3))),
        ),
        ("PIC-relative global manager", pic_global_manager),
        (
            "pending handler insertion",
            has_x86_scaled_pointer_store(bytes),
        ),
        ("global manager written to handler", manager_field_write),
    ]))
}

fn register_internal_callback64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    Some(Evidence::required([
        (
            "handler from first SysV argument",
            has_seq(bytes, &[0x48, 0x89, 0xfb]),
        ),
        ("null handler check", has_seq(bytes, &[0x48, 0x85, 0xdb])),
        (
            "null manager field check",
            has_seq(bytes, &[0x48, 0x83, 0x7b, 0x10, 0x00]),
        ),
        (
            "nonnegative callback ID check",
            find_seq(bytes, &[0x8b, 0x43, 0x18])
                .is_some_and(|offset| has_signed_branch_after(64, bytes, offset.saturating_add(3))),
        ),
        (
            "RIP-relative global manager",
            has_x64_rip_relative_lea(bytes),
        ),
        (
            "pending handler insertion",
            has_x64_scaled_pointer_store(bytes),
        ),
        (
            "global manager written to handler",
            has_x64_nonstack_qword_store_disp8(bytes, 0x10),
        ),
    ]))
}

fn has_x86_mov_disp8(bytes: &[u8], displacement: u8, opcode: u8) -> bool {
    find_x86_mov_disp8(bytes, displacement, opcode).is_some()
}

fn find_x86_mov_disp8(bytes: &[u8], displacement: u8, opcode: u8) -> Option<usize> {
    bytes.windows(3).position(|window| {
        window[0] == opcode && window[1] & 0xc0 == 0x40 && window[2] == displacement
    })
}

fn find_seq(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    (!needle.is_empty())
        .then(|| {
            bytes
                .windows(needle.len())
                .position(|window| window == needle)
        })
        .flatten()
}

fn has_x86_ebp_memory_access(bytes: &[u8], displacement: u64) -> bool {
    use iced_x86::{Decoder, DecoderOptions, OpKind, Register};

    let mut decoder = Decoder::new(32, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let memory_operand = (0..instruction.op_count()).any(|index| {
            instruction.op_kind(index) == OpKind::Memory
                && instruction.memory_base() == Register::EBP
                && instruction.memory_displacement64() == displacement
        });
        if memory_operand {
            return true;
        }
    }
    false
}

/// `cmp dword ptr [base + any displacement], imm`.
///
/// The displacement is deliberately loose. Where a comparison only has to
/// identify a function, and no hook reads that field itself, the base register
/// and the constant carry the meaning: builds place such a field at different
/// offsets while the code around it is identical.
/// `movzx <r32>, byte ptr [base + any displacement]`.
fn has_movzx_byte_field(bitness: u32, bytes: &[u8], base: iced_x86::Register) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let reads_byte_field = instruction.mnemonic() == Mnemonic::Movzx
            && instruction.op1_kind() == OpKind::Memory
            && instruction.memory_base() == base
            && instruction.memory_index() == Register::None
            && instruction.memory_size().size() == 1;
        if reads_byte_field {
            return true;
        }
    }
    false
}

/// How many distinct fields of `base` the body takes the address of.
///
/// Steam's enqueue takes the address of the pool's own synchronisation objects;
/// which ones, and where they sit, differ between builds, so only the fact
/// that it addresses several of them is pinned.
fn count_addressed_fields(bitness: u32, bytes: &[u8], base: iced_x86::Register) -> usize {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let mut offsets: Vec<u64> = Vec::new();
    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let addresses_field = instruction.mnemonic() == Mnemonic::Lea
            && instruction.op1_kind() == OpKind::Memory
            && instruction.memory_base() == base
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement64() != 0;
        if addresses_field && !offsets.contains(&instruction.memory_displacement64()) {
            offsets.push(instruction.memory_displacement64());
        }
    }
    offsets.len()
}

/// A register loaded with a plausible work-item allocation size.
fn has_work_item_size(bitness: u32, bytes: &[u8]) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};

    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let sets_size = matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Push)
            && instruction
                .try_immediate(if instruction.mnemonic() == Mnemonic::Push {
                    0
                } else {
                    1
                })
                .is_ok_and(|size| (0x40..=0x1000).contains(&size));
        if sets_size {
            return true;
        }
    }
    false
}

/// Lowest displacement of a group of object fields the body reads at fixed
/// distances from each other, if it reads such a group.
///
/// Steam shifts whole blocks of `CUser` fields between builds without changing
/// the distances inside a block or the code around them, and it spreads the
/// reads over whichever base registers the register allocator picked. The
/// distances are what recognise the function; no hook reads these fields
/// itself, so their absolute position is not worth pinning.
fn find_field_group(bitness: u32, bytes: &[u8], gaps: &[u64]) -> Option<u64> {
    find_field_group_above(bitness, bytes, 0x400, gaps)
}

/// `find_field_group`, for objects whose fields start closer to the top.
fn find_field_group_above(bitness: u32, bytes: &[u8], min_field: u64, gaps: &[u64]) -> Option<u64> {
    use iced_x86::{Decoder, DecoderOptions, OpKind, Register};

    const MAX_FIELD: u64 = 0x8000;

    let mut fields: Vec<u64> = Vec::new();
    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let reads_field = (0..instruction.op_count())
            .any(|index| instruction.op_kind(index) == OpKind::Memory)
            && instruction.memory_index() == Register::None
            && instruction.memory_base().is_gpr();
        let displacement = instruction.memory_displacement64();
        if reads_field && (min_field..=MAX_FIELD).contains(&displacement) {
            fields.push(displacement);
        }
    }
    fields
        .iter()
        .copied()
        .filter(|base| gaps.iter().all(|gap| fields.contains(&(base + gap))))
        .min()
}

fn has_cmp_field_imm(bitness: u32, bytes: &[u8], base: iced_x86::Register, imm: u64) -> bool {
    has_cmp_field_imm_sized(bitness, bytes, base, 4, imm)
}

/// `cmp byte ptr [base + any displacement], imm`.
fn has_cmp_byte_field_imm(bitness: u32, bytes: &[u8], base: iced_x86::Register, imm: u64) -> bool {
    has_cmp_field_imm_sized(bitness, bytes, base, 1, imm)
}

fn has_cmp_field_imm_sized(
    bitness: u32,
    bytes: &[u8],
    base: iced_x86::Register,
    width: usize,
    imm: u64,
) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let compares_field = instruction.mnemonic() == Mnemonic::Cmp
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_base() == base
            && instruction.memory_index() == Register::None
            && instruction.memory_size().size() == width
            && instruction.try_immediate(1).is_ok_and(|value| value == imm);
        if compares_field {
            return true;
        }
    }
    false
}

fn has_x86_scaled_pointer_store(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|window| window[0] == 0x89 && window[1] & 0xc7 == 0x04 && window[2] & 0xc0 == 0x80)
}

fn has_signed_branch_after(bitness: u32, bytes: &[u8], offset: usize) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};

    let Some(window) = bytes.get(offset..bytes.len().min(offset.saturating_add(0x20))) else {
        return false;
    };
    let mut decoder = Decoder::new(bitness, window, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return false;
        }
        if instruction.mnemonic() == Mnemonic::Js {
            return true;
        }
    }
    false
}

fn has_x64_rip_relative_lea(bytes: &[u8]) -> bool {
    bytes.windows(7).any(|window| {
        (0x48..=0x4f).contains(&window[0]) && window[1] == 0x8d && window[2] & 0xc7 == 0x05
    })
}

fn has_x64_scaled_pointer_store(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|window| {
        (0x48..=0x4f).contains(&window[0])
            && window[1] == 0x89
            && window[2] & 0xc7 == 0x04
            && window[3] & 0xc0 == 0xc0
    })
}

fn has_x64_nonstack_qword_store_disp8(bytes: &[u8], displacement: u8) -> bool {
    bytes.windows(4).any(|window| {
        (0x48..=0x4f).contains(&window[0])
            && window[1] == 0x89
            && window[2] & 0xc0 == 0x40
            && window[2] & 0x07 != 0x04
            && window[3] == displacement
    })
}

/// `CUserInterface::Init`: owns the global-user IClient map wrappers. steamrt
/// stores its arguments through SSE registers and has its own variant.
fn user_interface_init32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::Register;

    let bytes = bounded_tail(code, offset, 0x700)?;
    let counts = owner_body_counts(bytes, 32, Register::ESI, Register::EAX);
    let separate_handle_stores =
        has_seq(bytes, &[0x89, 0x6e, 0x04]) && has_seq(bytes, &[0x89, 0x7e, 0x08]);
    let packed_handle_store = has_seq(bytes, &[0x66, 0x0f, 0xd6, 0x46, 0x04]);
    Some(Evidence::required([
        (
            "owner/user/pipe stack arguments",
            has_seq(bytes, &[0x8b, 0x74, 0x24, 0x20])
                && has_seq(bytes, &[0x8b, 0x6c, 0x24, 0x24])
                && has_seq(bytes, &[0x8b, 0x7c, 0x24, 0x28]),
        ),
        (
            "PIC function entry",
            bytes.starts_with(&[0x55, 0x57, 0x56, 0x53, 0xe8])
                && bytes.get(9..11) == Some(&[0x81, 0xc3]),
        ),
        (
            "user and pipe stored in owner",
            separate_handle_stores || packed_handle_store,
        ),
        ("multiple interface constructors", counts.calls >= 8),
        (
            "constructor results stored in owner",
            counts.pointer_stores >= 8,
        ),
    ]))
}

fn user_interface_init64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::Register;

    let bytes = bounded_tail(code, offset, 0x700)?;
    let counts = owner_body_counts(bytes, 64, Register::RBX, Register::RAX);
    let separate_handle_stores =
        has_seq(bytes, &[0x89, 0x77, 0x04]) && has_seq(bytes, &[0x89, 0x57, 0x08]);
    let packed_handle_store = has_seq(bytes, &[0x66, 0x0f, 0xd6, 0x47, 0x04]);
    Some(Evidence::required([
        (
            "owner preserved from first SysV argument",
            has_seq(bytes, &[0x48, 0x89, 0xfb]),
        ),
        (
            "user and pipe preserved",
            (has_seq(bytes, &[0x41, 0x89, 0xf4]) && has_seq(bytes, &[0x89, 0xd5]))
                || packed_handle_store,
        ),
        (
            "user and pipe stored in owner",
            separate_handle_stores || packed_handle_store,
        ),
        ("multiple interface constructors", counts.calls >= 8),
        (
            "constructor results stored in owner",
            counts.pointer_stores >= 8,
        ),
    ]))
}

/// `CUserInterface::~CUserInterface`: invalidates the owner before its
/// interface wrappers are released.
fn user_interface_destructor32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::Register;

    let bytes = bounded_tail(code, offset, 0x700)?;
    let counts = owner_body_counts(bytes, 32, Register::ESI, Register::EAX);
    Some(Evidence::required([
        (
            "PIC function entry",
            bytes.starts_with(&[0x56, 0x53, 0xe8]) && bytes.get(7..9) == Some(&[0x81, 0xc3]),
        ),
        (
            "owner refcount gate",
            has_seq(bytes, &[0x8b, 0x06, 0x85, 0xc0, 0x0f, 0x85]),
        ),
        ("multiple owner interface loads", counts.pointer_loads >= 8),
        ("multiple interface releases", counts.calls >= 8),
        ("released owner members cleared", counts.zero_stores >= 8),
    ]))
}

fn user_interface_destructor64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::Register;

    let bytes = bounded_tail(code, offset, 0x700)?;
    let counts = owner_body_counts(bytes, 64, Register::RBX, Register::RAX);
    Some(Evidence::required([
        (
            "owner preserved from first SysV argument",
            has_seq(bytes, &[0x48, 0x89, 0xfb]),
        ),
        (
            "owner refcount gate",
            has_seq(
                bytes,
                &[0x8b, 0x07, 0x48, 0x89, 0xfb, 0x85, 0xc0, 0x0f, 0x85],
            ),
        ),
        ("multiple owner interface loads", counts.pointer_loads >= 8),
        ("multiple interface releases", counts.calls >= 8),
        ("released owner members cleared", counts.zero_stores >= 8),
    ]))
}

#[derive(Clone, Copy, Default)]
struct OwnerBodyCounts {
    calls: usize,
    pointer_loads: usize,
    pointer_stores: usize,
    zero_stores: usize,
}

fn owner_body_counts(
    bytes: &[u8],
    bitness: u32,
    owner_register: iced_x86::Register,
    result_register: iced_x86::Register,
) -> OwnerBodyCounts {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};

    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    let mut counts = OwnerBodyCounts::default();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        if matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            counts.calls += 1;
        }
        if instruction.mnemonic() == Mnemonic::Mov
            && instruction.memory_base() == owner_register
            && instruction.memory_displacement64() >= 0x10
        {
            if instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Memory
            {
                counts.pointer_loads += 1;
            }
            if instruction.op0_kind() == OpKind::Memory {
                if instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == result_register
                {
                    counts.pointer_stores += 1;
                }
                if second_operand_is_zero_immediate(&instruction) {
                    counts.zero_stores += 1;
                }
            }
        }
        if instruction.flow_control() == FlowControl::Return {
            break;
        }
    }
    counts
}

fn second_operand_is_zero_immediate(instruction: &iced_x86::Instruction) -> bool {
    use iced_x86::OpKind;

    match instruction.op1_kind() {
        OpKind::Immediate8 => instruction.immediate8() == 0,
        OpKind::Immediate8to16 => instruction.immediate8to16() == 0,
        OpKind::Immediate8to32 => instruction.immediate8to32() == 0,
        OpKind::Immediate8to64 => instruction.immediate8to64() == 0,
        OpKind::Immediate16 => instruction.immediate16() == 0,
        OpKind::Immediate32 => instruction.immediate32() == 0,
        OpKind::Immediate32to64 => instruction.immediate32to64() == 0,
        OpKind::Immediate64 => instruction.immediate64() == 0,
        _ => false,
    }
}

/// `CSteamEngine::SetAPICallResult`: API-call result storage, where registered
/// vapor handles complete. The result map's offset in the engine differs
/// between builds and is a wildcard in the pattern.
fn set_api_call_result32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let shared = api_call_result::set_api_call_result_evidence(code, offset, 4)?;
    Some(Evidence::required([
        ("64-bit API call argument", shared.api_call_argument),
        ("API result map", shared.api_result_map),
        ("result record stride 0x30", shared.result_record_stride),
        ("target HSteamPipe argument", shared.target_pipe_argument),
        ("payload arguments", shared.payload_arguments),
        ("result callback argument", shared.result_callback_argument),
        ("SteamAPICallCompleted 703", shared.completion_callback),
    ]))
}

fn set_api_call_result64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let shared = api_call_result::set_api_call_result_evidence(code, offset, 8)?;
    Some(Evidence::required([
        ("API call handle argument", shared.api_call_argument),
        ("API result map", shared.api_result_map),
        ("result record stride 0x38", shared.result_record_stride),
        ("target HSteamPipe argument", shared.target_pipe_argument),
        ("payload arguments", shared.payload_arguments),
        ("result callback argument", shared.result_callback_argument),
        ("SteamAPICallCompleted 703", shared.completion_callback),
    ]))
}

fn check_app_ownership32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x600)?;
    let has_result_frame = has_asm32(bytes, |a| a.sub(esp, 0xACu32))
        && (has_asm32(bytes, |a| a.mov(ecx, 8)) || has_asm32(bytes, |a| a.mov(ecx, 0x0D)))
        && (has_asm32(bytes, |a| a.mov(dword_ptr(eax), -1))
            || has_asm32(bytes, |a| a.mov(dword_ptr(esi), -1)));
    // The license vector base, its count 0xc on, and the license state 0x28 on.
    let license_block = find_field_group(32, bytes, &[0xc, 0x28]);
    let has_license_state = license_block.is_some();
    let has_license_accumulators = (has_asm32(bytes, |a| a.mov(byte_ptr(eax + 0x28), 1))
        || has_asm32(bytes, |a| a.mov(byte_ptr(esi + 0x28), 1)))
        && (has_asm32(bytes, |a| a.mov(byte_ptr(eax + 0x30), 1))
            || has_asm32(bytes, |a| a.mov(byte_ptr(esi + 0x30), 1)))
        && (has_asm32(bytes, |a| a.mov(word_ptr(eax + 0x33), bx))
            || has_asm32(bytes, |a| a.mov(word_ptr(esi + 0x33), di)));
    let has_ownership_fields = has_byte_disp8_access(bytes, 0x24)
        && has_byte_disp8_access(bytes, 0x26)
        && has_byte_disp8_access(bytes, 0x35);
    let has_owned_app_iteration = (has_asm32(bytes, |a| a.mov(ecx, dword_ptr(edi + 0x0C)))
        || has_asm32(bytes, |a| a.mov(eax, dword_ptr(edi + 0x0C)))
        || has_asm32(bytes, |a| a.mov(eax, dword_ptr(eax + 0x0C))))
        && license_block.is_some()
        && (has_asm32(bytes, |a| a.lea(edx, dword_ptr(eax + eax * 8)))
            || has_asm32(bytes, |a| a.lea(ecx, dword_ptr(edx + edx * 8))));

    let mut evidence = Evidence::default();
    evidence.require("ownership result frame", has_result_frame);
    evidence.require("license state offsets", has_license_state);
    evidence.require("ownership result fields", has_ownership_fields);
    evidence.require("license accumulator fields", has_license_accumulators);
    evidence.require("owned app vector iteration", has_owned_app_iteration);
    Some(evidence)
}

fn check_app_ownership64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x600)?;
    let old_result_frame = has_asm64(bytes, |a| a.sub(rsp, 0xB8))
        && has_asm64(bytes, |a| a.mov(ecx, 6))
        && has_asm64(bytes, |a| a.mov(dword_ptr(rsp + 0x70), -1));
    let current_result_frame = has_asm64(bytes, |a| a.sub(rsp, 0xB8))
        && has_asm64(bytes, |a| a.mov(eax, -1))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rbx), rax));
    // The license state pair sits 0x24 apart, 0x10 past the license vector base.
    let has_license_state = find_field_group(64, bytes, &[0x10, 0x34]).is_some();
    let old_license_accumulators = has_asm64(bytes, |a| a.mov(byte_ptr(r14 + 0x28), 1))
        && has_asm64(bytes, |a| a.mov(byte_ptr(r14 + 0x30), 1))
        && has_asm64(bytes, |a| a.mov(word_ptr(r14 + 0x33), r8w));
    let current_license_accumulators = has_asm64(bytes, |a| a.mov(byte_ptr(rbx + 0x28), 1))
        && has_asm64(bytes, |a| a.mov(byte_ptr(rbx + 0x30), 1))
        && has_asm64(bytes, |a| a.mov(word_ptr(rbx + 0x33), r8w));
    let has_ownership_fields = has_byte_disp8_access(bytes, 0x24)
        && has_byte_disp8_access(bytes, 0x26)
        && has_byte_disp8_access(bytes, 0x35);
    let old_owned_app_iteration = has_asm64(bytes, |a| a.mov(eax, dword_ptr(rax + 0x10)))
        && has_asm64(bytes, |a| a.movsxd(rdx, dword_ptr(rdx + r13 * 4)));
    let current_owned_app_iteration = has_asm64(bytes, |a| a.mov(edx, dword_ptr(rax + 0x10)))
        && has_asm64(bytes, |a| a.movsxd(rax, dword_ptr(rax + r12 * 4)));

    let mut evidence = Evidence::default();
    evidence.require(
        "ownership result frame",
        old_result_frame || current_result_frame,
    );
    evidence.require("license state offsets", has_license_state);
    evidence.require(
        "license accumulator fields",
        old_license_accumulators || current_license_accumulators,
    );
    evidence.require("ownership result fields", has_ownership_fields);
    evidence.require(
        "owned app vector iteration",
        old_owned_app_iteration || current_owned_app_iteration,
    );
    Some(evidence)
}

fn has_byte_disp8_access(bytes: &[u8], displacement: u8) -> bool {
    bytes.windows(3).any(|window| {
        matches!(window[0], 0x80 | 0x88 | 0x8A | 0xC6)
            && window[1] & 0xC0 == 0x40
            && window[2] == displacement
    }) || bytes.windows(4).any(|window| {
        window[0] == 0x0F
            && matches!(window[1], 0xB6 | 0xBE)
            && window[2] & 0xC0 == 0x40
            && window[3] == displacement
    })
}

fn get_subscribed_apps32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;
    // A license entry occupies 9 * 8 bytes; the vector base and count are 0xc
    // apart even when CUser's surrounding fields move.
    let license_iteration = decode_x86(bytes).windows(2).any(|window| {
        use iced_x86::{Mnemonic, Register};
        let [index, entry] = window else {
            return false;
        };
        index.mnemonic() == Mnemonic::Lea
            && index.memory_base() == index.memory_index()
            && index.memory_base().is_gpr32()
            && index.memory_index_scale() == 8
            && index.memory_displacement64() == 0
            && entry.mnemonic() == Mnemonic::Lea
            && entry.memory_base().is_gpr32()
            && entry.memory_index() == index.op0_register()
            && entry.memory_index() != Register::None
            && entry.memory_index_scale() == 8
            && entry.memory_displacement64() == 0
    }) && find_field_group(32, bytes, &[0xc]).is_some();
    Some(Evidence::required([
        (
            "subscription flag argument",
            has_asm32(bytes, |a| a.movzx(eax, byte_ptr(ebp + 0x14))),
        ),
        (
            "appid list source",
            has_asm32(bytes, |a| {
                a.push(0)?;
                a.push(0)
            }) || license_iteration,
        ),
    ]))
}

fn get_subscribed_apps64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x260)?;
    // The license vector base and its count, 0x10 apart.
    let license_vector = find_field_group(64, bytes, &[0x10]);
    // 0x50-byte license entries, indexed off the license vector base. The base
    // is read from wherever the block sits, so only the shape is pinned.
    let entry_stride = has_asm64(bytes, |a| a.lea(rbx, qword_ptr(r15 + r15 * 4)))
        || has_asm64(bytes, |a| a.lea(rbx, qword_ptr(r13 + r13 * 4)));
    let entry_id_check = (has_asm64(bytes, |a| a.mov(r13d, dword_ptr(rbx)))
        && has_asm64(bytes, |a| a.cmp(r13d, -1)))
        || (has_asm64(bytes, |a| a.mov(r12d, dword_ptr(rbx)))
            && has_asm64(bytes, |a| a.cmp(r12d, -1)));
    let has_license_entry = entry_stride
        && has_asm64(bytes, |a| a.shl(rbx, 4))
        && entry_id_check
        && license_vector.is_some();
    Some(Evidence::required([
        (
            "include hidden subscriptions flag",
            has_x64_rsp_store_cl(bytes),
        ),
        ("license vector count", license_vector.is_some()),
        ("known license entry layout", has_license_entry),
        (
            "package lookup state",
            // The lookup sub-object's own offset in CUser moves between
            // builds (0x1018, 0x1440, 0x1490 so far) together with the
            // surrounding fields, so only `add rdi, <sub-object>` and the
            // package state read are pinned.
            has_x64_add_rdi_field(bytes, 0x800..0x4000)
                && has_asm64(bytes, |a| a.cmp(dword_ptr(rax + 0x18), 3)),
        ),
    ]))
}

/// `add rdi, imm32` with the immediate in `range`, forming a sub-object
/// pointer as the first argument.
fn has_x64_add_rdi_field(bytes: &[u8], range: std::ops::Range<u32>) -> bool {
    has_x64_add_imm32_field(bytes, &[0x48, 0x81, 0xC7], range)
}

/// `add r64, imm32` encoded as `opcode` with the immediate in `range`.
fn has_x64_add_imm32_field(bytes: &[u8], opcode: &[u8; 3], range: std::ops::Range<u32>) -> bool {
    bytes.windows(7).any(|window| {
        window[..3] == opcode[..]
            && range.contains(&u32::from_le_bytes([
                window[3], window[4], window[5], window[6],
            ]))
    })
}

/// `LoadDepotDecryptionKey`; see `vapor_forge_patterns::depot_key_loader` for
/// the buffer calls the hook repeats.
fn load_depot_key32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    Some(Evidence::required([(
        "key buffer reservation, config-store read and put-position calls",
        vapor_forge_patterns::depot_key_loader::decode(32, 0, code, offset).is_ok(),
    )]))
}

fn load_depot_key64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    Some(Evidence::required([(
        "key buffer reservation, config-store read and put-position calls",
        vapor_forge_patterns::depot_key_loader::decode(64, 0, code, offset).is_ok(),
    )]))
}

/// `CShaderCacheManager::GetShaderCacheDepot`: reads game/shadercachedepot
/// from the local app-info cache.
fn get_shader_cache_depot32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    Some(Evidence::required([
        (
            "shader manager readiness",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(eax + 0x44)))
                && has_asm32(bytes, |a| a.test(eax, eax)),
        ),
        (
            "app-info AppID",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(eax + 0x08))),
        ),
        (
            "game type lookup",
            has_seq(bytes, &[0x6A, 0x02]) && has_seq(bytes, &[0x83, 0xF8, 0x01]),
        ),
        ("shader depot lookup", has_seq(bytes, &[0x6A, 0x07])),
    ]))
}

fn get_shader_cache_depot64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    let app_id = has_asm64(bytes, |a| a.mov(esi, dword_ptr(rbx + 0x0C)))
        || has_asm64(bytes, |a| a.mov(esi, dword_ptr(rbp + 0x0C)));
    Some(Evidence::required([
        (
            "shader manager readiness",
            has_asm64(bytes, |a| a.mov(eax, dword_ptr(rax + 0x7C)))
                && has_asm64(bytes, |a| a.test(eax, eax)),
        ),
        ("app-info AppID", app_id),
        (
            "game type lookup",
            has_seq(bytes, &[0xBA, 0x02, 0x00, 0x00, 0x00]) && has_seq(bytes, &[0x83, 0xF8, 0x01]),
        ),
        (
            "shader depot lookup",
            has_seq(bytes, &[0xBA, 0x07, 0x00, 0x00, 0x00]),
        ),
    ]))
}

/// `CFamilySharing::GetLockingAccount`: the account holding the family library
/// lock on an app, or 0 when the app is free, a lender is available, or this
/// account holds the lock.
/// Checks the lock lookup past the tree search the pattern covers: the lender
/// short circuit, the 16-byte player scan and the self-account comparison.
fn get_locking_account_evidence(bitness: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let bytes = bounded_tail(code, offset, 0x90)?;
    let lender_off = if bitness == 64 { 0x1C } else { 0x18 };
    let mut lender_register = None;
    let mut lender_check = false;
    let mut player_step = false;
    let mut self_compare = false;
    let mut decoder = Decoder::new(bitness, bytes, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let register_operand = |index| instruction.op_kind(index) == OpKind::Register;
        if instruction.mnemonic() == Mnemonic::Test
            && register_operand(0)
            && instruction.op0_register() == instruction.op1_register()
            && lender_register == Some(instruction.op0_register())
        {
            lender_check = true;
        }
        if instruction.mnemonic() == Mnemonic::Mov
            && register_operand(0)
            && instruction.op1_kind() == OpKind::Memory
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement64() == lender_off
            && instruction.memory_size().size() == 4
        {
            lender_register = Some(instruction.op0_register());
        }
        if instruction.mnemonic() == Mnemonic::Add
            && register_operand(0)
            && instruction
                .try_immediate(1)
                .is_ok_and(|value| value == 0x10)
        {
            player_step = true;
        }
        let memory_operand = if instruction.op0_kind() == OpKind::Memory {
            Some(1)
        } else if instruction.op1_kind() == OpKind::Memory {
            Some(0)
        } else {
            None
        };
        if instruction.mnemonic() == Mnemonic::Cmp
            && memory_operand.is_some_and(register_operand)
            && instruction.memory_index() == Register::None
            && !matches!(
                instruction.memory_base(),
                Register::ESP | Register::EBP | Register::RSP | Register::RBP
            )
            && (0x100..0x1000).contains(&instruction.memory_displacement64())
        {
            self_compare = true;
        }
    }
    Some(Evidence::required([
        ("available lender check", lender_check),
        ("player scan", player_step),
        ("self account comparison", self_compare),
    ]))
}

/// `BuildDepotDependency`: the argument spills sit at build-specific frame
/// offsets, so the patterns pin only the frame size and the spill shape. A
/// three-argument `CUserAppManager` virtual with a 0x6c frame looks similar on
/// i686 steamrt but is not this function.
fn build_depot_dependency32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x220)?;
    // All builds spill the eight stack arguments under a 0x22C frame; steamrt
    // keeps the third one in ESI instead of going through EAX.
    let large_arg_form = has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x08)))
        && (has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x10)))
            || has_asm32(bytes, |a| a.mov(esi, dword_ptr(ebp + 0x10))))
        && has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x14)))
        && has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x24)))
        && has_asm32(bytes, |a| a.sub(esp, 0x22Cu32));
    Some(Evidence::required([
        ("known depot dependency arg form", large_arg_form),
        (
            "ownership result init",
            has_asm32(bytes, |a| a.mov(ecx, 0x0D)) && has_x86_ebp_store_i32(bytes, -1),
        ),
        (
            "CheckAppOwnership arguments",
            has_asm32_call_after(bytes, |a| a.push(dword_ptr(eax + 0x80)), 0x20),
        ),
        (
            "dependency state/result path",
            // Form and pass the depot-state sub-object, wherever CUser stores it.
            has_x86_subobject_call(bytes)
                || has_asm32(bytes, |a| a.mov(dword_ptr(ebx + 0x14), eax)),
        ),
    ]))
}

fn build_depot_dependency64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    // Only the app-state sub-object's offset in CUser differs between builds
    // (0xF20, 0x1348, 0x13D8 so far); the rest of this body is identical.
    let app_state_base = has_x64_add_imm32_field(bytes, &[0x48, 0x81, 0xC5], 0xC00..0x3000)
        || has_x64_add_imm32_field(bytes, &[0x49, 0x81, 0xC4], 0xC00..0x3000);
    let old_shape = has_asm64(bytes, |a| a.mov(rax, qword_ptr(rsp + 0x2C8)))
        && has_asm64(bytes, |a| a.mov(dword_ptr(rsp + 0x130), -1))
        && has_asm64(bytes, |a| a.mov(rdi, qword_ptr(r14 + 0xF8)))
        && app_state_base;
    let current_shape = has_asm64(bytes, |a| a.mov(rax, qword_ptr(rsp + 0x2E0)))
        && has_asm64(bytes, |a| a.mov(dword_ptr(rsp + 0x110), -1))
        && has_asm64(bytes, |a| a.mov(rdi, qword_ptr(r15 + 0xF8)))
        && app_state_base;
    Some(Evidence::required([
        ("known depot dependency layout", old_shape || current_shape),
        (
            "self-named profiling scope",
            has_asm64(bytes, |a| a.mov(esi, 4)) && has_x64_rip_lea(bytes, 0x3d),
        ),
        (
            "ownership result init",
            has_asm64(bytes, |a| a.mov(ecx, 6)) || has_asm64(bytes, |a| a.mov(ecx, 7)),
        ),
    ]))
}

/// `CWebSocketConnection::BBuildAndAsyncSendFrame`: the pattern reaches past
/// the frame setup to the two argument spills, because another function shares
/// the prologue and the 0xac frame and differs only in which register takes the
/// connection. The spill displacements depend on the build's frame and are
/// wildcards.
fn websocket_send_frame32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x190)?;
    Some(Evidence::required([
        (
            "websocket open-state check",
            has_cmp_field_imm(32, bytes, iced_x86::Register::EDX, 2),
        ),
        (
            "websocket frame header buffer",
            has_asm32(bytes, |a| a.sub(esp, 0xACu32)),
        ),
        (
            "header builder bounds",
            has_asm32(bytes, |a| a.push(0x40)) && has_asm32(bytes, |a| a.push(0x0E)),
        ),
        (
            "websocket opcode encoding",
            has_x86_and_eax_imm8(bytes, 0x0F) && has_x86_or_al_imm8(bytes, 0x80),
        ),
        (
            "payload length tiers",
            has_asm32(bytes, |a| a.cmp(dword_ptr(ebp + 0x14), 0x7D))
                && has_asm32(bytes, |a| a.cmp(dword_ptr(ebp + 0x14), 0xFFFF)),
        ),
        (
            "payload argument",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x10)))
                || has_asm32(bytes, |a| a.mov(dword_ptr(ebp - 0xA0), eax)),
        ),
    ]))
}

fn websocket_send_frame64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x1c0)?;
    let old_shape = has_asm64(bytes, |a| a.mov(r13d, esi))
        && has_asm64(bytes, |a| a.mov(rbx, rdx))
        && has_asm64(bytes, |a| a.cmp(ebp, 0xFFFF))
        && has_asm64(bytes, |a| a.xor(sil, byte_ptr(rbx + r14)))
        && has_asm64(bytes, |a| a.add(r14, 1));
    let current_shape = has_asm64(bytes, |a| a.mov(r14d, esi))
        && has_asm64(bytes, |a| a.mov(rbp, rdx))
        && has_asm64(bytes, |a| a.cmp(r12d, 0xFFFF))
        && has_asm64(bytes, |a| a.xor(sil, byte_ptr(rbp + rbx)))
        && has_asm64(bytes, |a| a.lea(rax, qword_ptr(rbx + 1)));
    Some(Evidence::required([
        (
            "websocket open-state check",
            has_cmp_field_imm(64, bytes, iced_x86::Register::RDI, 2),
        ),
        (
            "known frame argument and mask layout",
            old_shape || current_shape,
        ),
        (
            "websocket frame header buffer",
            has_asm64(bytes, |a| a.mov(ecx, 0x40)) && has_asm64(bytes, |a| a.mov(edx, 0x0E)),
        ),
        (
            "websocket opcode/length encoding",
            has_asm64(bytes, |a| a.and(esi, 0x0F)) && has_asm64(bytes, |a| a.or(sil, 0x80)),
        ),
        ("masking key byte order", has_asm64(bytes, |a| a.bswap(eax))),
    ]))
}

fn ccm_recv_pkt32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x190)?;
    let packet_arg_direct = has_asm32(bytes, |a| a.push(dword_ptr(ebp + 0x0C)));
    let packet_arg_saved = has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x0C)))
        && has_asm32(bytes, |a| a.mov(dword_ptr(ebp - 0x30), eax))
        && has_asm32(bytes, |a| a.push(dword_ptr(ebp - 0x30)));
    Some(Evidence::required([
        ("receive mode argument", has_asm32(bytes, |a| a.push(1))),
        (
            "CNetPacket argument passed to wrapper factory",
            (packet_arg_direct || packet_arg_saved)
                && has_asm32_call_after(bytes, |a| a.push(1), 0x20),
        ),
        ("wrapper null check", has_asm32(bytes, |a| a.test(eax, eax))),
        (
            "packet status validation",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(esi + 0x04)))
                && has_x86_sub_eax_imm8(bytes, 1)
                && has_x86_cmp_eax_imm32(bytes, 0x00FF_FFFE),
        ),
        (
            "original packet downstream virtual dispatch",
            (packet_arg_direct || packet_arg_saved)
                && has_asm32(bytes, |a| a.call(dword_ptr(edx + 0x0C))),
        ),
    ]))
}

fn ccm_recv_pkt64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;
    let retained_in_rbp = has_asm64(bytes, |a| a.mov(rbp, rsi));
    let retained_in_r12 = has_asm64(bytes, |a| a.mov(r12, rsi));
    Some(Evidence::required([
        ("receive mode argument", has_asm64(bytes, |a| a.mov(esi, 1))),
        (
            "CNetPacket argument retained",
            retained_in_rbp || retained_in_r12,
        ),
        (
            "wrapper factory call",
            has_asm64_call_after(bytes, |a| a.mov(rdi, rbp), 0x10)
                || has_asm64_call_after(bytes, |a| a.mov(rdi, r12), 0x10),
        ),
        ("wrapper null check", has_asm64(bytes, |a| a.test(rax, rax))),
        (
            "original packet downstream virtual dispatch",
            (has_asm64(bytes, |a| a.mov(rsi, rbp)) || has_asm64(bytes, |a| a.mov(rsi, r12)))
                && has_asm64(bytes, |a| a.call(qword_ptr(rax + 0x18))),
        ),
    ]))
}

/// `CNetPacket::Alloc`: CCMConnection splits a multi-message into sub-packets
/// with Alloc, Init, a receiver dispatch and Release. That loop keeps its shape
/// while the CNetPacket bodies and layout change, so Alloc, Init and Release
/// are followed from its calls and the field offsets are read from Init. Recent
/// x86_64 steamrt builds allocate registers differently in the loop; their
/// variants follow Alloc from a single-packet receive path with the same call
/// sequence.
fn cnet_packet_alloc_evidence(bitness: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    Some(decoded_evidence(
        vapor_forge_patterns::cnet_packet::decode_alloc(bitness, code, offset),
    ))
}

/// `CNetPacket::Init`: the owned-data Init call followed by a fixed-argument
/// call keeps one shape in every sampled build and family.
fn cnet_packet_init_evidence(bitness: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    Some(decoded_evidence(
        vapor_forge_patterns::cnet_packet::decode_init(bitness, code, offset),
    ))
}

/// `CNetPacket::Release`: the refcount offset differs between builds and is a
/// wildcard.
fn cnet_packet_release_evidence(bitness: u32, code: &[u8], offset: usize) -> Option<Evidence> {
    Some(decoded_evidence(
        vapor_forge_patterns::cnet_packet::decode_release(bitness, code, offset),
    ))
}

/// Evidence for a decoder that reports the first thing it could not find.
fn decoded_evidence<T>(result: Result<T, &'static str>) -> Evidence {
    let mut evidence = Evidence::default();
    if let Err(missing) = result {
        evidence.require(missing, false);
    }
    evidence
}

/// `CWorkThreadPool::AddWorkItem`: builds differ in whether the pool-state byte
/// is spilled before the test, in that byte's offset and in the frame size, so
/// the patterns stop at the pool-state read and wildcard both. The x86_64
/// pattern starts past the register saves, whose count differs between builds,
/// and `entry` walks back to the real entry.
fn work_thread_pool_add_work_item32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x360)?;
    Some(Evidence::required([
        (
            "pool and item arguments",
            has_asm32(bytes, |a| a.mov(esi, dword_ptr(ebp + 0x08)))
                && has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x0C))),
        ),
        (
            // The pool object's layout differs between builds, so the gates
            // are matched by shape: the state byte is read and two flags are
            // tested, at whatever offsets the build uses.
            "pool state gates",
            has_movzx_byte_field(32, bytes, iced_x86::Register::ESI)
                && has_cmp_byte_field_imm(32, bytes, iced_x86::Register::ESI, 0),
        ),
        (
            "pool capacity fields",
            find_field_group_above(32, bytes, 0x40, &[0xC0]).is_some()
                && has_cmp_field_imm(32, bytes, iced_x86::Register::ESI, 3),
        ),
        (
            "item state checks",
            has_asm32(bytes, |a| a.cmp(dword_ptr(eax + 0x04), 0x00FF_FFFE))
                && has_cmp_byte_field_imm(32, bytes, iced_x86::Register::EAX, 0),
        ),
        (
            "enqueue synchronization",
            count_addressed_fields(32, bytes, iced_x86::Register::ESI) >= 2,
        ),
    ]))
}

fn work_thread_pool_add_work_item64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x360)?;
    Some(Evidence::required([
        (
            "pool and item arguments",
            has_asm64(bytes, |a| a.mov(rbp, rsi)) && has_asm64(bytes, |a| a.mov(rbx, rdi)),
        ),
        (
            // The pool object's layout differs between builds, so the gates
            // are matched by shape: the state byte is read and two flags are
            // tested, at whatever offsets the build uses.
            "pool state gates",
            has_movzx_byte_field(64, bytes, iced_x86::Register::RDI)
                && has_cmp_byte_field_imm(64, bytes, iced_x86::Register::RDI, 0)
                && has_cmp_byte_field_imm(64, bytes, iced_x86::Register::RBX, 0),
        ),
        (
            "pool capacity fields",
            find_field_group_above(64, bytes, 0x40, &[0x104]).is_some()
                && has_cmp_field_imm(64, bytes, iced_x86::Register::RBX, 3),
        ),
        (
            "item state checks",
            has_asm64(bytes, |a| a.cmp(dword_ptr(rbp + 0x08), 0x00FF_FFFE))
                && has_cmp_byte_field_imm(64, bytes, iced_x86::Register::RBP, 0),
        ),
        (
            "enqueue synchronization",
            count_addressed_fields(64, bytes, iced_x86::Register::RBX) >= 2,
        ),
    ]))
}

/// `CWebSocketConnection::PostDelayedCloseWorkItem`: read, not hooked; the
/// source of the CNet pool global and the work-item timer vtable.
fn websocket_delayed_close32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    // Wide enough to reach the pool global on builds that load it after the
    // allocation rather than before it.
    let bytes = bounded_tail(code, offset, 0x200)?;
    Some(Evidence::required([
        (
            "connection state gates",
            has_cmp_field_imm(32, bytes, iced_x86::Register::ESI, 2)
                && has_cmp_byte_field_imm(32, bytes, iced_x86::Register::ESI, 0),
        ),
        (
            "GOT-relative pool global load",
            has_x86_lea_ebx_disp32(bytes)
                && (has_asm32(bytes, |a| a.mov(edi, dword_ptr(eax)))
                    // Builds that pass the pool on the stack push it from the slot.
                    || has_asm32(bytes, |a| a.push(dword_ptr(eax)))),
        ),
        ("work item allocation size", has_work_item_size(32, bytes)),
    ]))
}

fn websocket_delayed_close64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    // Wide enough to reach the pool global on builds that load it after the
    // allocation rather than before it.
    let bytes = bounded_tail(code, offset, 0x180)?;
    Some(Evidence::required([
        (
            "connection state gates",
            has_cmp_field_imm(64, bytes, iced_x86::Register::RDI, 2)
                && has_cmp_byte_field_imm(64, bytes, iced_x86::Register::RDI, 0),
        ),
        (
            "RIP-relative pool global load",
            has_x64_lea_rip_rel(bytes)
                && (has_asm64(bytes, |a| a.mov(rbp, qword_ptr(rax)))
                    || has_asm64(bytes, |a| a.mov(r12, qword_ptr(rax)))
                    || has_asm64(bytes, |a| a.mov(rdi, qword_ptr(rax)))),
        ),
        ("work item allocation size", has_work_item_size(64, bytes)),
    ]))
}

/// `CHTTPRequestJob::Start`: the boundary used by the local-cloud transfer
/// hook. On x86_64 the request layout is validated before a transfer is
/// bypassed; steamrt stores the request arguments after loading the response
/// vtable, with build-specific frame size and stack slots.
fn http_request_job_start32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let classic_args = [0x08, 0x0c, 0x10, 0x14]
        .into_iter()
        .all(|slot| has_x86_ebp_arg_load(bytes, slot));
    let steamrt_args = has_asm32(bytes, |a| a.mov(edi, dword_ptr(ebp + 0x08)))
        && has_asm32(bytes, |a| a.mov(ebx, dword_ptr(ebp + 0x0C)))
        && has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x10)))
        && has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x14)));
    let classic_counter = [edi, eax].into_iter().any(|manager| {
        has_asm32(bytes, |a| a.add(dword_ptr(manager + 0x38), 1))
            && has_asm32(bytes, |a| a.adc(dword_ptr(manager + 0x3C), 0))
    });
    let steamrt_counter = has_asm32(bytes, |a| a.movq(xmm0, qword_ptr(edi + 0x38)))
        && has_seq(bytes, &[0x66, 0x0F, 0x6F, 0x8E])
        && has_asm32(bytes, |a| a.paddq(xmm0, xmm1))
        && has_asm32(bytes, |a| a.movq(qword_ptr(edi + 0x38), xmm0));
    Some(Evidence::required([
        (
            "cdecl manager/job/request arguments",
            classic_args || steamrt_args,
        ),
        (
            "manager outstanding increment",
            classic_counter || steamrt_counter,
        ),
        (
            "job start field",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(eax + 0x60)))
                || has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebx + 0x60))),
        ),
        (
            "job request flags",
            has_asm32(bytes, |a| a.or(byte_ptr(edx + 0x46), al))
                || has_asm32(bytes, |a| a.or(byte_ptr(ecx + 0x46), al)),
        ),
        (
            "download consumer request/response/handler layout",
            has_http_download_consumer32(code),
        ),
    ]))
}

fn http_request_job_start64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let classic_args =
        has_asm64(bytes, |a| a.mov(rbp, rsi)) && has_asm64(bytes, |a| a.mov(rbx, rdi));
    let linux_args = has_asm64(bytes, |a| a.mov(r12, rsi)) && has_asm64(bytes, |a| a.mov(rbp, rdi));
    Some(Evidence::required([
        ("manager and job arguments", classic_args || linux_args),
        (
            "request argument preservation",
            has_asm64(bytes, |a| a.mov(qword_ptr(rsp), rdx))
                || has_asm64(bytes, |a| a.mov(qword_ptr(rsp + 0x08), rdx)),
        ),
        (
            "manager outstanding increment",
            has_asm64(bytes, |a| a.add(qword_ptr(rdi + 0x40), 1)),
        ),
        (
            "job start field",
            has_asm64(bytes, |a| a.mov(r15, qword_ptr(rsi + 0x88))),
        ),
        (
            "job request flags",
            has_asm64(bytes, |a| a.or(byte_ptr(rbp + 0x52), r12b))
                || has_asm64(bytes, |a| a.or(byte_ptr(r12 + 0x52), al)),
        ),
        (
            "download consumer request/response/handler layout",
            has_http_download_consumer64(code),
        ),
    ]))
}

/// Steam's header and body download consumers must name one handler slot;
/// the hook derives the request tail from it.
fn has_http_download_consumer32(code: &[u8]) -> bool {
    vapor_forge_patterns::unix::http::decode_request32(code).is_ok()
}

fn has_http_download_consumer64(code: &[u8]) -> bool {
    vapor_forge_patterns::unix::http::decode_request64(code).is_ok()
}

fn mark_license_changed32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x220)?;
    // The license state block: base, count 0xc on, and the hash table fields
    // 0x20, 0x30 and 0x40 on.
    let license_block = find_field_group(32, bytes, &[0xc, 0x20, 0x30, 0x40]);
    Some(Evidence::required([
        ("license vector load", license_block.is_some()),
        (
            "dirty flag write",
            has_asm32(bytes, |a| a.mov(byte_ptr(esp + 0x1C), al)),
        ),
        (
            "license vector base",
            has_x86_license_vector_base32(bytes, license_block),
        ),
        (
            "license id hash",
            has_asm32(bytes, |a| a.imul_3(edi, edi, 0x85EBCA6Bu32))
                || has_asm32(bytes, |a| a.imul_3(ebp, ebp, 0x85EBCA6Bu32)),
        ),
        (
            "license state hash table",
            find_field_group(32, bytes, &[0xc, 0x20]).is_some(),
        ),
        (
            "package app-state lookup",
            has_x86_package_tree_lookup(bytes),
        ),
    ]))
}

fn mark_license_changed64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x260)?;
    Some(Evidence::required([
        (
            "added-state argument spill",
            bytes
                .windows(4)
                .any(|window| window[0..3] == [0x88, 0x54, 0x24]),
        ),
        (
            "package ID argument spill",
            bytes
                .windows(4)
                .any(|window| window[0..3] == [0x89, 0x74, 0x24]),
        ),
        (
            "changed-license count load",
            bytes.windows(6).any(|window| {
                window[0] == 0x8b && window[1] == 0x97 && window[4] == 0 && window[5] == 0
            }),
        ),
        (
            "license ID hash",
            has_seq(bytes, &[0x6b, 0xca, 0xeb, 0x85]) && has_seq(bytes, &[0x35, 0xae, 0xb2, 0xc2]),
        ),
        (
            "existing added-state lookup",
            has_seq(bytes, &[0x80, 0x78, 0x04, 0x00]),
        ),
        (
            "added-state promotion",
            bytes.windows(5).any(|window| {
                window[0] == 0xc6 && window[1] == 0x44 && window[2] == 0x24 && window[4] == 1
            }),
        ),
    ]))
}

fn remove_site_licenses32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x220)?;
    Some(Evidence::required([
        (
            "license vector fields",
            // The changed-license count, then the license vector base 0xb0 on
            // and its count 0xbc on.
            find_field_group(32, bytes, &[0xb0, 0xbc]).is_some(),
        ),
        (
            "license entry stride",
            (has_asm32(bytes, |a| a.lea(ebx, dword_ptr(esi + esi * 8)))
                || has_asm32(bytes, |a| a.lea(esi, dword_ptr(edi + edi * 8))))
                && (has_asm32(bytes, |a| a.shl(ebx, 3)) || has_asm32(bytes, |a| a.shl(esi, 3))),
        ),
        (
            "site-license payment filter",
            has_asm32(bytes, |a| a.cmp(dword_ptr(eax + 0x14), 0x50)),
        ),
        (
            "license change mark call",
            has_asm32(bytes, |a| a.push(0))
                && has_asm32(bytes, |a| a.push(dword_ptr(eax)))
                && has_asm32_call_after(bytes, |a| a.push(dword_ptr(eax)), 0x20),
        ),
        (
            "removed entry compaction",
            has_x86_sub_eax_imm8(bytes, 1) && has_x86_push_edx_call_after(bytes, 0x20),
        ),
        (
            "rebuild app-info lookup",
            vapor_forge_patterns::appinfo_cache::decode(32, 0, code, offset).is_ok(),
        ),
    ]))
}

fn remove_site_licenses64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::{Mnemonic, OpKind, Register};
    let bytes = bounded_tail(code, offset, 0x100)?;
    let instructions: Vec<_> = decode_x64(bytes).collect();
    // `mov rdi, this; call Rebuild; mov rdi, this; call Send; mov eax, 1`:
    // once a license was marked, the cache is rebuilt and the change sent.
    let rebuild_and_notify = instructions.windows(5).any(|window| {
        let receiver = |instruction: &iced_x86::Instruction| {
            instruction.mnemonic() == Mnemonic::Mov
                && instruction.op0_register() == Register::RDI
                && instruction.op1_kind() == OpKind::Register
        };
        receiver(&window[0])
            && window[1].mnemonic() == Mnemonic::Call
            && window[1].op0_kind() == OpKind::NearBranch64
            && receiver(&window[2])
            && window[2].op1_register() == window[0].op1_register()
            && window[3].mnemonic() == Mnemonic::Call
            && window[3].op0_kind() == OpKind::NearBranch64
            && window[1].near_branch64() != window[3].near_branch64()
            && window[4].mnemonic() == Mnemonic::Mov
            && window[4].op0_register() == Register::EAX
            && window[4].op1_kind() == OpKind::Immediate32
            && window[4].immediate32() == 1
    });
    Some(Evidence::required([
        (
            "license entry stride",
            has_x64_self_scaled_lea(bytes, 4)
                && instructions.iter().any(|instruction| {
                    instruction.mnemonic() == Mnemonic::Shl
                        && instruction.op1_kind() == OpKind::Immediate8
                        && instruction.immediate8() == 4
                }),
        ),
        (
            "site-license payment filter",
            has_asm64(bytes, |a| a.cmp(dword_ptr(rax + 0x14), 0x50)),
        ),
        (
            "license change mark call",
            has_asm64(bytes, |a| a.mov(esi, dword_ptr(rax)))
                && has_asm64(bytes, |a| a.xor(edx, edx)),
        ),
        ("rebuild and notify", rebuild_and_notify),
        (
            "rebuild app-info lookup",
            vapor_forge_patterns::appinfo_cache::decode(64, 0, code, offset).is_ok(),
        ),
    ]))
}

/// `mov [rbp - disp], source`: a 64-bit register spilled to a frame local.
fn has_x64_rbp_local_store(bytes: &[u8], source: iced_x86::Register) -> bool {
    use iced_x86::{Mnemonic, OpKind, Register};
    decode_x64(bytes).any(|instruction| {
        instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_base() == Register::RBP
            && (instruction.memory_displacement64() as i64) < 0
            && instruction.op1_kind() == OpKind::Register
            && instruction.op1_register() == source
    })
}

/// `mov dword [gpr + displacement], -1`.
fn has_x64_field_store_minus_one32(bytes: &[u8], displacement: u64) -> bool {
    use iced_x86::{Mnemonic, OpKind, Register};
    decode_x64(bytes).any(|instruction| {
        instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_size() == iced_x86::MemorySize::UInt32
            && instruction.memory_base().is_gpr64()
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement64() == displacement
            && instruction.op1_kind() == OpKind::Immediate32
            && instruction.immediate32() == u32::MAX
    })
}

/// A 32-bit read of the stack argument at `[rbp + displacement]`, into a
/// general or an XMM register.
fn has_x64_rbp_arg_load32(bytes: &[u8], displacement: u64) -> bool {
    use iced_x86::{Mnemonic, OpKind, Register};
    decode_x64(bytes).any(|instruction| {
        matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Movd)
            && instruction.op1_kind() == OpKind::Memory
            && instruction.memory_size() == iced_x86::MemorySize::UInt32
            && instruction.memory_base() == Register::RBP
            && instruction.memory_displacement64() == displacement
    })
}

fn decode_x64(bytes: &[u8]) -> impl Iterator<Item = iced_x86::Instruction> + '_ {
    let mut decoder = iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE);
    std::iter::from_fn(move || {
        decoder
            .can_decode()
            .then(|| decoder.decode())
            .filter(|instruction| !instruction.is_invalid())
    })
}

/// `lea r64, [x + x * (scale)]`, an index multiplied by `scale + 1`.
fn has_x64_self_scaled_lea(bytes: &[u8], scale: u32) -> bool {
    use iced_x86::{Mnemonic, Register};
    decode_x64(bytes).any(|instruction| {
        instruction.mnemonic() == Mnemonic::Lea
            && instruction.memory_base() != Register::None
            && instruction.memory_base() == instruction.memory_index()
            && instruction.memory_index_scale() == scale
            && instruction.memory_displacement64() == 0
    })
}

fn cutl_memory_grow32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;
    Some(Evidence::required([
        (
            "allocation pointer load",
            has_x86_mov_from_esi_disp8(bytes, 0x08),
        ),
        (
            "allocation count load",
            has_x86_mov_from_esi_disp8(bytes, 0x04),
        ),
        ("u32 element size", has_asm32(bytes, |a| a.push(4))),
        ("count scaled by u32", has_x86_shl_rm32_by_2(bytes)),
        (
            "allocation count store",
            has_asm32(bytes, |a| a.mov(dword_ptr(esi + 0x04), eax)),
        ),
        (
            "allocator vtable call",
            has_asm32(bytes, |a| a.call(dword_ptr(ebx + 0x18)))
                || has_asm32(bytes, |a| a.call(dword_ptr(ecx + 0x14))),
        ),
    ]))
}

fn cutl_memory_grow64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;
    let old_shape = has_asm64(bytes, |a| a.mov(r12d, esi))
        && has_asm64(bytes, |a| a.lea(rsi, qword_ptr(rax * 4)))
        && (has_asm64(bytes, |a| a.call(qword_ptr(r11 + 0x30)))
            || has_asm64(bytes, |a| a.call(qword_ptr(r11 + 0x28))));
    let current_shape = has_asm64(bytes, |a| a.mov(ebp, esi))
        && has_asm64(bytes, |a| a.shl(rdx, 2))
        && has_asm64(bytes, |a| a.shl(rsi, 2))
        && has_asm64(bytes, |a| a.call(qword_ptr(rax + 0x30)))
        && has_asm64(bytes, |a| a.call(qword_ptr(rax + 0x28)));
    Some(Evidence::required([
        (
            "CUtlMemory receiver save",
            has_asm64(bytes, |a| a.mov(rbx, rdi)),
        ),
        ("known allocator layout", old_shape || current_shape),
        (
            "allocation count/capacity loads",
            has_asm64(bytes, |a| a.mov(esi, dword_ptr(rbx + 0x0C)))
                && has_asm64(bytes, |a| a.mov(edi, dword_ptr(rbx + 0x08))),
        ),
        ("u32 element size", has_asm64(bytes, |a| a.mov(ecx, 4))),
        (
            "allocation count store",
            has_asm64(bytes, |a| a.mov(dword_ptr(rbx + 0x08), eax)),
        ),
        (
            "allocation pointer store",
            has_asm64(bytes, |a| a.mov(qword_ptr(rbx), rax)),
        ),
    ]))
}

fn write_vdf_file32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    Some(Evidence::required([
        (
            "write size cap",
            has_asm32(bytes, |a| a.cmp(esi, 0x06400000)),
        ),
        (
            "write buffer object",
            has_asm32(bytes, |a| a.lea(ecx, dword_ptr(esp + 0x14)))
                && has_asm32(bytes, |a| a.mov(dword_ptr(esp + 0x14), 0)),
        ),
        (
            "optional compression path",
            has_asm32(bytes, |a| a.test(esi, esi)) && has_asm32(bytes, |a| a.test(edi, edi)),
        ),
        (
            "vdf write flags",
            has_asm32(bytes, |a| {
                a.push(1)?;
                a.push(0)?;
                a.push(1)?;
                a.push(0)?;
                a.push(0)
            }),
        ),
        (
            "VDF write dispatch",
            has_asm32_call_after(
                bytes,
                |a| {
                    a.push(1)?;
                    a.push(0)?;
                    a.push(1)?;
                    a.push(0)?;
                    a.push(0)
                },
                0x40,
            ),
        ),
    ]))
}

fn write_vdf_file64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let old_shape = has_asm64(bytes, |a| a.mov(rdi, r15))
        && has_asm64(bytes, |a| a.lea(rbx, qword_ptr(rsp + 0x20)))
        && has_asm64(bytes, |a| a.mov(rdi, r12))
        && has_asm64_call_after(
            bytes,
            |a| {
                a.mov(rcx, rax)?;
                a.mov(edx, r14d)
            },
            0x40,
        );
    let current_shape = has_asm64(bytes, |a| a.mov(rdi, r12))
        && has_asm64(bytes, |a| a.lea(rbx, qword_ptr(rsp + 0x10)))
        && has_asm64(bytes, |a| a.mov(rdi, r13))
        && has_asm64_call_after(
            bytes,
            |a| {
                a.mov(rdi, r13)?;
                a.mov(rcx, r14)
            },
            0x40,
        );
    Some(Evidence::required([
        (
            "write size cap",
            has_asm64(bytes, |a| a.cmp(r9d, 0x06400000)),
        ),
        ("known VDF writer layout", old_shape || current_shape),
        ("write flag argument", has_asm64(bytes, |a| a.push(1))),
    ]))
}

/// `CUser::SpawnProcess`: the entry saves its arguments in a build-specific
/// order, so the patterns start at the game-id discriminator check and its
/// zeroed local and walk up to the frame setup, independent of the argument
/// spills and SSE register packing.
fn spawn_process32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x220)?;
    // Some builds construct additional launch data before calling the builder.
    // Validate the callee itself instead of pinning the caller's stack spills.
    let builder_call = {
        let window = bounded_tail(code, offset, 0x700)?;
        let mut decoder =
            iced_x86::Decoder::with_ip(32, window, offset as u64, iced_x86::DecoderOptions::NONE);
        std::iter::from_fn(|| decoder.can_decode().then(|| decoder.decode())).any(|instruction| {
            instruction.flow_control() == iced_x86::FlowControl::Call
                && build_spawn_env_block32_evidence(code, instruction.near_branch_target() as usize)
                    .is_some_and(|evidence| evidence.is_complete())
        })
    };
    Some(Evidence::required([
        (
            "spawn launch-info argument",
            has_asm32(bytes, |a| a.mov(esi, dword_ptr(ebp + 0x18)))
                || has_asm32(bytes, |a| a.mov(edi, dword_ptr(ebp + 0x18))),
        ),
        (
            "game id discriminator",
            (has_asm32(bytes, |a| a.cmp(byte_ptr(esi + 0x03), 2))
                || has_asm32(bytes, |a| a.cmp(byte_ptr(edi + 0x03), 2)))
                && has_asm32(bytes, |a| a.and(eax, 0x00FF_FFFF))
                && has_asm32(bytes, |a| a.cmp(eax, 0x31673)),
        ),
        (
            // As on x86_64: the context's size differs between builds, and its
            // "no value" sentinel is its last dword, so the two are matched as
            // a pair.
            "launch context allocation",
            [0x94i32, 0x4C].iter().any(|&size| {
                has_asm32_call_after(bytes, |a| a.push(size), 0x80)
                    && has_asm32(bytes, |a| a.mov(dword_ptr(edx + (size - 4)), -1))
            }) || has_asm32(bytes, |a| a.mov(dword_ptr(edx + 0xC0), -1)),
        ),
        (
            "environment block builder call",
            builder_call
                || (has_asm32(bytes, |a| a.push(dword_ptr(ebp + 0x24)))
                    && has_asm32(bytes, |a| a.push(1))
                    && has_asm32_call_after(bytes, |a| a.push(dword_ptr(ebp + 0x24)), 0x80)),
        ),
    ]))
}

fn spawn_process64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x240)?;
    let old_shape = has_asm64(bytes, |a| a.mov(r15, rdi))
        && has_asm64(bytes, |a| a.mov(rbx, rsi))
        && has_asm64(bytes, |a| a.mov(r12, r8));
    let current_shape = has_asm64(bytes, |a| a.mov(r14, rdi))
        && has_asm64(bytes, |a| a.mov(rbx, r8))
        && has_asm64(bytes, |a| a.mov(r8, r15));
    // Builds that keep `this` in a frame slot instead of a register.
    let spilled_this_shape = has_asm64(bytes, |a| a.mov(r14, rsi))
        && has_asm64(bytes, |a| a.mov(rbx, r8))
        && has_x64_rbp_local_store(bytes, iced_x86::Register::RDI);
    Some(Evidence::required([
        (
            "known spawn argument layout",
            old_shape || current_shape || spilled_this_shape,
        ),
        (
            "game id discriminator",
            has_asm64(bytes, |a| a.cmp(byte_ptr(r8 + 0x03), 2))
                && has_asm64(bytes, |a| a.cmp(eax, 0x31673)),
        ),
        (
            // The context's size differs between builds, but its "no value"
            // sentinel is always the last qword-aligned slot, so the size and the
            // sentinel are matched as a pair rather than pinned.
            "launch context allocation",
            [0xC8i32, 0x68].iter().any(|&size| {
                has_asm64(bytes, |a| a.mov(edi, size))
                    && has_x64_field_store_minus_one32(bytes, (size - 8) as u64)
            }),
        ),
        (
            // The seventh and eighth arguments are passed on the stack and
            // forwarded to the environment block builder.
            "environment block builder arguments",
            (has_asm64(bytes, |a| a.push(1))
                && has_asm64(bytes, |a| a.mov(r9d, dword_ptr(rbp + 0x18)))
                && has_x64_push_rbp_negative_local_before_call(bytes))
                || (has_x64_rbp_arg_load32(bytes, 0x10) && has_x64_rbp_arg_load32(bytes, 0x18)),
        ),
    ]))
}

fn build_spawn_env_block32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x320)?;
    Some(Evidence::required([
        (
            "env output arguments",
            has_x86_ebp_arg_load(bytes, 0x20) && has_x86_ebp_arg_load(bytes, 0x24),
        ),
        (
            "env source flags",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(ebp + 0x18)))
                && has_x86_and_eax_imm8(bytes, 1)
                && has_x86_test_ebp_disp8_imm8(bytes, 0x18, 2),
        ),
        (
            "game id parsing",
            ((has_asm32(bytes, |a| a.cmp(byte_ptr(edi + 0x03), 2))
                && (has_asm32(bytes, |a| a.movzx(eax, byte_ptr(edi + 0x01)))
                    || has_asm32(bytes, |a| a.movzx(edx, byte_ptr(edi + 0x01)))))
                || (has_asm32(bytes, |a| a.cmp(byte_ptr(esi + 0x03), 2))
                    && has_asm32(bytes, |a| a.movzx(eax, byte_ptr(esi + 0x01)))))
                && has_asm32(bytes, |a| a.shl(eax, 0x10)),
        ),
        (
            "env vector construction",
            has_asm32_call_after(bytes, |a| a.push(-1), 0x30)
                && has_asm32(bytes, |a| a.push(0x7FFF_FFFF)),
        ),
        (
            "runtime launcher prefix construction",
            has_asm32_call_after(bytes, |a| a.push(0x5D), 0x30)
                || has_asm32(bytes, |a| {
                    a.mov(dword_ptr(edi), 0x61657473)?;
                    a.mov(dword_ptr(edi + 4), 0x75722d6d)?;
                    a.mov(dword_ptr(edi + 8), 0x6d69746e)
                }),
        ),
    ]))
}

fn build_spawn_env_block64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x220)?;
    let old_shape = has_asm64(bytes, |a| a.mov(rax, qword_ptr(rbp + 0x10)))
        && has_asm64(bytes, |a| a.mov(r14, qword_ptr(rbp + 0x18)))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rbp - 0x31F0), rsi))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rbp - 0x31E8), rcx))
        && has_asm64(bytes, |a| a.mov(byte_ptr(rbp - 0x3100), 0));
    let current_shape = has_asm64(bytes, |a| a.mov(rax, qword_ptr(rbp + 0x18)))
        && has_asm64(bytes, |a| a.mov(r13, qword_ptr(rbp + 0x10)))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rbp - 0x31A8), rsi))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rbp - 0x31A0), rcx))
        && has_asm64(bytes, |a| a.mov(byte_ptr(rbp - 0x3040), 0));
    let frameless_shape = has_asm64(bytes, |a| a.mov(rax, qword_ptr(rsp + 0x3230)))
        && has_asm64(bytes, |a| a.mov(r14, qword_ptr(rsp + 0x3238)))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsp + 0x28), rsi))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsp + 0x20), rcx))
        && has_asm64(bytes, |a| a.mov(byte_ptr(rsp + 0x21E0), 0));
    Some(Evidence::required([
        (
            "known spawn environment layout",
            old_shape || current_shape || frameless_shape,
        ),
        (
            "Steam launch id formatting",
            has_asm64(bytes, |a| a.mov(r8d, 0x2F)) && has_asm64(bytes, |a| a.mov(esi, 0x1000)),
        ),
        (
            "env vector append",
            has_asm64_call_after(bytes, |a| a.mov(edx, -1), 0x40),
        ),
    ]))
}

/// `SetEnvString`: an older three-argument writer and a five-argument writer
/// that also takes a mode flag and a separator. The calling convention really
/// changed, so both shapes are kept; `vapor_forge_patterns::unix::env_writer`
/// tells them apart.
/// `mov <r32>, [ebp + disp]`, whichever register the build happened to pick.
fn has_x86_ebp_arg_load(bytes: &[u8], disp: u8) -> bool {
    bytes
        .windows(3)
        .any(|window| window[0] == 0x8b && window[1] & 0xc7 == 0x45 && window[2] == disp)
}

fn set_env_string32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    // The map, key and value, in whichever registers the build chose. Three
    // builds pick three different sets, so only the stack slots are pinned.
    let writer_args = has_x86_ebp_arg_load(bytes, 0x08)
        && has_x86_ebp_arg_load(bytes, 0x0C)
        && has_x86_ebp_arg_load(bytes, 0x10);
    let key_value_map = has_x86_mov_from_any_disp8(bytes, 0x78);
    let key_value_insert = has_asm32(bytes, |a| a.push(0x417)) && has_asm32(bytes, |a| a.push(1));
    // `(envMap, key, value, flag, separator)`, which builds the entry on its own
    // stack and walks the map here instead of in a helper.
    let separator_map = [edi, esi].into_iter().any(|map| {
        has_asm32(bytes, |a| a.mov(eax, dword_ptr(map + 0x0C)))
            && has_asm32(bytes, |a| a.mov(edx, dword_ptr(map + 0x30)))
    });
    let separator_insert = has_asm32(bytes, |a| a.cmp(dword_ptr(ebp + 0x14), 1));

    Some(Evidence::required([
        ("writer arguments", writer_args),
        ("environment map fields", key_value_map || separator_map),
        ("insert mode", key_value_insert || separator_insert),
    ]))
}

fn set_env_string64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let ordinary_arguments = has_asm64(bytes, |a| a.mov(r12, rsi))
        && has_asm64(bytes, |a| a.mov(rbp, rdi))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsp + 0x08), rdx))
        && has_asm64(bytes, |a| a.test(rsi, rsi))
        && has_asm64(bytes, |a| a.test(rdx, rdx));
    let steamrt_arguments = has_asm64(bytes, |a| a.mov(r15, rdi))
        && has_asm64(bytes, |a| a.mov(rbx, rsi))
        && has_asm64(bytes, |a| a.mov(r13, rdx))
        && has_asm64(bytes, |a| a.test(rsi, rsi))
        && has_asm64(bytes, |a| a.test(r13, r13));
    let ordinary_map = has_asm64(bytes, |a| a.mov(eax, dword_ptr(rbp + 0xA4)));
    let steamrt_map = has_asm64(bytes, |a| a.mov(eax, dword_ptr(r15 + 0xA4)));
    let key_value_insert =
        has_asm64(bytes, |a| a.mov(edx, 0x417)) && has_asm64(bytes, |a| a.mov(ecx, 1));
    // `(envMap, key, value, flag, separator)`, which builds the entry on its own
    // stack and walks the map here instead of in a helper.
    let separator_arguments = has_asm64(bytes, |a| a.mov(r15, rdi))
        && has_asm64(bytes, |a| a.mov(rbx, rsi))
        && has_asm64(bytes, |a| a.mov(rbp, rdx))
        && has_asm64(bytes, |a| a.mov(r12d, ecx))
        && has_asm64(bytes, |a| a.mov(r13d, r8d));
    let separator_map = has_asm64(bytes, |a| a.mov(eax, dword_ptr(r15 + 0x10)))
        && has_asm64(bytes, |a| a.mov(edx, dword_ptr(r15 + 0x44)));
    let separator_insert = has_asm64(bytes, |a| a.cmp(r12d, 1));

    Some(Evidence::required([
        (
            "writer arguments",
            ordinary_arguments || steamrt_arguments || separator_arguments,
        ),
        (
            "environment map fields",
            ordinary_map || steamrt_map || separator_map,
        ),
        ("insert mode", key_value_insert || separator_insert),
    ]))
}

/// `CSteamUIAppController::RunFrame`: vtable slot 3 of the controller.
/// `CVGUIApplicationSteamUI::RunFrame` has the same name but another receiver.
/// The entry compares the frame time with per-task timestamps whose offsets
/// differ between builds.
fn steamui_run_frame32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;
    let controller_count = decode_x86(bytes).windows(4).any(|window| {
        use iced_x86::{Mnemonic, OpKind, Register};
        let [argument, field, test, branch] = window else {
            return false;
        };
        argument.mnemonic() == Mnemonic::Mov
            && argument.op0_register() == Register::EAX
            && argument.op1_kind() == OpKind::Memory
            && argument.memory_base() == Register::ESP
            && argument.memory_displacement64() == 0x90
            && field.mnemonic() == Mnemonic::Mov
            && field.op0_register() == Register::EAX
            && field.op1_kind() == OpKind::Memory
            && field.memory_base() == Register::EAX
            && field.memory_index() == Register::None
            && (0x400..0x8000).contains(&field.memory_displacement64())
            && test.mnemonic() == Mnemonic::Test
            && test.op0_register() == Register::EAX
            && test.op1_register() == Register::EAX
            && branch.mnemonic() == Mnemonic::Jle
    });
    Some(Evidence::required([
        ("frame time store", has_x86_fstp_esp_disp8(bytes, 0x0C)),
        ("app controller state load", controller_count),
    ]))
}

fn steamui_run_frame64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;
    // The controller tick narrows the current time to float and compares it
    // with timestamps kept on the controller (`this` in RBX), each plus a
    // constant interval. The timestamp offsets differ between builds.
    let timestamps = decode_x64(bytes)
        .filter(|i| {
            i.mnemonic() == iced_x86::Mnemonic::Cvtss2sd
                && i.op0_register() == iced_x86::Register::XMM1
                && i.op1_kind() == iced_x86::OpKind::Memory
                && i.memory_base() == iced_x86::Register::RBX
                && i.memory_index() == iced_x86::Register::None
        })
        .count();
    Some(Evidence::required([
        ("controller receiver", has_asm64(bytes, |a| a.mov(rbx, rdi))),
        (
            "frame time narrowed to float",
            has_asm64(bytes, |a| a.cvtsd2ss(xmm0, xmm0))
                && has_asm64(bytes, |a| a.cvtss2sd(xmm2, xmm0)),
        ),
        (
            "throttled task timestamps",
            timestamps >= 2 && has_asm64(bytes, |a| a.comisd(xmm2, xmm1)),
        ),
    ]))
}

/// `CSteamUIAppController::FillInAppOverview`: the vtable slot, the app map
/// offset and the overview flag byte differ between builds and are wildcards.
/// `CSteamUIAppController::FillInAppOverview` on i686: GCC emits a cdecl
/// copy nothing calls and a regparm(3) copy (controller in `eax`, overview in
/// `edx`, app in `ecx`, all spilled to the frame first) that Steam calls.
fn fill_in_app_overview32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let layout = discover_steam_app32_layout(code, offset);
    let entry = bounded_tail(code, offset, 0x30)?;
    let mut evidence = Evidence::default();
    evidence.require("direct caller", has_direct_caller(code, offset));
    evidence.require(
        "regparm arguments spilled",
        [0x45u8, 0x55, 0x4D]
            .iter()
            .all(|&modrm| entry.windows(2).any(|window| window == [0x89, modrm])),
    );
    evidence.require("CSteamApp layout discovered", layout.is_some());
    if let Some(layout) = layout {
        evidence.require("game_id offset 0x04", layout.game_id_off == 0x04);
        evidence.require("app_id offset 0x0c", layout.app_id_off == 0x0c);
        evidence.require(
            "purchased_time offset 0x28",
            layout.purchased_time_off == 0x28,
        );
    }
    Some(evidence)
}

/// `CSteamUIAppController::FillInAppOverview` on x86_64: GCC emits two equal
/// copies; only the one Steam calls is the hook target.
fn fill_in_app_overview64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let layout = discover_steam_app64_layout(code, offset);
    let mut evidence = Evidence::default();
    evidence.require("direct caller", has_direct_caller(code, offset));
    evidence.require("CSteamApp layout discovered", layout.is_some());
    if let Some(layout) = layout {
        evidence.require("game_id offset 0x08", layout.game_id_off == 0x08);
        evidence.require("app_id offset 0x10", layout.app_id_off == 0x10);
        evidence.require(
            "purchased_time offset 0x2c",
            layout.purchased_time_off == 0x2c,
        );
    }
    Some(evidence)
}

/// Whether a `call rel32` in `code` targets `offset`.
fn has_direct_caller(code: &[u8], offset: usize) -> bool {
    code.windows(5).enumerate().any(|(at, window)| {
        window[0] == 0xE8
            && (at as i64
                + 5
                + i64::from(i32::from_le_bytes([
                    window[1], window[2], window[3], window[4],
                ])))
                == offset as i64
    })
}

fn is_visible_in_games_list32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x520)?;
    Some(Evidence::required([
        (
            "CSteamApp argument",
            has_asm32(bytes, |a| a.mov(esi, dword_ptr(ebp + 0x08))),
        ),
        (
            "app type filter",
            has_seq(bytes, &[0x8B, 0x46, 0x38])
                && has_seq(bytes, &[0x83, 0xE8, 0x20, 0x83, 0xE0, 0xDF]),
        ),
        (
            "app ID filter",
            has_asm32(bytes, |a| a.mov(eax, dword_ptr(esi + 0x0C))),
        ),
        (
            "legacy free sub predicate",
            has_asm32(bytes, |a| a.call(dword_ptr(eax + 0x60))),
        ),
        (
            "final native visibility predicate",
            has_asm32(bytes, |a| a.call(dword_ptr(eax + 0xE4))),
        ),
    ]))
}

fn is_visible_in_games_list64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x520)?;
    Some(Evidence::required([
        ("CSteamApp argument", has_asm64(bytes, |a| a.mov(rbx, rdi))),
        (
            "app type filter",
            has_seq(bytes, &[0x8B, 0x43, 0x3C])
                && has_seq(bytes, &[0x83, 0xE8, 0x20, 0x83, 0xE0, 0xDF]),
        ),
        (
            "app ID filter",
            has_asm64(bytes, |a| a.mov(eax, dword_ptr(rbx + 0x10))),
        ),
        (
            "legacy free sub predicate",
            has_asm64(bytes, |a| a.call(qword_ptr(rax + 0xC0))),
        ),
        (
            "final native visibility predicate",
            has_asm64(bytes, |a| a.call(qword_ptr(rax + 0x1C8))),
        ),
    ]))
}

/// `CSteamUIAppController::BuildCompleteAppOverviewChange`: newer steamrt
/// builds keep the controller and the change in exchanged registers.
fn build_complete_app_overview_change32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let layout = discover_app_overview_change32_layout(code, offset);
    let mut evidence = Evidence::default();
    evidence.require("CAppOverviewChange layout discovered", layout.is_some());
    if let Some(layout) = layout {
        evidence.require("app_overview offset 0x10", layout.app_overview_off == 0x10);
        evidence.require(
            "removed_appid offset 0x20",
            layout.removed_appid_off == 0x20,
        );
    }
    Some(evidence)
}

fn build_complete_app_overview_change64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let layout = discover_app_overview_change64_layout(code, offset);
    let mut evidence = Evidence::default();
    evidence.require("CAppOverviewChange layout discovered", layout.is_some());
    if let Some(layout) = layout {
        evidence.require("app_overview offset 0x18", layout.app_overview_off == 0x18);
        evidence.require(
            "removed_appid offset 0x30",
            layout.removed_appid_off == 0x30,
        );
    }
    Some(evidence)
}

/// `CSteamUIAppController::GetAppByID`: the app map's offset in the controller
/// differs between builds; it is a wildcard here and in `MarkAppChange`.
fn get_app_by_id32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;
    Some(Evidence::required([
        (
            "appid argument load",
            has_asm32(bytes, |a| a.mov(ebx, dword_ptr(ebp + 0x10))),
        ),
        (
            "receiver argument load",
            has_asm32(bytes, |a| a.mov(esi, dword_ptr(ebp + 0x08))),
        ),
        (
            "diagnostic flag global load",
            has_x86_diagnostic_flag_read(bytes),
        ),
    ]))
}

fn get_app_by_id64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;
    Some(Evidence::required([
        ("appid stack spill", has_x64_stack_spill_r32(bytes, 6)),
        ("lookup mode stack spill", has_x64_stack_spill_r32(bytes, 2)),
        (
            "app entry null check",
            has_asm64(bytes, |a| {
                a.mov(eax, dword_ptr(rax))?;
                a.test(eax, eax)
            }),
        ),
    ]))
}

fn mark_app_change32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    Some(Evidence::required([
        (
            "diagnostic flag global load",
            has_x86_diagnostic_flag_read(bytes),
        ),
        (
            "change flag materialization",
            has_asm32(bytes, |a| a.sete(cl)),
        ),
    ]))
}

fn mark_app_change64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;
    Some(Evidence::required([
        ("change kind filter", has_asm64(bytes, |a| a.cmp(edi, 7))),
        ("library app map load", has_app_map_load64(bytes)),
        ("app object save", has_asm64(bytes, |a| a.mov(r12, rax))),
    ]))
}

fn repeated_field_add32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    Some(Evidence::required([
        (
            "field size/capacity check",
            has_asm32(bytes, |a| {
                a.mov(esi, dword_ptr(ebx))?;
                a.cmp(esi, dword_ptr(ebx + 0x04))
            }),
        ),
        (
            "append slot write",
            has_asm32(bytes, |a| a.lea(edi, dword_ptr(esi + 0x01)))
                || has_asm32(bytes, |a| a.mov(dword_ptr(eax + esi * 4), edx)),
        ),
    ]))
}

fn repeated_field_add64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;
    Some(Evidence::required([
        (
            "field size/capacity check",
            has_asm64(bytes, |a| {
                a.mov(eax, dword_ptr(rdi + 0x04))?;
                a.cmp(dword_ptr(rdi), eax)
            }),
        ),
        (
            "field size increment",
            has_asm64(bytes, |a| {
                a.lea(edx, dword_ptr(rax + 0x01))?;
                a.mov(dword_ptr(rbp), edx)
            }),
        ),
        (
            "append slot write",
            has_asm64(bytes, |a| a.mov(dword_ptr(r8 + rax * 4), edx)),
        ),
    ]))
}

/// `RepeatedField<T>::Reserve(int)` for a 4-byte `T`. The x86_64 Add only
/// appends into reserved capacity. Every 4-byte instantiation shares this body,
/// so any candidate that passes is usable.
fn repeated_field_reserve32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;
    Some(Evidence::required([
        (
            "capacity check",
            has_asm32(bytes, |a| {
                a.mov(eax, dword_ptr(esi + 0x04))?;
                a.cmp(eax, ebx)
            }),
        ),
        (
            "four-byte element size limit",
            has_asm32(bytes, |a| a.cmp(eax, 0x3fff_fffe)),
        ),
    ]))
}

fn repeated_field_reserve64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    use iced_x86::{Mnemonic, OpKind, Register};
    let bytes = bounded_tail(code, offset, 0x100)?;
    let instructions: Vec<_> = decode_x64(bytes).collect();
    Some(Evidence::required([
        (
            "capacity check",
            has_asm64(bytes, |a| {
                a.mov(eax, dword_ptr(rdi + 0x04))?;
                a.cmp(eax, esi)
            }),
        ),
        (
            "four-byte element size limit",
            instructions.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Mov
                    && instruction.op1_kind() == OpKind::Immediate64
                    && instruction.immediate64() == 0x3fff_ffff_ffff_fffd
            }),
        ),
        (
            "rep header allocation size",
            instructions.iter().any(|instruction| {
                instruction.mnemonic() == Mnemonic::Lea
                    && instruction.memory_base() == Register::None
                    && instruction.memory_index_scale() == 4
                    && instruction.memory_displacement64() == 8
            }),
        ),
    ]))
}

fn find_x64_rbp_dword_or_qword_load(bytes: &[u8], expected_disp: u8) -> Option<usize> {
    let has_mov_eax = bytes
        .windows(3)
        .any(|w| w[0] == 0x8b && w[1] == 0x45 && w[2] == expected_disp);
    let has_mov_r32 = bytes.windows(4).any(|w| {
        w[0] == 0x44 && w[1] == 0x8b && (0x40..=0x7f).contains(&w[2]) && w[3] == expected_disp
    });
    let has_mov_rax = bytes
        .windows(4)
        .any(|w| w == [0x48, 0x8b, 0x45, expected_disp]);
    (has_mov_eax || has_mov_r32 || has_mov_rax).then_some(expected_disp as usize)
}

fn find_x86_any_reg_disp8_load(bytes: &[u8], expected_disp: u8) -> Option<usize> {
    bytes
        .windows(3)
        .any(|w| w[0] == 0x8b && (0x40..=0x7f).contains(&w[1]) && w[2] == expected_disp)
        .then_some(expected_disp as usize)
}

fn find_x86_steam_app_game_id_load(bytes: &[u8]) -> Option<usize> {
    let high_then_low = bytes
        .windows(6)
        .any(|w| w == [0x8b, 0x50, 0x08, 0x8b, 0x40, 0x04]);
    let low_then_high = bytes
        .windows(6)
        .any(|w| w == [0x8b, 0x40, 0x04, 0x8b, 0x50, 0x08]);
    (high_then_low || low_then_high).then_some(0x04)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PackageMapLayout {
    count_off: usize,
    elements_off: usize,
    node_size: usize,
    node_key_off: usize,
    node_value_off: usize,
}

fn discover_package_info32_layout(
    code: &[u8],
    get_package_info_offset: usize,
) -> Option<PackageMapLayout> {
    let bytes = code.get(get_package_info_offset..get_package_info_offset.saturating_add(0x240))?;

    // CPackageInfo::GetPackageInfo(this, package_id, access_token) must load
    // both halves of access_token from stack and search the package-id map.
    if !find_x86_get_package_info_args(bytes) || !has_x86_package_info_allocation(bytes) {
        return None;
    }

    let root_off = find_x86_mov_eax_eax_disp8(bytes)?;
    let elements_off = find_x86_mov_edx_ebx_disp8(bytes)?;
    let node_size = find_x86_node_size(bytes)?;
    let node_key_off = find_x86_node_key_off(bytes)?;
    let node_value_off = find_x86_node_value_off(bytes)?;

    let layout = PackageMapLayout {
        count_off: root_off,
        elements_off,
        node_size,
        node_key_off,
        node_value_off,
    };
    (layout
        == PackageMapLayout {
            count_off: 0x18,
            elements_off: 0x2c,
            node_size: 0x18,
            node_key_off: 0x10,
            node_value_off: 0x14,
        })
    .then_some(layout)
}

fn discover_package_info64_layout(
    code: &[u8],
    get_package_info_offset: usize,
) -> Option<PackageMapLayout> {
    let bytes = code.get(get_package_info_offset..get_package_info_offset.saturating_add(0x280))?;
    if !find_x64_get_package_info_args(bytes) || !has_x64_package_info_allocation(bytes) {
        return None;
    }
    let root_off = find_x64_package_root_off(bytes)?;
    let elements_off = find_x64_elements_load_from_rdi(bytes)?;
    let node_size = find_x64_node_size(bytes)?;
    let node_key_off = find_x64_node_key_off(bytes)?;
    let node_value_off = find_x64_pointer_return_off(bytes)?;

    let layout = PackageMapLayout {
        count_off: root_off,
        elements_off,
        node_size,
        node_key_off,
        node_value_off,
    };
    (layout
        == PackageMapLayout {
            count_off: 0x20,
            elements_off: 0x38,
            node_size: 0x20,
            node_key_off: 0x10,
            node_value_off: 0x18,
        })
    .then_some(layout)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<usize> {
    let raw: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw) as usize)
}

fn find_x86_get_package_info_args(bytes: &[u8]) -> bool {
    let package_id = bytes.windows(3).any(|w| w == [0x8b, 0x75, 0x0c]);
    let token_stack_pair = bytes.windows(3).any(|w| w == [0x8b, 0x45, 0x10])
        && bytes.windows(3).any(|w| w == [0x8b, 0x55, 0x14]);
    let token_stack_xmm = bytes
        .windows(5)
        .any(|w| w == [0xf3, 0x0f, 0x7e, 0x4d, 0x10]);
    let token_compare_sse = bytes
        .windows(5)
        .any(|w| w == [0xf3, 0x0f, 0x7e, 0x47, 0x08]);
    let token_compare_scalar = bytes
        .windows(7)
        .any(|w| w == [0x8b, 0x43, 0x08, 0x33, 0x7b, 0x0c, 0x31]);
    package_id
        && (token_stack_pair || token_stack_xmm)
        && (token_compare_sse || token_compare_scalar)
}

fn has_x86_package_info_allocation(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|w| w == [0x6a, 0x78])
        || bytes
            .windows(7)
            .any(|w| w == [0xc7, 0x04, 0x24, 0x78, 0x00, 0x00, 0x00])
}

fn find_x64_get_package_info_args(bytes: &[u8]) -> bool {
    let args = bytes.get(..bytes.len().min(0x40)).unwrap_or(bytes);
    let saves_access_token = args
        .windows(3)
        .any(|w| matches!(w[0], 0x48 | 0x49) && w[1] == 0x89 && w[2] & 0xf8 == 0xd0);
    let saves_package_id = args.windows(2).any(|w| w[0] == 0x89 && w[1] & 0xf8 == 0xf0)
        || args
            .windows(3)
            .any(|w| w[0] == 0x41 && w[1] == 0x89 && w[2] & 0xf8 == 0xf0);
    let compares_access_token = bytes.windows(4).any(|w| {
        matches!(w[0], 0x48 | 0x49 | 0x4c | 0x4d)
            && matches!(w[1], 0x39 | 0x3b)
            && w[2] & 0xc0 == 0x40
            && w[3] == 0x08
    });
    let updates_access_token = bytes.windows(4).any(|w| {
        matches!(w[0], 0x48 | 0x49 | 0x4c | 0x4d)
            && w[1] == 0x89
            && w[2] & 0xc0 == 0x40
            && w[3] == 0x08
    });
    saves_access_token && saves_package_id && compares_access_token && updates_access_token
}

fn has_x64_package_info_allocation(bytes: &[u8]) -> bool {
    bytes
        .windows(5)
        .any(|w| w == [0xbf, 0xa0, 0x00, 0x00, 0x00])
}

fn find_x86_mov_eax_eax_disp8(bytes: &[u8]) -> Option<usize> {
    bytes
        .get(..0x80)?
        .windows(3)
        .find_map(|w| (w[0..2] == [0x8b, 0x40]).then_some(w[2] as usize))
}

fn find_x86_mov_edx_ebx_disp8(bytes: &[u8]) -> Option<usize> {
    bytes.get(..0x120)?.windows(3).find_map(|w| {
        matches!(
            &w[0..2],
            // mov edx,[ebx+disp]
            [0x8b, 0x53]
                // mov ebx,[ecx+disp]
                | [0x8b, 0x59]
                // mov ecx,[ebx+disp]
                | [0x8b, 0x4b]
                // mov ecx,[ecx+disp]
                | [0x8b, 0x49]
        )
        .then_some(w[2] as usize)
    })
}

fn find_x86_node_size(bytes: &[u8]) -> Option<usize> {
    if bytes
        .windows(6)
        .any(|w| w == [0x8d, 0x04, 0x40, 0x8d, 0x04, 0xc2])
    {
        return Some(0x18);
    }
    if bytes
        .windows(6)
        .any(|w| w == [0x8d, 0x04, 0x52, 0x8d, 0x04, 0xc3])
    {
        return Some(0x18);
    }
    if let Some(shift) = bytes
        .windows(6)
        .find_map(|w| (w[0..3] == [0x8d, 0x04, 0x40] && w[3..5] == [0xc1, 0xe0]).then_some(w[5]))
    {
        return 3usize.checked_shl(shift as u32);
    }
    bytes.windows(6).find_map(|w| {
        (w[0..3] == [0x8d, 0x1c, 0x5b] && w[3..5] == [0xc1, 0xe3])
            .then(|| 3usize.checked_shl(w[5] as u32))
            .flatten()
    })
}

fn find_x86_node_key_off(bytes: &[u8]) -> Option<usize> {
    bytes.windows(3).find_map(|w| {
        ((w[0..2] == [0x39, 0x70]) || (w[0..2] == [0x3b, 0x70])).then_some(w[2] as usize)
    })
}

fn find_x86_node_value_off(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(3)
        .find_map(|w| (w[0..2] == [0x8b, 0x78]).then_some(w[2] as usize))
        .or_else(|| {
            bytes
                .windows(4)
                .find_map(|w| (w[0..3] == [0x8b, 0x44, 0x03]).then_some(w[3] as usize))
        })
}

fn find_x64_package_root_off(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .find_map(|w| {
            ((w[0] & 0xfb) == 0x48 && w[1] == 0x63 && w[2] & 0xc7 == 0x47).then_some(w[3] as usize)
        })
        .or_else(|| {
            bytes.windows(7).enumerate().find_map(|(idx, w)| {
                ((w[0] & 0xfb) == 0x48 && w[1] == 0x63 && w[2] & 0xc7 == 0x87)
                    .then(|| read_u32_le(bytes, idx + 3))
                    .flatten()
            })
        })
}

fn find_x64_elements_load_from_rdi(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .find_map(|w| {
            ((w[0] & 0xfb) == 0x48 && w[1] == 0x8b && w[2] & 0xc7 == 0x47).then_some(w[3] as usize)
        })
        .or_else(|| {
            bytes.windows(7).enumerate().find_map(|(idx, w)| {
                ((w[0] & 0xfb) == 0x48 && w[1] == 0x8b && w[2] & 0xc7 == 0x87)
                    .then(|| read_u32_le(bytes, idx + 3))
                    .flatten()
            })
        })
}

fn find_x64_node_size(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .find_map(|w| (w[0..3] == [0x48, 0x6b, 0xc0]).then_some(w[3] as usize))
        .or_else(|| {
            bytes.windows(7).find_map(|w| {
                (w[0..3] == [0x48, 0x69, 0xc0])
                    .then(|| u32::from_le_bytes([w[3], w[4], w[5], w[6]]) as usize)
            })
        })
        .or_else(|| {
            bytes.windows(4).find_map(|w| {
                (w[0..3] == [0x48, 0xc1, 0xe0])
                    .then(|| 1usize.checked_shl(w[3] as u32))
                    .flatten()
            })
        })
        .filter(|size| *size >= 0x20 && *size <= 0x100)
}

fn find_x64_node_key_off(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(5)
        .find_map(|w| (w[0..2] == [0x8b, 0x4a] && w[3..5] == [0x39, 0xcb]).then_some(w[2] as usize))
        .or_else(|| {
            // `cmp r32, [base + disp8]`, which builds that compare the key in
            // place emit instead of loading it first.
            bytes.windows(3).find_map(|w| {
                (w[0] == 0x3b && w[1] & 0xc0 == 0x40 && w[1] & 0x07 != 0x04)
                    .then_some(w[2] as usize)
            })
        })
}

fn find_x64_pointer_return_off(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(5)
        .find_map(|w| (w[0..4] == [0x48, 0x8b, 0x44, 0x07]).then_some(w[4] as usize))
        .or_else(|| {
            bytes
                .windows(5)
                .find_map(|w| (w[0..4] == [0x4c, 0x8b, 0x6c, 0x06]).then_some(w[4] as usize))
        })
        .or_else(|| {
            // `mov r13, [base + disp8]`, the same load without a scaled index.
            bytes.windows(4).find_map(|w| {
                (w[0..2] == [0x4c, 0x8b] && w[2] & 0xf8 == 0x68 && w[2] & 0x07 != 0x04)
                    .then_some(w[3] as usize)
            })
        })
}

pub(super) fn validate_live(
    module: &str,
    arch: SemanticArch,
    name: &str,
    code: &[u8],
    offset: usize,
) -> Result<(), String> {
    if module == "steamclient" && name == "CPackageInfo::GetPackageInfo" {
        let valid = match arch {
            SemanticArch::X86 => discover_package_info32_layout(code, offset).is_some(),
            SemanticArch::X86_64 => discover_package_info64_layout(code, offset).is_some(),
        };
        return valid
            .then_some(())
            .ok_or_else(|| "package-info accessor semantics are incomplete".to_owned());
    }
    super::validate_registered(checks(module, arch), name, code, offset)
}

pub(super) fn has_live(module: &str, arch: SemanticArch, name: &str) -> bool {
    if module == "steamclient" && name == "CPackageInfo::GetPackageInfo" {
        return true;
    }
    checks(module, arch).iter().any(|check| check.name == name)
}
