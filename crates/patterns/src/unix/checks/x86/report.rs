//! Pattern-scan reports built from the x86 validators: per-entry evidence,
//! layouts the runtime reads, and adapter ABIs checked through vtables.

use std::collections::HashMap;
use std::path::Path;

use super::*;
use crate::elf::{ElfClass, ElfImage};
use crate::unix::vtable_scan;

#[cfg(test)]
mod tests;

fn scan_semantic_checks(
    code: &[u8],
    vaddr: u64,
    resolved: &HashMap<&str, usize>,
    checks: &[SemanticCheck],
) -> bool {
    let mut failed = false;
    for check in checks {
        let Some(&offset) = resolved.get(check.name) else {
            continue;
        };
        match check.verify(code, offset) {
            Ok(detail) => println!("  OK   {:<58} {}", check.label(), detail),
            Err(detail) => {
                println!(
                    "  FAIL {:<58} va=0x{:x} required ({})",
                    check.label(),
                    vaddr + offset as u64,
                    detail
                );
                failed = true;
            }
        }
    }
    failed
}

fn print_evidence_failure(
    label: &str,
    vaddr: u64,
    evidence: Option<&Evidence>,
    fallback: &'static str,
) {
    let detail = evidence
        .map(Evidence::describe)
        .unwrap_or_else(|| fallback.to_owned());
    println!(
        "  FAIL {:<58} va=0x{:x} required ({})",
        label, vaddr, detail
    );
}

const USER_STATS_WRAPPER_METHODS: &[&str] = &[
    "GetNumAchievements",
    "GetAchievementName",
    "RequestCurrentStats",
    "GetAchievement",
    "SetAchievement",
    "ClearAchievement",
    "StoreStats",
    "IndicateAchievementProgress",
];

pub fn scan_config_store_uint64_wrapper_abi(path: &Path) -> bool {
    let wanted = vec!["IClientConfigStore".to_owned()];
    let report = match vtable_scan::scan_file(path, Some(&wanted)) {
        Ok(report) => report,
        Err(error) => {
            println!(
                "  FAIL {:<58} required ({error})",
                "IClientConfigStore uint64 wrapper ABI"
            );
            return true;
        }
    };
    let summary = match vtable_scan::validate_config_store_uint64_abi(path, &report) {
        Ok(summary) => summary,
        Err(error) => {
            println!(
                "  FAIL {:<58} required ({error})",
                "IClientConfigStore uint64 wrapper ABI"
            );
            return true;
        }
    };

    println!(
        "  OK   {:<58} get_slot={} set_slot={} get_hash=0x{:08x} set_hash=0x{:08x}",
        "IClientConfigStore uint64 wrapper ABI",
        summary.get_slot,
        summary.set_slot,
        summary.get_hash,
        summary.set_hash
    );
    false
}

pub fn scan_user_stats_wrapper_abi(path: &Path, data: &[u8]) -> bool {
    let image = match ElfImage::parse(data) {
        Ok(image) => image,
        Err(error) => {
            println!(
                "  FAIL {:<58} required ({error})",
                "IClientUserStats wrapper CGameID ABI"
            );
            return true;
        }
    };
    let wanted = vec!["IClientUserStats".to_owned()];
    let report = match vtable_scan::scan_file(path, Some(&wanted)) {
        Ok(report) => report,
        Err(error) => {
            println!(
                "  FAIL {:<58} required ({error})",
                "IClientUserStats wrapper CGameID ABI"
            );
            return true;
        }
    };
    let Some(interface) = report
        .interfaces
        .iter()
        .find(|interface| interface.name == "IClientUserStats")
    else {
        println!(
            "  FAIL {:<58} required (vtable was not found)",
            "IClientUserStats wrapper CGameID ABI"
        );
        return true;
    };

    for &name in USER_STATS_WRAPPER_METHODS {
        let Some(method) = interface.methods.iter().find(|method| method.name == name) else {
            println!(
                "  FAIL {:<58} required ({name} wrapper was not found)",
                "IClientUserStats wrapper CGameID ABI"
            );
            return true;
        };
        let Some(offset) = image.va_to_offset(method.func_va) else {
            println!(
                "  FAIL {:<58} required ({name} wrapper is outside the file image)",
                "IClientUserStats wrapper CGameID ABI"
            );
            return true;
        };
        let bytes = &data[offset..data.len().min(offset.saturating_add(0x100))];
        if !wrapper_dereferences_game_id(bytes, image.class) {
            println!(
                "  FAIL {:<58} slot={} required ({name} does not dereference CGameID argument)",
                "IClientUserStats wrapper CGameID ABI", method.slot
            );
            return true;
        }
    }

    println!(
        "  OK   {:<58} methods={} argument=const CGameID&",
        "IClientUserStats wrapper CGameID ABI",
        USER_STATS_WRAPPER_METHODS.len()
    );
    false
}

fn wrapper_dereferences_game_id(bytes: &[u8], class: ElfClass) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let mut decoder = Decoder::with_ip(class.bits().into(), bytes, 0, DecoderOptions::NONE);
    let mut aliases = std::collections::HashSet::new();
    let mut frame_aliases = std::collections::HashSet::new();
    if class == ElfClass::Elf64 {
        aliases.insert(Register::RSI);
    }

    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let memory_source = instruction.op1_kind() == OpKind::Memory;
        if memory_source
            && instruction.memory_displacement64() == 0
            && aliases.contains(&instruction.memory_base())
        {
            return true;
        }

        if class == ElfClass::Elf32
            && instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Register
            && memory_source
            && instruction.memory_base() == Register::EBP
            && instruction.memory_displacement64() == 0x0c
        {
            aliases.insert(instruction.op0_register());
            continue;
        }

        let frame_slot = || {
            (instruction.memory_base() == Register::EBP
                || instruction.memory_base() == Register::RBP)
                .then_some(instruction.memory_displacement64())
        };
        if instruction.mnemonic() == Mnemonic::Mov
            && instruction.op0_kind() == OpKind::Memory
            && instruction.op1_kind() == OpKind::Register
        {
            if let Some(slot) = frame_slot() {
                if aliases.contains(&instruction.op1_register()) {
                    frame_aliases.insert(slot);
                } else {
                    frame_aliases.remove(&slot);
                }
            }
        }

        if instruction.mnemonic() == Mnemonic::Mov && instruction.op0_kind() == OpKind::Register {
            let destination = instruction.op0_register();
            let copies_alias = instruction.op1_kind() == OpKind::Register
                && aliases.contains(&instruction.op1_register());
            let restores_alias =
                memory_source && frame_slot().is_some_and(|slot| frame_aliases.contains(&slot));
            if copies_alias || restores_alias {
                aliases.insert(destination);
            } else {
                aliases.remove(&destination);
            }
        }
    }
    false
}

pub fn scan_cuser_stats_adapters(
    path: &Path,
    code: &[u8],
    text_vaddr: u64,
    arch: SemanticArch,
) -> bool {
    let wanted = vec!["IClientUserStats".to_owned()];
    let report = match vtable_scan::scan_file(path, Some(&wanted)) {
        Ok(report) => report,
        Err(error) => {
            println!(
                "  FAIL {:<58} required ({error})",
                "CUserStats vtable adapters"
            );
            return true;
        }
    };
    let Some(public) = report
        .interfaces
        .iter()
        .find(|interface| interface.name == "IClientUserStats")
    else {
        println!(
            "  FAIL {:<58} required (IClientUserStats vtable was not found)",
            "CUserStats vtable adapters"
        );
        return true;
    };
    let service = std::fs::read(path).ok().and_then(|data| {
        crate::image::Image::parse(&data)
            .and_then(|image| image.primary_vtable("CUserStats"))
            .ok()
    });
    let Some(service) = service else {
        println!(
            "  FAIL {:<58} required (CUserStats primary vtable was not found)",
            "CUserStats vtable adapters"
        );
        return true;
    };

    let set_stat_slots = public
        .methods
        .iter()
        .filter(|method| method.name == "SetStat")
        .map(|method| method.slot)
        .collect::<Vec<_>>();
    if set_stat_slots.len() != 2 {
        println!(
            "  FAIL {:<58} required (expected two SetStat overloads, found {})",
            "CUserStats vtable adapters",
            set_stat_slots.len()
        );
        return true;
    }

    let named_slot = |name: &str| {
        public
            .methods
            .iter()
            .find(|method| method.name == name)
            .map(|method| method.slot)
    };
    let Some(set_achievement_slot) = named_slot("SetAchievement") else {
        return print_missing_user_stats_slot("SetAchievement");
    };
    let Some(clear_achievement_slot) = named_slot("ClearAchievement") else {
        return print_missing_user_stats_slot("ClearAchievement");
    };
    let Some(store_stats_slot) = named_slot("StoreStats") else {
        return print_missing_user_stats_slot("StoreStats");
    };
    let Some(progress_slot) = named_slot("IndicateAchievementProgress") else {
        return print_missing_user_stats_slot("IndicateAchievementProgress");
    };

    /// Collects the evidence for one adapter body at a given offset.
    type EvidenceFn = fn(&[u8], usize) -> Option<Evidence>;

    let specs: [(&str, usize, EvidenceFn); 6] = match arch {
        SemanticArch::X86 => [
            ("SetStat(int32)", set_stat_slots[0], |code, offset| {
                set_stat_adapter32_evidence(code, offset, 0xe4)
            }),
            ("SetStat(float)", set_stat_slots[1], |code, offset| {
                set_stat_adapter32_evidence(code, offset, 0xe8)
            }),
            ("SetAchievement", set_achievement_slot, |code, offset| {
                named_achievement_adapter32_evidence(code, offset, 0xf0)
            }),
            (
                "ClearAchievement",
                clear_achievement_slot,
                |code, offset| named_achievement_adapter32_evidence(code, offset, 0xf4),
            ),
            (
                "StoreStats",
                store_stats_slot,
                store_stats_adapter32_evidence,
            ),
            (
                "IndicateAchievementProgress",
                progress_slot,
                achievement_progress_adapter32_evidence,
            ),
        ],
        SemanticArch::X86_64 => [
            (
                "SetStat(int32)",
                set_stat_slots[0],
                set_stat_int_adapter64_evidence,
            ),
            (
                "SetStat(float)",
                set_stat_slots[1],
                set_stat_float_adapter64_evidence,
            ),
            (
                "SetAchievement",
                set_achievement_slot,
                set_achievement_adapter64_evidence,
            ),
            (
                "ClearAchievement",
                clear_achievement_slot,
                clear_achievement_adapter64_evidence,
            ),
            (
                "StoreStats",
                store_stats_slot,
                store_stats_adapter64_evidence,
            ),
            (
                "IndicateAchievementProgress",
                progress_slot,
                achievement_progress_adapter64_evidence,
            ),
        ],
    };

    let mut failed = false;
    for (name, slot, validate) in specs {
        let Some(&func_va) = service.slots.get(slot) else {
            println!(
                "  FAIL {:<58} slot={} required (slot is outside CUserStats vtable)",
                format!("CUserStats::{name} adapter"),
                slot
            );
            failed = true;
            continue;
        };
        let Some(offset) = func_va
            .checked_sub(text_vaddr)
            .map(|offset| offset as usize)
        else {
            failed = true;
            continue;
        };
        let evidence = validate(code, offset);
        if evidence.as_ref().is_some_and(Evidence::is_complete) {
            println!(
                "  OK   {:<58} slot={} va=0x{:x}",
                format!("CUserStats::{name} adapter"),
                slot,
                func_va
            );
        } else {
            print_evidence_failure(
                &format!("CUserStats::{name} adapter"),
                func_va,
                evidence.as_ref(),
                "semantic validation failed",
            );
            failed = true;
        }
    }
    failed |= scan_current_app_resolver(code, text_vaddr, &service, progress_slot, arch);
    failed
}

/// The progress adapter's fallback to the calling pipe's AppID locates the
/// engine slot and lookup helper behind `current_app` at runtime.
fn scan_current_app_resolver(
    code: &[u8],
    text_vaddr: u64,
    service: &crate::image::Vtable,
    progress_slot: usize,
    arch: SemanticArch,
) -> bool {
    let name = "CUserStats current IPC AppID resolver";
    let bitness = match arch {
        SemanticArch::X86 => 32,
        SemanticArch::X86_64 => 64,
    };
    let site = service
        .slots
        .get(progress_slot)
        .and_then(|func_va| func_va.checked_sub(text_vaddr))
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| {
            vapor_forge_patterns::unix::current_app::resolve(code, text_vaddr, offset, bitness)
        });
    match site {
        Some(site) => {
            println!(
                "  OK   {:<58} engine-slot=0x{:x} helper=0x{:x}",
                name,
                site.engine_slot,
                text_vaddr + site.helper as u64
            );
            false
        }
        None => {
            println!(
                "  FAIL {:<58} required (no unique validated helper site)",
                name
            );
            true
        }
    }
}

fn print_missing_user_stats_slot(name: &str) -> bool {
    println!(
        "  FAIL {:<58} required (IClientUserStats::{name} was not found)",
        "CUserStats vtable adapters"
    );
    true
}

pub fn scan_steamui64_layouts(code: &[u8], vaddr: u64, resolved: &HashMap<&str, usize>) -> bool {
    let mut failed = false;
    failed |= scan_semantic_checks(code, vaddr, resolved, STEAMUI64_SEMANTIC_CHECKS);

    if let Some(&add_offset) = resolved.get("google::protobuf::RepeatedField<uint32>::Add") {
        if is_x64_reflection_repeated_field_setter(code, add_offset) {
            println!(
                "  FAIL {:<58} va=0x{:x} required (resolved protobuf reflection helper, not 2-arg Add ABI)",
                "google::protobuf::RepeatedField<uint32>::Add ABI",
                vaddr + add_offset as u64
            );
            failed = true;
        }
    }

    if let Some(&fill_offset) = resolved.get("CSteamUIAppController::FillInAppOverview") {
        match discover_steam_app64_layout(code, fill_offset) {
            Some(layout) => println!(
                "  OK   {:<58} game_id=0x{:x} app_id=0x{:x} purchased_time=0x{:x}",
                "CSteamApp layout",
                layout.game_id_off,
                layout.app_id_off,
                layout.purchased_time_off
            ),
            None => {
                let evidence = fill_in_app_overview64_evidence(code, fill_offset);
                print_evidence_failure(
                    "CSteamApp layout",
                    vaddr + fill_offset as u64,
                    evidence.as_ref(),
                    "layout discovery failed",
                );
                failed = true;
            }
        }
    }

    if let Some(&build_offset) =
        resolved.get("CSteamUIAppController::BuildCompleteAppOverviewChange")
    {
        match discover_app_overview_change64_layout(code, build_offset) {
            Some(layout) => println!(
                "  OK   {:<58} app_overview=0x{:x} removed_appid=0x{:x}",
                "CAppOverviewChange layout", layout.app_overview_off, layout.removed_appid_off
            ),
            None => {
                let evidence = build_complete_app_overview_change64_evidence(code, build_offset);
                print_evidence_failure(
                    "CAppOverviewChange layout",
                    vaddr + build_offset as u64,
                    evidence.as_ref(),
                    "layout discovery failed",
                );
                failed = true;
            }
        }
    }

    failed
}

pub fn scan_steamui32_layouts(code: &[u8], vaddr: u64, resolved: &HashMap<&str, usize>) -> bool {
    let mut failed = false;
    failed |= scan_semantic_checks(code, vaddr, resolved, STEAMUI32_SEMANTIC_CHECKS);

    if let Some(&fill_offset) = resolved.get("CSteamUIAppController::FillInAppOverview") {
        match discover_steam_app32_layout(code, fill_offset) {
            Some(layout) => println!(
                "  OK   {:<58} game_id=0x{:x} app_id=0x{:x} purchased_time=0x{:x}",
                "CSteamApp layout",
                layout.game_id_off,
                layout.app_id_off,
                layout.purchased_time_off
            ),
            None => {
                let evidence = fill_in_app_overview32_evidence(code, fill_offset);
                print_evidence_failure(
                    "CSteamApp layout",
                    vaddr + fill_offset as u64,
                    evidence.as_ref(),
                    "layout discovery failed",
                );
                failed = true;
            }
        }
    }

    if let Some(&build_offset) =
        resolved.get("CSteamUIAppController::BuildCompleteAppOverviewChange")
    {
        match discover_app_overview_change32_layout(code, build_offset) {
            Some(layout) => println!(
                "  OK   {:<58} app_overview=0x{:x} removed_appid=0x{:x}",
                "CAppOverviewChange layout", layout.app_overview_off, layout.removed_appid_off
            ),
            None => {
                let evidence = build_complete_app_overview_change32_evidence(code, build_offset);
                print_evidence_failure(
                    "CAppOverviewChange layout",
                    vaddr + build_offset as u64,
                    evidence.as_ref(),
                    "layout discovery failed",
                );
                failed = true;
            }
        }
    }

    failed
}

fn is_x64_reflection_repeated_field_setter(code: &[u8], offset: usize) -> bool {
    let Some(bytes) = code.get(offset..offset.saturating_add(0x40)) else {
        return false;
    };

    // The known bad x86_64 match is a protobuf reflection setter reached by
    // a tail-jump thunk. It consumes rdx/ecx/r8 in addition to rdi/rsi, so it
    // is not callable as RepeatedFieldAddFn(field, &value).
    bytes.starts_with(&[
        0x41, 0x55, // push r13
        0x48, 0x83, 0xc7, 0x08, // add rdi, 8
    ]) && bytes.windows(3).any(|w| w == [0x45, 0x89, 0xc5])
        && bytes.windows(3).any(|w| w == [0x41, 0x89, 0xcc])
        && bytes.windows(3).any(|w| w == [0x48, 0x89, 0xd5])
}

pub fn scan_steamclient64_layouts(
    code: &[u8],
    vaddr: u64,
    resolved: &HashMap<&str, usize>,
) -> bool {
    let mut failed = false;
    failed |= scan_semantic_checks(code, vaddr, resolved, STEAMCLIENT64_SEMANTIC_CHECKS);
    failed |= scan_cnet_packet_layout(code, vaddr, resolved, 64);
    failed |= scan_work_item_site(code, vaddr, resolved, 64);
    failed |= scan_env_writer_abi(code, vaddr, resolved, 64);

    if let Some(&get_package_info_offset) = resolved.get("CPackageInfo::GetPackageInfo") {
        let ownership_calls_lookup =
            resolved
                .get("CUser::CheckAppOwnership")
                .is_some_and(|&ownership_offset| {
                    has_relative_call_to(code, ownership_offset, 0x1400, get_package_info_offset)
                });
        match discover_package_info64_layout(code, get_package_info_offset) {
            Some(layout) if ownership_calls_lookup => {
                println!(
                    "  OK   {:<58} root=0x{:x} elements=0x{:x} node=0x{:x} key=0x{:x} value=0x{:x}",
                    "CPackageInfo::GetPackageInfo package map",
                    layout.count_off,
                    layout.elements_off,
                    layout.node_size,
                    layout.node_key_off,
                    layout.node_value_off
                );
            }
            _ => {
                let evidence =
                    package_info64_evidence(code, get_package_info_offset, ownership_calls_lookup);
                print_evidence_failure(
                    "CPackageInfo::GetPackageInfo package map",
                    vaddr + get_package_info_offset as u64,
                    evidence.as_ref(),
                    "layout discovery failed",
                );
                failed = true;
            }
        }
    }

    failed
}

pub fn scan_steamclient32_layouts(
    code: &[u8],
    vaddr: u64,
    resolved: &HashMap<&str, usize>,
) -> bool {
    let mut failed = false;
    failed |= scan_semantic_checks(code, vaddr, resolved, STEAMCLIENT32_SEMANTIC_CHECKS);
    failed |= scan_cnet_packet_layout(code, vaddr, resolved, 32);
    failed |= scan_work_item_site(code, vaddr, resolved, 32);
    failed |= scan_env_writer_abi(code, vaddr, resolved, 32);

    if let Some(&get_package_info_offset) = resolved.get("CPackageInfo::GetPackageInfo") {
        let ownership_calls_lookup =
            resolved
                .get("CUser::CheckAppOwnership")
                .is_some_and(|&ownership_offset| {
                    has_relative_call_to(code, ownership_offset, 0x1400, get_package_info_offset)
                });
        match discover_package_info32_layout(code, get_package_info_offset) {
            Some(layout) if ownership_calls_lookup => {
                println!(
                    "  OK   {:<58} root=0x{:x} elements=0x{:x} node=0x{:x} key=0x{:x} value=0x{:x}",
                    "CPackageInfo::GetPackageInfo package map",
                    layout.count_off,
                    layout.elements_off,
                    layout.node_size,
                    layout.node_key_off,
                    layout.node_value_off
                );
            }
            _ => {
                let evidence =
                    package_info32_evidence(code, get_package_info_offset, ownership_calls_lookup);
                print_evidence_failure(
                    "CPackageInfo::GetPackageInfo package map",
                    vaddr + get_package_info_offset as u64,
                    evidence.as_ref(),
                    "layout discovery failed",
                );
                failed = true;
            }
        }
    }

    failed
}

/// Decode the bare work-item post site exactly as the runtime does, and check
/// its enqueue call against the separately resolved `AddWorkItem`.
fn scan_work_item_site(
    code: &[u8],
    vaddr: u64,
    resolved: &HashMap<&str, usize>,
    bitness: u32,
) -> bool {
    const LABEL: &str = "CWebSocketConnection::PostDelayedCloseWorkItem item";
    let (Some(&site), Some(&add_work_item)) = (
        resolved.get("CWebSocketConnection::PostDelayedCloseWorkItem"),
        resolved.get("CWorkThreadPool::AddWorkItem"),
    ) else {
        // Each unresolved function is already reported on its own line.
        return false;
    };
    let base = vaddr as usize;
    let decoded = vapor_forge_patterns::work_item_site::decode(bitness, base, code, base + site)
        .and_then(|decoded| {
            if decoded.add_work_item == base + add_work_item {
                Ok(decoded)
            } else {
                Err("enqueue call to the resolved AddWorkItem")
            }
        });
    match decoded {
        Ok(decoded) => {
            println!(
                "  OK   {:<58} pool=0x{:x} timer_vtable=0x{:x} size=0x{:x} vptrs={:x?} refs=0x{:x} sentinels={:x?}",
                LABEL,
                decoded.pool_slot,
                decoded.timer_vtable,
                decoded.item_size,
                decoded.timer_vptr_offsets,
                decoded.refcount_offset,
                decoded.sentinel_offsets
            );
            false
        }
        Err(missing) => {
            print_evidence_failure(
                LABEL,
                vaddr + site as u64,
                Some(&decoded_evidence::<()>(Err(missing))),
                "site decode failed",
            );
            true
        }
    }
}

/// Classify `SetEnvString`'s parameter count exactly as the runtime does.
fn scan_env_writer_abi(
    code: &[u8],
    vaddr: u64,
    resolved: &HashMap<&str, usize>,
    bitness: u32,
) -> bool {
    const LABEL: &str = "SetEnvString parameters";
    let Some(&offset) = resolved.get("SetEnvString") else {
        return false;
    };
    match vapor_forge_patterns::unix::env_writer::decode_abi(bitness, code, offset) {
        Some(abi) => {
            let form = match abi {
                vapor_forge_patterns::unix::env_writer::EnvWriterAbi::KeyValue => {
                    "(envMap, key, value)"
                }
                vapor_forge_patterns::unix::env_writer::EnvWriterAbi::KeyValueSeparator => {
                    "(envMap, key, value, flag, separator)"
                }
            };
            println!("  OK   {LABEL:<58} {form}");
            false
        }
        None => {
            print_evidence_failure(
                LABEL,
                vaddr + offset as u64,
                None,
                "neither three nor five parameters",
            );
            true
        }
    }
}

/// Decode the CNetPacket layout exactly as the runtime does, and report it.
fn scan_cnet_packet_layout(
    code: &[u8],
    vaddr: u64,
    resolved: &HashMap<&str, usize>,
    bitness: u32,
) -> bool {
    let (Some(&alloc), Some(&init), Some(&release)) = (
        resolved.get("CNetPacket::Alloc"),
        resolved.get("CNetPacket::Init"),
        resolved.get("CNetPacket::Release"),
    ) else {
        // Each unresolved function is already reported on its own line.
        return false;
    };
    match vapor_forge_patterns::cnet_packet::decode_api(bitness, code, alloc, init, release) {
        Ok(api) => {
            println!(
                "  OK   {:<58} conn_id=0x{:x} data=0x{:x} size=0x{:x} owned=0x{:x} refs=0x{:x} object=0x{:x}",
                "CNetPacket layout",
                api.fields.conn_id,
                api.fields.data,
                api.fields.size,
                api.fields.owned_data,
                api.refcount,
                api.object_size
            );
            false
        }
        Err(missing) => {
            print_evidence_failure(
                "CNetPacket layout",
                vaddr + init as u64,
                Some(&decoded_evidence::<()>(Err(missing))),
                "layout discovery failed",
            );
            true
        }
    }
}

fn has_relative_call_to(
    code: &[u8],
    function_offset: usize,
    max_len: usize,
    target_offset: usize,
) -> bool {
    let end = code.len().min(function_offset.saturating_add(max_len));
    let mut cursor = function_offset;
    while cursor + 5 <= end {
        if code[cursor] == 0xe8
            && relative_call_target_offset(code, cursor)
                .is_some_and(|target| target == target_offset)
        {
            return true;
        }
        cursor += 1;
    }
    false
}

fn relative_call_target_offset(code: &[u8], call_offset: usize) -> Option<usize> {
    let disp: [u8; 4] = code
        .get(call_offset + 1..call_offset + 5)?
        .try_into()
        .ok()?;
    let target = call_offset as isize + 5 + i32::from_le_bytes(disp) as isize;
    (target >= 0 && (target as usize) < code.len()).then_some(target as usize)
}

fn package_info32_evidence(
    code: &[u8],
    get_package_info_offset: usize,
    ownership_calls_lookup: bool,
) -> Option<Evidence> {
    let bytes = code.get(get_package_info_offset..get_package_info_offset.saturating_add(0x240))?;
    let has_args = find_x86_get_package_info_args(bytes);
    let root_off = find_x86_mov_eax_eax_disp8(bytes);
    let elements_off = find_x86_mov_edx_ebx_disp8(bytes);
    let node_size = find_x86_node_size(bytes);
    let node_key_off = find_x86_node_key_off(bytes);
    let node_value_off = find_x86_node_value_off(bytes);
    let allocates_package = has_x86_package_info_allocation(bytes);

    let mut evidence = Evidence::default();
    evidence.require("package id and access token args", has_args);
    evidence.require("PackageInfo size 0x78 allocation", allocates_package);
    evidence.require("CheckAppOwnership caller", ownership_calls_lookup);
    evidence.require("package map root offset", root_off.is_some());
    evidence.require("package map elements offset", elements_off.is_some());
    evidence.require("package map node size", node_size.is_some());
    evidence.require("package map key offset", node_key_off.is_some());
    evidence.require("package map value offset", node_value_off.is_some());
    evidence.require(
        "expected package map layout",
        (
            root_off,
            elements_off,
            node_size,
            node_key_off,
            node_value_off,
        ) == (Some(0x18), Some(0x2c), Some(0x18), Some(0x10), Some(0x14)),
    );
    Some(evidence)
}

fn package_info64_evidence(
    code: &[u8],
    get_package_info_offset: usize,
    ownership_calls_lookup: bool,
) -> Option<Evidence> {
    let bytes = code.get(get_package_info_offset..get_package_info_offset.saturating_add(0x280))?;
    let has_args = find_x64_get_package_info_args(bytes);
    let allocates_package = has_x64_package_info_allocation(bytes);
    let root_off = find_x64_package_root_off(bytes);
    let elements_off = find_x64_elements_load_from_rdi(bytes);
    let node_size = find_x64_node_size(bytes);
    let node_key_off = find_x64_node_key_off(bytes);
    let node_value_off = find_x64_pointer_return_off(bytes);

    let mut evidence = Evidence::default();
    evidence.require("package ID and access token args", has_args);
    evidence.require("PackageInfo size 0xa0 allocation", allocates_package);
    evidence.require("CheckAppOwnership caller", ownership_calls_lookup);
    evidence.require("package map root offset", root_off.is_some());
    evidence.require("package map elements offset", elements_off.is_some());
    evidence.require("package map node size", node_size.is_some());
    evidence.require("package map key offset", node_key_off.is_some());
    evidence.require("package map value offset", node_value_off.is_some());
    evidence.require(
        "expected package map layout",
        (
            root_off,
            elements_off,
            node_size,
            node_key_off,
            node_value_off,
        ) == (Some(0x20), Some(0x38), Some(0x20), Some(0x10), Some(0x18)),
    );
    Some(evidence)
}

fn set_stat_adapter32_evidence(
    code: &[u8],
    offset: usize,
    implementation_slot: u8,
) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    let old_shape = has_seq(bytes, &[0x8b, 0x6c, 0x24, 0x4c])
        && has_seq(bytes, &[0x8b, 0x44, 0x24, 0x50, 0xf3, 0x0f, 0x7e, 0x08])
        && has_seq(bytes, &[0xff, 0xd0, 0x83, 0xc4, 0x4c]);
    let current_shape = has_seq(bytes, &[0x83, 0xec, 0x48])
        && has_seq(bytes, &[0x8b, 0x74, 0x24, 0x5c, 0x8b, 0x06])
        && has_seq(bytes, &[0x8b, 0x44, 0x24, 0x60, 0xf3, 0x0f, 0x7e, 0x00])
        && has_seq(bytes, &[0xff, 0xd7, 0x83, 0xc4, 0x20]);
    Some(Evidence::required([
        ("known cdecl adapter layout", old_shape || current_shape),
        (
            "typed SetStat implementation slot",
            has_seq(bytes, &[0x8b, 0x80, implementation_slot, 0x00, 0x00, 0x00])
                || has_seq(bytes, &[0x8b, 0xb8, implementation_slot, 0x00, 0x00, 0x00]),
        ),
    ]))
}

fn named_achievement_adapter32_evidence(
    code: &[u8],
    offset: usize,
    implementation_slot: u8,
) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    let old_shape = has_seq(bytes, &[0x8b, 0x6c, 0x24, 0x4c])
        && has_seq(bytes, &[0x8b, 0x44, 0x24, 0x50, 0xf3, 0x0f, 0x7e, 0x08])
        && has_seq(bytes, &[0xff, 0x74, 0x24, 0x54])
        && has_seq(bytes, &[0xff, 0xd0, 0x83, 0xc4, 0x4c]);
    let current_shape = has_seq(bytes, &[0x83, 0xec, 0x48])
        && has_seq(bytes, &[0x8b, 0x74, 0x24, 0x5c, 0x8b, 0x06])
        && has_seq(bytes, &[0x8b, 0x44, 0x24, 0x60, 0xf3, 0x0f, 0x7e, 0x00])
        && has_seq(bytes, &[0xff, 0xd7, 0x83, 0xc4, 0x20]);
    let current_clear_shape = implementation_slot == 0xf4
        && has_seq(bytes, &[0x83, 0xec, 0x5c])
        && has_seq(bytes, &[0x8b, 0x74, 0x24, 0x70])
        && has_seq(bytes, &[0x8b, 0x06, 0x8b, 0x80, 0xf4, 0x00, 0x00, 0x00])
        && has_seq(bytes, &[0x8b, 0x44, 0x24, 0x7c, 0xf3, 0x0f, 0x7e, 0x00]);
    Some(Evidence::required([
        (
            "known named adapter layout",
            old_shape || current_shape || current_clear_shape,
        ),
        (
            "named achievement implementation slot",
            has_seq(bytes, &[0x8b, 0x80, implementation_slot, 0x00, 0x00, 0x00])
                || has_seq(bytes, &[0x8b, 0xb8, implementation_slot, 0x00, 0x00, 0x00]),
        ),
    ]))
}

fn store_stats_adapter32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    Some(Evidence::required([
        (
            "cdecl CGameID argument",
            has_seq(bytes, &[0x8b, 0x45, 0x0c, 0x8b, 0x30, 0x8b, 0x58, 0x04])
                || has_seq(bytes, &[0x8b, 0x45, 0x0c, 0x8b, 0x38, 0x8b, 0x40, 0x04]),
        ),
        (
            "CGameID validation",
            has_seq(bytes, &[0xc1, 0xe8, 0x18])
                && (has_seq(bytes, &[0xf7, 0xc6, 0xff, 0xff, 0xff, 0x00])
                    || has_seq(bytes, &[0xf7, 0xc7, 0xff, 0xff, 0xff, 0x00])),
        ),
        (
            "StoreStats result preservation",
            has_seq(bytes, &[0x89, 0xc7, 0x74]),
        ),
    ]))
}

fn set_stat_int_adapter64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x80)?;
    let old_shape = has_asm64(bytes, |a| a.mov(rbp, rdx))
        && has_asm64(bytes, |a| a.mov(r12d, ecx))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsp), rax))
        && has_asm64(bytes, |a| a.mov(rdx, rsp));
    let current_shape = has_asm64(bytes, |a| a.mov(r12, rdx))
        && has_asm64(bytes, |a| a.mov(ebx, ecx))
        && has_asm64(bytes, |a| a.lea(rdx, qword_ptr(rsp + 0x08)));
    Some(Evidence::required([
        ("known integer adapter layout", old_shape || current_shape),
        (
            "int32 implementation slot",
            has_seq(bytes, &[0x4c, 0x8b, 0xa8, 0xc8, 0x01, 0x00, 0x00]),
        ),
        (
            "CGameID forwarding",
            has_asm64(bytes, |a| a.mov(rax, qword_ptr(rsi))),
        ),
    ]))
}

fn set_stat_float_adapter64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x80)?;
    let old_shape = has_asm64(bytes, |a| a.mov(rbp, rdx))
        && has_asm64(bytes, |a| a.mov(r12, qword_ptr(rax + 0x1D0)))
        && has_asm64(bytes, |a| a.lea(rdx, qword_ptr(rsp + 0x10)));
    let current_shape = has_asm64(bytes, |a| a.mov(r12, rdx))
        && has_asm64(bytes, |a| a.mov(rbx, qword_ptr(rax + 0x1D0)))
        && has_asm64(bytes, |a| a.lea(rdx, qword_ptr(rsp + 0x18)));
    Some(Evidence::required([
        (
            "float argument preservation",
            has_seq(bytes, &[0xf3, 0x0f, 0x11, 0x44, 0x24, 0x0c])
                && has_seq(bytes, &[0xf3, 0x0f, 0x10, 0x44, 0x24, 0x0c]),
        ),
        ("known float adapter layout", old_shape || current_shape),
        (
            "CGameID forwarding",
            has_asm64(bytes, |a| a.mov(rax, qword_ptr(rsi))),
        ),
    ]))
}

fn set_achievement_adapter64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x80)?;
    let old_shape = has_asm64(bytes, |a| a.mov(rbp, rdx))
        && has_asm64(bytes, |a| a.mov(r12, qword_ptr(rax + 0x1E0)))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsp), rax))
        && has_asm64(bytes, |a| a.mov(rdx, rsp));
    let current_shape = has_asm64(bytes, |a| a.mov(r12, rdx))
        && has_asm64(bytes, |a| a.mov(rbx, qword_ptr(rax + 0x1E0)))
        && has_asm64(bytes, |a| a.lea(rdx, qword_ptr(rsp + 0x08)));
    Some(Evidence::required([
        (
            "known SetAchievement adapter layout",
            old_shape || current_shape,
        ),
        (
            "CGameID forwarding",
            has_asm64(bytes, |a| a.mov(rax, qword_ptr(rsi))),
        ),
    ]))
}

fn clear_achievement_adapter64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let old_shape = has_asm64(bytes, |a| a.mov(r12, rdx))
        && has_asm64(bytes, |a| a.mov(r13, qword_ptr(rax + 0x1E8)))
        && has_asm64(bytes, |a| a.movzx(eax, byte_ptr(rsp + 0x0B)));
    let current_shape = has_asm64(bytes, |a| a.mov(r13, rdx))
        && has_asm64(bytes, |a| a.mov(rbx, qword_ptr(rax + 0x1E8)))
        && has_asm64(bytes, |a| a.movzx(eax, byte_ptr(rsp + 0x13)));
    Some(Evidence::required([
        (
            "known ClearAchievement adapter layout",
            old_shape || current_shape,
        ),
        (
            "CGameID validation",
            has_asm64(bytes, |a| a.and(eax, 0x00FF_FFFF)),
        ),
    ]))
}

fn store_stats_adapter64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;
    let old_shape = has_asm64(bytes, |a| a.mov(r12, qword_ptr(rsi)))
        && has_asm64(bytes, |a| a.test(r12d, 0x00FF_FFFF))
        && has_asm64(bytes, |a| a.mov(ebp, eax))
        && has_asm64(bytes, |a| a.mov(eax, ebp));
    let current_shape = has_asm64(bytes, |a| a.mov(rbp, qword_ptr(rsi)))
        && has_asm64(bytes, |a| a.test(ebp, 0x00FF_FFFF))
        && has_asm64(bytes, |a| a.mov(r12d, eax))
        && has_asm64(bytes, |a| a.mov(eax, r12d));
    Some(Evidence::required([
        (
            "known StoreStats adapter layout",
            old_shape || current_shape,
        ),
        (
            "CGameID account type validation",
            has_asm64(bytes, |a| a.shr(rax, 0x18))
                && has_asm64(bytes, |a| a.cmp(al, 1))
                && has_asm64(bytes, |a| a.cmp(al, 2)),
        ),
    ]))
}

fn achievement_progress_adapter32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x180)?;
    let old_shape = has_asm32(bytes, |a| a.mov(eax, dword_ptr(esp + 0x40)))
        && has_asm32(bytes, |a| a.mov(esi, dword_ptr(esp + 0x44)))
        && has_asm32(bytes, |a| a.mov(ecx, dword_ptr(esp + 0x48)))
        && has_asm32(bytes, |a| a.mov(edi, dword_ptr(esp + 0x4C)))
        && has_asm32(bytes, |a| a.mov(ebp, dword_ptr(esp + 0x50)));
    let current_shape = has_seq(
        bytes,
        &[
            0x81, 0xec, 0x0c, 0x01, 0x00, 0x00, 0x8b, 0x8c, 0x24, 0x24, 0x01, 0x00, 0x00,
        ],
    ) && has_seq(bytes, &[0x39, 0xbc, 0x24, 0x2c, 0x01, 0x00, 0x00]);
    Some(Evidence::required([
        ("known cdecl progress layout", old_shape || current_shape),
        (
            "CGameID validation",
            (has_asm32(bytes, |a| a.movzx(eax, byte_ptr(esi + 3)))
                && has_asm32(bytes, |a| a.and(eax, 0x00FF_FFFF)))
                || (has_asm32(bytes, |a| a.movzx(eax, byte_ptr(ecx + 3)))
                    && has_asm32(bytes, |a| a.cmp(al, 1))
                    && has_asm32(bytes, |a| a.cmp(al, 2))),
        ),
        (
            "progress argument repack",
            (has_asm32(bytes, |a| a.mov(dword_ptr(esp + 0x40), edi))
                && has_asm32(bytes, |a| a.mov(dword_ptr(esp + 0x44), ebp)))
                || current_shape,
        ),
        (
            "register-ABI tail adapter",
            (has_asm32(bytes, |a| a.mov(edx, esi))
                && has_seq(bytes, &[0x83, 0xC4, 0x2C, 0x5B, 0x5E, 0x5F, 0x5D, 0xE9]))
                || current_shape,
        ),
    ]))
}

fn achievement_progress_adapter64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x120)?;
    let old_shape = has_asm64(bytes, |a| a.mov(r15, rdx))
        && has_asm64(bytes, |a| a.mov(r14d, ecx))
        && has_asm64(bytes, |a| a.mov(r12, rsi))
        && has_asm64(bytes, |a| a.mov(ebx, r8d))
        && has_asm64(bytes, |a| a.movd(xmm2, ebx))
        && has_asm64(bytes, |a| a.movd(xmm1, r14d))
        && has_asm64(bytes, |a| a.punpckldq(xmm1, xmm2));
    let current_shape = has_asm64(bytes, |a| a.mov(r13, rdi))
        && has_asm64(bytes, |a| a.mov(r12d, ecx))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsp + 0x10), rdx))
        && has_asm64(bytes, |a| a.mov(dword_ptr(rsp + 0x1C), r8d))
        && has_asm64(bytes, |a| a.and(eax, 0x00FF_FFFF))
        && has_asm64(bytes, |a| a.mov(qword_ptr(rsi), rax))
        && has_seq(
            bytes,
            &[0x48, 0x83, 0xC4, 0x38, 0x44, 0x89, 0xE1, 0x4C, 0x89, 0xEF],
        )
        && has_seq(bytes, &[0x41, 0x5C, 0x41, 0x5D, 0xE9]);
    Some(Evidence::required([
        (
            "known achievement progress adapter layout",
            old_shape || current_shape,
        ),
        (
            "CGameID account type validation",
            has_asm64(bytes, |a| a.movzx(eax, byte_ptr(rsi + 3)))
                && has_asm64(bytes, |a| a.cmp(al, 1))
                && has_asm64(bytes, |a| a.cmp(al, 2)),
        ),
    ]))
}
