//! Pattern-scan reports built from the x86 validators: per-entry evidence,
//! layouts the runtime reads, and adapter ABIs checked through vtables.

use std::collections::HashMap;
use std::path::Path;

use super::*;
use crate::elf::{ElfClass, ElfImage};
use crate::scan::{group_variants, PatternRef};
use crate::vtable_scan;

#[cfg(test)]
mod tests;

const STEAMCLIENT_SPECIAL_SEMANTIC_CHECKS: &[&str] = &["CPackageInfo::GetPackageInfo"];

fn has_semantic_validation(module: &str, arch: SemanticArch, name: &str) -> bool {
    let checks = checks(module, arch);

    checks.iter().any(|check| check.name == name)
        || (module == "steamclient" && STEAMCLIENT_SPECIAL_SEMANTIC_CHECKS.contains(&name))
}

pub fn scan_semantic_coverage(
    module: &str,
    arch: SemanticArch,
    variants: &[PatternRef<'_>],
) -> bool {
    let mut failed = false;
    for group in group_variants(variants) {
        let entry = group[0];
        if !has_semantic_validation(module, arch, entry.name) {
            println!(
                "  FAIL {:<58} required (no semantic validation registered)",
                entry.name
            );
            failed = true;
        }
    }
    failed
}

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
    let wanted = vec!["IClientUserStats".to_owned(), "CUserStats".to_owned()];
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
    let Some(service) = report
        .interfaces
        .iter()
        .find(|interface| interface.name == "CUserStats")
    else {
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
        let Some(method) = service.methods.get(slot) else {
            println!(
                "  FAIL {:<58} slot={} required (slot is outside CUserStats vtable)",
                format!("CUserStats::{name} adapter"),
                slot
            );
            failed = true;
            continue;
        };
        let Some(offset) = method
            .func_va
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
                method.func_va
            );
        } else {
            print_evidence_failure(
                &format!("CUserStats::{name} adapter"),
                method.func_va,
                evidence.as_ref(),
                "semantic validation failed",
            );
            failed = true;
        }
    }
    failed |= scan_current_app_resolver(code, text_vaddr, service, progress_slot, arch);
    failed
}

/// The progress adapter's fallback to the calling pipe's AppID locates the
/// engine slot and lookup helper behind `current_app` at runtime.
fn scan_current_app_resolver(
    code: &[u8],
    text_vaddr: u64,
    service: &vtable_scan::Interface,
    progress_slot: usize,
    arch: SemanticArch,
) -> bool {
    let name = "CUserStats current IPC AppID resolver";
    let bitness = match arch {
        SemanticArch::X86 => 32,
        SemanticArch::X86_64 => 64,
    };
    let site = service
        .methods
        .get(progress_slot)
        .and_then(|method| method.func_va.checked_sub(text_vaddr))
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| {
            vapor_forge_patterns::current_app::resolve(code, text_vaddr, offset, bitness)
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

#[derive(Clone, Copy)]
enum CUserAdapterKind {
    TicketExtendedData,
    UpdateTicket,
    IsSubscribedInTicket,
    RequiresLegacyCdKey,
    GetSteamId,
}

pub fn scan_cuser_adapters(
    path: &Path,
    code: &[u8],
    text_vaddr: u64,
    arch: SemanticArch,
    resolved: &HashMap<&str, usize>,
) -> bool {
    let wanted = vec!["IClientUser".to_owned()];
    let public_report = match vtable_scan::scan_file(path, Some(&wanted)) {
        Ok(report) => report,
        Err(error) => {
            println!("  FAIL {:<58} required ({error})", "CUser vtable adapters");
            return true;
        }
    };
    let Some(public) = public_report
        .interfaces
        .iter()
        .find(|interface| interface.name == "IClientUser")
    else {
        println!(
            "  FAIL {:<58} required (IClientUser vtable was not found)",
            "CUser vtable adapters"
        );
        return true;
    };
    let class_vtables = match vtable_scan::scan_class_vtables(path, "CUser") {
        Ok(vtables) if !vtables.is_empty() => vtables,
        Ok(_) => {
            println!(
                "  FAIL {:<58} required (CUser vtables were not found)",
                "CUser vtable adapters"
            );
            return true;
        }
        Err(error) => {
            println!("  FAIL {:<58} required ({error})", "CUser vtable adapters");
            return true;
        }
    };
    let specs = [
        (
            "GetAppOwnershipTicketExtendedData",
            CUserAdapterKind::TicketExtendedData,
        ),
        ("BUpdateAppOwnershipTicket", CUserAdapterKind::UpdateTicket),
        (
            "IsUserSubscribedAppInTicket",
            CUserAdapterKind::IsSubscribedInTicket,
        ),
        ("RequiresLegacyCDKey", CUserAdapterKind::RequiresLegacyCdKey),
        ("GetSteamID", CUserAdapterKind::GetSteamId),
    ];

    let mut failed = false;
    for (name, kind) in specs {
        let slots = public
            .methods
            .iter()
            .filter(|method| method.name == name)
            .map(|method| method.slot)
            .collect::<Vec<_>>();
        if slots.len() != 1 {
            println!(
                "  FAIL {:<58} required (expected one IClientUser slot, found {})",
                format!("CUser::{name} adapter"),
                slots.len()
            );
            failed = true;
            continue;
        }
        let public_slot = slots[0];
        let iface_slot_count = public.methods.len();
        // Pick the CUser secondary vtable whose slot count matches the
        // IClientUser interface width, then take its entry at public_slot.
        let mut matches = class_vtables
            .iter()
            .filter(|vtable| vtable.offset_to_top < 0)
            .filter(|vtable| vtable.methods.len() == iface_slot_count)
            .flat_map(|vtable| {
                vtable.methods.iter().filter_map(|method| {
                    if method.slot != public_slot {
                        return None;
                    }
                    let offset = method.func_va.checked_sub(text_vaddr)? as usize;
                    let implementation = resolve_cuser_adapter_implementation(
                        code,
                        text_vaddr,
                        offset,
                        kind,
                        arch,
                        resolved,
                        vtable.offset_to_top.unsigned_abs(),
                    );
                    // The GetSteamID hook depends on the validated return
                    // convention, and the IsUserSubscribedAppInTicket wrapper
                    // has a different ABI from the implementation it calls, so
                    // an unvalidated entry is not a match for either.
                    if implementation.is_none() {
                        eprintln!("PROBE unvalidated {name} 0x{:x}", method.func_va);
                    }
                    let implementation = match kind {
                        CUserAdapterKind::GetSteamId | CUserAdapterKind::IsSubscribedInTicket => {
                            implementation?
                        }
                        _ => implementation.unwrap_or(offset),
                    };
                    Some((
                        method.func_va,
                        vtable.offset_to_top,
                        method.slot,
                        offset,
                        implementation,
                    ))
                })
            })
            .collect::<Vec<_>>();
        matches.sort_by_key(|candidate| candidate.4);
        matches.dedup_by_key(|candidate| candidate.4);
        if matches.len() != 1 {
            println!(
                "  FAIL {:<58} public-slot={} required (validated entries={})",
                format!("CUser::{name} adapter"),
                public_slot,
                matches.len()
            );
            for (func_va, offset_to_top, service_slot, _, implementation) in &matches {
                println!(
                    "       validated entry service-slot={} adapter=0x{:x} target=0x{:x} offset-to-top={:#x}",
                    service_slot,
                    func_va,
                    text_vaddr + *implementation as u64,
                    offset_to_top
                );
            }
            failed = true;
            continue;
        }
        let (func_va, offset_to_top, service_slot, _, implementation) = matches[0];
        println!(
            "  OK   {:<58} public-slot={} service-slot={} adapter=0x{:x} target=0x{:x} offset-to-top={:#x}",
            format!("CUser::{name} adapter"),
            public_slot,
            service_slot,
            func_va,
            text_vaddr + implementation as u64,
            offset_to_top
        );
    }
    failed
}

/// `this_adjust` is the IClientUser base offset inside `CUser`, the negated
/// offset-to-top of the vtable the entry came from. Builds move that base, so
/// the adapter checks take it from the vtable instead of a fixed list.
fn resolve_cuser_adapter_implementation(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    kind: CUserAdapterKind,
    arch: SemanticArch,
    resolved: &HashMap<&str, usize>,
    this_adjust: u64,
) -> Option<usize> {
    let bitness = match arch {
        SemanticArch::X86 => 32,
        SemanticArch::X86_64 => 64,
    };
    if matches!(kind, CUserAdapterKind::RequiresLegacyCdKey) {
        return vapor_forge_patterns::cuser_adapter::resolve_requires_legacy_cdkey_implementation(
            code, text_vaddr, offset, bitness,
        );
    }
    if matches!(kind, CUserAdapterKind::GetSteamId) {
        return vapor_forge_patterns::cuser_adapter::resolve_get_steam_id_implementation(
            code, text_vaddr, offset, bitness,
        );
    }
    if matches!(kind, CUserAdapterKind::IsSubscribedInTicket)
        && !validate_is_subscribed_wrapper_abi(code, offset, arch, this_adjust)
    {
        return None;
    }
    if !matches!(kind, CUserAdapterKind::IsSubscribedInTicket)
        && validate_cuser_adapter_direct(
            code,
            text_vaddr,
            offset,
            kind,
            arch,
            resolved,
            this_adjust,
        )
    {
        return Some(offset);
    }
    let mut targets = direct_branch_target_offsets(code, text_vaddr, offset, 0x180, arch)
        .into_iter()
        .filter(|&target| {
            validate_cuser_adapter_direct(
                code,
                text_vaddr,
                target,
                kind,
                arch,
                resolved,
                this_adjust,
            )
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

fn validate_is_subscribed_wrapper_abi(
    code: &[u8],
    offset: usize,
    arch: SemanticArch,
    this_adjust: u64,
) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

    let Some(bytes) = code.get(offset..code.len().min(offset.saturating_add(0x180))) else {
        return false;
    };
    if arch == SemanticArch::X86 {
        let imm = (this_adjust as u32).to_le_bytes();
        // sub esi, this_adjust | sub eax, this_adjust
        let adjusts_this = has_seq(bytes, &[&[0x81, 0xee][..], &imm].concat())
            || has_seq(bytes, &[&[0x2d][..], &imm].concat());
        return adjusts_this
            && bytes
                .windows(4)
                .any(|window| window[0..3] == [0x8d, 0x44, 0x24]);
    }

    let mut decoder = Decoder::with_ip(64, bytes, offset as u64, DecoderOptions::NONE);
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

fn validate_cuser_adapter_direct(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    kind: CUserAdapterKind,
    arch: SemanticArch,
    resolved: &HashMap<&str, usize>,
    this_adjust: u64,
) -> bool {
    validate_cuser_adapter(code, offset, kind, arch, resolved, this_adjust)
        && (!matches!(kind, CUserAdapterKind::TicketExtendedData)
            || ticket_ext_semantics_are_reachable(code, text_vaddr, offset, arch, this_adjust))
}

fn validate_cuser_adapter(
    code: &[u8],
    offset: usize,
    kind: CUserAdapterKind,
    arch: SemanticArch,
    resolved: &HashMap<&str, usize>,
    this_adjust: u64,
) -> bool {
    let evidence = match (arch, kind) {
        (SemanticArch::X86, CUserAdapterKind::TicketExtendedData) => {
            ticket_ext_data_mode4_thunk32_evidence(code, offset, this_adjust)
        }
        (SemanticArch::X86_64, CUserAdapterKind::TicketExtendedData) => {
            ticket_ext_data_mode4_thunk64_evidence(code, offset, this_adjust)
        }
        (SemanticArch::X86, CUserAdapterKind::UpdateTicket) => resolved
            .get("CUser::CheckAppOwnership")
            .and_then(|check| update_ticket32_evidence(code, offset, *check, this_adjust)),
        (SemanticArch::X86_64, CUserAdapterKind::UpdateTicket) => resolved
            .get("CUser::CheckAppOwnership")
            .and_then(|check| update_ticket64_evidence(code, offset, *check)),
        (SemanticArch::X86, CUserAdapterKind::IsSubscribedInTicket) => {
            is_user_subscribed_app_in_ticket32_evidence(code, offset)
        }
        (SemanticArch::X86_64, CUserAdapterKind::IsSubscribedInTicket) => {
            is_user_subscribed_app_in_ticket64_evidence(code, offset)
        }
        // Resolved and validated by the shared cuser_adapter resolver instead.
        (_, CUserAdapterKind::RequiresLegacyCdKey | CUserAdapterKind::GetSteamId) => None,
    };
    evidence.is_some_and(|evidence| evidence.is_complete())
}

fn direct_branch_target_offsets(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    max_len: usize,
    arch: SemanticArch,
) -> Vec<usize> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl};

    let Some(bytes) = code.get(offset..code.len().min(offset.saturating_add(max_len))) else {
        return Vec::new();
    };
    let bitness = match arch {
        SemanticArch::X86 => 32,
        SemanticArch::X86_64 => 64,
    };
    let mut decoder = Decoder::with_ip(
        bitness,
        bytes,
        text_vaddr + offset as u64,
        DecoderOptions::NONE,
    );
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
            let target = instruction.near_branch_target();
            if let Some(offset) = target
                .checked_sub(text_vaddr)
                .and_then(|offset| usize::try_from(offset).ok())
                .filter(|&offset| offset < code.len())
            {
                targets.push(offset);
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

fn ticket_ext_semantics_are_reachable(
    code: &[u8],
    text_vaddr: u64,
    offset: usize,
    arch: SemanticArch,
    this_adjust: u64,
) -> bool {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

    let Some(bytes) = code.get(offset..code.len().min(offset.saturating_add(0x160))) else {
        return false;
    };
    let imm = (this_adjust as u32).to_le_bytes();
    let disp = (this_adjust as u32).wrapping_neg().to_le_bytes();
    // sub eax, this_adjust | lea rdi, [r12 - this_adjust] | lea rdi, [rbx - this_adjust]
    let adjustments: Vec<Vec<u8>> = match arch {
        SemanticArch::X86 => vec![[&[0x2d][..], &imm].concat()],
        SemanticArch::X86_64 => vec![
            [&[0x49, 0x8d, 0xbc, 0x24][..], &disp].concat(),
            [&[0x48, 0x8d, 0xbb][..], &disp].concat(),
        ],
    };
    let reachable = reachable_instruction_offsets(
        bytes,
        text_vaddr + offset as u64,
        match arch {
            SemanticArch::X86 => 32,
            SemanticArch::X86_64 => 64,
        },
    );
    let has_adjustment = adjustments.iter().any(|needle| {
        bytes
            .windows(needle.len())
            .enumerate()
            .any(|(index, window)| window == needle.as_slice() && reachable.contains(&index))
    });
    let bitness = match arch {
        SemanticArch::X86 => 32,
        SemanticArch::X86_64 => 64,
    };
    let mut has_mode4 = false;
    let mut has_call_after_mode4 = false;
    let mut has_high_stack_argument = false;
    let mut register_self_tests = 0usize;
    for &instruction_offset in &reachable {
        let mut decoder = Decoder::with_ip(
            bitness,
            &bytes[instruction_offset..],
            text_vaddr + offset as u64 + instruction_offset as u64,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        if bytes.get(instruction_offset..instruction_offset + 2) == Some(&[0x6a, 0x04]) {
            has_mode4 = true;
        }
        if instruction.flow_control() == FlowControl::Call
            && reachable.iter().any(|&push| {
                bytes.get(push..push + 2) == Some(&[0x6a, 0x04])
                    && instruction_offset > push
                    && instruction_offset <= push + 0x30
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

fn reachable_instruction_offsets(
    bytes: &[u8],
    ip: u64,
    bitness: u32,
) -> std::collections::HashSet<usize> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl};

    let mut pending = vec![0usize];
    let mut reachable = std::collections::HashSet::new();
    while let Some(offset) = pending.pop() {
        if offset >= bytes.len() || !reachable.insert(offset) {
            continue;
        }
        let mut decoder = Decoder::with_ip(
            bitness,
            &bytes[offset..],
            ip + offset as u64,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        let next = offset.saturating_add(instruction.len());
        let branch_offset = instruction
            .near_branch_target()
            .checked_sub(ip)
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

fn find_x86_sub_eax_imm32_matching(
    bytes: &[u8],
    mut matches_imm: impl FnMut(u32) -> bool,
) -> Option<u32> {
    bytes.windows(5).find_map(|w| {
        if w[0] != 0x2d {
            return None;
        }
        let imm = u32::from_le_bytes([w[1], w[2], w[3], w[4]]);
        matches_imm(imm).then_some(imm)
    })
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
    match vapor_forge_patterns::env_writer::decode_abi(bitness, code, offset) {
        Some(abi) => {
            let form = match abi {
                vapor_forge_patterns::env_writer::EnvWriterAbi::KeyValue => "(envMap, key, value)",
                vapor_forge_patterns::env_writer::EnvWriterAbi::KeyValueSeparator => {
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

fn ticket_ext_data_mode4_thunk32_evidence(
    code: &[u8],
    offset: usize,
    this_adjust: u64,
) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x160)?;

    let has_mode4 = has_asm32(bytes, |a| a.push(4));
    let adjusts_this_to_cuser =
        find_x86_sub_eax_imm32_matching(bytes, |imm| u64::from(imm) == this_adjust).is_some();
    let calls_shared_builder_after_mode = has_call_after_mode4_push(bytes);

    let mut evidence = Evidence::default();
    evidence.require("mode=4 argument", has_mode4);
    evidence.require("ClientUser to CUser adjustment", adjusts_this_to_cuser);
    evidence.require(
        "shared ticket builder call",
        calls_shared_builder_after_mode,
    );
    Some(evidence)
}

fn ticket_ext_data_mode4_thunk64_evidence(
    code: &[u8],
    offset: usize,
    this_adjust: u64,
) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x100)?;

    let has_mode4 = has_asm64(bytes, |a| a.push(4));
    let adjust = -(this_adjust as i32);
    let adjusts_this_to_cuser = has_asm64(bytes, |a| a.lea(rdi, qword_ptr(r12 + adjust)))
        || has_asm64(bytes, |a| a.lea(rdi, qword_ptr(rbx + adjust)));
    let calls_shared_builder_after_mode = has_call_after_mode4_push(bytes);

    let mut evidence = Evidence::default();
    evidence.require("mode=4 argument", has_mode4);
    evidence.require("ClientUser to CUser adjustment", adjusts_this_to_cuser);
    evidence.require(
        "shared ticket builder call",
        calls_shared_builder_after_mode,
    );
    Some(evidence)
}

fn update_ticket32_evidence(
    code: &[u8],
    offset: usize,
    check_ownership_offset: usize,
    this_adjust: u64,
) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x280)?;
    let has_force_arg_branch = has_asm32(bytes, |a| a.cmp(byte_ptr(ebp + 0x10), 0));
    let has_result_struct_init = has_asm32(bytes, |a| a.mov(ecx, 0x0D))
        && bytes
            .windows(7)
            .any(|w| w[0] == 0xc7 && w[1] == 0x45 && w[3..7] == [0xff, 0xff, 0xff, 0xff]);
    let calls_check_ownership =
        has_relative_call_to(code, offset, bytes.len(), check_ownership_offset);
    let receiver_is_valid = update_ticket32_has_valid_receiver(bytes, this_adjust);

    let mut evidence = Evidence::default();
    evidence.require("force argument branch", has_force_arg_branch);
    evidence.require("ownership result struct init", has_result_struct_init);
    evidence.require("CheckAppOwnership call", calls_check_ownership);
    evidence.require("CUser receiver layout", receiver_is_valid);
    Some(evidence)
}

/// The receiver is the IClientUser pointer: the body moves it into `CUser`
/// and compares a low `CUser` field (0xf8, 0xdc on later builds) with 4
/// through the unadjusted pointer.
fn update_ticket32_has_valid_receiver(bytes: &[u8], this_adjust: u64) -> bool {
    let receiver_adjust_window = &bytes[..bytes.len().min(0x100)];
    let adjusts_this = find_x86_sub_eax_imm32_matching(receiver_adjust_window, |imm| {
        u64::from(imm) == this_adjust
    })
    .is_some();
    if adjusts_this && has_x86_cmp_cuser_field_imm8(bytes, this_adjust as u32, 0x04) {
        return true;
    }

    has_asm32(bytes, |a| a.cmp(dword_ptr(eax + 0xF8), 4))
}

/// `cmp dword [reg - this_adjust + field], imm` for a field in the first 0x200
/// bytes of `CUser`.
fn has_x86_cmp_cuser_field_imm8(bytes: &[u8], this_adjust: u32, imm: u8) -> bool {
    bytes.windows(7).any(|w| {
        let disp = u32::from_le_bytes([w[2], w[3], w[4], w[5]]);
        w[0] == 0x83
            && matches!(w[1], 0xb8..=0xbf)
            && w[6] == imm
            && this_adjust.wrapping_add(disp) < 0x200
    })
}

fn update_ticket64_evidence(
    code: &[u8],
    offset: usize,
    check_ownership_offset: usize,
) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x330)?;
    let has_force_arg_branch = has_asm64(bytes, |a| a.test(dl, dl));
    let old_shape = has_asm64(bytes, |a| a.cmp(dword_ptr(rbx + 0x1E8), 4))
        && has_asm64(bytes, |a| a.mov(dword_ptr(rsp + 0x70), -1))
        && has_asm64(bytes, |a| a.mov(ecx, 6));
    let current_shape = has_asm64(bytes, |a| a.cmp(dword_ptr(rbx - 0x1DE8), 4))
        && has_asm64(bytes, |a| a.mov(dword_ptr(rsp + 0x20), -1))
        && has_asm64(bytes, |a| a.mov(ecx, 7));
    let calls_check_ownership =
        has_relative_call_to(code, offset, bytes.len(), check_ownership_offset);

    let mut evidence = Evidence::default();
    evidence.require("force argument branch", has_force_arg_branch);
    evidence.require("known ticket update layout", old_shape || current_shape);
    evidence.require("CheckAppOwnership call", calls_check_ownership);
    Some(evidence)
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

fn has_call_after_mode4_push(bytes: &[u8]) -> bool {
    let Some(push_mode4) = asm_bytes32(|a| a.push(4)) else {
        return false;
    };
    bytes.windows(push_mode4.len()).enumerate().any(|(idx, w)| {
        w == push_mode4.as_slice()
            && bytes[idx + push_mode4.len()..bytes.len().min(idx + 0x30)].contains(&0xe8)
    })
}

fn is_user_subscribed_app_in_ticket32_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x1f0)?;

    let has_status_filter = has_asm32(bytes, |a| {
        a.and(edx, -3)?;
        a.cmp(edx, 1)
    });
    let has_no_entries_return = x86_has_stack_return_code(bytes, 2);
    let has_miss_return = x86_has_stack_return_code(bytes, 1);
    let has_hit_return = x86_has_stack_return_code(bytes, 0);
    let removes_ticket_entry = has_asm32(bytes, |a| a.mov(dword_ptr(ecx + 0x1884), eax));

    let mut evidence = Evidence::default();
    evidence.require("ticket status filter", has_status_filter);
    evidence.require("no-entry return code 2", has_no_entries_return);
    evidence.require("miss return code 1", has_miss_return);
    evidence.require("hit return code 0", has_hit_return);
    evidence.reject("ticket removal side effect", removes_ticket_entry);
    Some(evidence)
}

fn is_user_subscribed_app_in_ticket64_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let bytes = bounded_tail(code, offset, 0x140)?;

    let has_status_filter = has_asm64(bytes, |a| {
        a.and(edx, -3)?;
        a.cmp(edx, 1)
    });
    let old_returns = has_asm64(bytes, |a| a.mov(esi, 2))
        && has_asm64(bytes, |a| a.mov(esi, 1))
        && has_asm64(bytes, |a| a.xor(esi, esi));
    let current_returns = has_asm64(bytes, |a| a.mov(r8d, 2))
        && has_asm64(bytes, |a| a.mov(r8d, 1))
        && has_asm64(bytes, |a| a.xor(r8d, r8d));
    let removes_ticket_entry = has_asm64(bytes, |a| a.mov(dword_ptr(r13 + 0x1F60), edx));

    let mut evidence = Evidence::default();
    evidence.require("ticket status filter", has_status_filter);
    evidence.require("known return-code layout", old_returns || current_returns);
    evidence.reject("ticket removal side effect", removes_ticket_entry);
    Some(evidence)
}

fn x86_has_stack_return_code(bytes: &[u8], value: u8) -> bool {
    bytes.windows(8).any(|w| {
        w[0] == 0xc7
            && w[1] == 0x44
            && w[2] == 0x24
            && w[4] == value
            && w[5] == 0x00
            && w[6] == 0x00
            && w[7] == 0x00
    })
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
