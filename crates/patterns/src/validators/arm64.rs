//! Body validators for arm64 macOS builds.
//!
//! Evidence is read from decoded instructions with register provenance
//! ([`crate::arm64::trace`]): constants, field offsets and which entry
//! arguments reach which calls. Register numbers are compared only where
//! the calling convention fixes them, so a different register allocation
//! between builds does not change the verdict.

use super::{evidence_result, Evidence, SemanticCheck};
use crate::arm64::{trace, Insn, Origin, Step, ZR_OR_SP};

const STEAMCLIENT_CHECKS: &[SemanticCheck] = &[
    SemanticCheck {
        name: "CUser::CheckAppOwnership",
        label: "CUser::CheckAppOwnership body",
        validate: validate_check_app_ownership,
    },
    SemanticCheck {
        name: "CUser::GetSubscribedApps",
        label: "CUser::GetSubscribedApps body",
        validate: validate_get_subscribed_apps,
    },
    SemanticCheck {
        name: "CCMConnection::RecvPkt",
        label: "CCMConnection::RecvPkt body",
        validate: validate_ccm_recv_pkt,
    },
    SemanticCheck {
        name: "CShaderCacheManager::GetShaderCacheDepot",
        label: "CShaderCacheManager::GetShaderCacheDepot accessor",
        validate: validate_get_shader_cache_depot,
    },
    SemanticCheck {
        name: "BuildDepotDependency",
        label: "BuildDepotDependency body",
        validate: validate_build_depot_dependency,
    },
    SemanticCheck {
        name: "CConfigStore::WriteVdfFile",
        label: "CConfigStore::WriteVdfFile body",
        validate: validate_write_vdf_file,
    },
    SemanticCheck {
        name: "CUser::SpawnProcess",
        label: "CUser::SpawnProcess body",
        validate: validate_spawn_process,
    },
    SemanticCheck {
        name: "CUser::BuildSpawnEnvBlock",
        label: "CUser::BuildSpawnEnvBlock body",
        validate: validate_build_spawn_env_block,
    },
    SemanticCheck {
        name: "CUtlMemory::Grow",
        label: "CUtlMemory::Grow body",
        validate: validate_cutl_memory_grow,
    },
    SemanticCheck {
        name: "CPackageInfo::GetPackageInfo",
        label: "CPackageInfo::GetPackageInfo package map",
        validate: validate_get_package_info,
    },
    SemanticCheck {
        name: "CUser::RemoveSiteLicenses",
        label: "CUser::RemoveSiteLicenses body",
        validate: validate_remove_site_licenses,
    },
    SemanticCheck {
        name: "LoadDepotDecryptionKey",
        label: "LoadDepotDecryptionKey body",
        validate: validate_load_depot_key,
    },
    SemanticCheck {
        name: "SetEnvString",
        label: "SetEnvString body",
        validate: validate_set_env_string,
    },
    SemanticCheck {
        name: "CSteamEngine::SetAPICallResult",
        label: "CSteamEngine::SetAPICallResult body",
        validate: validate_set_api_call_result,
    },
    SemanticCheck {
        name: "CSteamEngine::RegisterInternalCallback",
        label: "CSteamEngine::RegisterInternalCallback wrapper",
        validate: validate_register_internal_callback,
    },
    SemanticCheck {
        name: "CUserInterface::Init",
        label: "CUserInterface::Init owner setup",
        validate: validate_user_interface_init,
    },
    SemanticCheck {
        name: "CUserInterface::~CUserInterface",
        label: "CUserInterface destructor owner cleanup",
        validate: validate_user_interface_destructor,
    },
    SemanticCheck {
        name: "CUser::MarkLicenseAsChanged",
        label: "CUser::MarkLicenseAsChanged body",
        validate: validate_mark_license_changed,
    },
    SemanticCheck {
        name: "CWebSocketConnection::BBuildAndAsyncSendFrame",
        label: "CWebSocketConnection::BBuildAndAsyncSendFrame body",
        validate: validate_websocket_send_frame,
    },
    SemanticCheck {
        name: "CWebSocketConnection::PostDelayedCloseWorkItem",
        label: "CWebSocketConnection::PostDelayedCloseWorkItem body",
        validate: validate_websocket_delayed_close,
    },
    SemanticCheck {
        name: "CWorkThreadPool::AddWorkItem",
        label: "CWorkThreadPool::AddWorkItem body",
        validate: validate_add_work_item,
    },
    SemanticCheck {
        name: "CFamilySharing::GetLockingAccount",
        label: "CFamilySharing::GetLockingAccount body",
        validate: validate_get_locking_account,
    },
    SemanticCheck {
        name: "CHTTPRequestJob::Start",
        label: "CHTTPRequestJob::Start body",
        validate: validate_http_request_job_start,
    },
    SemanticCheck {
        name: "CNetPacket::Alloc",
        label: "CNetPacket::Alloc body",
        validate: validate_cnet_packet_alloc,
    },
    SemanticCheck {
        name: "CNetPacket::Init",
        label: "CNetPacket::Init body",
        validate: validate_cnet_packet_init,
    },
    SemanticCheck {
        name: "CNetPacket::Release",
        label: "CNetPacket::Release body",
        validate: validate_cnet_packet_release,
    },
];

const STEAMUI_CHECKS: &[SemanticCheck] = &[
    SemanticCheck {
        name: "CSteamUIAppController::RunFrame",
        label: "CSteamUIAppController::RunFrame body",
        validate: validate_steamui_run_frame,
    },
    SemanticCheck {
        name: "CSteamUIAppController::FillInAppOverview",
        label: "CSteamUIAppController::FillInAppOverview body",
        validate: validate_fill_in_app_overview,
    },
    SemanticCheck {
        name: "CSteamApp::IsVisibleInGamesList",
        label: "CSteamApp::IsVisibleInGamesList body",
        validate: validate_is_visible_in_games_list,
    },
    SemanticCheck {
        name: "CSteamUIAppController::BuildCompleteAppOverviewChange",
        label: "CSteamUIAppController::BuildCompleteAppOverviewChange body",
        validate: validate_build_complete_app_overview_change,
    },
    SemanticCheck {
        name: "CSteamUIAppController::GetAppByID",
        label: "CSteamUIAppController::GetAppByID body",
        validate: validate_get_app_by_id,
    },
    SemanticCheck {
        name: "CUpdateManager::MarkAppChange",
        label: "CUpdateManager::MarkAppChange body",
        validate: validate_mark_app_change,
    },
    SemanticCheck {
        name: "google::protobuf::RepeatedField<uint32>::Reserve",
        label: "google::protobuf::RepeatedField<uint32>::Reserve body",
        validate: validate_repeated_field_reserve,
    },
];

/// Validators registered for one library.
pub(super) fn checks(module: &str) -> &'static [SemanticCheck] {
    match module {
        "steamclient" => STEAMCLIENT_CHECKS,
        "steamui" => STEAMUI_CHECKS,
        _ => &[],
    }
}

pub(super) fn validate_live(
    module: &str,
    name: &str,
    code: &[u8],
    offset: usize,
) -> Result<(), String> {
    let check = checks(module)
        .iter()
        .find(|check| check.name == name)
        .ok_or_else(|| format!("no live semantic validator is registered for {name:?}"))?;
    if (check.validate)(code, offset).is_some() {
        return Ok(());
    }
    Err(failure_evidence(name, code, offset)
        .map(|evidence| evidence.describe())
        .unwrap_or_else(|| "semantic validation failed".to_owned()))
}

/// The evidence behind a failed validator, for diagnostics.
pub(super) fn failure_evidence(name: &str, code: &[u8], offset: usize) -> Option<Evidence> {
    match name {
        "CUser::CheckAppOwnership" => check_app_ownership_evidence(code, offset),
        "CUser::GetSubscribedApps" => get_subscribed_apps_evidence(code, offset),
        "CCMConnection::RecvPkt" => ccm_recv_pkt_evidence(code, offset),
        "CShaderCacheManager::GetShaderCacheDepot" => get_shader_cache_depot_evidence(code, offset),
        "BuildDepotDependency" => build_depot_dependency_evidence(code, offset),
        "CConfigStore::WriteVdfFile" => write_vdf_file_evidence(code, offset),
        "CUser::SpawnProcess" => spawn_process_evidence(code, offset),
        "CUser::BuildSpawnEnvBlock" => build_spawn_env_block_evidence(code, offset),
        "CUtlMemory::Grow" => cutl_memory_grow_evidence(code, offset),
        "CPackageInfo::GetPackageInfo" => get_package_info_evidence(code, offset),
        "CUser::RemoveSiteLicenses" => remove_site_licenses_evidence(code, offset),
        "LoadDepotDecryptionKey" => load_depot_key_evidence(code, offset),
        "SetEnvString" => set_env_string_evidence(code, offset),
        "CSteamEngine::SetAPICallResult" => set_api_call_result_evidence(code, offset),
        "CSteamEngine::RegisterInternalCallback" => {
            register_internal_callback_evidence(code, offset)
        }
        "CUserInterface::Init" => user_interface_init_evidence(code, offset),
        "CUserInterface::~CUserInterface" => user_interface_destructor_evidence(code, offset),
        "CUser::MarkLicenseAsChanged" => mark_license_changed_evidence(code, offset),
        "CWebSocketConnection::BBuildAndAsyncSendFrame" => {
            websocket_send_frame_evidence(code, offset)
        }
        "CWebSocketConnection::PostDelayedCloseWorkItem" => {
            websocket_delayed_close_evidence(code, offset)
        }
        "CWorkThreadPool::AddWorkItem" => add_work_item_evidence(code, offset),
        "CFamilySharing::GetLockingAccount" => get_locking_account_evidence(code, offset),
        "CHTTPRequestJob::Start" => http_request_job_start_evidence(code, offset),
        "CNetPacket::Alloc" => cnet_packet_alloc_evidence(code, offset),
        "CSteamUIAppController::RunFrame" => steamui_run_frame_evidence(code, offset),
        "CSteamUIAppController::FillInAppOverview" => fill_in_app_overview_evidence(code, offset),
        "CSteamApp::IsVisibleInGamesList" => is_visible_in_games_list_evidence(code, offset),
        "CSteamUIAppController::BuildCompleteAppOverviewChange" => {
            build_complete_app_overview_change_evidence(code, offset)
        }
        "CSteamUIAppController::GetAppByID" => get_app_by_id_evidence(code, offset),
        "CUpdateManager::MarkAppChange" => mark_app_change_evidence(code, offset),
        "google::protobuf::RepeatedField<uint32>::Reserve" => {
            repeated_field_reserve_evidence(code, offset)
        }
        "CNetPacket::Init" => cnet_packet_init_evidence(code, offset),
        "CNetPacket::Release" => cnet_packet_release_evidence(code, offset),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Body queries
// ---------------------------------------------------------------------------

const MINUS_ONE_32: u64 = 0xFFFF_FFFF;
const CALLEE_SAVED: std::ops::RangeInclusive<u8> = 19..=28;

/// The instructions a function entry reaches within a window. Code past the
/// function's last return is left out, so a window never spills into the
/// next function.
struct Body {
    steps: Vec<Step>,
}

impl Body {
    fn new(code: &[u8], offset: usize, len: usize) -> Option<Self> {
        if offset % 4 != 0 || offset >= code.len() {
            return None;
        }
        let mut steps = trace(code, offset, len);
        steps.retain(|step| step.reachable);
        Some(Self { steps })
    }

    fn any(&self, predicate: impl Fn(&Step) -> bool) -> bool {
        self.steps.iter().any(predicate)
    }

    fn positions(&self, predicate: impl Fn(&Step) -> bool) -> std::vec::IntoIter<usize> {
        self.steps
            .iter()
            .enumerate()
            .filter(|(_, step)| predicate(step))
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Whether `predicate` holds within `distance` steps after `index`.
    fn follows(&self, index: usize, distance: usize, predicate: impl Fn(&Step) -> bool) -> bool {
        self.steps
            .iter()
            .skip(index + 1)
            .take(distance)
            .any(predicate)
    }

    /// Whether `predicate` holds within `distance` steps before `index`.
    fn precedes(&self, index: usize, distance: usize, predicate: impl Fn(&Step) -> bool) -> bool {
        self.steps[index.saturating_sub(distance)..index]
            .iter()
            .any(predicate)
    }

    /// Constant held by `register` once step `index` has run.
    fn constant_after(&self, index: usize, register: u8) -> Option<u64> {
        self.steps.get(index + 1)?.constant(register)
    }

    /// Whether any instruction materializes `value` in a register.
    fn has_constant(&self, value: u64) -> bool {
        (0..self.steps.len()).any(|index| match self.steps[index].insn {
            Insn::MovImm { rd, .. } | Insn::Movk { rd, .. } => {
                self.constant_after(index, rd) == Some(value)
            }
            _ => false,
        })
    }

    fn has_load(&self, offset: i64, size: u8) -> bool {
        self.any(|step| is_load(step, offset, size))
    }

    /// Whether one base register carries byte accesses at every offset.
    fn byte_fields_on_one_base(&self, stores: &[(i64, u8)], accesses: &[i64]) -> bool {
        (0..31u8).any(|base| {
            stores.iter().all(|&(offset, size)| {
                self.any(|step| {
                    matches!(step.insn, Insn::Store { rn, offset: o, size: s, simd: false, .. }
                        if rn == base && o == offset && s == size)
                })
            }) && accesses.iter().all(|&offset| {
                self.any(|step| match step.insn {
                    Insn::Store {
                        rn,
                        offset: o,
                        size: 1,
                        ..
                    }
                    | Insn::Load {
                        rn,
                        offset: o,
                        size: 1,
                        ..
                    } => rn == base && o == offset,
                    _ => false,
                })
            })
        })
    }
}

fn is_load(step: &Step, offset: i64, size: u8) -> bool {
    matches!(step.insn, Insn::Load { offset: o, size: s, simd: false, .. } if o == offset && s == size)
}

fn is_call(step: &Step) -> bool {
    step.insn.is_call()
}

fn from_argument(step: &Step, register: u8, argument: u8) -> bool {
    step.origin(register) == Some(Origin::Argument(argument))
}

/// A copy of entry argument `argument` into a callee-saved register.
fn retains_argument(body: &Body, argument: u8) -> bool {
    body.any(|step| match step.insn {
        Insn::MovReg { rd, rm } => {
            CALLEE_SAVED.contains(&rd) && step.origin(rm) == Some(Origin::Argument(argument))
        }
        _ => false,
    })
}

/// Entry argument `argument` narrowed with an AND mask, as a bool or small
/// integer, into a callee-saved register.
fn retains_masked_argument(body: &Body, argument: u8) -> bool {
    body.any(|step| match step.insn {
        Insn::AndImm { rd, rn, .. } => {
            CALLEE_SAVED.contains(&rd) && step.origin(rn) == Some(Origin::Argument(argument))
        }
        _ => false,
    })
}

/// A `size`-byte stack store of entry argument `argument`, alone or as part
/// of a pair.
fn spills_argument(body: &Body, argument: u8, size: u8) -> bool {
    body.any(|step| match step.insn {
        Insn::Store {
            rt,
            rn: ZR_OR_SP,
            size: s,
            ..
        } => s == size && from_argument(step, rt, argument),
        Insn::StorePair {
            rt,
            rt2,
            rn: ZR_OR_SP,
            size: s,
            ..
        } => s == size && (from_argument(step, rt, argument) || from_argument(step, rt2, argument)),
        _ => false,
    })
}

/// Entry argument `argument` narrowed with an AND mask and then stored to
/// the stack, as a bool flag kept across calls.
fn masked_argument_spilled(body: &Body, argument: u8) -> bool {
    body.steps
        .iter()
        .enumerate()
        .any(|(index, step)| match step.insn {
            Insn::AndImm { rd, rn, .. } if step.origin(rn) == Some(Origin::Argument(argument)) => {
                // Any later stack store of the masked register before it is
                // overwritten.
                body.steps[index + 1..]
                    .iter()
                    .take_while(|later| !later.insn.written().contains(&Some(rd)))
                    .any(|store| match store.insn {
                        Insn::Store {
                            rt, rn: ZR_OR_SP, ..
                        } => rt == rd,
                        Insn::StorePair {
                            rt,
                            rt2,
                            rn: ZR_OR_SP,
                            ..
                        } => rt == rd || rt2 == rd,
                        _ => false,
                    })
            }
            _ => false,
        })
}

/// Entry argument `argument` kept for later use, in a callee-saved register
/// or a stack slot.
fn keeps_argument(body: &Body, argument: u8) -> bool {
    retains_argument(body, argument)
        || body.any(|step| match step.insn {
            Insn::Store {
                rt,
                rn: ZR_OR_SP,
                size: 4 | 8,
                ..
            } => from_argument(step, rt, argument),
            Insn::StorePair {
                rt,
                rt2,
                rn: ZR_OR_SP,
                ..
            } => from_argument(step, rt, argument) || from_argument(step, rt2, argument),
            _ => false,
        })
}

/// A load through a pointer that still holds entry argument `argument`.
fn loads_from_argument(step: &Step, argument: u8, offset: i64, size: u8) -> bool {
    matches!(step.insn, Insn::Load { rn, offset: o, size: s, simd: false, .. }
        if o == offset && s == size && from_argument(step, rn, argument))
}

/// A store through a pointer that still holds entry argument `argument`.
fn stores_to_argument(step: &Step, argument: u8, offset: i64, size: u8) -> bool {
    matches!(step.insn, Insn::Store { rn, offset: o, size: s, simd: false, .. }
        if o == offset && s == size && from_argument(step, rn, argument))
}

/// A call whose `register` holds entry argument `argument`.
fn passes_argument(step: &Step, register: u8, argument: u8) -> bool {
    is_call(step) && from_argument(step, register, argument)
}

/// A license vector read off `this`: its base and, 0x10 past it, its count.
/// Returns the count's offset.
fn license_vector_count(body: &Body) -> Option<i64> {
    body.steps.iter().find_map(|count| match count.insn {
        Insn::Load {
            rn,
            offset: field,
            size: 4,
            simd: false,
            ..
        } if field >= 0x800 => body
            .any(|step| {
                matches!(step.insn, Insn::Load { rn: n, offset: o, size: 8, simd: false, .. }
                    if n == rn && o == field - 0x10)
            })
            .then_some(field),
        // GCC may read the base and the count of `this` through different
        // copies of the pointer.
        _ => argument_field_load(count, 0, 4)
            .filter(|&field| field >= 0x800)
            .filter(|&field| {
                body.any(|step| argument_field_load(step, 0, 8) == Some(field - 0x10))
            }),
    })
}

/// Offset of a `size`-byte store into entry argument `argument`, through the
/// argument itself or a pointer formed by adding a constant to it.
fn argument_field_store(step: &Step, argument: u8, size: u8) -> Option<i64> {
    match step.insn {
        Insn::Store {
            rn,
            offset,
            size: s,
            simd: false,
            ..
        } if s == size => match step.origin(rn) {
            Some(Origin::Argument(a)) if a == argument => Some(offset),
            Some(Origin::ArgumentPlus(a, base)) if a == argument => {
                Some(i64::try_from(base).ok()? + offset)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Byte fields of entry argument `argument` tested as flags (against zero or
/// one) soon after loading; returns how many distinct fields.
fn byte_gates_on_argument(body: &Body, argument: u8) -> usize {
    let mut fields = body
        .positions(|step| {
            matches!(step.insn, Insn::Load { rn, size: 1, simd: false, .. } if from_argument(step, rn, argument))
        })
        .filter(|&index| {
            body.follows(index, 3, |step| {
                matches!(step.insn, Insn::Cbz { .. } | Insn::Tbz { .. } | Insn::CmpImm { imm: 0 | 1, .. })
            })
        })
        .filter_map(|index| match body.steps[index].insn {
            Insn::Load { offset, .. } => Some(offset),
            _ => None,
        })
        .collect::<Vec<_>>();
    fields.sort_unstable();
    fields.dedup();
    fields.len()
}

fn byte_gate_on_argument(body: &Body, argument: u8) -> bool {
    byte_gates_on_argument(body, argument) > 0
}

/// A 32-bit field of entry argument `argument` compared with `value`.
fn field_compared_on_argument(body: &Body, argument: u8, value: i64) -> bool {
    body.positions(|step| {
        matches!(step.insn, Insn::Load { rn, size: 4, simd: false, .. } if from_argument(step, rn, argument))
    })
    .any(|index| {
        body.follows(index, 3, |step| matches!(step.insn, Insn::CmpImm { imm, .. } if imm == value))
    })
}

/// Number of distinct 8-byte fields of entry argument 0 written with
/// `value_is` holding for the stored register.
fn owner_pointer_stores(body: &Body, zero: bool) -> usize {
    let mut fields = body
        .steps
        .iter()
        .filter_map(|step| match step.insn {
            Insn::Store {
                rt,
                rn,
                offset,
                size: 8,
                simd: false,
            } if from_argument(step, rn, 0) => ((rt == ZR_OR_SP) == zero).then_some(offset),
            _ => None,
        })
        .collect::<Vec<_>>();
    fields.sort_unstable();
    fields.dedup();
    fields.len()
}

/// A 32-bit load of a field of entry argument `argument`, through either an
/// immediate offset or a constant index register; returns the field offset.
fn argument_field_load32(step: &Step, argument: u8) -> Option<i64> {
    argument_field_load(step, argument, 4)
}

/// Offset of a `size`-byte load from entry argument `argument`, through the
/// argument itself or a pointer formed by adding a constant to it.
fn argument_field_load(step: &Step, argument: u8, size: u8) -> Option<i64> {
    let base = |register: u8| match step.origin(register) {
        Some(Origin::Argument(a)) if a == argument => Some(0),
        Some(Origin::ArgumentPlus(a, offset)) if a == argument => i64::try_from(offset).ok(),
        _ => None,
    };
    match step.insn {
        Insn::Load {
            rn,
            offset,
            size: s,
            simd: false,
            ..
        } if s == size => base(rn).map(|base| base + offset),
        Insn::LoadIndexed {
            rn, rm, size: s, ..
        } if s == size => Some(base(rn)? + step.constant(rm)? as i64),
        _ => None,
    }
}

/// A load through `base + imm` computed from entry argument `argument`, with
/// `imm` in `range`, compared with a register soon after.
fn compares_argument_field_via_pointer(
    body: &Body,
    argument: u8,
    range: std::ops::Range<u64>,
) -> bool {
    body.steps.iter().enumerate().any(|(index, add)| match add.insn {
        Insn::AddImm { rd, rn, imm } if range.contains(&imm) && from_argument(add, rn, argument) => body
            .steps[index + 1..]
            .iter()
            .enumerate()
            .any(|(later, step)| {
                matches!(step.insn, Insn::Load { rn, offset: 0, size: 4, simd: false, .. } if rn == rd)
                    && body.follows(index + 1 + later, 3, |cmp| matches!(cmp.insn, Insn::CmpReg { .. }))
            }),
        _ => false,
    })
}

/// A 32-bit store of the constant -1.
fn stores_minus_one32(step: &Step) -> bool {
    matches!(step.insn, Insn::Store { rt, size: 4, simd: false, .. }
        if step.constant(rt).map(|value| value & MINUS_ONE_32) == Some(MINUS_ONE_32))
}

/// An `add` whose second operand is a constant in `range`: a sub-object
/// offset inside a large owner.
fn adds_field_offset(body: &Body, range: std::ops::Range<u64>) -> bool {
    body.any(|step| match step.insn {
        Insn::AddReg { rm, shift: 0, .. } => step
            .constant(rm)
            .is_some_and(|value| range.contains(&value)),
        Insn::AddImm { rn, imm, .. } => rn != ZR_OR_SP && range.contains(&imm),
        _ => false,
    })
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

/// `CUser::CheckAppOwnership`: fills the ownership result block through one
/// pointer and walks the owned-app vector.
fn validate_check_app_ownership(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        check_app_ownership_evidence(code, offset),
        "ownership result + license state",
    )
}

fn check_app_ownership_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0xA00)?;
    Some(Evidence::required([
        ("ownership result frame", body.any(stores_minus_one32)),
        (
            "license accumulator fields",
            body.byte_fields_on_one_base(&[(0x28, 1), (0x30, 1), (0x33, 2)], &[]),
        ),
        (
            "ownership result fields",
            body.byte_fields_on_one_base(&[(0x28, 1)], &[0x24, 0x26, 0x35]),
        ),
        (
            "owned app vector iteration",
            body.has_load(0x10, 4)
                && body.any(|step| matches!(step.insn, Insn::LoadIndexed { size: 4, .. })),
        ),
    ]))
}

/// `CUser::GetSubscribedApps(this, apps, max, include_hidden)`: walks the
/// 0x50-byte license entries and asks the package lookup for their state.
fn validate_get_subscribed_apps(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        get_subscribed_apps_evidence(code, offset),
        "args=appid-list flags",
    )
}

fn get_subscribed_apps_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x280)?;
    let license_vector = license_vector_count(&body).is_some();
    let package_state = body.positions(|step| is_load(step, 0x18, 4)).any(|index| {
        body.follows(index, 2, |step| {
            matches!(step.insn, Insn::CmpImm { imm: 3, .. })
        })
    });
    Some(Evidence::required([
        ("app list capacity spilled", spills_argument(&body, 2, 4)),
        (
            "include hidden subscriptions flag",
            retains_argument(&body, 3) || masked_argument_spilled(&body, 3),
        ),
        ("license vector count", license_vector),
        (
            "known license entry layout",
            (body.has_constant(0x50)
                || body.any(|step| matches!(step.insn, Insn::AddImm { imm: 0x50, .. })))
                && body.any(|step| matches!(step.insn, Insn::CmpImm { imm: -1, .. })),
        ),
        (
            "package lookup state",
            adds_field_offset(&body, 0x800..0x4000) && package_state,
        ),
    ]))
}

/// `CCMConnection::RecvPkt(this, packet)`: wraps the packet in receive mode
/// and hands the original packet to the downstream receiver's slot 3.
fn validate_ccm_recv_pkt(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        ccm_recv_pkt_evidence(code, offset),
        "packet wrapper + downstream dispatch",
    )
}

fn ccm_recv_pkt_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x280)?;
    let factory = body
        .positions(|step| {
            matches!(step.insn, Insn::Bl { .. })
                && from_argument(step, 0, 1)
                && step.constant(1) == Some(1)
        })
        .next();
    Some(Evidence::required([
        ("CNetPacket argument retained", retains_argument(&body, 1)),
        ("wrapper factory call", factory.is_some()),
        (
            "wrapper null check",
            factory.is_some_and(|index| {
                body.follows(index, 3, |step| {
                    matches!(
                        step.insn,
                        Insn::Cbz {
                            rt: 0,
                            nonzero: false,
                            ..
                        }
                    )
                })
            }),
        ),
        (
            "original packet downstream virtual dispatch",
            body.positions(|step| {
                matches!(step.insn, Insn::Blr { .. }) && from_argument(step, 1, 1)
            })
            .any(|index| body.precedes(index, 3, |step| is_load(step, 0x18, 8))),
        ),
    ]))
}

/// `CShaderCacheManager::GetShaderCacheDepot(app_info)`: reads the AppID
/// and looks up the game type, then the shader depot, in the app-info store.
fn validate_get_shader_cache_depot(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        get_shader_cache_depot_evidence(code, offset),
        "local app-info shader depot accessor",
    )
}

fn get_shader_cache_depot_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x120)?;
    let lookup = |key: u64| {
        body.any(|step| {
            matches!(step.insn, Insn::Bl { .. } | Insn::B { .. }) && step.constant(2) == Some(key)
        })
    };
    Some(Evidence::required([
        (
            "shader manager readiness",
            body.positions(|step| is_load(step, 0x7C, 4)).any(|index| {
                body.follows(index, 2, |step| {
                    matches!(step.insn, Insn::Cbz { .. } | Insn::CmpImm { imm: 0, .. })
                })
            }),
        ),
        (
            "app-info AppID",
            body.any(|step| {
                matches!(step.insn, Insn::Load { rt: 1, rn, offset: 0x0C, size: 4, simd: false, .. }
                    if from_argument(step, rn, 0))
            }),
        ),
        (
            "game type lookup",
            lookup(2) && body.any(|step| matches!(step.insn, Insn::CmpImm { imm: 1, .. })),
        ),
        ("shader depot lookup", lookup(7)),
    ]))
}

/// `BuildDepotDependency(user, depot, ...)`: opens its profiling scope,
/// checks ownership through the user's app manager and reads the app state.
fn validate_build_depot_dependency(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        build_depot_dependency_evidence(code, offset),
        "args=depot dependency",
    )
}

fn build_depot_dependency_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    // GCC moves the profiling scope entry past the main body.
    let body = Body::new(code, offset, 0x800)?;
    Some(Evidence::required([
        (
            "self-named profiling scope",
            body.any(|step| is_call(step) && step.constant(1) == Some(4)),
        ),
        (
            "ownership lookup through the app manager",
            body.any(|step| {
                matches!(step.insn, Insn::Bl { .. })
                    && step.origin(0) == Some(Origin::Field(0, 0xF8))
            }),
        ),
        ("ownership result init", body.any(stores_minus_one32)),
        (
            "app state sub-object",
            adds_field_offset(&body, 0xC00..0x3000),
        ),
        // A three-argument sibling shares the scope, the ownership call and
        // the app state read; this one takes eight arguments.
        ("eight-argument entry", keeps_argument(&body, 7)),
    ]))
}

/// `CConfigStore::WriteVdfFile`: rejects files over 100 MiB, then forwards
/// all six arguments to the writer with the write flag set.
fn validate_write_vdf_file(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(write_vdf_file_evidence(code, offset), "vdf write path")
}

fn write_vdf_file_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x140)?;
    let size_cap = body.any(|step| match step.insn {
        Insn::CmpReg { rn, rm } => {
            let cap = |register| {
                step.constant(register)
                    .is_some_and(|value| value == 0x0640_0000 || value == 0x0640_0001)
            };
            (from_argument(step, rn, 5) && cap(rm)) || (from_argument(step, rm, 5) && cap(rn))
        }
        _ => false,
    });
    let forward = body
        .positions(|step| {
            matches!(step.insn, Insn::Bl { .. })
                && (0..6).all(|argument| from_argument(step, argument, argument))
        })
        .next();
    Some(Evidence::required([
        ("write size cap", size_cap),
        ("known VDF writer layout", forward.is_some()),
        (
            "write flag argument",
            forward.is_some_and(|index| {
                body.precedes(index, 12, |step| {
                    matches!(step.insn, Insn::Store { rt, rn: ZR_OR_SP, offset, .. }
                        if offset < 0x10 && step.constant(rt) == Some(1))
                })
            }),
        ),
    ]))
}

/// `CUser::SpawnProcess`: allocates the launch context, checks the game id
/// type and forwards its trailing arguments to the environment builder.
fn validate_spawn_process(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(spawn_process_evidence(code, offset), "spawn process args")
}

fn spawn_process_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x500)?;
    // The context's size differs between builds, but its "no value" sentinel
    // is always the last qword-aligned slot, so size and sentinel are matched
    // as a pair.
    let context = [0xC8u64, 0x68].iter().any(|&size| {
        body.positions(|step| is_call(step) && step.constant(0) == Some(size))
            .any(|index| {
                body.follows(index, 32, |step| {
                    stores_minus_one32(step)
                        && matches!(step.insn, Insn::Store { offset, .. } if offset == size as i64 - 8)
                })
            })
    });
    Some(Evidence::required([
        ("known spawn argument layout", retains_argument(&body, 0)),
        (
            // The type is the top byte of the 32-bit account half, read by
            // masking or by shifting it down.
            "game id discriminator",
            (body.any(|step| {
                matches!(
                    step.insn,
                    Insn::AndImm {
                        imm: 0xFF00_0000,
                        ..
                    } | Insn::Lsr { shift: 24, .. }
                )
            }) && body.has_constant(0x0200_0000))
                // GCC compares the shifted type with 2 directly.
                || body
                    .positions(|step| matches!(step.insn, Insn::Lsr { shift: 24, .. }))
                    .any(|index| {
                        body.follows(index, 3, |step| matches!(step.insn, Insn::CmpImm { imm: 2, .. }))
                    }),
        ),
        ("launch context allocation", context),
        (
            "environment block builder arguments",
            body.any(|step| {
                matches!(step.insn, Insn::Bl { .. })
                    && matches!(step.origin(6), Some(Origin::Argument(_)))
                    && matches!(step.origin(7), Some(Origin::Argument(_)))
            }),
        ),
    ]))
}

/// `CUser::BuildSpawnEnvBlock`: keeps its trailing arguments, formats the
/// Steam launch id and appends entries to the environment vector.
fn validate_build_spawn_env_block(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        build_spawn_env_block_evidence(code, offset),
        "spawn env builder",
    )
}

fn build_spawn_env_block_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x300)?;
    Some(Evidence::required([
        (
            "known spawn environment layout",
            keeps_argument(&body, 6) && keeps_argument(&body, 7),
        ),
        (
            "Steam launch id formatting",
            body.has_constant(0x2F)
                && body
                    .any(|step| is_call(step) && matches!(step.constant(1), Some(0x400 | 0x1000))),
        ),
        (
            "env vector append",
            body.any(|step| is_call(step) && step.constant(2) == Some(MINUS_ONE_32)),
        ),
    ]))
}

/// `CUtlMemory<uint32>::Grow(memory, count)`: grows the allocation count
/// through the 4-byte growth policy and reallocates through the global
/// allocator.
fn validate_cutl_memory_grow(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(cutl_memory_grow_evidence(code, offset), "cutlmemory")
}

fn cutl_memory_grow_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x180)?;
    Some(Evidence::required([
        ("CUtlMemory receiver save", retains_argument(&body, 0)),
        (
            "allocation count/capacity loads",
            body.any(|step| loads_from_argument(step, 0, 0x0C, 4))
                && body.any(|step| loads_from_argument(step, 0, 0x08, 4)),
        ),
        (
            "u32 element size",
            body.any(|step| is_call(step) && step.constant(3) == Some(4)),
        ),
        (
            "allocation count store",
            body.any(|step| stores_to_argument(step, 0, 0x08, 4)),
        ),
        (
            "allocator reallocation",
            body.positions(|step| matches!(step.insn, Insn::Blr { .. }))
                .any(|index| {
                    body.precedes(index, 12, |step| {
                        is_load(step, 0x30, 8) || is_load(step, 0x28, 8)
                    })
                }),
        ),
        (
            "allocation pointer store",
            body.any(|step| stores_to_argument(step, 0, 0, 8)),
        ),
    ]))
}

/// `CPackageInfo::GetPackageInfo(map, package_id, access_token)`: a lookup in
/// the package map's red-black tree (root at +0x20, 32-byte nodes at +0x38,
/// keyed at +0x10, holding the info pointer at +0x18) that creates a missing
/// 0xA0-byte info and refreshes its access token.
fn validate_get_package_info(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(get_package_info_evidence(code, offset), "package map")
}

fn get_package_info_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x140)?;
    let root = body
        .positions(|step| argument_field_load32(step, 0) == Some(0x20))
        .any(|index| {
            body.follows(index, 2, |step| {
                matches!(step.insn, Insn::CmpImm { imm: -1, .. })
            })
        });
    let access_token = body.any(|step| match step.insn {
        Insn::CmpReg { rn, rm } => from_argument(step, rn, 2) || from_argument(step, rm, 2),
        _ => false,
    }) && body.any(|step| {
        matches!(step.insn, Insn::Store { rt, offset: 8, size: 8, simd: false, .. }
            if from_argument(step, rt, 2))
            || passes_argument(step, 1, 2)
    });
    let key_compare = body.positions(|step| is_load(step, 0x10, 4)).any(|index| {
        body.follows(index, 3, |step| match step.insn {
            Insn::CmpReg { rn, rm } => from_argument(step, rn, 1) || from_argument(step, rm, 1),
            _ => false,
        })
    });
    Some(Evidence::required([
        ("tree root sentinel", root),
        (
            "32-byte tree nodes",
            body.any(|step| loads_from_argument(step, 0, 0x38, 8))
                && body.any(|step| {
                    matches!(
                        step.insn,
                        Insn::AddReg { shift: 5, .. } | Insn::Lsl { shift: 5, .. }
                    )
                }),
        ),
        ("package id key", key_compare),
        ("package info value", body.has_load(0x18, 8)),
        (
            "package info allocation",
            body.any(|step| is_call(step) && step.constant(0) == Some(0xA0)),
        ),
        ("access token check and update", access_token),
    ]))
}

/// `CUser::RemoveSiteLicenses(user)`: drops site licenses from the license
/// vector one entry at a time, then rebuilds the license cache and sends the
/// change.
fn validate_remove_site_licenses(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(remove_site_licenses_evidence(code, offset), "site-license")
}

fn remove_site_licenses_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x140)?;
    let count = license_vector_count(&body);
    let rebuild_and_notify = body.steps.windows(4).any(|window| {
        let call_on_this =
            |step: &Step| matches!(step.insn, Insn::Bl { .. }) && from_argument(step, 0, 0);
        let calls = window
            .iter()
            .filter(|step| call_on_this(step))
            .collect::<Vec<_>>();
        matches!(calls.as_slice(), [first, second]
            if first.insn != second.insn)
    });
    Some(Evidence::required([
        ("license vector walk", count.is_some()),
        ("0x50-byte license entries", body.has_constant(0x50)),
        (
            "license count decrement",
            count.is_some_and(|field| {
                body.any(|step| argument_field_store(step, 0, 4) == Some(field))
            }),
        ),
        ("cache rebuild and change notification", rebuild_and_notify),
    ]))
}

/// `LoadDepotDecryptionKey(depot, ..., key)`: reserves a 0x80-byte key
/// buffer, reads the key through the config store and sets the buffer's put
/// position to what was read.
fn validate_load_depot_key(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        load_depot_key_evidence(code, offset),
        "args=depot key buffer",
    )
}

fn load_depot_key_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x100)?;
    Some(Evidence::required([
        (
            "key buffer reservation",
            body.any(|step| passes_argument(step, 0, 2) && step.constant(1) == Some(0x80)),
        ),
        (
            "config-store read",
            body.any(|step| {
                matches!(step.insn, Insn::Blr { .. })
                    && step.constant(1) == Some(1)
                    && step.constant(4) == Some(0x80)
            }),
        ),
        (
            "put position",
            body.any(|step| passes_argument(step, 0, 2) && step.constant(1) == Some(0)),
        ),
    ]))
}

/// `SetEnvString`: copies name and value into strings and inserts them into
/// the env map. The writer took `(env, name, value)` and later grew a mode and
/// a separator, `(env, name, value, mode, separator)`; the older one instead
/// first drops the name from the set at `env + 0x60`.
fn validate_set_env_string(code: &[u8], offset: usize) -> Option<&'static str> {
    let body = Body::new(code, offset, 0x180)?;
    if !set_env_string_evidence_in(&body).is_complete() {
        return None;
    }
    Some(if takes_mode_and_separator(&body) {
        "env map insertion, mode and separator"
    } else {
        "env map insertion, name and value"
    })
}

fn set_env_string_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    Some(set_env_string_evidence_in(&Body::new(code, offset, 0x180)?))
}

fn takes_mode_and_separator(body: &Body) -> bool {
    let stored = |argument: u8, size: u8| {
        body.any(|step| {
            matches!(step.insn, Insn::Store { rt, rn: ZR_OR_SP, size: s, simd: false, .. }
                if s == size && from_argument(step, rt, argument))
        })
    };
    stored(3, 4) && (stored(4, 1) || masked_argument_spilled(body, 4))
}

fn set_env_string_evidence_in(body: &Body) -> Evidence {
    // `set.Remove(&name)`: x0 = env + 0x60, x1 = the stack slot holding name.
    let drops_existing_name = body.steps.windows(3).any(|window| {
        let [set, key, call] = window else {
            return false;
        };
        matches!(set.insn, Insn::AddImm { rd: 0, rn, imm: 0x60 } if from_argument(set, rn, 0))
            && matches!(key.insn, Insn::AddImm { rd: 1, rn: ZR_OR_SP, imm }
                if key.slots.contains(&(imm as i64, Origin::Argument(1))))
            && matches!(call.insn, Insn::Bl { .. })
    });
    Evidence::required([
        (
            "name and value copies",
            body.any(|step| passes_argument(step, 1, 1))
                && body.any(|step| passes_argument(step, 1, 2)),
        ),
        (
            "known writer ABI",
            takes_mode_and_separator(body) || drops_existing_name,
        ),
        (
            "insertion into the env map",
            body.any(|step| {
                matches!(step.insn, Insn::Bl { .. })
                    && matches!(
                        step.origin(0),
                        Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
                    )
            }),
        ),
    ])
}

/// `CSteamEngine::SetAPICallResult(engine, context, api_call, pipe, payload,
/// size, callback)`: records a result in the 0x38-byte call-result map keyed
/// by the API call and queues the completion callback 703.
fn validate_set_api_call_result(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(set_api_call_result_evidence(code, offset), "SysV")
}

fn set_api_call_result_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x800)?;
    Some(Evidence::required([
        ("API call key spilled", keeps_argument(&body, 2)),
        ("0x38-byte result records", body.has_constant(0x38)),
        ("completion callback", body.has_constant(703)),
        (
            "payload, size and callback arguments",
            keeps_argument(&body, 4) && keeps_argument(&body, 5) && keeps_argument(&body, 6),
        ),
    ]))
}

/// `CSteamEngine::RegisterInternalCallback`: rejects a handler with a manager
/// already set or a negative callback ID, appends it to the pending list under
/// the engine lock and stores the engine in it. macOS hooks the engine method
/// `(engine, handler)` because its callers inline the global wrapper; Linux
/// hooks the one-argument wrapper `(handler)`, which inlines the method and
/// uses the global engine. Each platform accepts only the shape it hooks, told
/// apart by the image header the code starts with.
fn validate_register_internal_callback(code: &[u8], offset: usize) -> Option<&'static str> {
    let label = match internal_callback_shape(code)? {
        InternalCallbackShape::Method => "two-argument",
        InternalCallbackShape::Wrapper => "one-argument",
    };
    evidence_result(register_internal_callback_evidence(code, offset), label)
}

fn register_internal_callback_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    register_internal_callback_shape(code, offset, internal_callback_shape(code)?)
}

/// The shape hooked in the image `code` starts with: the method in Mach-O
/// images, the wrapper in ELF images.
fn internal_callback_shape(code: &[u8]) -> Option<InternalCallbackShape> {
    match code.get(..4)? {
        [0xCF, 0xFA, 0xED, 0xFE] => Some(InternalCallbackShape::Method),
        b"\x7fELF" => Some(InternalCallbackShape::Wrapper),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InternalCallbackShape {
    /// The engine method: engine in `x0`, handler in `x1`.
    Method,
    /// The global wrapper: handler in `x0`, engine at a fixed address.
    Wrapper,
}

fn register_internal_callback_shape(
    code: &[u8],
    offset: usize,
    shape: InternalCallbackShape,
) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x200)?;
    let handler = match shape {
        InternalCallbackShape::Method => 1,
        InternalCallbackShape::Wrapper => 0,
    };
    let is_engine = |step: &Step, register: u8| match shape {
        InternalCallbackShape::Method => from_argument(step, register, 0),
        InternalCallbackShape::Wrapper => matches!(step.origin(register), Some(Origin::Address(_))),
    };
    Some(Evidence::required([
        (
            "null handler check",
            body.any(|step| matches!(step.insn, Insn::Cbz { rt, .. } if from_argument(step, rt, handler))),
        ),
        (
            "null manager field check",
            body.positions(|step| loads_from_argument(step, handler, 0x10, 8))
                .any(|index| body.follows(index, 2, |step| matches!(step.insn, Insn::Cbz { .. }))),
        ),
        (
            "nonnegative callback ID check",
            body.positions(|step| loads_from_argument(step, handler, 0x18, 4)).any(|index| {
                body.follows(index, 2, |step| matches!(step.insn, Insn::Tbz { .. } | Insn::CmpImm { imm: 0, .. }))
            }),
        ),
        (
            "engine lock",
            body.any(|step| matches!(step.insn, Insn::Bl { .. }) && is_engine(step, 0)),
        ),
        (
            "pending handler insertion",
            body.any(|step| {
                matches!(step.insn, Insn::StoreIndexed { rt, size: 8, .. } if from_argument(step, rt, handler))
            }),
        ),
        (
            "engine written to handler",
            body.any(|step| {
                matches!(step.insn, Insn::Store { rt, rn, offset: 0x10, size: 8, simd: false }
                    if is_engine(step, rt) && from_argument(step, rn, handler))
            }),
        ),
    ]))
}

/// `CUserInterface::Init(owner, user, pipe)`: stores the handles and builds
/// every client interface into the owner.
fn validate_user_interface_init(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(user_interface_init_evidence(code, offset), "owner setup")
}

fn user_interface_init_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0xC00)?;
    let handles = (body.any(|step| {
        matches!(step.insn, Insn::Store { rt, rn, offset: 4, size: 4, simd: false }
            if from_argument(step, rn, 0) && from_argument(step, rt, 1))
    }) && body.any(|step| {
        matches!(step.insn, Insn::Store { rt, rn, offset: 8, size: 4, simd: false }
            if from_argument(step, rn, 0) && from_argument(step, rt, 2))
    })) || body.any(|step| {
        matches!(step.insn, Insn::StorePair { rt, rt2, rn, offset: 4, size: 4, writeback: false }
            if from_argument(step, rn, 0) && from_argument(step, rt, 1) && from_argument(step, rt2, 2))
    });
    let calls = body
        .steps
        .iter()
        .filter(|step| matches!(step.insn, Insn::Bl { .. }))
        .count();
    Some(Evidence::required([
        ("owner preserved", retains_argument(&body, 0)),
        ("user and pipe stored in owner", handles),
        ("multiple interface constructors", calls >= 8),
        (
            "constructor results stored in owner",
            owner_pointer_stores(&body, false) >= 8,
        ),
    ]))
}

/// `CUserInterface::~CUserInterface(owner)`: once the owner's refcount is
/// zero, releases every interface and clears its slot.
fn validate_user_interface_destructor(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        user_interface_destructor_evidence(code, offset),
        "owner cleanup",
    )
}

fn user_interface_destructor_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0xC00)?;
    let calls = body.steps.iter().filter(|step| is_call(step)).count();
    let loads = {
        let mut fields = body
            .steps
            .iter()
            .filter_map(|step| match step.insn {
                Insn::Load {
                    rn,
                    offset,
                    size: 8,
                    simd: false,
                    ..
                } if from_argument(step, rn, 0) => Some(offset),
                _ => None,
            })
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields.dedup();
        fields.len()
    };
    Some(Evidence::required([
        ("owner preserved", retains_argument(&body, 0)),
        (
            "owner refcount gate",
            body.positions(|step| loads_from_argument(step, 0, 0, 4))
                .any(|index| body.follows(index, 3, |step| matches!(step.insn, Insn::Cbz { .. }))),
        ),
        ("multiple owner interface loads", loads >= 8),
        ("multiple interface releases", calls >= 8),
        (
            "released owner members cleared",
            owner_pointer_stores(&body, true) >= 8,
        ),
    ]))
}

/// `CUser::MarkLicenseAsChanged(user, package_id, added)`: records the
/// package in the user's changed-license set, promoting an existing entry to
/// added, then marks every app of the package as changed through the package
/// map.
fn validate_mark_license_changed(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(mark_license_changed_evidence(code, offset), "license")
}

fn mark_license_changed_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x300)?;
    let spilled = |argument: u8, size: u8| {
        body.steps.iter().find_map(|step| match step.insn {
            Insn::Store {
                rt,
                rn: ZR_OR_SP,
                offset,
                size: s,
                simd: false,
            } if s == size && from_argument(step, rt, argument) => Some(offset),
            _ => None,
        })
    };
    let package_slot = spilled(1, 4);
    // set.Find/Insert(&user->changed_licenses, &package_id, ...)
    let set_call = package_slot.is_some_and(|slot| {
        body.any(|step| {
            matches!(step.insn, Insn::Bl { .. })
                && matches!(
                    step.origin(0),
                    Some(Origin::ArgumentPlus(0, 0x1000..0x4000))
                )
                && step.origin(1) == Some(Origin::Stack(slot))
        })
    });
    Some(Evidence::required([
        (
            "package ID and added-state spills",
            package_slot.is_some() && spilled(2, 1).is_some(),
        ),
        ("changed-license set update", set_call),
        (
            "added-state promotion",
            body.any(|step| {
                matches!(step.insn, Insn::Store { rt, rn: ZR_OR_SP, size: 1, simd: false, .. }
                    if step.constant(rt) == Some(1))
            }),
        ),
        (
            // Inline in some builds, a call with the package ID in others.
            "package map lookup",
            (body.any(|step| {
                matches!(
                    step.insn,
                    Insn::AddReg { shift: 5, .. } | Insn::Lsl { shift: 5, .. }
                )
            }) && body.any(|step| matches!(step.insn, Insn::CmpImm { imm: -1, .. }))
                && body.has_load(0x18, 8))
                || body
                    .any(|step| matches!(step.insn, Insn::Bl { .. }) && from_argument(step, 1, 1)),
        ),
        (
            "package app iteration",
            body.has_load(0x40, 8) && body.has_load(0x50, 4),
        ),
    ]))
}

/// `CWebSocketConnection::BBuildAndAsyncSendFrame(conn, opcode, data, len)`:
/// builds the 14-byte frame header (FIN | opcode, then a 7-bit, 16-bit or
/// 64-bit length) and masks the payload with a big-endian key.
fn validate_websocket_send_frame(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(websocket_send_frame_evidence(code, offset), "websocket")
}

fn websocket_send_frame_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x300)?;
    Some(Evidence::required([
        (
            "websocket open-state check",
            field_compared_on_argument(&body, 0, 2),
        ),
        (
            "opcode, data and length kept",
            keeps_argument(&body, 1) && keeps_argument(&body, 2) && keeps_argument(&body, 3),
        ),
        (
            "websocket frame header buffer",
            body.any(|step| {
                is_call(step) && step.constant(2) == Some(0x0E) && step.constant(3) == Some(0x40)
            }),
        ),
        (
            // FIN set on the opcode byte; GCC writes the mask sign-extended.
            "websocket opcode encoding",
            body.any(|step| {
                matches!(step.insn, Insn::OrrImm { imm, .. } if imm == 0x80 || imm == 0xFFFF_FF80)
            }),
        ),
        (
            "16-bit length limit",
            body.any(|step| {
                matches!(
                    step.insn,
                    Insn::CmpImm { imm: 0x1_0000, .. } | Insn::AndImm { imm: 0xFFFF, .. }
                )
            }) || body.has_constant(0xFFFF),
        ),
        (
            "masking key byte order",
            body.any(|step| matches!(step.insn, Insn::Rev { .. })),
        ),
    ]))
}

/// `CWebSocketConnection::PostDelayedCloseWorkItem(conn)`: checks the
/// connection state, allocates a delayed close work item and posts it to the
/// global pool.
fn validate_websocket_delayed_close(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(websocket_delayed_close_evidence(code, offset), "CNet")
}

fn websocket_delayed_close_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x200)?;
    // The freshly allocated item is what reaches the pool.
    let posted = body
        .positions(|step| {
            is_call(step)
                && step
                    .constant(0)
                    .is_some_and(|size| (0x40..=0x1000).contains(&size))
        })
        .any(|allocation| {
            let allocated = Some(Origin::Returned(body.steps[allocation].offset));
            let tail = allocation + 1;
            // The item is handed to the pool, after the connection's ID has
            // been read for it.
            body.steps[tail..].iter().enumerate().any(|(index, step)| {
                matches!(step.insn, Insn::Bl { .. } | Insn::B { .. })
                    && step.origin(1) == allocated
                    && step.origin(0) != allocated
                    && body.steps[tail..tail + index].iter().any(|load| {
                        matches!(load.insn, Insn::Load { rn, size: 4, simd: false, .. }
                            if from_argument(load, rn, 0))
                    })
            })
        });
    Some(Evidence::required([
        (
            "connection state gates",
            field_compared_on_argument(&body, 0, 2) && byte_gate_on_argument(&body, 0),
        ),
        ("close item built for the connection and posted", posted),
        (
            "pool global load",
            body.any(|step| {
                matches!(step.insn, Insn::Load { rn, size: 8, simd: false, .. }
                    if matches!(step.origin(rn), Some(Origin::Address(_))))
            }),
        ),
    ]))
}

/// `CWorkThreadPool::AddWorkItem(pool, item)`: gates on the pool's state and
/// capacity and the item's state, then enqueues under the pool lock.
fn validate_add_work_item(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(add_work_item_evidence(code, offset), "pool")
}

fn add_work_item_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x400)?;
    let pool_fields = {
        let mut fields = body
            .steps
            .iter()
            .filter_map(|step| match step.insn {
                Insn::Load {
                    rn,
                    offset,
                    simd: false,
                    ..
                }
                | Insn::Store {
                    rn,
                    offset,
                    simd: false,
                    ..
                } if from_argument(step, rn, 0) => Some(offset),
                _ => None,
            })
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields.dedup();
        fields
    };
    // Two 32-bit pool fields compared with each other: queued items against
    // the pool's limit.
    let capacity_compare = body.any(|step| match step.insn {
        Insn::CmpReg { rn, rm } => [rn, rm].iter().all(|&register| {
            body.steps.iter().any(|load| {
                load.offset < step.offset
                    && matches!(load.insn, Insn::Load { rt, rn: base, size: 4, simd: false, .. }
                        if rt == register && from_argument(load, base, 0))
            })
        }),
        _ => false,
    });
    Some(Evidence::required([
        (
            "pool and item arguments",
            retains_argument(&body, 0) && keeps_argument(&body, 1),
        ),
        ("pool state gates", byte_gates_on_argument(&body, 0) >= 2),
        (
            "pool capacity fields",
            capacity_compare && field_compared_on_argument(&body, 0, 3),
        ),
        ("item state checks", byte_gate_on_argument(&body, 1)),
        (
            "enqueue synchronization",
            pool_fields.len() >= 2
                && body.any(|step| {
                    matches!(step.insn, Insn::Bl { .. })
                        && matches!(step.origin(0), Some(Origin::ArgumentPlus(0, _)))
                }),
        ),
        (
            "pool virtual call",
            body.any(|step| matches!(step.insn, Insn::Blr { .. }) && from_argument(step, 0, 0)),
        ),
    ]))
}

/// `CFamilySharing::GetLockingAccount(sharing, app)`: looks the app up in
/// the lock tree (0x38-byte nodes keyed at +0x10) and returns the account
/// holding the lock, or 0 when a lender is free (+0x1C) or the holder is this
/// account.
fn validate_get_locking_account(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        get_locking_account_evidence(code, offset),
        "family library lock lookup",
    )
}

fn get_locking_account_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x140)?;
    let compares_with = |index: usize, argument: u8| {
        body.follows(index, 3, |step| match step.insn {
            Insn::CmpReg { rn, rm } => {
                from_argument(step, rn, argument) || from_argument(step, rm, argument)
            }
            _ => false,
        })
    };
    // GCC may read the 32-bit account with an unaligned 8-byte load.
    let self_by_offset = body
        .positions(|step| {
            [4, 8].into_iter().any(|size| {
                argument_field_load(step, 0, size)
                    .is_some_and(|field| (0x100..0x1000).contains(&field))
            })
        })
        .any(|index| body.follows(index, 3, |step| matches!(step.insn, Insn::CmpReg { .. })));
    Some(Evidence::required([
        (
            "lock tree root",
            body.positions(|step| {
                argument_field_load32(step, 0).is_some_and(|field| field >= 0x1000)
            })
            .any(|index| {
                body.follows(index, 2, |step| {
                    matches!(step.insn, Insn::CmpImm { imm: -1, .. })
                })
            }),
        ),
        ("0x38-byte lock nodes", body.has_constant(0x38)),
        (
            "app key",
            body.positions(|step| is_load(step, 0x10, 4))
                .any(|index| compares_with(index, 1)),
        ),
        (
            "available lender check",
            body.positions(|step| is_load(step, 0x1C, 4)).any(|index| {
                body.follows(index, 3, |step| {
                    matches!(step.insn, Insn::Cbz { .. } | Insn::CmpImm { imm: 0, .. })
                })
            }),
        ),
        (
            "self account comparison",
            self_by_offset || compares_argument_field_via_pointer(&body, 0, 0x100..0x1000),
        ),
    ]))
}

/// `CHTTPRequestJob::Start(manager, job, request)`: counts the manager's
/// outstanding jobs, reads the job's start state and sets its request flags.
fn validate_http_request_job_start(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(http_request_job_start_evidence(code, offset), "start")
}

fn http_request_job_start_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x240)?;
    Some(Evidence::required([
        (
            "manager and job arguments",
            retains_argument(&body, 0) && retains_argument(&body, 1),
        ),
        ("request argument preservation", keeps_argument(&body, 2)),
        (
            "manager outstanding increment",
            body.positions(|step| loads_from_argument(step, 0, 0x40, 8))
                .any(|index| {
                    body.follows(index, 3, |step| {
                        matches!(step.insn, Insn::AddImm { imm: 1, .. })
                    })
                })
                && body.any(|step| stores_to_argument(step, 0, 0x40, 8)),
        ),
        (
            // 0x88 or 0x90 depending on the build.
            "job start field",
            body.any(|step| {
                matches!(step.insn, Insn::Load { rn, offset: 0x80..=0xA0, size: 8, simd: false, .. }
                    if from_argument(step, rn, 1))
            }),
        ),
        (
            "job request flags",
            body.any(|step| stores_to_argument(step, 1, 0x52, 1)),
        ),
    ]))
}

/// `CNetPacket::Alloc`: allocates the packet through the global allocator
/// interface and constructs it in place.
fn validate_cnet_packet_alloc(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(cnet_packet_alloc_evidence(code, offset), "allocator")
}

fn cnet_packet_alloc_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x80)?;
    let allocation = body
        .positions(|step| {
            matches!(step.insn, Insn::Blr { .. })
                && step
                    .constant(1)
                    .is_some_and(|size| (0x20..0x200).contains(&size))
        })
        .find(|&index| body.precedes(index, 12, |step| is_load(step, 0x28, 8)));
    Some(Evidence::required([
        (
            "allocator interface call with the packet size",
            allocation.is_some(),
        ),
        (
            "constructor on the new packet",
            allocation.is_some_and(|index| {
                let allocated = Some(Origin::Returned(body.steps[index].offset));
                body.steps[index + 1..].iter().any(|step| {
                    matches!(step.insn, Insn::Bl { .. } | Insn::B { .. })
                        && step.origin(0) == allocated
                })
            }),
        ),
    ]))
}

/// `CNetPacket::Init(packet, conn_id, data, size, owned_data, add_ref)`:
/// stores its arguments straight into the packet.
fn validate_cnet_packet_init(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        cnet_packet_init_evidence(code, offset),
        "argument stores into packet fields",
    )
}

fn cnet_packet_init_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x200)?;
    let stored = |argument: u8, size: u8| {
        body.any(|step| match step.insn {
            Insn::Store {
                rt,
                rn,
                offset: 0..=0xFF,
                size: s,
                simd: false,
            } => s == size && from_argument(step, rn, 0) && from_argument(step, rt, argument),
            Insn::StorePair {
                rt,
                rt2,
                rn,
                offset: 0..=0xFF,
                size: s,
                writeback: false,
            } => {
                s == size
                    && from_argument(step, rn, 0)
                    && (from_argument(step, rt, argument) || from_argument(step, rt2, argument))
            }
            _ => false,
        })
    };
    Some(Evidence::required([
        ("connection ID field", stored(1, 4)),
        ("data pointer field", stored(2, 8)),
        ("data size field", stored(3, 4)),
        ("owned data field", stored(4, 8)),
    ]))
}

/// `CNetPacket::Release(packet)`: decrements the refcount first thing and
/// frees the packet when it reaches zero.
fn validate_cnet_packet_release(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        cnet_packet_release_evidence(code, offset),
        "refcount decrement",
    )
}

fn cnet_packet_release_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    // First thing after any frame setup.
    let body = Body::new(code, offset, 0x40)?;
    let head = &body.steps[..body.steps.len().min(8)];
    let decrement = head.windows(4).any(|window| {
        let [load, sub, store, branch] = window else { return false };
        matches!(load.insn, Insn::Load { rt, rn, offset, size: 4, simd: false, .. }
            if from_argument(load, rn, 0)
                && matches!(sub.insn, Insn::SubImm { rd, rn: source, imm: 1 } if source == rt && rd == rt)
                && stores_to_argument(store, 0, offset, 4))
            && match branch.insn {
                Insn::BCond { .. } => true,
                // GCC tests the decremented count directly.
                Insn::Cbz { rt, .. } => matches!(load.insn, Insn::Load { rt: loaded, .. } if loaded == rt),
                _ => false,
            }
    });
    Some(Evidence::required([(
        "refcount decrement and zero test",
        decrement,
    )]))
}

/// Whether the body materializes the address of a C string starting with
/// `prefix`, as a profiling scope or assertion names its function. `code`
/// must start on a page boundary, as an image's text does, so ADRP pages
/// line up with offsets into it.
fn names_itself(body: &Body, code: &[u8], prefix: &str) -> bool {
    body.any(|step| {
        string_address(step).is_some_and(|address| {
            code.get(address..address + prefix.len()) == Some(prefix.as_bytes())
        })
    })
}

/// The image offset an ADRP-based `add` produces, as a string or global
/// address.
fn string_address(step: &Step) -> Option<usize> {
    match step.insn {
        Insn::AddImm { rn, imm, .. } if rn != ZR_OR_SP => match step.origin(rn) {
            Some(Origin::Address(page)) => usize::try_from(page.wrapping_add(imm as i64)).ok(),
            _ => None,
        },
        _ => None,
    }
}

/// `CSteamUIAppController::RunFrame(controller)`: narrows the frame time to
/// float and compares it with throttled task timestamps on the controller.
fn validate_steamui_run_frame(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(steamui_run_frame_evidence(code, offset), "ui")
}

fn steamui_run_frame_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x800)?;
    let timestamps = body
        .steps
        .iter()
        .filter(|step| {
            matches!(step.insn, Insn::Load { rn, size: 4, simd: true, .. } if from_argument(step, rn, 0))
        })
        .count();
    Some(Evidence::required([
        ("controller receiver", retains_argument(&body, 0)),
        (
            "frame time narrowed to float",
            body.any(|step| matches!(step.insn, Insn::Fcvt { to_single: true, .. }))
                && body.any(|step| matches!(step.insn, Insn::Fcvt { to_single: false, .. })),
        ),
        (
            "throttled task timestamps",
            timestamps >= 2 && body.any(|step| matches!(step.insn, Insn::Fcmp)),
        ),
        (
            // 60 seconds, as a double.
            "throttle interval",
            body.has_constant(0x404E_0000_0000_0000),
        ),
        (
            "timestamps refreshed",
            body.steps
                .iter()
                .filter(|step| {
                    matches!(step.insn, Insn::Store { rn, size: 4, simd: true, .. } if from_argument(step, rn, 0))
                })
                .count()
                >= 2,
        ),
    ]))
}

/// `CSteamUIAppController::FillInAppOverview(controller, overview, app)`:
/// fills the overview message from the app's virtual getters. The macOS
/// CSteamApp is read through its vtable rather than fixed field offsets.
fn validate_fill_in_app_overview(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        fill_in_app_overview_evidence(code, offset),
        "app overview builder",
    )
}

fn fill_in_app_overview_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    // GCC moves the profiling scope entry past the main body.
    let body = Body::new(code, offset, 0x1800)?;
    let getters = body
        .steps
        .iter()
        .filter(|step| matches!(step.insn, Insn::Blr { .. }) && from_argument(step, 0, 2))
        .count();
    Some(Evidence::required([
        (
            "self-named profiling scope",
            names_itself(&body, code, "CSteamUIAppController::FillInAppOverview"),
        ),
        ("app getters", getters >= 8),
        (
            "overview has-bits",
            body.any(|step| stores_to_argument(step, 1, 0x10, 4)),
        ),
        // GCC emits an equal copy nothing calls; the hook needs the called one.
        ("direct caller", has_direct_caller(code, offset)),
    ]))
}

/// Whether a `bl` or `b` in `code` targets `offset`.
fn has_direct_caller(code: &[u8], offset: usize) -> bool {
    code.chunks_exact(4).enumerate().any(|(index, word)| {
        let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        if word & 0x7C00_0000 != 0x1400_0000 {
            return false;
        }
        let delta = (((word & 0x03FF_FFFF) << 6) as i32 >> 6) as i64 * 4;
        index as i64 * 4 + delta == offset as i64
    })
}

/// `CSteamApp::IsVisibleInGamesList(app)`: filters on the app type (0x20 and
/// 0x40 at +0x3C), then asks the app's own virtual predicates.
fn validate_is_visible_in_games_list(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        is_visible_in_games_list_evidence(code, offset),
        "visibility",
    )
}

fn is_visible_in_games_list_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x600)?;
    let type_check = |value: i64| {
        body.positions(|step| loads_from_argument(step, 0, 0x3C, 4))
            .any(|index| {
                body.follows(
                    index,
                    4,
                    |step| matches!(step.insn, Insn::CmpImm { imm, .. } if imm == value),
                )
            })
    };
    let predicates = body
        .steps
        .iter()
        .filter(|step| matches!(step.insn, Insn::Blr { .. }) && from_argument(step, 0, 0))
        .count();
    Some(Evidence::required([
        (
            "self-named profiling scope",
            names_itself(&body, code, "IsVisibleInGamesList"),
        ),
        ("CSteamApp argument", retains_argument(&body, 0)),
        (
            "app type filter",
            (type_check(0x20) && type_check(0x40)) || folded_type_check(&body),
        ),
        ("app visibility predicates", predicates >= 4),
    ]))
}

/// The app type test folded into one comparison, as GCC emits it:
/// `(type - 0x20) & ~0x20 == 0` holds for exactly 0x20 and 0x40.
fn folded_type_check(body: &Body) -> bool {
    body.positions(|step| loads_from_argument(step, 0, 0x3C, 4))
        .any(|index| {
            body.steps
                .iter()
                .skip(index + 1)
                .take(4)
                .position(|step| matches!(step.insn, Insn::SubImm { imm: 0x20, .. }))
                .is_some_and(|sub| {
                    body.follows(index + 1 + sub, 2, |step| {
                        matches!(
                            step.insn,
                            Insn::TstImm {
                                imm: 0xFFFF_FFDF,
                                ..
                            }
                        )
                    })
                })
        })
}

/// `CSteamUIAppController::BuildCompleteAppOverviewChange(controller, change,
/// ...)`: marks the change message as a full update and fills its app
/// overviews (+0x18), with removed app IDs following at +0x30.
fn validate_build_complete_app_overview_change(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        build_complete_app_overview_change_evidence(code, offset),
        "CAppOverviewChange layout",
    )
}

fn build_complete_app_overview_change_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x800)?;
    Some(Evidence::required([
        (
            "self-named profiling scope",
            names_itself(
                &body,
                code,
                "CSteamUIAppController::BuildCompleteAppOverviewChange",
            ),
        ),
        (
            // A 24-byte RepeatedPtrField; removed app IDs follow it at +0x30.
            "app overview repeated field at +0x18",
            body.any(|step| {
                matches!(step.insn, Insn::Bl { .. })
                    && step.origin(0) == Some(Origin::ArgumentPlus(1, 0x18))
            }),
        ),
        (
            "full-update flag at +0x40",
            body.any(|step| {
                stores_to_argument(step, 1, 0x40, 1)
                    && matches!(step.insn, Insn::Store { rt, .. } if step.constant(rt) == Some(1))
            }),
        ),
        (
            "has-bits at +0x10",
            body.any(|step| stores_to_argument(step, 1, 0x10, 4)),
        ),
    ]))
}

/// `CSteamUIAppController::GetAppByID(controller, app_id, mode)`: hashes the
/// app ID into the controller's app map.
fn validate_get_app_by_id(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(get_app_by_id_evidence(code, offset), "app lookup")
}

fn get_app_by_id_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x400)?;
    Some(Evidence::required([
        (
            "self-named profiling scope",
            names_itself(&body, code, "CSteamUIAppController::GetAppByID"),
        ),
        (
            "app ID spill",
            body.any(|step| {
                matches!(step.insn, Insn::Store { rt, rn: ZR_OR_SP, size: 4, .. } if from_argument(step, rt, 1))
            }),
        ),
        (
            "lookup mode kept",
            keeps_argument(&body, 2) || retains_masked_argument(&body, 2),
        ),
        ("app ID hash", body.has_constant(0x85EB_CA6B)),
    ]))
}

/// `CUpdateManager::MarkAppChange(manager, app_id, change)`: ignores empty
/// requests, counts the change and looks the app up by ID.
fn validate_mark_app_change(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(mark_app_change_evidence(code, offset), "app change")
}

fn mark_app_change_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x200)?;
    // A branch on each argument, or (GCC) both compared with zero and folded
    // into one flag.
    let nonzero = |argument: u8| {
        body.any(|step| match step.insn {
            Insn::Cbz { rt, .. } => from_argument(step, rt, argument),
            Insn::CmpImm { rn, imm: 0 } => from_argument(step, rn, argument),
            _ => false,
        })
    };
    Some(Evidence::required([
        ("app ID and change checks", nonzero(1) && nonzero(2)),
        (
            "change kind filter",
            body.any(|step| matches!(step.insn, Insn::CmpImm { rn, imm: 7 } if from_argument(step, rn, 1))),
        ),
        (
            "app lookup by ID",
            body.any(|step| {
                matches!(step.insn, Insn::Bl { .. }) && from_argument(step, 1, 1) && step.constant(2) == Some(0)
            }),
        ),
    ]))
}

/// `RepeatedField<uint32>::Reserve(field, new_size)`: reallocates a 4-byte
/// element array behind an 8-byte header when capacity falls short.
fn validate_repeated_field_reserve(code: &[u8], offset: usize) -> Option<&'static str> {
    evidence_result(
        repeated_field_reserve_evidence(code, offset),
        "repeated field",
    )
}

fn repeated_field_reserve_evidence(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new(code, offset, 0x200)?;
    Some(Evidence::required([
        (
            "capacity check",
            body.positions(|step| loads_from_argument(step, 0, 4, 4))
                .any(|index| {
                    body.follows(index, 4, |step| match step.insn {
                        Insn::CmpReg { rn, rm } => {
                            from_argument(step, rn, 1) || from_argument(step, rm, 1)
                        }
                        _ => false,
                    })
                }),
        ),
        (
            // `count * 4 + 8`: 4-byte elements behind the arena header.
            "four-byte elements behind an 8-byte header",
            body.positions(|step| matches!(step.insn, Insn::Lsl { shift: 2, .. }))
                .any(|index| {
                    body.follows(index, 12, |step| {
                        matches!(step.insn, Insn::AddImm { imm: 8, .. })
                    })
                })
                // GCC: `(count + 2) << 2`.
                || body
                    .positions(|step| matches!(step.insn, Insn::AddImm { imm: 2, .. }))
                    .any(|index| {
                        body.follows(index, 2, |step| matches!(step.insn, Insn::Lsl { shift: 2, .. }))
                    }),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// `RecvPkt(this, packet)`: wrap the packet, null-check the wrapper, and
    /// pass `downstream_argument` to the receiver's slot 3.
    fn recv_pkt(downstream_argument: u32) -> Vec<u8> {
        code(&[
            0xAA01_03F4,         // mov x20, x1
            0xAA00_03F3,         // mov x19, x0
            0xAA01_03E0,         // mov x0, x1
            0x5280_0021,         // mov w1, #1
            0x9400_0040,         // bl wrapper factory
            0xB400_0100,         // cbz x0, out
            0xF940_0008,         // ldr x8, [x0]
            0xF940_0D08,         // ldr x8, [x8, #0x18]
            downstream_argument, // mov x1, x20 | x19
            0xD63F_0100,         // blr x8
            0xD65F_03C0,         // ret
        ])
    }

    #[test]
    fn recv_pkt_forwards_the_original_packet() {
        assert!(validate_ccm_recv_pkt(&recv_pkt(0xAA14_03E1), 0).is_some());
        let evidence = ccm_recv_pkt_evidence(&recv_pkt(0xAA13_03E1), 0).unwrap();
        assert_eq!(
            evidence.describe(),
            "missing original packet downstream virtual dispatch"
        );
    }

    #[test]
    fn shader_depot_lookup_needs_the_app_id_from_the_argument() {
        let body = |app_info: u32| {
            code(&[
                0xB940_7D08, // ldr w8, [x8, #0x7c]
                0x3400_0168, // cbz w8, out
                0xAA00_03F3, // mov x19, x0
                app_info,    // ldr w1, [x19 | x20, #0xc]
                0x5280_0042, // mov w2, #2
                0x9400_0040, // bl lookup
                0x7100_041F, // cmp w0, #1
                0x5400_0081, // b.ne out
                0x5280_00E2, // mov w2, #7
                0x1400_0040, // b lookup
                0xD65F_03C0, // ret
            ])
        };
        assert!(validate_get_shader_cache_depot(&body(0xB940_0E61), 0).is_some());
        assert!(validate_get_shader_cache_depot(&body(0xB940_0E81), 0).is_none());
    }

    #[test]
    fn validators_reject_misaligned_or_out_of_range_entries() {
        let body = recv_pkt(0xAA14_03E1);
        assert!(validate_ccm_recv_pkt(&body, 2).is_none());
        assert!(validate_ccm_recv_pkt(&body, body.len()).is_none());
    }

    #[test]
    fn every_arm64_pattern_has_a_validator() {
        for entry in crate::registry::EMBEDDED_MACOS_ARM64
            .iter()
            .chain(crate::registry::EMBEDDED_LINUX_ARM64)
        {
            assert!(
                checks(entry.module)
                    .iter()
                    .any(|check| check.name == entry.name),
                "missing arm64 validator for {}",
                entry.name
            );
        }
    }
}
