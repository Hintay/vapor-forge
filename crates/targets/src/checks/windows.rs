//! Body checks of MSVC builds where the code differs from GCC and clang's
//! in more than layout values: inlined helpers, other constants and other
//! instruction choices. Each reads the same flow facts as the shared checks.

use super::{Context, Evidence};
use crate::flow::{same_constant, Against, Body, Fact, Isa, Op, Origin};
use crate::names;

/// Whether the body uses every one of `arguments`.
fn reads_all(body: &Body, arguments: &[u8]) -> bool {
    arguments.iter().all(|&argument| body.reads(argument))
}

/// Whether the instruction accesses memory at displacement `displacement`,
/// whatever the base.
fn at(fact: &Fact, displacement: i64) -> bool {
    fact.accesses
        .iter()
        .any(|access| access.displacement == displacement)
}

fn uses_constant(fact: &Fact, value: u64) -> bool {
    fact.constant
        .is_some_and(|constant| same_constant(constant, value))
}

/// `cmp [base + displacement], value`.
fn compares_field(fact: &Fact, displacement: i64, value: u64) -> bool {
    at(fact, displacement) && fact.compares_constant(value)
}

/// `test [base + displacement], mask`.
fn tests_field(fact: &Fact, displacement: i64, mask: u64) -> bool {
    at(fact, displacement)
        && fact.compare.is_some_and(|compare| {
            matches!(compare.right, Against::Bits(Some(bits)) if same_constant(bits, mask))
        })
}

/// `mov [base + displacement], value`.
fn stores_field(fact: &Fact, displacement: i64, value: u64) -> bool {
    fact.stores()
        .any(|store| store.displacement == displacement)
        && uses_constant(fact, value)
}

/// The direct call targets in the body, each once.
fn callees(body: &Body) -> Vec<usize> {
    let mut callees: Vec<usize> = body
        .facts
        .iter()
        .filter(|fact| fact.is_call())
        .filter_map(Fact::target)
        .collect();
    callees.sort_unstable();
    callees.dedup();
    callees
}

/// `this` moved back to the class from an interface subobject, then a call
/// whose result is read at `field` with `size` bytes within six facts: the
/// positions of those reads.
fn reads_member_result(body: &Body, field: i64, size: u8) -> Vec<usize> {
    body.facts
        .iter()
        .enumerate()
        .filter(|(_, fact)| {
            fact.is_call()
                && matches!(fact.argument(0), Some(Origin::ArgumentPlus(0, adjust)) if (adjust as i64) < 0)
        })
        .filter_map(|(index, call)| {
            let returned = Some(Origin::Returned(call.offset));
            body.facts
                .iter()
                .enumerate()
                .skip(index + 1)
                .take(6)
                .find(|(_, fact)| {
                    fact.loads().any(|load| {
                        load.base.origin == returned
                            && load.displacement == field
                            && load.size == size
                    })
                })
                .map(|(position, _)| position)
        })
        .collect()
}

/// `CConfigStore::WriteVdfFile(store, root, path, data, flags, size)`
/// refuses data over 100 MiB.
pub(super) fn write_vdf_file<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x100)?;
    Some(Evidence::required([
        ("write size cap", super::flow::writes_size_capped(&body, p)),
        ("file arguments", reads_all(&body, &[1, 2, 3])),
    ]))
}

/// `BuildDepotDependency`: checks the app's ownership twice while building
/// the depot list, whose 0x20-byte entries it clears field by field.
pub(super) fn build_depot_dependency<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x2000)?;
    let [flags, kind] = p.fields("entry_fields", [0x1C, 0x1E]);
    let ownership = callees(&body)
        .into_iter()
        .filter(|&callee| p.accepts(names::CHECK_APP_OWNERSHIP, code, callee))
        .collect::<Vec<_>>();
    let ownership_checks = body
        .facts
        .iter()
        .filter(|fact| {
            fact.is_call()
                && fact
                    .target()
                    .is_some_and(|target| ownership.contains(&target))
        })
        .count();
    // Cleared from a register holding zero, through the entry index.
    let clears = |field: u64, size: u8| {
        body.any(|fact| {
            fact.stores().any(|store| {
                store.index.is_some()
                    && store.displacement == field as i64
                    && store.size == size
                    && store.value.register.is_some()
            })
        })
    };
    Some(Evidence::required([
        ("two ownership checks", ownership_checks >= 2),
        (
            "depot entry fields cleared",
            clears(flags, 2) && clears(kind, 1),
        ),
    ]))
}

/// `CIPCServer::ProcessMessage(server, pipe, message, reply)`: checks the
/// pipe, reads the command byte and switches on commands 1, 2, 5, 6 and 9.
pub(super) fn ipc_dispatch<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    // The switch as successive subtractions or compares of the command.
    let steps: Vec<u64> = body
        .facts
        .iter()
        .filter_map(|fact| {
            let register = |value: crate::flow::Value| value.register.is_some();
            match (fact.compare, fact.arith) {
                (Some(compare), _) if register(compare.left) => match compare.right {
                    Against::Constant(value) => Some(value),
                    _ => None,
                },
                (None, Some(arith)) if arith.op == Op::Sub && arith.destination.is_some() => {
                    arith.immediate
                }
                _ => None,
            }
        })
        .collect();
    Some(Evidence::required([
        (
            "command switch",
            steps.windows(5).any(|window| window == [1, 1, 3, 1, 3]),
        ),
        ("pipe, message and reply", reads_all(&body, &[1, 2, 3])),
    ]))
}

/// `CAppInfoCache::GetOrAddAppData(cache, app, create)`.
pub(super) fn get_or_add_app_data<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    Some(Evidence::required([(
        "app and create arguments",
        reads_all(&body, &[1, 2]),
    )]))
}

/// `MarkUnknownEntries` adds each unknown app to the cache
/// (`GetOrAddAppData(cache, app, true)`) and marks the entry it gets back.
pub(super) fn mark_unknown_entries<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    let unknown = p.offset("unknown_flag", 0x14);
    let adds = body.any(|fact| {
        fact.is_call()
            && fact.constant_argument(2) == Some(1)
            && fact
                .target()
                .is_some_and(|target| p.accepts(names::GET_OR_ADD_APP_DATA, code, target))
    });
    Some(Evidence::required([
        ("unknown apps added", adds),
        (
            "entry marked",
            body.any(|fact| stores_field(fact, unknown, 1)),
        ),
    ]))
}

/// `CUser::GetSubscribedApps(this, apps, max, include_hidden)`: walks the
/// licenses through the package lookup, skipping packages whose info is
/// still pending (status 3), licenses of type 7 and timed licenses past
/// 31 days.
pub(super) fn get_subscribed_apps<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x600)?;
    let state = p.offset("package_state", 0x18);
    let kind = p.offset("license_type", 0x24);
    Some(Evidence::required([
        (
            "license filters",
            body.any(|fact| compares_field(fact, state, 3))
                && body.any(|fact| compares_field(fact, kind, 7))
                && body.any(|fact| fact.compares_constant(0x28_DE80)),
        ),
        (
            "package lookup",
            callees(&body)
                .into_iter()
                .any(|callee| p.accepts(names::GET_PACKAGE_INFO, code, callee)),
        ),
        ("app list arguments", reads_all(&body, &[1, 2, 3])),
    ]))
}

/// `CUser::IsUserSubscribedAppInTicket`: walks the 0x98-byte ticket
/// records, keeping those whose status is 1 or 3, and matches each one's
/// SteamID with its own.
pub(super) fn ticket_check<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    Some(Evidence::required([
        (
            "ticket records",
            body.any(|fact| fact.arith(Op::Mul, p.int("record_size", 0x98))),
        ),
        (
            "ticket status filter",
            body.any(|fact| {
                fact.compare.is_some_and(|compare| {
                    matches!(compare.right, Against::Bits(Some(mask)) if same_constant(mask, 0xFFFF_FFFD))
                })
            }),
        ),
        (
            "record SteamID matched",
            body.any(|fact| {
                fact.loads().next().is_some()
                    && fact.compare.is_some_and(|compare| {
                        matches!(compare.right, Against::Value(right) if right.is(Origin::Argument(1)))
                    })
            }),
        ),
        ("SteamID, AppID and ticket", reads_all(&body, &[1, 2, 3])),
    ]))
}

/// `CUser::MarkLicenseAsChanged(this, package, added)`: adds the package
/// to the changed-license set, hashed with the murmur3 finalizer, records
/// the flag in the set's 12-byte entry and marks every app of the package.
pub(super) fn mark_license_changed<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    let apps = p.offset("app_count", 0x50);
    Some(Evidence::required([
        (
            "murmur3 hash",
            body.any(|fact| fact.arith(Op::Mul, 0x85EB_CA6B))
                && body.any(|fact| fact.arith(Op::Mul, 0xC2B2_AE35)),
        ),
        (
            "added flag in the set entry",
            body.any(|fact| {
                fact.stores().any(|store| {
                    store.size == 1
                        && store.displacement == 4
                        && store.index.is_some_and(|index| index.scale == Some(4))
                })
            }),
        ),
        (
            "package app iteration",
            body.any(|fact| fact.compare.is_some() && at(fact, apps)),
        ),
        ("user, package and flag", reads_all(&body, &[0, 1, 2])),
    ]))
}

/// The `CUser` virtual that, while logged on (state 4), builds EMsg 5517
/// and bounds its reply by 32 KiB.
pub(super) fn user_run_frame<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x1000)?;
    Some(Evidence::required([
        (
            "logged-on state",
            body.any(|fact| compares_field(fact, p.offset("logon_state", 0x178), 4)),
        ),
        ("EMsg 5517", body.any(|fact| uses_constant(fact, 0x158D))),
        (
            "32 KiB reply bound",
            body.any(|fact| fact.compares_constant(0x8000)),
        ),
    ]))
}

/// The AppIDs launches and the games list special-case by number.
const SPECIAL_APPS: [u64; 3] = [0xF168, 0xF22F, 0xA546];

/// `CUser::SpawnProcess`: special-cases a few AppIDs by number.
pub(super) fn spawn_process<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x2000)?;
    Some(Evidence::required([
        (
            "special-cased apps",
            SPECIAL_APPS
                .iter()
                .all(|&app| body.any(|fact| fact.compares_constant(app))),
        ),
        ("launch arguments", reads_all(&body, &[2, 3])),
    ]))
}

/// The 4-byte element instance of `CUtlVector::GrowVector`: sizes the
/// allocation for 4-byte elements, adds the count to the vector size and
/// makes one direct call, to the allocation size calculation.
/// `AddToTail` grows the same way but adds 1.
pub(super) fn grow_vector_u32<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    let size = p.offset("size", 0x10);
    Some(Evidence::required([
        (
            "4-byte elements",
            body.any(|fact| fact.is_call() && fact.constant_argument(3) == Some(4)),
        ),
        (
            "count added to the size",
            body.any(|fact| {
                // A count, not the 1 of `AddToTail`.
                fact.arith
                    .is_some_and(|arith| arith.op == Op::Add && arith.immediate.is_none())
                    && fact.stores_to_argument(0, size, 4)
            }),
        ),
        (
            "one direct call",
            body.count(|fact| fact.is_call() && fact.target().is_some()) == 1,
        ),
    ]))
}

/// `IClientUser::BUpdateAppOwnershipTicket(this, app, only_if_stale)`:
/// tests the flag before anything else, then looks the ticket up.
pub(super) fn update_ticket<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x400)?;
    Some(Evidence::required([
        (
            "stale flag tested first",
            body.facts
                .iter()
                .filter(|fact| !fact.frame)
                .take(16)
                .any(|fact| fact.tests_argument(2)),
        ),
        (
            "ticket lookup",
            !reads_member_result(&body, p.offset("ticket_size", 0x14), 4).is_empty(),
        ),
    ]))
}

/// `IClientUser::GetAppOwnershipTicketExtendedData(this, app, ticket, size,
/// app_offset, steam_id_offset, signature_offset, signature_size)`: copies
/// the ticket only when it fits the buffer.
pub(super) fn ticket_ext_data<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    let fits = reads_member_result(&body, p.offset("ticket_size", 0x14), 4)
        .into_iter()
        .any(|index| body.compares_load_with_argument(index, 8, 3));
    Some(Evidence::required([
        ("ticket size checked against the buffer", fits),
        ("out-parameters", reads_all(&body, &[4, 5, 6, 7])),
    ]))
}

/// `CSteamUIAppController::GetAppByID(controller, app, create)`: tests the
/// high bit of the entry it finds.
pub(super) fn get_app_by_id<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x200)?;
    Some(Evidence::required([
        (
            "entry flag",
            body.any(|fact| tests_field(fact, p.offset("entry_flags", 0x58), 0x8000_0000)),
        ),
        ("app and create arguments", reads_all(&body, &[1, 2])),
    ]))
}

/// `CSteamUIAppController::RunFrame`: the one controller virtual that calls
/// `GetAppByID`.
pub(super) fn ui_run_frame<I: Isa>(code: &[u8], offset: usize, p: &Context) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x2000)?;
    Some(Evidence::required([(
        "app lookup",
        callees(&body)
            .into_iter()
            .any(|callee| p.accepts(names::GET_APP_BY_ID, code, callee)),
    )]))
}

/// `RepeatedField<uint32>::Add(field, value)`: stores the value in
/// reserved capacity, or calls `Reserve(field, capacity + 1)` first.
pub(super) fn repeated_field_add<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let body = p.body::<I>(code, offset, 0x100)?;
    let calls: Vec<&Fact> = body
        .facts
        .iter()
        .filter(|fact| fact.call.is_some_and(|call| !call.tail))
        .collect();
    let capacity_plus_one = body.any(|fact| {
        fact.arith.is_some_and(|arith| {
            arith.op == Op::Add
                && arith.immediate == Some(1)
                && arith.source.is(Origin::Field(0, 4))
        })
    });
    let reserve = matches!(calls.as_slice(), [call] if call.is_call() && call.passes_argument(0, 0))
        && capacity_plus_one;
    Some(Evidence::required([
        (
            // An integer element: `RepeatedField<float>::Add` is the same
            // code reading the value into a vector register.
            "integer value read",
            body.any(|fact| {
                fact.loads()
                    .any(|load| load.size == 4 && !load.float && load.argument_field(1) == Some(0))
            }) && !body.any(|fact| {
                fact.accesses
                    .iter()
                    .any(|access| access.size == 4 && access.float)
            }),
        ),
        (
            "capacity read",
            body.any(|fact| fact.loads_from_argument(0, 4, 4)),
        ),
        (
            "element store",
            body.any(|fact| {
                fact.stores().any(|store| {
                    store.size == 4 && !store.float && store.value.is(Origin::Field(1, 0))
                })
            }),
        ),
        (
            "size store",
            body.any(|fact| fact.stores_to_argument(0, 0, 4)),
        ),
        ("one reserve call with capacity + 1", reserve),
        ("return", body.any(|fact| fact.ret)),
    ]))
}

/// `IClientUser::RequiresLegacyCDKey(this, app, has_key)`: clears the flag
/// as every build does, then reads the key into a 512-byte buffer and sets
/// the flag from the result.
pub(super) fn requires_legacy_cdkey<I: Isa>(
    code: &[u8],
    offset: usize,
    p: &Context,
) -> Option<Evidence> {
    let mut evidence = super::ipc::requires_legacy_cdkey::<I>(code, offset)?;
    let body = p.body::<I>(code, offset, 0x400)?;
    evidence.require(
        "512-byte key buffer",
        body.any(|fact| fact.is_call() && fact.constant_argument(3) == Some(0x200)),
    );
    evidence.require(
        "has-key flag set from the read",
        body.any(|fact| {
            fact.stores().any(|store| {
                store.size == 1
                    && store.argument_field(2) == Some(0)
                    && matches!(store.value.origin, Some(Origin::Returned(_)))
            })
        }),
    );
    Some(evidence)
}
