//! Calling conventions the runtime assumes for the IPC interfaces it calls
//! through fixed vtable slots, checked on the interfaces' proxy wrappers:
//! a wrapper serializes its arguments as the interface declares them.

use crate::flow::{self, Body, Isa, Origin};
use crate::image::{Arch, Image};
use crate::unix::vtable_scan::{self, VtableScanReport};

/// Bytes of a proxy wrapper read for its argument use.
const WRAPPER_WINDOW: usize = 0x100;

/// An `IClientUserStats` method the runtime calls on the `CUserStats` object:
/// its name, its vtable slot, and the argument holding `const CGameID&`, in
/// 64-bit builds and in i686 builds, where a `uint64` takes two arguments.
struct StatsCall {
    name: &'static str,
    slot: usize,
    game_id: u8,
    game_id32: u8,
}

/// The slots the runtime's `IClientUserStats` vtable layout reads.
const USER_STATS_CALLS: &[StatsCall] = &[
    StatsCall {
        name: "GetNumStats",
        slot: 0,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetStatName",
        slot: 1,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetStatType",
        slot: 2,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetNumAchievements",
        slot: 3,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetAchievementName",
        slot: 4,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetStat",
        slot: 7,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetStat",
        slot: 8,
        game_id: 1,
        game_id32: 1,
    },
    StatsCall {
        name: "GetAchievement",
        slot: 12,
        game_id: 1,
        game_id32: 1,
    },
    // `(this, uint64 steamid, const CGameID&)`: on i686 the Steam ID takes
    // two stack words.
    StatsCall {
        name: "RequestUserStats",
        slot: 22,
        game_id: 2,
        game_id32: 3,
    },
];

/// The `IClientUserStats` methods the runtime calls sit at the slots it
/// calls them at and take the game ID by reference.
pub fn user_stats_calls(image: &Image<'_>) -> Result<String, String> {
    let report = interfaces(image, "IClientUserStats");
    let interface = report
        .interfaces
        .first()
        .ok_or("IClientUserStats proxy vtable was not found")?;
    for call in USER_STATS_CALLS {
        let method = interface
            .methods
            .iter()
            .find(|method| method.slot == call.slot)
            .ok_or_else(|| format!("slot {} is outside the proxy vtable", call.slot))?;
        if method.name != call.name {
            return Err(format!(
                "slot {} is {:?}, expected {}",
                call.slot, method.name, call.name
            ));
        }
        let bytes = image
            .bytes_from(method.func_va, WRAPPER_WINDOW)
            .ok_or_else(|| format!("{} wrapper is outside the image", call.name))?;
        if !dereferences_argument(image.arch(), bytes, call) {
            return Err(format!(
                "{} (slot {}) does not read the CGameID argument",
                call.name, call.slot
            ));
        }
    }
    Ok(format!(
        "slots={} argument=const CGameID&",
        USER_STATS_CALLS.len()
    ))
}

/// The `IClientConfigStore` uint64 wrappers keep the slot and serialization
/// the runtime calls them with.
pub fn config_store_uint64(image: &Image<'_>) -> Result<String, String> {
    let report = interfaces(image, "IClientConfigStore");
    let summary = vtable_scan::validate_config_store_uint64_abi(image, &report)?;
    Ok(format!(
        "get_slot={} set_slot={} get_hash=0x{:08x} set_hash=0x{:08x}",
        summary.get_slot, summary.set_slot, summary.get_hash, summary.set_hash
    ))
}

/// Targets named `IClient<Name>::<Method>` that resolved to the public proxy
/// wrapper of that method instead of its implementation, as
/// `(target, interface, slot)`.
pub fn public_wrapper_collisions(
    image: &Image<'_>,
    resolved: &[(&str, u64)],
) -> Vec<(String, String, usize)> {
    let names = vtable_scan::DEFAULT_INTERFACES
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let report = vtable_scan::scan_image(image, "", Some(&names));
    let mut collisions = Vec::new();
    for &(target, address) in resolved {
        let Some((class, method_name)) = target.split_once("::") else {
            continue;
        };
        if !class.starts_with("IClient") || class.ends_with("Map") {
            continue;
        }
        for interface in &report.interfaces {
            for method in &interface.methods {
                if method.name == method_name && method.func_va == address {
                    collisions.push((target.to_owned(), interface.name.clone(), method.slot));
                }
            }
        }
    }
    collisions
}

fn interfaces(image: &Image<'_>, name: &str) -> VtableScanReport {
    vtable_scan::scan_image(image, "", Some(&[name.to_owned()]))
}

fn dereferences_argument(arch: Arch, bytes: &[u8], call: &StatsCall) -> bool {
    match arch {
        Arch::Arm64 => dereferences::<flow::Arm64>(bytes, call.game_id),
        Arch::X86_64 => dereferences::<flow::X86_64>(bytes, call.game_id),
        Arch::X86 => dereferences::<flow::X86>(bytes, call.game_id32),
    }
}

/// A load at offset 0 through the entry value of argument `argument`.
fn dereferences<I: Isa>(bytes: &[u8], argument: u8) -> bool {
    Body::new::<I>(bytes, 0, bytes.len()).is_some_and(|body| {
        body.any(|fact| {
            fact.loads().any(|load| {
                load.base.is(Origin::Argument(argument))
                    && load.displacement == 0
                    && load.index.is_none()
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;

    fn call(game_id: u8, game_id32: u8) -> StatsCall {
        StatsCall {
            name: "",
            slot: 0,
            game_id,
            game_id32,
        }
    }

    fn asm(bitness: u32, build: impl FnOnce(&mut CodeAssembler)) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(bitness).unwrap();
        build(&mut assembler);
        assembler.assemble(0).unwrap()
    }

    #[test]
    fn x86_64_reads_the_game_id_through_a_copy() {
        let code = asm(64, |a| {
            a.push(rbp).unwrap();
            a.mov(rbp, rsp).unwrap();
            a.mov(r14, rsi).unwrap();
            a.mov(rax, qword_ptr(r14)).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
        });
        assert!(dereferences_argument(Arch::X86_64, &code, &call(1, 0)));
        assert!(!dereferences_argument(Arch::X86_64, &code, &call(2, 0)));
    }

    #[test]
    fn x86_64_reads_the_game_id_after_a_spill() {
        let code = asm(64, |a| {
            a.sub(rsp, 0x18).unwrap();
            a.mov(qword_ptr(rsp + 8), rdx).unwrap();
            a.xor(edi, edi).unwrap();
            a.mov(rcx, qword_ptr(rsp + 8)).unwrap();
            a.mov(rax, qword_ptr(rcx)).unwrap();
            a.add(rsp, 0x18).unwrap();
            a.ret().unwrap();
        });
        assert!(dereferences_argument(Arch::X86_64, &code, &call(2, 0)));
    }

    #[test]
    fn x86_64_address_arithmetic_is_not_a_read() {
        let code = asm(64, |a| {
            a.lea(rax, qword_ptr(rsi)).unwrap();
            a.mov(qword_ptr(rsi), rax).unwrap();
            a.ret().unwrap();
        });
        assert!(!dereferences_argument(Arch::X86_64, &code, &call(1, 0)));
    }

    #[test]
    fn i686_reads_the_game_id_from_its_frame_slot() {
        let code = asm(32, |a| {
            a.push(ebp).unwrap();
            a.mov(ebp, esp).unwrap();
            a.mov(eax, dword_ptr(ebp + 0x14)).unwrap();
            a.mov(dword_ptr(ebp - 8), eax).unwrap();
            a.mov(eax, 0).unwrap();
            a.mov(ecx, dword_ptr(ebp - 8)).unwrap();
            a.mov(edx, dword_ptr(ecx)).unwrap();
            a.pop(ebp).unwrap();
            a.ret().unwrap();
        });
        assert!(dereferences_argument(Arch::X86, &code, &call(0, 3)));
        assert!(!dereferences_argument(Arch::X86, &code, &call(0, 1)));
    }

    #[test]
    fn arm64_reads_the_game_id_argument() {
        // mov x19, x1; ldr x8, [x19]; ret
        let code: Vec<u8> = [0xaa0103f3u32, 0xf9400268, 0xd65f03c0]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert!(dereferences_argument(Arch::Arm64, &code, &call(1, 0)));
        assert!(!dereferences_argument(Arch::Arm64, &code, &call(2, 0)));
    }
}
