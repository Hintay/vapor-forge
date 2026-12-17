//! How the `IClientUserStats` methods the runtime calls take the game: older
//! clients pass `const CGameID&`, newer ones an `AppId_t` by value. Read
//! from the interface's proxy wrappers, which serialize their arguments as
//! the interface declares them.

use crate::flow::{self, Body, Isa, Origin};
use crate::image::{Abi, Arch, Image};

/// Bytes of a proxy wrapper read for its argument use.
const WRAPPER_WINDOW: usize = 0x100;

/// The type of the game argument of the `IClientUserStats` methods.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GameIdArgument {
    /// `const CGameID&`: a pointer to the 64-bit game ID.
    Reference,
    /// `AppId_t`: the 32-bit app ID by value.
    AppId,
}

impl GameIdArgument {
    pub fn declaration(self) -> &'static str {
        match self {
            Self::Reference => "const CGameID&",
            Self::AppId => "AppId_t",
        }
    }
}

/// An `IClientUserStats` method the runtime calls and the argument holding
/// the game, in 64-bit builds and in i686 builds, where a `uint64` takes two
/// arguments. Both argument types fill one argument either way.
struct StatsCall {
    name: &'static str,
    game_id: u8,
    game_id32: u8,
}

const fn call(name: &'static str) -> StatsCall {
    StatsCall {
        name,
        game_id: 1,
        game_id32: 1,
    }
}

const USER_STATS_CALLS: &[StatsCall] = &[
    call("GetNumStats"),
    call("GetStatName"),
    call("GetStatType"),
    call("GetNumAchievements"),
    call("GetAchievementName"),
    call("GetStat"),
    call("GetAchievement"),
    // `(this, uint64 steamid, game)`: on i686 the Steam ID takes two stack
    // words.
    StatsCall {
        name: "RequestUserStats",
        game_id: 2,
        game_id32: 3,
    },
];

/// The game argument every `IClientUserStats` method the runtime calls
/// takes, which must agree across all of them.
pub fn decode(image: &Image<'_>) -> Result<GameIdArgument, String> {
    let layout = image.interface("IClientUserStats")?;
    let mut decoded: Option<GameIdArgument> = None;
    for call in USER_STATS_CALLS {
        let mut methods = layout
            .methods
            .iter()
            .filter(|method| method.name == call.name)
            .peekable();
        if methods.peek().is_none() {
            return Err(format!("{} is not in the proxy vtable", call.name));
        }
        for method in methods {
            let bytes = image
                .bytes_from(method.wrapper, WRAPPER_WINDOW)
                .ok_or_else(|| format!("{} wrapper is outside the image", call.name))?;
            let argument = classify(image, bytes, call).ok_or_else(|| {
                format!(
                    "{} (slot {}) reads its game argument neither by reference nor by value",
                    call.name, method.slot
                )
            })?;
            match decoded {
                Some(previous) if previous != argument => {
                    return Err(format!(
                        "{} (slot {}) takes {}, other methods take {}",
                        call.name,
                        method.slot,
                        argument.declaration(),
                        previous.declaration()
                    ));
                }
                _ => decoded = Some(argument),
            }
        }
    }
    decoded.ok_or_else(|| "no IClientUserStats method was read".to_owned())
}

fn classify(image: &Image<'_>, bytes: &[u8], call: &StatsCall) -> Option<GameIdArgument> {
    match (image.arch(), image.abi()) {
        (Arch::X86, _) => classify_with::<flow::X86>(bytes, call.game_id32),
        (Arch::X86_64, Abi::Msvc) => classify_with::<flow::Win64>(bytes, call.game_id),
        (Arch::X86_64, Abi::Itanium) => classify_with::<flow::X86_64>(bytes, call.game_id),
        (Arch::Arm64, _) => classify_with::<flow::Arm64>(bytes, call.game_id),
    }
}

/// A load at offset 0 through the argument makes it a reference: a wrapper
/// reads the game ID through the reference to serialize it. Otherwise a
/// store of the argument itself, 32-bit or zero-extended, makes it a value.
fn classify_with<I: Isa>(bytes: &[u8], argument: u8) -> Option<GameIdArgument> {
    let body = Body::new::<I>(bytes, 0, bytes.len())?;
    let origin = Origin::Argument(argument);
    let reference = body.any(|fact| {
        fact.loads()
            .any(|load| load.base.is(origin) && load.displacement == 0 && load.index.is_none())
    });
    if reference {
        return Some(GameIdArgument::Reference);
    }
    let value = body.any(|fact| {
        fact.stores()
            .any(|store| !store.float && matches!(store.size, 4 | 8) && store.value.is(origin))
    });
    value.then_some(GameIdArgument::AppId)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;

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
        assert_eq!(
            classify_with::<flow::X86_64>(&code, 1),
            Some(GameIdArgument::Reference)
        );
        assert_eq!(classify_with::<flow::X86_64>(&code, 2), None);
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
        assert_eq!(
            classify_with::<flow::X86_64>(&code, 2),
            Some(GameIdArgument::Reference)
        );
    }

    #[test]
    fn x86_64_serializes_the_app_id_by_value() {
        let code = asm(64, |a| {
            a.push(r12).unwrap();
            a.sub(rsp, 0x20).unwrap();
            a.mov(r12d, esi).unwrap();
            a.mov(esi, 0x40).unwrap();
            a.mov(dword_ptr(rsp + 0x18), r12d).unwrap();
            a.add(rsp, 0x20).unwrap();
            a.pop(r12).unwrap();
            a.ret().unwrap();
        });
        assert_eq!(
            classify_with::<flow::X86_64>(&code, 1),
            Some(GameIdArgument::AppId)
        );
    }

    #[test]
    fn x86_64_serializes_a_zero_extended_app_id() {
        let code = asm(64, |a| {
            a.push(r12).unwrap();
            a.mov(r12d, esi).unwrap();
            a.mov(eax, r12d).unwrap();
            a.lea(rsi, qword_ptr(rsp - 0x58)).unwrap();
            a.mov(qword_ptr(rsi), rax).unwrap();
            a.pop(r12).unwrap();
            a.ret().unwrap();
        });
        assert_eq!(
            classify_with::<flow::X86_64>(&code, 1),
            Some(GameIdArgument::AppId)
        );
    }

    #[test]
    fn address_arithmetic_is_neither() {
        let code = asm(64, |a| {
            a.lea(rax, qword_ptr(rsi + 8)).unwrap();
            a.mov(qword_ptr(rsp + 8), rax).unwrap();
            a.ret().unwrap();
        });
        assert_eq!(classify_with::<flow::X86_64>(&code, 1), None);
    }

    #[test]
    fn win64_serializes_the_app_id_by_value() {
        let code = asm(64, |a| {
            a.sub(rsp, 0x28).unwrap();
            a.mov(dword_ptr(rsp + 0x20), edx).unwrap();
            a.add(rsp, 0x28).unwrap();
            a.ret().unwrap();
        });
        assert_eq!(
            classify_with::<flow::Win64>(&code, 1),
            Some(GameIdArgument::AppId)
        );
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
        assert_eq!(
            classify_with::<flow::X86>(&code, 3),
            Some(GameIdArgument::Reference)
        );
        assert_eq!(classify_with::<flow::X86>(&code, 1), None);
    }

    #[test]
    fn arm64_reads_the_game_id_argument() {
        // mov x19, x1; ldr x8, [x19]; ret
        let code: Vec<u8> = [0xaa0103f3u32, 0xf9400268, 0xd65f03c0]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(
            classify_with::<flow::Arm64>(&code, 1),
            Some(GameIdArgument::Reference)
        );
        assert_eq!(classify_with::<flow::Arm64>(&code, 2), None);
    }

    #[test]
    fn arm64_serializes_the_app_id_by_value() {
        // mov w19, w1; str w19, [sp, #0x18]; ret
        let code: Vec<u8> = [0x2a0103f3u32, 0xb9001bf3, 0xd65f03c0]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(
            classify_with::<flow::Arm64>(&code, 1),
            Some(GameIdArgument::AppId)
        );
    }
}
