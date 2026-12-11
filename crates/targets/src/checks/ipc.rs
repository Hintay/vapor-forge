//! Checks of IPC proxy wrappers and of the interface methods the IPC
//! dispatcher reaches.

use super::Evidence;
use crate::flow::{Against, Body, Fact, Isa, Op, Origin};

/// Bytes read from a proxy wrapper, as when its method is named.
const WRAPPER_WINDOW: usize = 0x800;
/// Bytes read from an interface method for its arguments.
const ARGUMENT_WINDOW: usize = 0x400;
/// Bytes read from `GetAppID`'s lookup, a short leaf.
const LOOKUP_WINDOW: usize = 0x100;
/// Bytes read from a config-store wrapper for its ABI.
const CONFIG_STORE_WINDOW: usize = 0x240;
/// Bytes of `RequiresLegacyCDKey` that clear its out flag.
const CDKEY_WINDOW: usize = 0x80;
/// Bytes read from a DLC gate for its argument facts.
const DLC_WINDOW: usize = 0x80;

/// `IsAppDlcInstalled(this, app, dlc)` reads both ids.
pub(super) fn dlc_installed<I: Isa>(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new::<I>(code, offset, ARGUMENT_WINDOW)?;
    Some(Evidence::required([
        ("app id argument", body.reads(1)),
        ("DLC id argument", body.reads(2)),
    ]))
}

/// A proxy wrapper reads `this` (the IPC object) and, before it returns,
/// stores the method's 32-bit hash and calls into the serializer.
pub(super) fn proxy_wrapper<I: Isa>(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new::<I>(code, offset, WRAPPER_WINDOW)?;
    let before_return: Vec<&Fact> = body.facts.iter().take_while(|fact| !fact.ret).collect();
    Some(Evidence::required([
        ("this read", body.reads(0)),
        (
            "method hash",
            before_return.iter().any(|fact| {
                fact.constant
                    .is_some_and(|value| value >> 32 == 0 && value > 0xFFFF)
            }),
        ),
        (
            "serializing call",
            before_return.iter().any(|fact| fact.is_call()),
        ),
    ]))
}

/// A config-store uint64 wrapper serializes the store, the key and the
/// value it is given, the value as 8 bytes.
pub(super) fn config_store<I: Isa>(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new::<I>(code, offset, CONFIG_STORE_WINDOW)?;
    let serialized = (1..=3).all(|argument| body.reads(argument))
        && body.any(|fact| fact.is_call() && fact.constant_argument(2) == Some(8));
    Some(Evidence::required([(
        "config-store uint64 ABI",
        serialized,
    )]))
}

/// `BIsDlcEnabled(this, app, dlc, out)` clears `*out` and compares the two
/// ids before anything else.
pub(super) fn dlc_enabled<I: Isa>(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new::<I>(code, offset, DLC_WINDOW)?;
    let before_call = || body.facts.iter().take_while(|fact| fact.call.is_none());
    let compares = |left: Option<Origin>, right: Against| {
        let wanted = |origin, argument| origin == Some(Origin::Argument(argument));
        matches!(right, Against::Value(right)
            if (wanted(left, 1) && wanted(right.origin, 2))
                || (wanted(left, 2) && wanted(right.origin, 1)))
    };
    Some(Evidence::required([
        (
            "out flag cleared",
            before_call().any(|fact| fact.stores_into_argument(3, 0, 1, Origin::Constant(0))),
        ),
        (
            "app and DLC ids compared",
            before_call().any(|fact| {
                fact.compare
                    .is_some_and(|compare| compares(compare.left.origin, compare.right))
            }),
        ),
    ]))
}

/// The target of a thunk that adjusts `this` by a constant, with no memory
/// access, and jumps.
fn thunk_target<I: Isa>(code: &[u8], offset: usize) -> Option<usize> {
    let thunk = Body::new::<I>(code, offset, 0x10)?;
    let jump = thunk.facts.iter().position(|fact| fact.call.is_some())?;
    let (setup, jump) = (&thunk.facts[..jump], &thunk.facts[jump]);
    let adjusts = setup.iter().any(|fact| {
        fact.arith.is_some_and(|arith| {
            matches!(arith.op, Op::Add | Op::Sub)
                && arith.destination == Some(I::ARGUMENTS[0])
                && arith.source.is(Origin::Argument(0))
        })
    });
    let plain = setup
        .iter()
        .all(|fact| fact.accesses.is_empty() && fact.arith.is_some());
    (adjusts && plain && jump.call.is_some_and(|call| call.tail))
        .then(|| jump.target())
        .flatten()
}

/// `GetAppID` moves `this` to the engine and jumps to the lookup, a leaf
/// that reads through `this`, compares with -1 (the free slot) and returns.
pub(super) fn member_lookup<I: Isa>(code: &[u8], offset: usize) -> Option<Evidence> {
    let target = thunk_target::<I>(code, offset).unwrap_or(offset);
    let body = Body::new::<I>(code, target, LOOKUP_WINDOW)?;
    let into_this = |origin: Option<Origin>| {
        matches!(
            origin,
            Some(Origin::Argument(0) | Origin::ArgumentPlus(0, _))
        )
    };
    let this_read = if target == offset {
        body.any(|fact| fact.loads().any(|load| into_this(load.base.origin)))
    } else {
        // The jump keeps the adjusted `this` in its register.
        body.any(|fact| {
            fact.loads()
                .any(|load| load.base.register == Some(I::ARGUMENTS[0]))
        })
    };
    Some(Evidence::required([
        ("this read", this_read),
        ("leaf", !body.any(Fact::is_call)),
        (
            "free slot compare",
            body.any(|fact| fact.compares_constant(u64::from(u32::MAX))),
        ),
        ("return", body.any(|fact| fact.ret)),
    ]))
}

/// `CUser::RequiresLegacyCDKey(this, app, has_key)` clears `*has_key`
/// at its start, before it can return.
pub(super) fn requires_legacy_cdkey<I: Isa>(code: &[u8], offset: usize) -> Option<Evidence> {
    let body = Body::new::<I>(code, offset, CDKEY_WINDOW)?;
    Some(Evidence::required([(
        "has-key flag cleared",
        body.any(|fact| fact.stores_into_argument(2, 0, 1, Origin::Constant(0))),
    )]))
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;

    use super::*;
    use crate::flow::{Arm64, X86, X86_64};

    fn assemble(
        bits: u32,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Vec<u8> {
        let mut asm = CodeAssembler::new(bits).unwrap();
        build(&mut asm).unwrap();
        asm.assemble(0).unwrap()
    }

    fn complete(evidence: Option<Evidence>) -> bool {
        evidence.is_some_and(|evidence| evidence.is_complete())
    }

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn proxy_wrapper_x64_needs_this_hash_and_call() {
        let wrapper = assemble(64, |a| {
            a.push(rbx)?;
            a.mov(rbx, rdi)?;
            a.mov(dword_ptr(rsp + 8), 0x1556_397E)?;
            a.mov(rdi, qword_ptr(rbx + 8))?;
            a.call(0x1000u64)?;
            a.pop(rbx)?;
            a.ret()
        });
        assert!(complete(proxy_wrapper::<X86_64>(&wrapper, 0)));

        let no_hash = assemble(64, |a| {
            a.mov(rdi, qword_ptr(rdi + 8))?;
            a.mov(esi, 0x10)?;
            a.call(0x1000u64)?;
            a.ret()
        });
        assert!(!complete(proxy_wrapper::<X86_64>(&no_hash, 0)));

        let leaf = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 8))?;
            a.mov(dword_ptr(rsp - 8), 0x1556_397E)?;
            a.ret()
        });
        assert!(!complete(proxy_wrapper::<X86_64>(&leaf, 0)));
    }

    #[test]
    fn proxy_wrapper_x86_reads_this_from_the_stack() {
        let wrapper = assemble(32, |a| {
            a.push(ebx)?;
            a.mov(eax, dword_ptr(esp + 8))?;
            a.mov(dword_ptr(esp - 8), 0x34BC_5CA3)?;
            a.push(dword_ptr(eax + 4))?;
            a.call(0x1000u64)?;
            a.add(esp, 4)?;
            a.pop(ebx)?;
            a.ret()
        });
        assert!(complete(proxy_wrapper::<X86>(&wrapper, 0)));
    }

    #[test]
    fn proxy_wrapper_arm64_needs_this_hash_and_call() {
        // ldr x8, [x0, #8]; movz w1, #0x397e; movk w1, #0x1556, lsl #16;
        // mov x0, x8; bl +0x100; ret
        let wrapper = words(&[
            0xF940_0408,
            0x5287_2FC1,
            0x72A2_AAC1,
            0xAA08_03E0,
            0x9400_0040,
            0xD65F_03C0,
        ]);
        assert!(complete(proxy_wrapper::<Arm64>(&wrapper, 0)));
        // The same without the hash's upper half.
        let no_hash = words(&[
            0xF940_0408,
            0x5287_2FC1,
            0xAA08_03E0,
            0x9400_0040,
            0xD65F_03C0,
        ]);
        assert!(!complete(proxy_wrapper::<Arm64>(&no_hash, 0)));
    }

    #[test]
    fn dlc_installed_reads_both_ids() {
        let x64 = assemble(64, |a| {
            a.cmp(esi, edx)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(complete(dlc_installed::<X86_64>(&x64, 0)));
        let app_only = assemble(64, |a| {
            a.cmp(esi, 0)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(!complete(dlc_installed::<X86_64>(&app_only, 0)));

        let framed = assemble(32, |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.mov(eax, dword_ptr(ebp + 0x10))?;
            a.cmp(dword_ptr(ebp + 0xC), eax)?;
            a.sete(al)?;
            a.pop(ebp)?;
            a.ret()
        });
        assert!(complete(dlc_installed::<X86>(&framed, 0)));
    }

    #[test]
    fn dlc_enabled_clears_the_flag_and_compares_the_ids() {
        let x64 = assemble(64, |a| {
            a.push(rbx)?;
            a.mov(ebx, edx)?;
            a.test(rcx, rcx)?;
            a.mov(rbp, rcx)?;
            a.mov(byte_ptr(rcx), 0)?;
            a.cmp(esi, ebx)?;
            a.pop(rbx)?;
            a.ret()
        });
        assert!(complete(dlc_enabled::<X86_64>(&x64, 0)));
        // IsAppDlcInstalled compares the ids but has no flag to clear.
        let installed = assemble(64, |a| {
            a.cmp(esi, edx)?;
            a.sete(al)?;
            a.ret()
        });
        assert!(!complete(dlc_enabled::<X86_64>(&installed, 0)));

        let framed = assemble(32, |a| {
            a.push(ebp)?;
            a.mov(ebp, esp)?;
            a.push(edi)?;
            a.mov(eax, dword_ptr(ebp + 0x14))?;
            a.mov(edi, dword_ptr(ebp + 0x10))?;
            a.mov(byte_ptr(eax), 0)?;
            a.cmp(dword_ptr(ebp + 0xC), edi)?;
            a.pop(edi)?;
            a.pop(ebp)?;
            a.ret()
        });
        assert!(complete(dlc_enabled::<X86>(&framed, 0)));

        let frameless = assemble(32, |a| {
            a.push(ebx)?;
            a.sub(esp, 0x10)?;
            a.mov(eax, dword_ptr(esp + 0x24))?;
            a.mov(byte_ptr(eax), 0)?;
            a.mov(edx, dword_ptr(esp + 0x1C))?;
            a.cmp(edx, dword_ptr(esp + 0x20))?;
            a.add(esp, 0x10)?;
            a.pop(ebx)?;
            a.ret()
        });
        assert!(complete(dlc_enabled::<X86>(&frameless, 0)));
    }

    #[test]
    fn dlc_gates_on_arm64() {
        // cmp w1, w2; cset w0, eq; ret
        let installed = words(&[0x6B02_003F, 0x1A9F_17E0, 0xD65F_03C0]);
        assert!(complete(dlc_installed::<Arm64>(&installed, 0)));
        assert!(!complete(dlc_enabled::<Arm64>(&installed, 0)));
        // cmp w1, #0; cset w0, eq; ret
        assert!(!complete(dlc_installed::<Arm64>(
            &words(&[0x7100_003F, 0x1A9F_17E0, 0xD65F_03C0]),
            0
        )));
        // strb wzr, [x3]; cmp w1, w2; cset w0, eq; ret
        let enabled = words(&[0x3900_007F, 0x6B02_003F, 0x1A9F_17E0, 0xD65F_03C0]);
        assert!(complete(dlc_enabled::<Arm64>(&enabled, 0)));
    }

    #[test]
    fn member_lookup_x64() {
        let leaf = assemble(64, |a| {
            a.movsxd(rax, dword_ptr(rdi + 0x40))?;
            a.mov(esi, dword_ptr(rdi - 0x200))?;
            a.cmp(eax, -1)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        assert!(complete(member_lookup::<X86_64>(&leaf, 0)));
        let getter = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x40))?;
            a.ret()
        });
        assert!(!complete(member_lookup::<X86_64>(&getter, 0)));
        let calls = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x10))?;
            a.call(0x1000u64)?;
            a.ret()
        });
        assert!(!complete(member_lookup::<X86_64>(&calls, 0)));
        let no_this = assemble(64, |a| {
            a.xor(eax, eax)?;
            a.ret()
        });
        assert!(!complete(member_lookup::<X86_64>(&no_this, 0)));
    }

    #[test]
    fn member_lookup_x86_after_a_push() {
        let direct = assemble(32, |a| {
            a.mov(eax, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(eax + 0x10))?;
            a.cmp(eax, -1)?;
            a.ret()
        });
        assert!(complete(member_lookup::<X86>(&direct, 0)));
        let pushed = assemble(32, |a| {
            a.push(ebx)?;
            a.mov(edx, dword_ptr(esp + 8))?;
            a.mov(eax, dword_ptr(edx + 0xD8))?;
            a.cmp(eax, -1)?;
            a.pop(ebx)?;
            a.ret()
        });
        assert!(complete(member_lookup::<X86>(&pushed, 0)));
    }

    #[test]
    fn member_lookup_arm64_through_a_thunk() {
        // mov x8, #-0x12c8; add x0, x0, x8; b +0x10; nop; nop; nop
        let mut code = vec![
            0x9282_58E8,
            0x8B08_0000,
            0x1400_0004,
            0xD503_201F,
            0xD503_201F,
            0xD503_201F,
        ];
        // ldr w8, [x0, #0x130]; cmn w8, #1; ldr w0, [x8, #0x14]; ret
        let leaf = [0xB941_3008, 0x3100_051F, 0xB940_1500, 0xD65F_03C0];
        code.extend(leaf);
        assert!(complete(member_lookup::<Arm64>(&words(&code), 0)));
        assert!(complete(member_lookup::<Arm64>(&words(&leaf), 0)));
        // ldr w8, [x0, #0x130]; cmn w8, #1; bl; ret
        assert!(!complete(member_lookup::<Arm64>(
            &words(&[0xB941_3008, 0x3100_051F, 0x9400_0000, 0xD65F_03C0]),
            0
        )));
        // ldr w0, [x0, #0x130]; ret
        assert!(!complete(member_lookup::<Arm64>(
            &words(&[0xB941_3000, 0xD65F_03C0]),
            0
        )));
    }
}
