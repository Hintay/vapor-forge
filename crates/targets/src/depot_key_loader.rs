//! The calls Steam's depot-key loader makes on its output `CUtlBuffer`.
//!
//! `LoadDepotDecryptionKey(_, depot_id, CUtlBuffer *out)` formats
//! `Software\Valve\Steam\Depots\<id>\DecryptionKey`, ensures `out` can hold
//! [`KEY_CAPACITY`] bytes, reads the config-store value into `out->Base()`
//! and, when something was read, moves the put position to its length. A
//! replacement that serves its own key has to make the same two buffer calls,
//! so their targets are read from the loader itself: the first direct call
//! passed the capacity, and the first direct call after the config-store
//! (indirect) read that is passed a zero seek type.
//!
//! The runtime and the offline scan both decode through here.

use crate::flow::{Arm64, Body, Isa, Origin, X86, X86_64};
use crate::scan::CodeArch;

/// The capacity the loader reserves before reading the key.
pub const KEY_CAPACITY: u32 = 0x80;
/// `CUtlBuffer::SEEK_HEAD`.
pub const SEEK_HEAD: i32 = 0;
const WINDOW: usize = 0x140;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyBufferCalls {
    /// `CUtlBuffer::EnsureCapacity(this, int)`.
    pub ensure_capacity: usize,
    /// `CUtlBuffer::SeekPut(this, SeekType_t, int)`.
    pub seek_put: usize,
}

/// Read the two buffer calls of the loader at `entry`, an address in the
/// code region that starts at `code_base`.
pub fn decode<I: Isa>(
    code_base: usize,
    code: &[u8],
    entry: usize,
) -> Result<KeyBufferCalls, &'static str> {
    let offset = entry
        .checked_sub(code_base)
        .ok_or("loader precedes the code region")?;
    let body = Body::new::<I>(code, offset, WINDOW).ok_or("loader is past the code region")?;
    let mut ensure_capacity = None;
    let mut read = false;
    let mut seek_put = None;
    for fact in body.facts.iter().filter(|fact| fact.is_call()) {
        let Some(target) = fact.target() else {
            read |= ensure_capacity.is_some();
            continue;
        };
        // Both helpers take the output buffer, the loader's third argument.
        let out_buffer = fact.argument(0) == Some(Origin::Argument(2));
        if ensure_capacity.is_none() {
            if out_buffer && fact.constant_argument(1) == Some(u64::from(KEY_CAPACITY)) {
                ensure_capacity = Some(target);
            }
        } else if read && out_buffer && fact.constant_argument(1) == Some(SEEK_HEAD as u64) {
            seek_put = Some(target);
            break;
        }
    }
    let ensure_capacity = ensure_capacity.ok_or("no capacity reservation call")?;
    if !read {
        return Err("no config-store read after the capacity reservation");
    }
    let seek_put = seek_put.ok_or("no put-position call after the read")?;
    if ensure_capacity == seek_put
        || ![ensure_capacity, seek_put]
            .iter()
            .all(|&target| target < code.len())
    {
        return Err("buffer call targets are not distinct code addresses");
    }
    Ok(KeyBufferCalls {
        ensure_capacity: code_base + ensure_capacity,
        seek_put: code_base + seek_put,
    })
}

/// [`decode`] for the instruction set of a Unix build.
pub fn decode_for(
    arch: CodeArch,
    code_base: usize,
    code: &[u8],
    entry: usize,
) -> Result<KeyBufferCalls, &'static str> {
    match arch {
        CodeArch::X86 => decode::<X86>(code_base, code, entry),
        CodeArch::X86_64 => decode::<X86_64>(code_base, code, entry),
        CodeArch::Arm64 => decode::<Arm64>(code_base, code, entry),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::code_asm::*;
    use iced_x86::BlockEncoderOptions;

    const BASE: u64 = 0x10_0000;

    fn decoded(bitness: u32, code: &[u8]) -> Result<KeyBufferCalls, &'static str> {
        match bitness {
            64 => decode::<X86_64>(BASE as usize, code, BASE as usize),
            _ => decode::<X86>(BASE as usize, code, BASE as usize),
        }
    }

    /// The loader body with its helper calls, assembled at `BASE`; the
    /// helpers sit after the body so their addresses are inside the region.
    fn loader64(capacity: i32) -> (Vec<u8>, u64, u64) {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut ensure = a.create_label();
        let mut format = a.create_label();
        let mut seek = a.create_label();
        let mut found = a.create_label();
        a.push(r12).unwrap();
        a.mov(rdi, rdx).unwrap();
        a.push(rbp).unwrap();
        a.mov(ebp, esi).unwrap();
        a.mov(esi, capacity).unwrap();
        a.push(rbx).unwrap();
        a.mov(rbx, rdx).unwrap();
        a.call(ensure).unwrap();
        a.mov(edx, ebp).unwrap();
        a.mov(rdi, rsp).unwrap();
        a.call(format).unwrap();
        a.mov(rcx, qword_ptr(rbx)).unwrap();
        a.mov(r8d, 0x80).unwrap();
        a.mov(esi, 1).unwrap();
        a.mov(rax, qword_ptr(rdi)).unwrap();
        a.call(qword_ptr(rax + 0x30)).unwrap();
        a.mov(edx, eax).unwrap();
        a.test(edx, edx).unwrap();
        a.jne(found).unwrap();
        a.ret().unwrap();
        a.set_label(&mut found).unwrap();
        a.xor(esi, esi).unwrap();
        a.mov(rdi, rbx).unwrap();
        a.call(seek).unwrap();
        a.ret().unwrap();
        a.set_label(&mut ensure).unwrap();
        a.ret().unwrap();
        a.set_label(&mut format).unwrap();
        a.ret().unwrap();
        a.set_label(&mut seek).unwrap();
        a.ret().unwrap();
        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let (ensure, seek) = (
            result.label_ip(&ensure).unwrap(),
            result.label_ip(&seek).unwrap(),
        );
        (result.inner.code_buffer, ensure, seek)
    }

    fn loader32() -> (Vec<u8>, u64, u64) {
        let mut a = CodeAssembler::new(32).unwrap();
        let mut thunk = a.create_label();
        let mut ensure = a.create_label();
        let mut format = a.create_label();
        let mut seek = a.create_label();
        let mut found = a.create_label();
        a.push(edi).unwrap();
        a.push(esi).unwrap();
        a.push(ebx).unwrap();
        a.call(thunk).unwrap();
        a.add(ebx, 0x10_0000).unwrap();
        a.sub(esp, 0x118).unwrap();
        a.mov(esi, dword_ptr(esp + 0x130)).unwrap();
        a.push(0x80).unwrap();
        a.push(esi).unwrap();
        a.call(ensure).unwrap();
        a.push(dword_ptr(esp + 0x128)).unwrap();
        a.call(format).unwrap();
        a.mov(eax, dword_ptr(eax + 0x18)).unwrap();
        a.push(dword_ptr(esi)).unwrap();
        a.call(eax).unwrap();
        a.test(eax, eax).unwrap();
        a.jne(found).unwrap();
        a.ret().unwrap();
        a.set_label(&mut found).unwrap();
        a.push(eax).unwrap();
        a.push(0).unwrap();
        a.push(esi).unwrap();
        a.call(seek).unwrap();
        a.ret().unwrap();
        for label in [&mut thunk, &mut ensure, &mut format, &mut seek] {
            a.set_label(label).unwrap();
            a.ret().unwrap();
        }
        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let (ensure, seek) = (
            result.label_ip(&ensure).unwrap(),
            result.label_ip(&seek).unwrap(),
        );
        (result.inner.code_buffer, ensure, seek)
    }

    #[test]
    fn decodes_both_buffer_calls() {
        for (bitness, (code, ensure, seek)) in [(64, loader64(0x80)), (32, loader32())] {
            assert_eq!(
                decoded(bitness, &code),
                Ok(KeyBufferCalls {
                    ensure_capacity: ensure as usize,
                    seek_put: seek as usize,
                })
            );
        }
    }

    #[test]
    fn rejects_a_loader_without_the_key_capacity() {
        let (code, _, _) = loader64(0x40);
        assert!(decoded(64, &code).is_err());
    }

    #[test]
    fn decodes_both_buffer_calls_on_arm64() {
        let words: [u32; 9] = [
            0xAA02_03F3, // mov x19, x2
            0xAA13_03E0, // mov x0, x19
            0x5280_1001, // mov w1, #0x80
            0x9400_0010, // bl +0x40
            0xD63F_0100, // blr x8
            0xAA13_03E0, // mov x0, x19
            0x5280_0001, // mov w1, #0
            0x9400_0010, // bl +0x40
            0xD65F_03C0, // ret
        ];
        // The helpers are past the body, inside the code region.
        let code = |words: &[u32]| -> Vec<u8> {
            let mut code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            code.resize(0x80, 0);
            code
        };
        assert_eq!(
            decode::<Arm64>(0x1000, &code(&words), 0x1000),
            Ok(KeyBufferCalls {
                ensure_capacity: 0x1000 + 0xC + 0x40,
                seek_put: 0x1000 + 0x1C + 0x40,
            })
        );
        // Without the read in between, no put-position call is accepted.
        let mut words = words;
        words[4] = 0xD503_201F; // nop
        assert!(decode::<Arm64>(0x1000, &code(&words), 0x1000).is_err());
    }
}
