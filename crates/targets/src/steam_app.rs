//! The `CSteamApp` fields the library hooks read and write, checked through
//! the class's own getters: each is a virtual that loads one field and
//! returns it, in the same vtable slot on every platform.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

use crate::arm64::{self, Insn};
use crate::image::{Abi, Arch, Image};

/// A field, the vtable slot of its getter, and its offset in 32-bit and
/// 64-bit images.
struct Field {
    name: &'static str,
    slot: usize,
    offset32: i64,
    offset64: i64,
}

const FIELDS: [Field; 4] = [
    Field {
        name: "app_id",
        slot: 0,
        offset32: 0x0c,
        offset64: 0x10,
    },
    Field {
        name: "app_state_flags",
        slot: 10,
        offset32: 0x1c,
        offset64: 0x20,
    },
    Field {
        name: "ownership_flags",
        slot: 13,
        offset32: 0x18,
        offset64: 0x1c,
    },
    Field {
        name: "purchased_time",
        slot: 75,
        offset32: 0x28,
        offset64: 0x2c,
    },
];

/// The offset of `field` (`app_id`, `app_state_flags`, `ownership_flags` or
/// `purchased_time`) the check expects, in a 64-bit image when `wide`.
pub fn expected_offset(field: &str, wide: bool) -> Option<i64> {
    FIELDS
        .iter()
        .find(|known| known.name == field)
        .map(|known| if wide { known.offset64 } else { known.offset32 })
}

/// Bytes decoded from one getter.
const GETTER_WINDOW: usize = 0x20;

/// Check that the `CSteamApp` getters read the fields at the offsets the
/// hooks use.
pub fn check_layout(image: &Image) -> Result<(), String> {
    let vtable = image.primary_vtable("CSteamApp")?;
    let wide = image.arch() != Arch::X86;
    for field in &FIELDS {
        let expected = if wide { field.offset64 } else { field.offset32 };
        let getter = *vtable
            .slots
            .get(field.slot)
            .ok_or_else(|| format!("CSteamApp has no slot {}", field.slot))?;
        match getter_offset(image, getter) {
            Some(offset) if offset == expected => {}
            Some(offset) => {
                return Err(format!(
                    "CSteamApp::{} is at +0x{offset:x}, not +0x{expected:x}",
                    field.name
                ))
            }
            None => {
                return Err(format!(
                    "CSteamApp slot {} is not a {} getter",
                    field.slot, field.name
                ))
            }
        }
    }
    Ok(())
}

/// The offset a `return this->field;` getter at `address` loads 4 bytes
/// from, through one direct jump at most.
fn getter_offset(image: &Image, address: u64) -> Option<i64> {
    let bytes = image.bytes_from(address, GETTER_WINDOW)?;
    match image.arch() {
        Arch::Arm64 => {
            let word = |index: usize| {
                let at = index * 4;
                Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
            };
            match arm64::decode(word(0)?, address as i64) {
                Insn::B { target } if target as u64 != address => {
                    getter_offset_arm64(image, target as u64)
                }
                _ => getter_offset_arm64(image, address),
            }
        }
        Arch::X86_64 | Arch::X86 => {
            let bits = if image.arch() == Arch::X86 { 32 } else { 64 };
            let first = Decoder::with_ip(bits, bytes, address, DecoderOptions::NONE).decode();
            if first.mnemonic() == Mnemonic::Jmp
                && matches!(
                    first.op0_kind(),
                    OpKind::NearBranch32 | OpKind::NearBranch64
                )
                && first.near_branch_target() != address
            {
                let target = first.near_branch_target();
                return getter_offset_x86(
                    image,
                    bits,
                    image.bytes_from(target, GETTER_WINDOW)?,
                    target,
                );
            }
            getter_offset_x86(image, bits, bytes, address)
        }
    }
}

fn getter_offset_arm64(image: &Image, address: u64) -> Option<i64> {
    let bytes = image.bytes_from(address, 8)?;
    if bytes.len() < 8 {
        return None;
    }
    let word = |index: usize| {
        let at = index * 4;
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or_default())
    };
    match (
        arm64::decode(word(0), address as i64),
        arm64::decode(word(1), address as i64 + 4),
    ) {
        (
            Insn::Load {
                rt: 0,
                rn: 0,
                offset,
                size: 4,
                simd: false,
                ..
            },
            Insn::Ret,
        ) => Some(offset),
        _ => None,
    }
}

/// `mov eax, [this + field]; ret`, with `this` in `rdi` (System V) or `rcx`
/// (Microsoft x64), or first loaded from the stack on i686. A frame-pointer
/// setup and teardown around the load, as Apple clang emits, is skipped.
fn getter_offset_x86(image: &Image, bits: u32, bytes: &[u8], address: u64) -> Option<i64> {
    let mut decoder = Decoder::with_ip(bits, bytes, address, DecoderOptions::NONE);
    let mut this = match (bits, image.abi()) {
        (64, Abi::Msvc) => Some(Register::RCX),
        (64, Abi::Itanium) => Some(Register::RDI),
        _ => None,
    };
    let mut field = None;
    for _ in 0..6 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return None;
        }
        if instruction.flow_control() == FlowControl::Return {
            return field;
        }
        if bits == 64 && crate::x86::trace::is_frame_step(&instruction) {
            continue;
        }
        if instruction.mnemonic() != Mnemonic::Mov
            || instruction.op0_kind() != OpKind::Register
            || instruction.op1_kind() != OpKind::Memory
            || instruction.memory_index() != Register::None
            || field.is_some()
        {
            return None;
        }
        let displacement = i64::from(instruction.memory_displacement32() as i32);
        match (this, instruction.memory_base()) {
            // i686: `this` is the first stack argument.
            (None, Register::ESP) if displacement == 4 => {
                this = Some(instruction.op0_register());
            }
            (Some(base), register)
                if register == base
                    && instruction.op0_register() == Register::EAX
                    && instruction.memory_size().size() == 4 =>
            {
                field = Some(displacement);
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;

    use super::*;

    const CODE: u64 = 0x1000;

    fn assemble(
        bits: u32,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) -> Vec<u8> {
        let mut asm = CodeAssembler::new(bits).unwrap();
        build(&mut asm).unwrap();
        asm.assemble(CODE).unwrap()
    }

    fn offset(arch: Arch, code: &[u8]) -> Option<i64> {
        let image = Image::for_tests(arch, code, CODE, &[], &[CODE]);
        getter_offset(&image, CODE)
    }

    #[test]
    fn reads_x86_getters() {
        let x64 = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x2c))?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86_64, &x64), Some(0x2c));
        let framed = assemble(64, |a| {
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.mov(eax, dword_ptr(rdi + 0x2c))?;
            a.pop(rbp)?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86_64, &framed), Some(0x2c));
        let i686 = assemble(32, |a| {
            a.mov(edx, dword_ptr(esp + 4))?;
            a.mov(eax, dword_ptr(edx + 0x28))?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86, &i686), Some(0x28));
        // Through a jump to a shared copy.
        let jump = assemble(64, |a| {
            let mut shared = a.create_label();
            a.jmp(shared)?;
            a.int3()?;
            a.set_label(&mut shared)?;
            a.mov(eax, dword_ptr(rdi + 0x10))?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86_64, &jump), Some(0x10));
    }

    #[test]
    fn rejects_other_x86_shapes() {
        // Another receiver register.
        let other = assemble(64, |a| {
            a.mov(eax, dword_ptr(rsi + 0x2c))?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86_64, &other), None);
        // A byte field.
        let byte = assemble(64, |a| {
            a.movzx(eax, byte_ptr(rdi + 0x20))?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86_64, &byte), None);
        // More than a load.
        let more = assemble(64, |a| {
            a.mov(eax, dword_ptr(rdi + 0x20))?;
            a.shr(eax, 2)?;
            a.ret()
        });
        assert_eq!(offset(Arch::X86_64, &more), None);
    }

    #[test]
    fn reads_arm64_getters() {
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        // ldr w0, [x0, #0x1c]; ret
        assert_eq!(
            offset(Arch::Arm64, &words(&[0xB940_1C00, 0xD65F_03C0])),
            Some(0x1c)
        );
        // ldrb w0, [x0, #0x16]; ret
        assert_eq!(
            offset(Arch::Arm64, &words(&[0x3940_5800, 0xD65F_03C0])),
            None
        );
        // b +8; nop; ldr w0, [x0, #0x2c]; ret
        assert_eq!(
            offset(
                Arch::Arm64,
                &words(&[0x1400_0002, 0xD503_201F, 0xB940_2C00, 0xD65F_03C0])
            ),
            Some(0x2c)
        );
    }
}
