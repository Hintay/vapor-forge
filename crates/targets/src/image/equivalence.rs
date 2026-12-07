//! Code equivalence of two functions of one image: whether two copies of a
//! template compile to the same code, wherever the linker placed them.
//!
//! The functions are compared instruction by instruction over their extents
//! in the function table. Operands that depend on where the code sits are
//! compared by what they resolve to:
//!
//! - relative branches and calls: a target inside the function by its offset
//!   from the entry, any other by [`Image::equivalent`]'s target rule;
//! - x86-64 RIP-relative operands, i686 operands based on a register holding
//!   the PIC base (and the `add` that forms that base after the program
//!   counter thunk), arm64 `adrp`/`adr` address chains and literal loads: by
//!   the address they form.
//!
//! Two resolved targets agree when they are the same address, functions that
//! are themselves equivalent (to a bounded depth), or C strings with equal
//! contents. Every other operand must be identical.

use std::cell::RefCell;
use std::collections::HashMap;

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

use super::code::PicTracker;
use super::{Arch, Image};
use crate::arm64::{self, Insn};

/// Callees are compared through at most this many calls.
const MAX_DEPTH: usize = 3;
/// Longest C string compared by contents.
const MAX_STRING: usize = 4096;

/// Comparisons of function pairs, memoized for one top-level comparison. A
/// pair under comparison counts as equivalent where it recurs.
struct Comparison<'i, 'a> {
    image: &'i Image<'a>,
    known: RefCell<HashMap<(u64, u64), Result<(), String>>>,
}

impl Image<'_> {
    /// Whether the functions at `first` and `second` are code-equivalent;
    /// otherwise the first instruction that differs.
    pub fn equivalent(&self, first: u64, second: u64) -> Result<(), String> {
        Comparison {
            image: self,
            known: RefCell::default(),
        }
        .functions(first, second, MAX_DEPTH)
    }
}

/// One function's extent.
#[derive(Clone, Copy)]
struct Extent {
    start: u64,
    end: u64,
}

impl Extent {
    fn contains(self, address: u64) -> bool {
        (self.start..self.end).contains(&address)
    }
}

impl Comparison<'_, '_> {
    fn functions(&self, first: u64, second: u64, depth: usize) -> Result<(), String> {
        if first == second {
            return Ok(());
        }
        if let Some(known) = self.known.borrow().get(&(first, second)) {
            return known.clone();
        }
        let extent = |entry: u64| {
            self.image
                .function_end(entry)
                .map(|end| Extent { start: entry, end })
                .ok_or_else(|| format!("0x{entry:x} is not a function entry"))
        };
        let (a, b) = (extent(first)?, extent(second)?);
        self.known.borrow_mut().insert((first, second), Ok(()));
        let result = match self.image.arch {
            Arch::X86 => self.x86(32, a, b, depth),
            Arch::X86_64 => self.x86(64, a, b, depth),
            Arch::Arm64 => self.arm64(a, b, depth),
        };
        self.known
            .borrow_mut()
            .insert((first, second), result.clone());
        result
    }

    /// Whether the resolved targets `first` and `second` agree.
    fn targets(&self, first: u64, second: u64, depth: usize) -> Result<(), String> {
        if first == second {
            return Ok(());
        }
        let entry = |address| self.image.function_containing(address) == Some(address);
        if entry(first) && entry(second) {
            if depth == 0 {
                return Err(format!(
                    "0x{first:x} and 0x{second:x} differ beyond the compared call depth"
                ));
            }
            return self
                .functions(first, second, depth - 1)
                .map_err(|error| format!("0x{first:x} vs 0x{second:x}: {error}"));
        }
        let string = |address| {
            self.image.string_at(address, MAX_STRING).filter(|text| {
                !text.is_empty()
                    && text
                        .chars()
                        .all(|character| !character.is_control() || "\t\n\r".contains(character))
            })
        };
        match (string(first), string(second)) {
            (Some(left), Some(right)) if left == right => Ok(()),
            _ => Err(format!("0x{first:x} and 0x{second:x} differ")),
        }
    }

    /// A branch target: inside each function by its offset from the entry,
    /// outside both by the target rule.
    fn branch(
        &self,
        a: Extent,
        b: Extent,
        first: u64,
        second: u64,
        depth: usize,
    ) -> Result<(), String> {
        match (a.contains(first), b.contains(second)) {
            (true, true) if first - a.start == second - b.start => Ok(()),
            (false, false) => self.targets(first, second, depth),
            _ => Err(format!(
                "branch targets +0x{:x} and +0x{:x} differ",
                first.wrapping_sub(a.start),
                second.wrapping_sub(b.start)
            )),
        }
    }

    fn x86(&self, bits: u32, a: Extent, b: Extent, depth: usize) -> Result<(), String> {
        // The instructions up to the first undecodable bytes (padding after
        // a call that does not return), and those bytes.
        let decode = |extent: Extent| -> Result<(Vec<Instruction>, &[u8]), String> {
            let length = usize::try_from(extent.end - extent.start).unwrap_or(usize::MAX);
            let bytes = self
                .image
                .read(extent.start, length)
                .ok_or_else(|| format!("0x{:x} lies outside the image", extent.start))?;
            let instructions: Vec<Instruction> =
                Decoder::with_ip(bits, bytes, extent.start, DecoderOptions::NONE)
                    .into_iter()
                    .take_while(|instruction| !instruction.is_invalid())
                    .collect();
            let decoded = instructions
                .last()
                .map_or(extent.start, Instruction::next_ip);
            Ok((instructions, &bytes[(decoded - extent.start) as usize..]))
        };
        let ((left, tail_a), (right, tail_b)) = (decode(a)?, decode(b)?);
        let (mut pic_a, mut pic_b) = (PicTracker::new(), PicTracker::new());
        for index in 0..left.len().max(right.len()) {
            let (Some(x), Some(y)) = (left.get(index), right.get(index)) else {
                let at = |list: &[Instruction], extent: Extent| {
                    list.get(index).map_or(extent.end, Instruction::ip)
                };
                return Err(format!(
                    "0x{:x} and 0x{:x}: the functions have {} and {} instructions",
                    at(&left, a),
                    at(&right, b),
                    left.len(),
                    right.len()
                ));
            };
            if bits == 32 {
                pic_a.arrive(x.ip());
                pic_b.arrive(y.ip());
            }
            self.x86_instruction(x, y, (a, &pic_a), (b, &pic_b), depth)
                .map_err(|error| {
                    format!(
                        "0x{:x} {:?} vs 0x{:x} {:?}: {error}",
                        x.ip(),
                        x.mnemonic(),
                        y.ip(),
                        y.mnemonic()
                    )
                })?;
            if bits == 32 {
                pic_a.step(self.image, x);
                pic_b.step(self.image, y);
            }
        }
        match tail_a == tail_b {
            true => Ok(()),
            false => Err(format!(
                "0x{:x} and 0x{:x}: the undecodable tails differ",
                a.end - tail_a.len() as u64,
                b.end - tail_b.len() as u64
            )),
        }
    }

    fn x86_instruction(
        &self,
        x: &Instruction,
        y: &Instruction,
        (a, pic_a): (Extent, &PicTracker),
        (b, pic_b): (Extent, &PicTracker),
        depth: usize,
    ) -> Result<(), String> {
        if x.code() != y.code()
            || x.has_lock_prefix() != y.has_lock_prefix()
            || x.has_rep_prefix() != y.has_rep_prefix()
            || x.has_repne_prefix() != y.has_repne_prefix()
            || x.segment_prefix() != y.segment_prefix()
        {
            return Err("different instructions".to_owned());
        }
        // The PIC base each forms, where a register holds one.
        let based = |pic: &PicTracker, register: Register, offset: u64| {
            pic.value(register)
                .map(|value| u64::from(value.wrapping_add(offset as u32)))
        };
        for operand in 0..x.op_count() {
            let kind = x.op_kind(operand);
            let same = match kind {
                OpKind::Register => x.op_register(operand) == y.op_register(operand),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    self.branch(a, b, x.near_branch_target(), y.near_branch_target(), depth)?;
                    true
                }
                OpKind::FarBranch16 | OpKind::FarBranch32 => {
                    x.far_branch_selector() == y.far_branch_selector()
                        && x.far_branch32() == y.far_branch32()
                }
                OpKind::Immediate8
                | OpKind::Immediate8_2nd
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => {
                    let base = |instruction: &Instruction, pic: &PicTracker| {
                        (instruction.mnemonic() == Mnemonic::Add
                            && operand == 1
                            && instruction.op0_kind() == OpKind::Register)
                            .then(|| {
                                based(pic, instruction.op0_register(), instruction.immediate(1))
                            })
                            .flatten()
                    };
                    match (base(x, pic_a), base(y, pic_b)) {
                        (Some(first), Some(second)) => {
                            self.targets(first, second, depth)?;
                            true
                        }
                        _ => x.immediate(operand) == y.immediate(operand),
                    }
                }
                OpKind::Memory => {
                    let layout = x.memory_segment() == y.memory_segment()
                        && x.memory_base() == y.memory_base()
                        && x.memory_index() == y.memory_index()
                        && x.memory_index_scale() == y.memory_index_scale()
                        && x.memory_size() == y.memory_size();
                    if !layout {
                        false
                    } else if x.is_ip_rel_memory_operand() {
                        self.targets(x.ip_rel_memory_address(), y.ip_rel_memory_address(), depth)?;
                        true
                    } else {
                        let address = |instruction: &Instruction, pic: &PicTracker| {
                            based(
                                pic,
                                instruction.memory_base(),
                                instruction.memory_displacement64(),
                            )
                        };
                        match (address(x, pic_a), address(y, pic_b)) {
                            (Some(first), Some(second)) => {
                                self.targets(first, second, depth)?;
                                true
                            }
                            _ => x.memory_displacement64() == y.memory_displacement64(),
                        }
                    }
                }
                _ => true,
            };
            if !same {
                return Err(format!("operand {operand} differs"));
            }
        }
        Ok(())
    }

    fn arm64(&self, a: Extent, b: Extent, depth: usize) -> Result<(), String> {
        let words = |extent: Extent| -> Result<Vec<u32>, String> {
            let length = usize::try_from(extent.end - extent.start).unwrap_or(usize::MAX);
            let bytes = self
                .image
                .read(extent.start, length)
                .ok_or_else(|| format!("0x{:x} lies outside the image", extent.start))?;
            Ok(bytes
                .chunks_exact(4)
                .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap_or_default()))
                .collect())
        };
        let (left, right) = (words(a)?, words(b)?);
        if left.len() != right.len() {
            let shorter = left.len().min(right.len()) as u64;
            return Err(format!(
                "0x{:x} and 0x{:x}: the functions have {} and {} instructions",
                a.start + 4 * shorter,
                b.start + 4 * shorter,
                left.len(),
                right.len()
            ));
        }
        let mut chains = Chains::default();
        for (index, (&x, &y)) in left.iter().zip(&right).enumerate() {
            let sites = (a.start + 4 * index as u64, b.start + 4 * index as u64);
            self.arm64_instruction(x, y, sites, (a, b), &mut chains, depth)
                .map_err(|error| {
                    format!(
                        "0x{:x} {x:08x} vs 0x{:x} {y:08x}: {error}",
                        sites.0, sites.1
                    )
                })?;
        }
        match chains.unsettled() {
            Some((first, second)) => Err(format!(
                "0x{first:x} vs 0x{second:x}: an address formed here is never used as one"
            )),
            None => Ok(()),
        }
    }

    fn arm64_instruction(
        &self,
        x: u32,
        y: u32,
        (site_a, site_b): (u64, u64),
        (a, b): (Extent, Extent),
        chains: &mut Chains,
        depth: usize,
    ) -> Result<(), String> {
        let same_under = |mask: u32| -> Result<(), String> {
            match x & mask == y & mask {
                true => Ok(()),
                false => Err("different instructions".to_owned()),
            }
        };
        let (insn_x, insn_y) = (
            arm64::decode(x, site_a as i64),
            arm64::decode(y, site_b as i64),
        );
        let rd = (x & 0x1F) as u8;
        let rn = (x >> 5 & 0x1F) as u8;
        // The register an address chain extends, and where it moves to.
        let mut formed = None;
        match (insn_x, insn_y) {
            (
                Insn::B { target: first } | Insn::Bl { target: first },
                Insn::B { target: second } | Insn::Bl { target: second },
            ) => {
                same_under(0xFC00_0000)?;
                self.branch(a, b, first as u64, second as u64, depth)?;
            }
            (Insn::BCond { target: first }, Insn::BCond { target: second })
            | (Insn::Cbz { target: first, .. }, Insn::Cbz { target: second, .. }) => {
                same_under(0xFF00_001F)?;
                self.branch(a, b, first as u64, second as u64, depth)?;
            }
            (Insn::Tbz { target: first, .. }, Insn::Tbz { target: second, .. }) => {
                same_under(0xFFF8_001F)?;
                self.branch(a, b, first as u64, second as u64, depth)?;
            }
            (Insn::Adrp { page: first, .. }, Insn::Adrp { page: second, .. }) => {
                same_under(0x9F00_001F)?;
                formed = Some((rd, (first as u64, second as u64)));
            }
            _ if x & 0x9F00_0000 == 0x1000_0000 => {
                // ADR.
                same_under(0x9F00_001F)?;
                formed = Some((rd, (adr_target(x, site_a), adr_target(y, site_b))));
            }
            _ if x & 0x3B00_0000 == 0x1800_0000 => {
                // LDR (literal): the loaded bytes must agree.
                same_under(0xFF00_001F)?;
                let (first, second) = (literal_target(x, site_a), literal_target(y, site_b));
                let size = literal_size(x);
                let read = |address| self.image.read(address, size);
                if first != second
                    && (size == 0 || read(first).is_none() || read(first) != read(second))
                {
                    return Err(format!("literals 0x{first:x} and 0x{second:x} differ"));
                }
            }
            (
                Insn::AddImm { imm: first, .. } | Insn::SubImm { imm: first, .. },
                Insn::AddImm { imm: second, .. } | Insn::SubImm { imm: second, .. },
            ) if x & 0xBF80_0000 == 0x9100_0000 && chains.tracked(rn).is_some() => {
                // ADD or SUB (immediate), 64-bit and without flags, on an
                // address.
                same_under(0xFF80_03FF)?;
                let (base_a, base_b) = chains.consume(rn).unwrap_or_default();
                let subtract = x & 0x4000_0000 != 0;
                let apply = |base: u64, imm: u64| match subtract {
                    true => base.wrapping_sub(imm),
                    false => base.wrapping_add(imm),
                };
                formed = Some((rd, (apply(base_a, first), apply(base_b, second))));
            }
            _ if x & 0x3B00_0000 == 0x3900_0000 && chains.tracked(rn).is_some() => {
                // A load or store at an unsigned offset from an address.
                same_under(0xFFC0_03FF)?;
                let (base_a, base_b) = chains.consume(rn).unwrap_or_default();
                let offset = |word: u32| {
                    let size = word >> 30;
                    let vector_quad =
                        word & 0x0400_0000 != 0 && word & 0x0080_0000 != 0 && size == 0;
                    let scale = if vector_quad { 4 } else { size };
                    u64::from(word >> 10 & 0xFFF) << scale
                };
                self.targets(
                    base_a.wrapping_add(offset(x)),
                    base_b.wrapping_add(offset(y)),
                    depth,
                )
                .map_err(|error| format!("addresses {error}"))?;
            }
            (Insn::MovReg { rd, rm }, _) if chains.tracked(rm).is_some() => {
                same_under(u32::MAX)?;
                let moved = chains.consume(rm).unwrap_or_default();
                formed = Some((rd, moved));
            }
            _ => same_under(u32::MAX)?,
        }

        let mut written: Vec<u8> = insn_x.written().into_iter().flatten().collect();
        if insn_x.is_call() {
            written.extend((0..19).chain([30]));
        }
        for register in written {
            if formed.is_some_and(|(destination, _)| destination == register) {
                continue;
            }
            chains.clear(register)?;
        }
        if let Some((register, pair)) = formed {
            let settled = self.targets(pair.0, pair.1, depth).is_ok();
            chains.set(register, pair, (site_a, site_b), settled)?;
        }
        Ok(())
    }
}

/// The addresses arm64 registers hold in both functions, from `adrp` or
/// `adr` and the immediates added to them. An address pair that does not
/// agree is unsettled until an instruction extends it or uses it as a base;
/// an unsettled address that is overwritten or left at the end differs.
#[derive(Default)]
struct Chains {
    pairs: [Option<(u64, u64)>; 32],
    unsettled: [Option<(u64, u64)>; 32],
}

impl Chains {
    fn tracked(&self, register: u8) -> Option<(u64, u64)> {
        self.pairs.get(usize::from(register)).copied().flatten()
    }

    /// The address pair in `register`, which is now used.
    fn consume(&mut self, register: u8) -> Option<(u64, u64)> {
        let index = usize::from(register);
        self.unsettled[index] = None;
        self.pairs[index]
    }

    fn clear(&mut self, register: u8) -> Result<(), String> {
        let index = usize::from(register);
        if index >= 31 {
            return Ok(());
        }
        self.pairs[index] = None;
        match self.unsettled[index].take() {
            Some((first, second)) => Err(format!(
                "the address formed at 0x{first:x} vs 0x{second:x} is replaced unused"
            )),
            None => Ok(()),
        }
    }

    fn set(
        &mut self,
        register: u8,
        pair: (u64, u64),
        sites: (u64, u64),
        settled: bool,
    ) -> Result<(), String> {
        let index = usize::from(register);
        if index >= 31 {
            return Ok(());
        }
        self.clear(register)?;
        self.pairs[index] = Some(pair);
        self.unsettled[index] = (!settled).then_some(sites);
        Ok(())
    }

    fn unsettled(&self) -> Option<(u64, u64)> {
        self.unsettled.iter().flatten().next().copied()
    }
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(value) << shift) >> shift
}

/// The address an `adr` at `pc` forms.
fn adr_target(word: u32, pc: u64) -> u64 {
    let immediate = (word >> 3 & 0x1F_FFFC) | (word >> 29 & 3);
    pc.wrapping_add_signed(sign_extend(immediate, 21))
}

/// The address an `ldr` (literal) at `pc` reads.
fn literal_target(word: u32, pc: u64) -> u64 {
    pc.wrapping_add_signed(sign_extend(word >> 5 & 0x7_FFFF, 19) << 2)
}

/// Bytes an `ldr` (literal) reads; 0 for a prefetch.
fn literal_size(word: u32) -> usize {
    let vector = word & 0x0400_0000 != 0;
    match (vector, word >> 30) {
        (false, 0 | 2) | (true, 0) => 4,
        (_, 1) => 8,
        (true, 2) => 16,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;
    use iced_x86::BlockEncoderOptions;

    use super::*;

    const BASE: u64 = 0x1000;

    /// What one copy of the template loads, calls and passes.
    #[derive(Clone, Copy)]
    struct Copy {
        string: usize,
        callee: usize,
        constant: i32,
    }

    /// Copies of the template under test: A and B are equivalent (B reads
    /// another "hello" and calls an equivalent leaf), C passes another
    /// constant, D calls a different leaf and E loads another string.
    const COPIES: [Copy; 5] = [
        Copy {
            string: 0,
            callee: 0,
            constant: 5,
        },
        Copy {
            string: 1,
            callee: 1,
            constant: 5,
        },
        Copy {
            string: 0,
            callee: 0,
            constant: 6,
        },
        Copy {
            string: 0,
            callee: 2,
            constant: 5,
        },
        Copy {
            string: 2,
            callee: 0,
            constant: 5,
        },
    ];
    const STRINGS: [&[u8]; 3] = [b"hello\0", b"hello\0", b"world\0"];
    /// Leaves return these; the first two are equivalent copies.
    const LEAVES: [i32; 3] = [1, 1, 2];

    fn assemble(a: &mut CodeAssembler, labels: &[CodeLabel]) -> (Vec<u8>, Vec<u64>) {
        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let at = labels
            .iter()
            .map(|label| result.label_ip(label).unwrap())
            .collect();
        (result.inner.code_buffer, at)
    }

    /// A and B are equivalent; C, D and E differ first at the instruction
    /// passing the constant, the call and the string load.
    fn check(image: &Image<'_>, copies: &[u64], constant: &str) {
        assert_eq!(image.equivalent(copies[0], copies[1]), Ok(()));
        for (index, mnemonic) in [(2, constant), (3, "Call"), (4, "Lea")] {
            let error = image.equivalent(copies[0], copies[index]).unwrap_err();
            assert!(
                error.contains(&format!("{mnemonic} vs 0x")),
                "copy {index}: {error}"
            );
        }
    }

    /// x86-64: RIP-relative string loads, calls and an internal branch.
    #[test]
    fn x86_64_copies_compare_by_what_they_reference() {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut strings: Vec<CodeLabel> = STRINGS.iter().map(|_| a.create_label()).collect();
        let mut leaves: Vec<CodeLabel> = LEAVES.iter().map(|_| a.create_label()).collect();
        let mut copies: Vec<CodeLabel> = COPIES.iter().map(|_| a.create_label()).collect();
        for (label, text) in strings.iter_mut().zip(STRINGS) {
            a.set_label(label).unwrap();
            a.db(text).unwrap();
        }
        for (label, value) in leaves.iter_mut().zip(LEAVES) {
            a.set_label(label).unwrap();
            a.mov(eax, value).unwrap();
            a.ret().unwrap();
        }
        for (label, copy) in copies.iter_mut().zip(COPIES) {
            let mut skip = a.create_label();
            a.set_label(label).unwrap();
            a.push(rbx).unwrap();
            a.lea(rdi, ptr(strings[copy.string])).unwrap();
            a.mov(esi, copy.constant).unwrap();
            a.test(edi, edi).unwrap();
            a.je(skip).unwrap();
            a.call(leaves[copy.callee]).unwrap();
            a.set_label(&mut skip).unwrap();
            a.pop(rbx).unwrap();
            a.ret().unwrap();
        }
        let functions: Vec<CodeLabel> = leaves.iter().chain(&copies).copied().collect();
        let (code, at) = assemble(&mut a, &functions);
        let image = Image::for_tests(Arch::X86_64, &code, BASE, &[], &at);
        check(&image, &at[LEAVES.len()..], "Mov");
    }

    /// i686: the PIC base each copy forms after the program counter thunk,
    /// and strings loaded relative to it.
    #[test]
    fn i686_copies_compare_by_the_pic_addresses_they_form() {
        const GOT: u64 = 0x0100_0000;
        // Placeholders that keep every immediate and displacement 32 bits
        // wide, so the second pass lays the code out the same.
        let build = |fixups: Option<(&[u64], &[u64])>| {
            let mut a = CodeAssembler::new(32).unwrap();
            let mut strings: Vec<CodeLabel> = STRINGS.iter().map(|_| a.create_label()).collect();
            let mut thunk = a.create_label();
            let mut leaves: Vec<CodeLabel> = LEAVES.iter().map(|_| a.create_label()).collect();
            let mut copies: Vec<CodeLabel> = COPIES.iter().map(|_| a.create_label()).collect();
            let mut bases: Vec<CodeLabel> = COPIES.iter().map(|_| a.create_label()).collect();
            for (label, text) in strings.iter_mut().zip(STRINGS) {
                a.set_label(label).unwrap();
                a.db(text).unwrap();
            }
            a.set_label(&mut thunk).unwrap();
            a.mov(ebx, dword_ptr(esp)).unwrap();
            a.ret().unwrap();
            for (label, value) in leaves.iter_mut().zip(LEAVES) {
                a.set_label(label).unwrap();
                a.mov(eax, value).unwrap();
                a.ret().unwrap();
            }
            for (index, copy) in COPIES.iter().enumerate() {
                let (addend, displacement) = match fixups {
                    Some((bases, strings)) => (
                        GOT.wrapping_sub(bases[index]) as i32,
                        strings[copy.string].wrapping_sub(GOT) as i32,
                    ),
                    None => (0x0100_0000, -0x0100_0000),
                };
                a.set_label(&mut copies[index]).unwrap();
                a.push(ebx).unwrap();
                a.call(thunk).unwrap();
                a.set_label(&mut bases[index]).unwrap();
                a.add(ebx, addend).unwrap();
                a.lea(eax, dword_ptr(ebx + displacement)).unwrap();
                a.push(copy.constant).unwrap();
                a.call(leaves[copy.callee]).unwrap();
                a.add(esp, 4).unwrap();
                a.pop(ebx).unwrap();
                a.ret().unwrap();
            }
            let labels: Vec<CodeLabel> = std::iter::once(thunk)
                .chain(leaves.iter().copied())
                .chain(copies.iter().copied())
                .chain(bases.iter().copied())
                .chain(strings.iter().copied())
                .collect();
            assemble(&mut a, &labels)
        };
        let functions = 1 + LEAVES.len() + COPIES.len();
        let (_, layout) = build(None);
        let (bases, strings) = layout[functions..].split_at(COPIES.len());
        let (code, at) = build(Some((bases, strings)));
        assert_eq!(at, layout);
        let image = Image::for_tests(Arch::X86, &code, BASE, &[], &at[..functions]);
        check(&image, &at[1 + LEAVES.len()..functions], "Push");
    }

    /// arm64: `adrp` and `add` chains to strings from copies on different
    /// pages, calls, and an internal branch.
    #[test]
    fn arm64_copies_compare_by_the_addresses_they_form() {
        const PAGE: u64 = 0x1000;
        const CODE: u64 = 0x10000;
        const DATA: u64 = 0x40000;
        let string_at = |index: usize| DATA + 0x10 * index as u64;
        let adrp = |rd: u32, pc: u64, target: u64| {
            let pages = ((target & !0xFFF) as i64 - (pc & !0xFFF) as i64) >> 12;
            let imm = pages as u32 & 0x1F_FFFF;
            0x9000_0000 | (imm & 3) << 29 | (imm >> 2) << 5 | rd
        };
        let add = |rd: u32, rn: u32, imm: u64| 0x9100_0000 | (imm as u32) << 10 | rn << 5 | rd;
        let movz = |rd: u32, value: i32| 0x5280_0000 | (value as u32) << 5 | rd;
        let branch_link = |pc: u64, target: u64| {
            0x9400_0000 | ((target as i64 - pc as i64) >> 2) as u32 & 0x03FF_FFFF
        };
        let cbz = |rt: u32, offset: u32| 0x3400_0000 | (offset / 4) << 5 | rt;
        const RET: u32 = 0xD65F_03C0;

        let leaf = |index: usize| CODE + PAGE * index as u64;
        let copy_at = |index: usize| CODE + PAGE * (LEAVES.len() + index) as u64;
        let mut words = vec![0u32; (LEAVES.len() + COPIES.len()) * (PAGE as usize / 4)];
        let mut place = |at: u64, body: &[u32]| {
            let index = ((at - CODE) / 4) as usize;
            words[index..index + body.len()].copy_from_slice(body);
        };
        for (index, value) in LEAVES.iter().enumerate() {
            place(leaf(index), &[movz(0, *value), RET]);
        }
        for (index, copy) in COPIES.iter().enumerate() {
            let pc = copy_at(index);
            let string = string_at(copy.string);
            place(
                pc,
                &[
                    adrp(0, pc, string),
                    add(0, 0, string & 0xFFF),
                    movz(1, copy.constant),
                    cbz(1, 8),
                    branch_link(pc + 16, leaf(copy.callee)),
                    RET,
                ],
            );
        }
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut data = vec![0u8; 0x40];
        for (index, text) in STRINGS.iter().enumerate() {
            data[0x10 * index..0x10 * index + text.len()].copy_from_slice(text);
        }
        let starts: Vec<u64> = (0..LEAVES.len())
            .map(leaf)
            .chain((0..COPIES.len()).map(copy_at))
            .collect();
        let image = Image::for_tests(Arch::Arm64, &code, CODE, &[(DATA, &data)], &starts);
        let copies: Vec<u64> = (0..COPIES.len()).map(copy_at).collect();
        assert_eq!(image.equivalent(copies[0], copies[1]), Ok(()));
        let differing = |index: usize| image.equivalent(copies[0], copies[index]).unwrap_err();
        assert!(
            differing(2).contains("different instructions"),
            "{}",
            differing(2)
        );
        assert!(
            differing(3).contains("different instructions"),
            "{}",
            differing(3)
        );
        assert!(differing(4).contains("replaced unused"), "{}", differing(4));
    }
}
