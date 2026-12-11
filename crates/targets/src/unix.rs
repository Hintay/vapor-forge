//! Recipe evaluation for ELF and Mach-O Steam client images (GCC and clang,
//! Itanium C++ ABI): the [`recipe::Host`] of Linux i686, x86_64 and arm64
//! and of macOS arm64, from a file or from the running process.
//!
//! A located function is only a candidate: the caller checks it with the
//! target's check, which stays authoritative. A recipe may also
//! filter its candidates by that check (`predicate = "validated"`), as
//! several matches of a pattern are settled.

pub mod current_app;
pub mod engine_work_item_site;
pub mod env_writer;
pub mod http;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub mod proxy_abi;
pub mod vtable_scan;

use std::cell::RefCell;

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};

use crate::arm64::{self, Insn};
use crate::flow::{self, Body};
use crate::image::{Arch, Image};
use crate::recipe::{self, Locate, Pick, Table};

/// The predicates, relations and decoders ELF and Mach-O recipes may name.
pub use crate::recipe::vocabulary::ITANIUM as VOCABULARY;
pub use crate::recipe::vocabulary::{API_CALL_RESULT_POSTER, COMPANION_CALLEE, VALIDATED};

/// Checks that an address is the target it names: the target's semantic
/// check.
pub type Check<'c> = &'c dyn Fn(&str, u64) -> Result<(), String>;

/// The address the patterns of a pattern-located target lead to, for the
/// recipes that read it.
pub type PatternAddress<'p> = &'p dyn Fn(&str) -> Result<u64, String>;

/// Bytes of a function traced for the arguments it reads.
const TRACE_WINDOW: usize = 0x400;
/// Bytes of a function searched for the `this` adjustment.
const ADJUST_WINDOW: usize = 0x100;

pub struct Analysis<'i, 'a, 'c> {
    image: &'i Image<'a>,
    check: Check<'c>,
    /// The target whose recipe is being evaluated.
    target: RefCell<String>,
}

impl<'i, 'a, 'c> Analysis<'i, 'a, 'c> {
    pub fn new(image: &'i Image<'a>, check: Check<'c>) -> Self {
        Self {
            image,
            check,
            target: RefCell::default(),
        }
    }

    /// The code of `function` up to the end of the code segment, with its
    /// offset in the segment.
    fn code_at(&self, function: u64) -> Option<(&'a [u8], usize)> {
        let code = self.image.code();
        Some((code.bytes, code.offset(function)?))
    }

    /// The functions other than `without_posting` that call the lookup
    /// `without_posting` calls first.
    fn api_call_result_posters(&self, without_posting: u64) -> Result<Vec<u64>, String> {
        let end = self
            .image
            .function_end(without_posting)
            .ok_or_else(|| format!("0x{without_posting:x} has no bounds"))?;
        let &(_, lookup) = self
            .image
            .calls_in(without_posting, end)
            .first()
            .ok_or("the function makes no direct call")?;
        Ok(self
            .image
            .callers(lookup)
            .into_iter()
            .filter(|&caller| caller != without_posting)
            .collect())
    }

    /// The functions other than `function` that its callers call and no
    /// other function does.
    fn companion_callees(&self, function: u64) -> Vec<u64> {
        let callers = self.image.callers(function);
        let mut seen = std::collections::HashSet::new();
        let mut companions: Vec<u64> = Vec::new();
        for &caller in &callers {
            for callee in self.image.callees(caller) {
                // Shared helpers have many call sites: stop at the first one
                // outside `callers` instead of resolving them all.
                if callee != function
                    && seen.insert(callee)
                    && self.image.call_sites(callee).all(|site| {
                        self.image
                            .function_containing(site)
                            .is_none_or(|other| callers.binary_search(&other).is_ok())
                    })
                {
                    companions.push(callee);
                }
            }
        }
        companions
    }

    /// The body of `function` as the recipes read it.
    fn body(&self, function: u64) -> Option<Body> {
        let (bytes, offset) = self.code_at(function)?;
        match self.image.arch() {
            Arch::X86 => Body::new::<flow::X86>(bytes, offset, TRACE_WINDOW),
            Arch::X86_64 => Body::new::<flow::X86_64>(bytes, offset, TRACE_WINDOW),
            Arch::Arm64 => Body::new::<flow::Arm64>(bytes, offset, TRACE_WINDOW),
        }
    }
}

impl<'a> recipe::Host<'a> for Analysis<'_, 'a, '_> {
    fn image(&self) -> &Image<'a> {
        self.image
    }

    fn reads_args(&self, function: u64, arguments: &[u8]) -> bool {
        self.body(function)
            .is_some_and(|body| arguments.iter().all(|&argument| body.reads(argument)))
    }

    fn adjusts_this(&self, function: u64, subobject: u64) -> bool {
        let Some((bytes, offset)) = self.code_at(function) else {
            return false;
        };
        let window = &bytes[offset..bytes.len().min(offset + ADJUST_WINDOW)];
        match self.image.arch() {
            Arch::Arm64 => {
                // `sub x0, x0, #subobject`, or the offset built in a scratch
                // register first when it does not fit the immediate:
                // subtracted (GCC) or added negated (clang).
                let insns: Vec<Insn> = window
                    .chunks_exact(4)
                    .map(|chunk| {
                        arm64::decode(u32::from_le_bytes(chunk.try_into().unwrap_or_default()), 0)
                    })
                    .collect();
                let scratch = |index: usize, register: u8| {
                    insns[..index]
                        .iter()
                        .rev()
                        .find(|earlier| {
                            earlier
                                .written()
                                .into_iter()
                                .flatten()
                                .any(|rd| rd == register)
                        })
                        .and_then(|earlier| match *earlier {
                            Insn::MovImm { value, .. } => Some(value),
                            _ => None,
                        })
                };
                insns.iter().enumerate().any(|(index, insn)| match *insn {
                    Insn::SubImm { rd: 0, rn: 0, imm } => imm == subobject,
                    Insn::SubReg {
                        rd: 0,
                        rn: 0,
                        rm,
                        shift: 0,
                    } => scratch(index, rm) == Some(subobject),
                    Insn::AddReg {
                        rd: 0,
                        rn: 0,
                        rm,
                        shift: 0,
                    } => scratch(index, rm) == Some(subobject.wrapping_neg()),
                    _ => false,
                })
            }
            arch => {
                let bits = if arch == Arch::X86 { 32 } else { 64 };
                let negated = -(subobject as i64);
                Decoder::with_ip(bits, window, function, DecoderOptions::NONE)
                    .into_iter()
                    .take_while(|instruction| !instruction.is_invalid())
                    .any(|instruction| {
                        let this = match bits {
                            64 => {
                                instruction.op0_kind() == OpKind::Register
                                    && instruction.op0_register() == Register::RDI
                            }
                            _ => {
                                instruction.op0_kind() == OpKind::Memory
                                    && instruction.memory_base() == Register::ESP
                                    && instruction.memory_displacement32() == 4
                            }
                        };
                        let immediate = instruction.op_count() == 2
                            && matches!(
                                instruction.op1_kind(),
                                OpKind::Immediate8to32
                                    | OpKind::Immediate32
                                    | OpKind::Immediate8to64
                                    | OpKind::Immediate32to64
                            );
                        let moved = match instruction.mnemonic() {
                            Mnemonic::Sub if immediate => {
                                instruction.immediate(1) as i64 == subobject as i64
                            }
                            Mnemonic::Add if immediate => {
                                instruction.immediate(1) as i64 == negated
                            }
                            Mnemonic::Lea => {
                                instruction.memory_displacement64() as i64 == negated
                                    && instruction.memory_base() == Register::RDI
                            }
                            _ => false,
                        };
                        this && moved
                    })
            }
        }
    }

    fn predicate(&self, name: &str, function: u64) -> bool {
        match name {
            VALIDATED => (self.check)(&self.target.borrow(), function).is_ok(),
            _ => false,
        }
    }

    fn relation(
        &self,
        name: &str,
        function: u64,
        _subobject: Option<u64>,
    ) -> Result<Vec<u64>, String> {
        match name {
            API_CALL_RESULT_POSTER => self.api_call_result_posters(function),
            COMPANION_CALLEE => Ok(self.companion_callees(function)),
            _ => Err(format!("unknown relation {name:?}")),
        }
    }
}

/// The address each recipe of `module` in `table` locates, in dependency
/// order, and the address `patterns` gives each pattern-located target a
/// recipe reads. Every address must pass `check`, the target's semantic
/// check; a target that fails it is unresolved, and so is every target
/// reading it.
pub fn locate(
    image: &Image<'_>,
    table: &Table,
    module: &str,
    check: Check<'_>,
    patterns: PatternAddress<'_>,
) -> Vec<(String, Result<u64, String>)> {
    let analysis = Analysis::new(image, check);
    let entries: Vec<_> = table
        .entries()
        .iter()
        .filter(|entry| entry.module == module)
        .collect();
    let mut located: Vec<(String, Result<u64, String>)> = Vec::new();
    for entry in &entries {
        let read = || {
            entries
                .iter()
                .any(|other| other.locate.dependencies().contains(&entry.name.as_str()))
        };
        let recipe = match &entry.locate {
            Locate::Recipe(recipe) => recipe,
            Locate::Pattern if read() => {
                let result = patterns(&entry.name).and_then(|address| {
                    check(&entry.name, address)
                        .map_err(|error| format!("0x{address:x}: {error}"))?;
                    Ok(address)
                });
                located.push((entry.name.clone(), result));
                continue;
            }
            Locate::Pattern | Locate::Decoder { .. } => continue,
        };
        analysis.target.replace(entry.name.clone());
        let resolved = |name: &str| match located.iter().find(|(target, _)| target == name) {
            Some((_, Ok(address))) => Ok(*address),
            Some((_, Err(_))) => Err(format!("{name} is unresolved")),
            None => Err(format!("{name} is not declared")),
        };
        let result = recipe::evaluate(&analysis, recipe, &resolved).and_then(|address| {
            check(&entry.name, address).map_err(|error| format!("0x{address:x}: {error}"))?;
            Ok(address)
        });
        located.push((entry.name.clone(), result));
    }
    located
}

/// For each target of `module` whose recipe picks the lowest of
/// interchangeable copies, as `located` resolves it: the number of copies,
/// each code-equivalent to the located one, or the first that is not. An
/// offline check; the runtime takes the lowest copy as it is.
pub fn check_copies(
    image: &Image<'_>,
    table: &Table,
    module: &str,
    check: Check<'_>,
    located: &[(String, Result<u64, String>)],
) -> Vec<(String, Result<usize, String>)> {
    let analysis = Analysis::new(image, check);
    let resolved = |name: &str| match located.iter().find(|(target, _)| target == name) {
        Some((_, Ok(address))) => Ok(*address),
        Some((_, Err(_))) => Err(format!("{name} is unresolved")),
        None => Err(format!("{name} is not declared")),
    };
    let mut copies = Vec::new();
    for entry in table
        .entries()
        .iter()
        .filter(|entry| entry.module == module)
    {
        let Locate::Recipe(recipe) = &entry.locate else {
            continue;
        };
        if recipe.pick != Pick::Lowest {
            continue;
        }
        let Ok(chosen) = resolved(&entry.name) else {
            continue;
        };
        analysis.target.replace(entry.name.clone());
        copies.push((
            entry.name.clone(),
            recipe::check_copies(&analysis, recipe, chosen, &resolved),
        ));
    }
    copies
}

/// For each recipe target of `module` that locates an interface
/// implementation as it is: the offset from the class object to the `this`
/// that implementation receives.
pub fn receivers(image: &Image<'_>, table: &Table, module: &str) -> Vec<(String, u64)> {
    table
        .entries()
        .iter()
        .filter(|entry| entry.module == module)
        .filter_map(|entry| match &entry.locate {
            Locate::Recipe(recipe) => {
                recipe::receiver(image, recipe).map(|receiver| (entry.name.clone(), receiver))
            }
            _ => None,
        })
        .collect()
}

/// What the recipes of `module` in `table` locate in the image file `data`,
/// as scan report entries with offsets into `code`, the image's scanned code.
/// `patterns` gives the address of a pattern-located target a recipe reads.
/// Each address must pass the target's check for `platform`, and copies
/// a `lowest` pick chooses among must be code-equivalent; `match_count`
/// counts them.
pub fn scan_recipes(
    module: &str,
    data: &[u8],
    code: &crate::scan::CodeView<'_>,
    platform: crate::registry::Architecture,
    table: &Table,
    patterns: PatternAddress<'_>,
) -> Result<Vec<crate::scan::PatternScanEntry>, String> {
    use crate::scan::{PatternScanEntry, PatternScanStatus};

    if !table
        .entries()
        .iter()
        .any(|entry| entry.module == module && matches!(entry.locate, Locate::Recipe(_)))
    {
        return Ok(Vec::new());
    }
    let image = Image::parse(data)?;
    let offset = |address: u64| {
        address
            .checked_sub(code.vaddr)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|&offset| offset < code.bytes.len())
    };
    let check = |name: &str, address: u64| {
        let offset = offset(address).ok_or("outside the scanned code")?;
        crate::checks::check(
            crate::checks::Site::new(module, platform, table),
            name,
            code.bytes,
            offset,
        )?;
        crate::identity::check(&image, module, name, address).map(drop)
    };
    let located = locate(&image, table, module, &check, patterns);
    let copies = check_copies(&image, table, module, &check, &located);
    let by_recipe = |name: &str| {
        table
            .get(module, name)
            .is_some_and(|entry| matches!(entry.locate, Locate::Recipe(_)))
    };
    Ok(located
        .into_iter()
        .filter(|(name, _)| by_recipe(name))
        .map(|(name, result)| {
            let counted = copies
                .iter()
                .find(|(target, _)| *target == name)
                .map_or(Ok(1), |(_, counted)| counted.clone());
            let located = result.and_then(|address| {
                let offset =
                    offset(address).ok_or_else(|| format!("0x{address:x} is outside the code"))?;
                Ok((offset, counted?))
            });
            PatternScanEntry {
                name,
                status: match located {
                    Ok(_) => PatternScanStatus::Ok,
                    Err(_) => PatternScanStatus::Fail,
                },
                match_count: located.as_ref().map_or(0, |&(_, copies)| copies),
                target_offset: located.as_ref().ok().map(|&(offset, _)| offset),
                variant_index: 0,
                variant_count: 1,
                error: located.err(),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;
    use iced_x86::BlockEncoderOptions;

    use super::*;
    use crate::recipe::syntax::parse_locate;
    use crate::recipe::Entry;

    const BASE: u64 = 0x1000;

    /// Two functions loading "Scope", and one calling the second.
    fn sample() -> (Vec<u8>, Vec<u64>) {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut labels: Vec<CodeLabel> = (0..4).map(|_| a.create_label()).collect();
        let [first, second, caller, scope] = labels.as_mut_slice() else {
            unreachable!()
        };
        a.set_label(first).unwrap();
        a.lea(rax, ptr(*scope)).unwrap();
        a.ret().unwrap();
        a.set_label(second).unwrap();
        a.lea(rcx, ptr(*scope)).unwrap();
        a.mov(rax, rdi).unwrap();
        a.ret().unwrap();
        a.set_label(caller).unwrap();
        a.call(*second).unwrap();
        a.ret().unwrap();
        a.set_label(scope).unwrap();
        a.db(b"Scope\0").unwrap();
        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let at = labels
            .iter()
            .map(|label| result.label_ip(label).unwrap())
            .collect();
        (result.inner.code_buffer, at)
    }

    fn table(entries: &[(&str, &str)]) -> Table {
        let entries = entries
            .iter()
            .map(|&(name, locate)| Entry {
                module: "steamclient".to_owned(),
                name: name.to_owned(),
                locate: parse_locate(locate).unwrap(),
                check: Default::default(),
            })
            .collect();
        Table::new(entries, &VOCABULARY).unwrap()
    }

    #[test]
    fn the_check_settles_candidates_and_checks_every_target() {
        let (code, at) = sample();
        let image = Image::x86_64_for_tests(&code, BASE, &[], &at[..3]);
        let table = table(&[
            ("Any", r#"{ string_ref = "Scope" }"#),
            (
                "Checked",
                r#"{ string_ref = "Scope", predicate = "validated" }"#,
            ),
            ("Caller", r#"{ calls = "Checked" }"#),
            (
                "Rejected",
                r#"{ calls = "Checked", predicate = "validated" }"#,
            ),
        ]);
        // The check accepts the second loader and, for "Caller", the
        // function calling it.
        let check = |name: &str, address: u64| match (name, address) {
            ("Checked", address) if address == at[1] => Ok(()),
            ("Caller", address) if address == at[2] => Ok(()),
            _ => Err("missing evidence".to_owned()),
        };
        let no_patterns = |name: &str| Err(format!("{name} has no pattern"));
        let located = locate(&image, &table, "steamclient", &check, &no_patterns);
        let result = |name: &str| {
            located
                .iter()
                .find(|(target, _)| target == name)
                .map(|(_, result)| result.clone())
                .unwrap()
        };
        assert!(result("Any").unwrap_err().contains("2 candidates"));
        assert_eq!(result("Checked"), Ok(at[1]));
        assert_eq!(result("Caller"), Ok(at[2]));
        assert!(result("Rejected").unwrap_err().contains("no candidate"));
        assert!(locate(&image, &table, "steamui", &check, &no_patterns).is_empty());
    }

    #[test]
    fn recipes_read_the_address_a_pattern_locates() {
        let (code, at) = sample();
        let image = Image::x86_64_for_tests(&code, BASE, &[], &at[..3]);
        let mut entries: Vec<Entry> = [("Caller", r#"{ calls = "Pinned" }"#)]
            .iter()
            .map(|&(name, locate)| Entry {
                module: "steamclient".to_owned(),
                name: name.to_owned(),
                locate: parse_locate(locate).unwrap(),
                check: Default::default(),
            })
            .collect();
        entries.push(Entry {
            module: "steamclient".to_owned(),
            name: "Pinned".to_owned(),
            locate: Locate::Pattern,
            check: Default::default(),
        });
        let table = Table::new(entries, &VOCABULARY).unwrap();
        let check = |_: &str, _: u64| Ok(());
        let patterns = |name: &str| match name {
            "Pinned" => Ok(at[1]),
            _ => Err(format!("{name} has no pattern")),
        };
        let located = locate(&image, &table, "steamclient", &check, &patterns);
        assert_eq!(
            located,
            [
                ("Pinned".to_owned(), Ok(at[1])),
                ("Caller".to_owned(), Ok(at[2]))
            ]
        );
        // The pattern's address passes the target's check too.
        let check = |name: &str, _: u64| match name {
            "Pinned" => Err("missing evidence".to_owned()),
            _ => Ok(()),
        };
        let located = locate(&image, &table, "steamclient", &check, &patterns);
        assert!(located[0].1.is_err());
        assert!(located[1]
            .1
            .as_ref()
            .unwrap_err()
            .contains("Pinned is unresolved"));
    }

    /// Functions calling the given labels in order, each ending in `ret`,
    /// laid out one after another; returns the code and each function's
    /// address.
    fn functions(calls: &[&[usize]]) -> (Vec<u8>, Vec<u64>) {
        let mut a = CodeAssembler::new(64).unwrap();
        let mut labels: Vec<CodeLabel> = calls.iter().map(|_| a.create_label()).collect();
        for (index, callees) in calls.iter().enumerate() {
            a.set_label(&mut labels[index]).unwrap();
            for &callee in *callees {
                a.call(labels[callee]).unwrap();
            }
            a.ret().unwrap();
        }
        let result = a
            .assemble_options(BASE, BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
            .unwrap();
        let at = labels
            .iter()
            .map(|label| result.label_ip(label).unwrap())
            .collect();
        (result.inner.code_buffer, at)
    }

    #[test]
    fn relates_the_result_lookup_to_its_other_callers() {
        // 0 lookup, 1 without posting (calls the lookup first), 2 poster,
        // 3 an unrelated helper.
        let (code, at) = functions(&[&[], &[0, 3], &[3, 0], &[]]);
        let image = Image::x86_64_for_tests(&code, BASE, &[], &at);
        let check = |_: &str, _: u64| Ok(());
        let analysis = Analysis::new(&image, &check);
        use recipe::Host;
        assert_eq!(
            analysis.relation(API_CALL_RESULT_POSTER, at[1], None),
            Ok(vec![at[2]])
        );
        assert!(analysis
            .relation(API_CALL_RESULT_POSTER, at[0], None)
            .is_err());
    }

    #[test]
    fn relates_a_function_to_the_callees_only_its_callers_share() {
        // 0 init, 1 alloc, 2 release; 3 and 4 call alloc, init and release;
        // 5 calls release alone.
        let (code, at) = functions(&[&[], &[], &[], &[1, 0, 2], &[1, 0, 2], &[2]]);
        let image = Image::x86_64_for_tests(&code, BASE, &[], &at);
        let check = |_: &str, _: u64| Ok(());
        let analysis = Analysis::new(&image, &check);
        use recipe::Host;
        assert_eq!(
            analysis.relation(COMPANION_CALLEE, at[0], None),
            Ok(vec![at[1]])
        );
        assert_eq!(analysis.relation(COMPANION_CALLEE, at[5], None), Ok(vec![]));
    }

    #[test]
    fn traces_the_arguments_a_function_reads() {
        let (code, at) = sample();
        let image = Image::x86_64_for_tests(&code, BASE, &[], &at[..3]);
        let check = |_: &str, _: u64| Ok(());
        let analysis = Analysis::new(&image, &check);
        use recipe::Host;
        assert!(analysis.reads_args(at[1], &[0]));
        assert!(!analysis.reads_args(at[0], &[0]));
    }

    /// The arm64 argument registers the function at the start of `code` reads.
    fn arm64_reads(code: &[u8]) -> Vec<u8> {
        let body = Body::new::<flow::Arm64>(code, 0, TRACE_WINDOW).unwrap();
        (0..8).filter(|&argument| body.reads(argument)).collect()
    }

    #[test]
    fn reads_arm64_argument_registers() {
        // ldr w8, [x1]; add x0, x2, #1; ret
        let words = [0xB940_0028u32, 0x9100_0440, 0xD65F_03C0];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(arm64_reads(&code), [1, 2]);
        // mov x0, #1; ret
        let code: Vec<u8> = [0xD280_0020u32, 0xD65F_03C0]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert!(arm64_reads(&code).is_empty());
    }

    #[test]
    fn arm64_this_adjustment_through_a_scratch_register() {
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        // mov x8, #0x2000; sub x0, x0, x8; ret
        let code = words(&[0xD284_0008, 0xCB08_0000, 0xD65F_03C0]);
        let image = Image::for_tests(Arch::Arm64, &code, BASE, &[], &[BASE]);
        let check = |_: &str, _: u64| Ok(());
        let analysis = Analysis::new(&image, &check);
        use recipe::Host;
        assert!(analysis.adjusts_this(BASE, 0x2000));
        assert!(!analysis.adjusts_this(BASE, 0x1000));
        // mov x8, #-0x2000; add x0, x0, x8; ret
        let code = words(&[0x9283_FFE8, 0x8B08_0000, 0xD65F_03C0]);
        let image = Image::for_tests(Arch::Arm64, &code, BASE, &[], &[BASE]);
        let analysis = Analysis::new(&image, &check);
        assert!(analysis.adjusts_this(BASE, 0x2000));
        assert!(!analysis.adjusts_this(BASE, 0x1000));
        // sub x0, x0, #0x10; ret
        let code = words(&[0xD100_4000, 0xD65F_03C0]);
        let image = Image::for_tests(Arch::Arm64, &code, BASE, &[], &[BASE]);
        let analysis = Analysis::new(&image, &check);
        assert!(analysis.adjusts_this(BASE, 0x10));
    }

    #[test]
    fn arm64_reads_past_an_early_return_but_not_through_calls() {
        let assemble = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        // cbz x1, +8; ret; ldr w8, [x2]; ret
        let code = assemble(&[0xB400_0041, 0xD65F_03C0, 0xB940_0048, 0xD65F_03C0]);
        assert_eq!(arm64_reads(&code), [1, 2]);
        // bl +8; ret; ret
        let code = assemble(&[0x9400_0002, 0xD65F_03C0, 0xD65F_03C0]);
        assert!(arm64_reads(&code).is_empty());
    }
}
