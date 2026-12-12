//! Runtime decode of Steam's own bare-`CWorkItem` post site.
//!
//! `CWebSocketConnection::PostDelayedCloseWorkItem` is the shortest place where
//! Steam allocates a plain `CWorkItem`, fills it in, and hands it to
//! `CWorkThreadPool::AddWorkItem`. Native injection needs the same three
//! build-specific values that site loads, so they are read back from it instead
//! of being pinned to an RVA:
//!
//! * the pointer slot holding the CNet `CWorkThreadPool`, which is the pool that
//!   owns the threads Steam's own network work runs on;
//! * the `CFastTimerCumulativeTimer` vtable, which every work item's embedded
//!   profiling sub-objects point at (their vptrs are normally written by the C++
//!   constructor, and a hand-built item has to write them itself);
//! * the item's allocation size and the non-zero fields its constructor sets,
//!   which is everything a zeroed buffer still needs before Steam sees it.
//!
//! Every value is fail-closed: a decode that does not produce all of them leaves
//! native dispatch disabled rather than posting a half-formed item.
//!
//! The runtime and the offline scan both decode through here, so what the scan
//! reports is what the hooks will use.

use std::collections::HashMap;

use crate::arm64::GotReader;
use crate::flow::{Access, Arm64, Body, Fact, Isa, Op, Origin};
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
use crate::flow::{X86, X86_64};
use crate::scan::CodeArch;

/// Bytes traced from the site. Steam's constructor ends well inside this.
const WINDOW: usize = 0x200;
/// Bytes traced from an out-of-line base constructor.
const CONSTRUCTOR_WINDOW: usize = 0x200;
const MIN_ITEM_SIZE: usize = 0x40;
const MAX_ITEM_SIZE: usize = 0x1000;
/// Steam's work item embeds four cumulative timers. Requiring most of them
/// separates the timer vtable from the item's own vtable, which is stored once.
const MIN_TIMER_VPTRS: usize = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkItemSite {
    /// Pointer slot holding the CNet `CWorkThreadPool`. Dereferenced at post
    /// time, not here: the pool is published after this decode runs.
    pub pool_slot: usize,
    /// `CFastTimerCumulativeTimer` vtable shared by the item's embedded timers.
    pub timer_vtable: usize,
    /// Bytes Steam allocates for one item.
    pub item_size: usize,
    /// Offsets the timer vtable is written to, ascending.
    pub timer_vptr_offsets: Vec<usize>,
    /// The refcount, the one field the constructor initialises to 1. A caller
    /// reference is owned until the item's completion callback releases it.
    pub refcount_offset: usize,
    /// Offsets and widths, at most 8, of the "no value" sentinels set to -1.
    pub sentinel_offsets: Vec<(usize, usize)>,
    /// `CWorkThreadPool::AddWorkItem`, taken from this site's own call. Compared
    /// against the pattern-resolved address so a mis-scan of either is caught.
    pub add_work_item: usize,
}

/// What a store into the item writes.
#[derive(Clone, Copy)]
enum Written {
    /// An image offset: a vtable.
    Pointer(i64),
    Constant(u64),
}

/// [`decode`] for the code of `arch`.
pub fn decode_for(
    arch: CodeArch,
    code_base: usize,
    code: &[u8],
    site: usize,
    got: GotReader<'_>,
) -> Result<WorkItemSite, &'static str> {
    match arch {
        #[cfg(any(feature = "runtime-semantic", feature = "tools"))]
        CodeArch::X86 => decode::<X86>(code_base, code, site, got),
        #[cfg(any(feature = "runtime-semantic", feature = "tools"))]
        CodeArch::X86_64 => decode::<X86_64>(code_base, code, site, got),
        CodeArch::Arm64 => decode::<Arm64>(code_base, code, site, got),
        #[allow(unreachable_patterns)]
        _ => Err("no tracer for this architecture"),
    }
}

/// Decode the post site at `site`, the function's entry. The site allocates
/// the item, fills it in itself or through an out-of-line base constructor
/// that receives it as its first argument, and passes it to `AddWorkItem` as
/// the second argument, after the pool read from its global.
pub fn decode<I: Isa>(
    code_base: usize,
    code: &[u8],
    site: usize,
    got: GotReader<'_>,
) -> Result<WorkItemSite, &'static str> {
    let entry = site
        .checked_sub(code_base)
        .filter(|&entry| entry < code.len())
        .ok_or("site is outside the code region")?;
    let body = Body::new::<I>(code, entry, WINDOW).ok_or("site is outside the code region")?;
    let calls = || body.facts.iter().filter(|fact| fact.is_call());

    // The allocator is the first call given a plausible item size.
    let (allocation, item_size) = calls()
        .find_map(|call| {
            let size = usize::try_from(call.constant_argument(0)?).ok()?;
            (MIN_ITEM_SIZE..=MAX_ITEM_SIZE)
                .contains(&size)
                .then_some((call.offset, size))
        })
        .ok_or("no allocation size at the site")?;
    if item_size % usize::from(I::POINTER) != 0 {
        return Err("implausible work item size");
    }
    let item = Origin::Returned(allocation);

    let mut stores = Vec::new();
    let mut filled = allocation;
    for fact in body.facts.iter().filter(|fact| fact.offset > allocation) {
        for store in fact.stores() {
            if store.base.origin == Some(item) {
                if let Some(written) = written(&body.facts, fact, store, code) {
                    stores.extend(written.into_iter().filter_map(|(at, width, value)| {
                        Some((usize::try_from(store.displacement + at).ok()?, width, value))
                    }));
                    filled = fact.offset;
                }
            }
        }
    }
    // A base constructor the compiler kept out of line fills the item it
    // receives as `this`.
    let constructor = calls().find(|call| {
        call.offset > allocation && call.argument(0) == Some(item) && call.target().is_some()
    });
    if let Some(call) = constructor {
        let target = call.target().ok_or("constructor call has no target")?;
        stores.extend(constructor_stores::<I>(code, target));
        filled = filled.max(call.offset);
    }

    let enqueue = calls()
        .find(|call| call.offset > filled && passes_item::<I>(&body.facts, call, item))
        .ok_or("no enqueue call after the work item is filled in")?;
    let add_work_item = enqueue.target().ok_or("the enqueue call is not direct")?;
    let pool_slot = pool_slot::<I>(&body.facts, enqueue, got)
        .ok_or("no dereferenced pool global at the site")?;

    let pointer = usize::from(I::POINTER);
    let mut pointers: HashMap<i64, Vec<usize>> = HashMap::new();
    let mut ones = Vec::new();
    let mut sentinels = Vec::new();
    for &(field, width, value) in &stores {
        match value {
            Written::Pointer(address) if width == pointer => {
                pointers.entry(address).or_default().push(field)
            }
            // The refcount is read back through an AtomicU32, so a wider
            // store would not be the field this code knows how to release.
            Written::Constant(1) if width == 4 => ones.push(field),
            Written::Constant(value) if width <= 8 && value == all_ones(width) => {
                sentinels.push((field, width))
            }
            _ => {}
        }
    }
    let (timer_vtable, mut timer_vptr_offsets) = pointers
        .into_iter()
        .filter(|(_, fields)| fields.len() >= MIN_TIMER_VPTRS)
        .max_by_key(|(_, fields)| fields.len())
        .ok_or("no repeated vtable store in the work item")?;
    timer_vptr_offsets.sort_unstable();
    timer_vptr_offsets.dedup();
    if timer_vptr_offsets.len() < MIN_TIMER_VPTRS {
        return Err("no repeated vtable store in the work item");
    }
    // Exactly one field is initialised to 1, and it is the refcount. Anything
    // else means the constructor changed shape and the offset is a guess.
    ones.sort_unstable();
    ones.dedup();
    let [refcount_offset] = ones[..] else {
        return Err("the work item has no single field initialised to 1");
    };
    if refcount_offset % 4 != 0 {
        return Err("the refcount field is not 4-byte aligned");
    }
    sentinels.sort_unstable();
    sentinels.dedup();
    if timer_vptr_offsets
        .iter()
        .map(|&offset| (offset, pointer))
        .chain(sentinels.iter().copied())
        .chain(std::iter::once((refcount_offset, 4)))
        .any(|(offset, width)| offset + width > item_size)
    {
        return Err("an initialised field is outside the work item");
    }
    let address = |offset: i64| absolute::<I>(code_base, offset);
    Ok(WorkItemSite {
        pool_slot: address(pool_slot),
        timer_vtable: address(timer_vtable),
        item_size,
        timer_vptr_offsets,
        refcount_offset,
        sentinel_offsets: sentinels,
        add_work_item: address(add_work_item as i64),
    })
}

/// `(field, width, value)` for every store with a known value that the base
/// constructor at `constructor` makes into the object it receives as its
/// first argument, up to its first call.
fn constructor_stores<I: Isa>(code: &[u8], constructor: usize) -> Vec<(usize, usize, Written)> {
    let Some(body) = Body::new::<I>(code, constructor, CONSTRUCTOR_WINDOW) else {
        return Vec::new();
    };
    let mut stores = Vec::new();
    for fact in body.facts.iter().take_while(|fact| fact.call.is_none()) {
        for store in fact.stores() {
            let Some(field) = store.argument_field(0) else {
                continue;
            };
            for (at, width, value) in written(&body.facts, fact, store, code)
                .into_iter()
                .flatten()
            {
                if let Ok(field) = usize::try_from(field + at) {
                    stores.push((field, width, value));
                }
            }
        }
    }
    stores
}

/// What `store` writes, as `(offset into the store, width, value)`: one
/// entry, or two 8-byte halves for a 16-byte vector loaded from the image.
fn written(
    facts: &[Fact],
    fact: &Fact,
    store: &Access,
    code: &[u8],
) -> Option<Vec<(i64, usize, Written)>> {
    let width = usize::from(store.size);
    if store.float {
        let [low, high] = vector_constant(facts, fact, store, code)?;
        return Some(vec![
            (0, 8, Written::Constant(low)),
            (8, 8, Written::Constant(high)),
        ]);
    }
    let value = match store.value.origin? {
        Origin::Address(address) => Written::Pointer(address),
        // A narrow store keeps the low part of a wider constant.
        Origin::Constant(value) => Written::Constant(value & all_ones(width)),
        _ => return None,
    };
    Some(vec![(0, width, value)])
}

/// The 16 bytes a vector store writes, when its register was last loaded
/// from the image with no call in between.
fn vector_constant(facts: &[Fact], fact: &Fact, store: &Access, code: &[u8]) -> Option<[u64; 2]> {
    if store.size != 16 {
        return None;
    }
    let register = store.value.register?;
    let load = facts
        .iter()
        .rev()
        .filter(|earlier| earlier.offset < fact.offset)
        .take_while(|earlier| earlier.call.is_none())
        .find_map(|earlier| {
            earlier
                .loads()
                .find(|load| load.float && load.value.register == Some(register))
        })?;
    if load.size != 16 {
        return None;
    }
    let Some(Origin::Address(address)) = load.address() else {
        return None;
    };
    let at = usize::try_from(address).ok()?;
    let bytes = code.get(at..at.checked_add(16)?)?;
    Some([
        u64::from_le_bytes(bytes[..8].try_into().ok()?),
        u64::from_le_bytes(bytes[8..].try_into().ok()?),
    ])
}

/// Whether `call` passes the item as its second argument. A null check of
/// the new item may join a path that clears the register holding it, so a
/// register the item was moved into counts as the item.
fn passes_item<I: Isa>(facts: &[Fact], call: &Fact, item: Origin) -> bool {
    if call.argument(1) == Some(item) {
        return true;
    }
    let Some(&register) = I::ARGUMENTS.get(1) else {
        return false;
    };
    let Some(copy) = facts
        .iter()
        .rev()
        .filter(|fact| fact.offset < call.offset)
        .find(|fact| fact.writes(register))
        .and_then(|fact| fact.arith)
        .filter(|arith| arith.op == Op::Move && arith.destination == Some(register))
    else {
        return false;
    };
    let Some(holder) = copy.source.register else {
        return false;
    };
    facts.iter().any(|fact| {
        fact.offset < call.offset
            && fact.arith.is_some_and(|arith| {
                arith.op == Op::Move && arith.destination == Some(holder) && arith.source.is(item)
            })
    })
}

/// The global holding the pool the enqueue call is given as its first
/// argument: read straight from the global, or through the GOT entry that
/// points at it.
fn pool_slot<I: Isa>(facts: &[Fact], enqueue: &Fact, got: GotReader<'_>) -> Option<i64> {
    if let Some(Origin::Global(slot)) = enqueue.argument(0) {
        return Some(slot);
    }
    // A pointer loaded from the GOT entry, then dereferenced into the first
    // argument register.
    let register = *I::ARGUMENTS.first()?;
    let load = facts
        .iter()
        .rev()
        .filter(|fact| fact.offset < enqueue.offset)
        .find(|fact| fact.writes(register))?
        .loads()
        .find(|load| load.value.register == Some(register) && load.displacement == 0)?;
    let Some(Origin::Global(entry)) = load.base.origin else {
        return None;
    };
    got(usize::try_from(entry).ok()?).map(|slot| slot as i64)
}

/// An image offset as an address, in the target's pointer width.
fn absolute<I: Isa>(code_base: usize, offset: i64) -> usize {
    let address = code_base.wrapping_add(offset as usize);
    if I::POINTER == 4 {
        address as u32 as usize
    } else {
        address
    }
}

fn all_ones(width: usize) -> u64 {
    if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(
        bitness: u32,
        code_base: usize,
        code: &[u8],
        site: usize,
    ) -> Result<WorkItemSite, &'static str> {
        let arch = if bitness == 64 {
            CodeArch::X86_64
        } else {
            CodeArch::X86
        };
        decode_for(arch, code_base, code, site, &|_| None)
    }
    use iced_x86::code_asm::*;
    use iced_x86::{BlockEncoderOptions, Code, Instruction, MemoryOperand, Register};

    /// Addresses the synthetic sites refer to; only their relations matter.
    const BASE: usize = 0x0200_0000;
    const ALLOCATOR: u64 = 0x0280_0000;
    const ADD_WORK_ITEM: u64 = 0x0280_1000;
    const POOL_SLOT: usize = 0x0300_0040;
    const TIMER_VTABLE: usize = 0x02f0_0100;
    const ITEM_VTABLE: usize = 0x02f0_0800;
    /// The i686 prologue's `add ebx, imm32`; globals are taken relative to the
    /// address it produces.
    const PIC_ADD: i32 = 0x0100_0000;

    struct Site {
        code: Vec<u8>,
        /// Where the decode starts: past the prologue on i686.
        site: usize,
        /// The `AddWorkItem` call.
        enqueue: usize,
    }

    /// What the inlined constructor writes, and so what the decode reads back.
    struct Item {
        size: u32,
        refcount: i32,
        timer_vptrs: [i32; 4],
        /// Offset and width of each field set to -1.
        sentinels: &'static [(i32, usize)],
    }

    const X86_ITEM: Item = Item {
        size: 0xa4,
        refcount: 0x04,
        timer_vptrs: [0x24, 0x3c, 0x54, 0x6c],
        sentinels: &[(0x84, 4), (0x88, 4), (0x98, 4)],
    };
    const X64_ITEM: Item = Item {
        size: 0xd8,
        refcount: 0x08,
        timer_vptrs: [0x30, 0x50, 0x70, 0x90],
        sentinels: &[(0xb0, 8), (0xc8, 4)],
    };
    const X64_LARGER_ITEM: Item = Item {
        size: 0xe8,
        refcount: 0x08,
        timer_vptrs: [0x40, 0x60, 0x80, 0xa0],
        sentinels: &[(0xc0, 8), (0xd8, 4)],
    };

    impl Item {
        fn decoded(&self) -> WorkItemSite {
            WorkItemSite {
                pool_slot: POOL_SLOT,
                timer_vtable: TIMER_VTABLE,
                item_size: self.size as usize,
                timer_vptr_offsets: self.timer_vptrs.map(|offset| offset as usize).to_vec(),
                refcount_offset: self.refcount as usize,
                sentinel_offsets: self
                    .sentinels
                    .iter()
                    .map(|&(offset, width)| (offset as usize, width))
                    .collect(),
                add_work_item: ADD_WORK_ITEM as usize,
            }
        }

        /// Fields after the sentinels: a copied value and a non-sentinel constant.
        fn tail(&self) -> [i32; 2] {
            [self.size as i32 - 0x0c, self.size as i32 - 0x08]
        }
    }

    /// Assemble at `BASE` and return the code with the address of each label.
    fn assemble<const N: usize>(
        bitness: u32,
        build: impl FnOnce(&mut CodeAssembler, &mut [CodeLabel; N]) -> Result<(), IcedError>,
    ) -> (Vec<u8>, [usize; N]) {
        let mut a = CodeAssembler::new(bitness).unwrap();
        let mut labels = [(); N].map(|()| a.create_label());
        build(&mut a, &mut labels).unwrap();
        let result = a
            .assemble_options(
                BASE as u64,
                BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
            )
            .unwrap();
        let ips = labels.map(|label| result.label_ip(&label).unwrap() as usize);
        (result.inner.code_buffer, ips)
    }

    /// `lea reg, [rip + target]` for an absolute target outside the code.
    fn lea_rip(
        a: &mut CodeAssembler,
        register: AsmRegister64,
        target: usize,
    ) -> Result<(), IcedError> {
        a.add_instruction(Instruction::with2(
            Code::Lea_r64_m,
            Register::from(register),
            MemoryOperand::with_base_displ(Register::RIP, target as i64),
        )?)
    }

    /// i686 PIC: a `get_pc_thunk` call in the prologue, the pool passed on the
    /// stack, and the item kept in the allocator's return register throughout.
    fn x86_site() -> Site {
        x86_site_and_entry().0
    }

    /// The i686 site and the entry of the function it is in.
    fn x86_site_and_entry() -> (Site, usize) {
        let item = &X86_ITEM;
        // Globals are addressed from the anchor, which is only known once the
        // prologue is laid out. Every displacement is a full imm32 on both
        // passes, so the layout does not move between them.
        let layout = |anchor: usize| {
            let from_anchor = |address: usize| address.wrapping_sub(anchor) as i32;
            assemble(32, |a, [entry, after_thunk, site, enqueue]| {
                // `__x86.get_pc_thunk.bx`, placed ahead of the function so a
                // truncated body still reaches it.
                let mut thunk = a.create_label();
                let mut exit = a.create_label();
                a.set_label(&mut thunk)?;
                a.mov(ebx, dword_ptr(esp))?;
                a.ret()?;
                a.set_label(entry)?;
                a.push(edi)?;
                a.push(esi)?;
                a.push(ebx)?;
                a.mov(esi, dword_ptr(esp + 0x10))?;
                a.call(thunk)?;
                a.set_label(after_thunk)?;
                a.add(ebx, PIC_ADD)?;
                a.set_label(site)?;
                a.cmp(dword_ptr(esi + 0x10), 2)?;
                a.jne(exit)?;
                a.lea(eax, ptr(ebx + from_anchor(POOL_SLOT)))?;
                a.sub(esp, 0x0c)?;
                a.mov(edi, dword_ptr(eax))?;
                a.push(item.size as i32)?;
                a.call(ALLOCATOR)?;
                a.mov(ecx, dword_ptr(esi + 0x0c))?;
                a.lea(edx, ptr(ebx + from_anchor(TIMER_VTABLE)))?;
                for offset in item.timer_vptrs {
                    a.mov(dword_ptr(eax + offset), edx)?;
                }
                a.mov(dword_ptr(eax + item.refcount), 1)?;
                a.mov(dword_ptr(eax + 0x08), 0)?;
                for &(offset, _) in item.sentinels {
                    a.mov(dword_ptr(eax + offset), -1)?;
                }
                a.lea(edx, ptr(ebx + from_anchor(ITEM_VTABLE)))?;
                a.mov(dword_ptr(eax), edx)?;
                let [copied, constant] = item.tail();
                a.mov(dword_ptr(eax + copied), ecx)?;
                a.mov(dword_ptr(eax + constant), 1000)?;
                a.pop(ecx)?;
                a.pop(esi)?;
                a.push(eax)?;
                a.push(edi)?;
                a.set_label(enqueue)?;
                a.call(ADD_WORK_ITEM)?;
                a.add(esp, 0x10)?;
                a.mov(eax, 1)?;
                a.set_label(&mut exit)?;
                a.pop(ebx)?;
                a.pop(esi)?;
                a.pop(edi)?;
                a.ret()
            })
        };
        let (_, [_, after_thunk, ..]) = layout(0);
        let (code, [entry, _, site, enqueue]) = layout(after_thunk.wrapping_add(PIC_ADD as usize));
        (
            Site {
                code,
                site,
                enqueue,
            },
            entry,
        )
    }

    /// x86_64 with the pool global read before the allocation and parked in a
    /// callee-saved register, entered at the pattern match.
    fn x64_site_pool_first() -> Site {
        let item = &X64_ITEM;
        let (code, [site, enqueue]) = assemble(64, |a, [site, enqueue]| {
            let mut exit = a.create_label();
            a.set_label(site)?;
            a.cmp(dword_ptr(rdi + 0x18), 2)?;
            a.jne(exit)?;
            lea_rip(a, rax, POOL_SLOT)?;
            a.mov(edi, item.size)?;
            a.mov(rbp, qword_ptr(rax))?;
            a.call(ALLOCATOR)?;
            x64_constructor(a, item)?;
            a.mov(rdi, rbp)?;
            a.set_label(enqueue)?;
            a.call(ADD_WORK_ITEM)?;
            a.mov(eax, 1)?;
            a.set_label(&mut exit)?;
            a.ret()
        });
        Site {
            code,
            site,
            enqueue,
        }
    }

    /// x86_64 that reads the pool global only after filling the item in, so no
    /// global load precedes the allocation size; entered at the function start.
    fn x64_site_pool_last() -> Site {
        let item = &X64_LARGER_ITEM;
        let (code, [site, enqueue]) = assemble(64, |a, [site, enqueue]| {
            let mut exit = a.create_label();
            a.set_label(site)?;
            a.push(rbx)?;
            a.cmp(dword_ptr(rdi + 0x10), 2)?;
            a.mov(rbx, rdi)?;
            a.jne(exit)?;
            a.mov(edi, item.size)?;
            a.call(ALLOCATOR)?;
            x64_constructor(a, item)?;
            lea_rip(a, rax, POOL_SLOT)?;
            a.mov(rdi, qword_ptr(rax))?;
            a.set_label(enqueue)?;
            a.call(ADD_WORK_ITEM)?;
            a.mov(eax, 1)?;
            a.set_label(&mut exit)?;
            a.pop(rbx)?;
            a.ret()
        });
        Site {
            code,
            site,
            enqueue,
        }
    }

    /// The inlined constructor: the item moves from rax to rsi, and rax is then
    /// reused for both vtables.
    /// Apple clang: the item stays in RBX, an out-of-line base constructor
    /// fills the timer part, and an unrelated call separates the last store
    /// from the enqueue.
    fn x64_site_outlined_constructor() -> Site {
        let item = &X64_LARGER_ITEM;
        let (code, [site, enqueue]) = assemble(64, |a, [site, enqueue]| {
            let mut exit = a.create_label();
            let mut constructor = a.create_label();
            let mut helper = a.create_label();
            a.set_label(&mut constructor)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.mov(dword_ptr(rdi + item.refcount), 1)?;
            lea_rip(a, rax, TIMER_VTABLE)?;
            for offset in item.timer_vptrs {
                a.mov(qword_ptr(rdi + offset), rax)?;
            }
            for &(offset, width) in item.sentinels {
                match width {
                    8 => a.mov(qword_ptr(rdi + offset), -1)?,
                    _ => a.mov(dword_ptr(rdi + offset), -1)?,
                }
            }
            a.pop(rbp)?;
            a.ret()?;
            a.set_label(&mut helper)?;
            a.ret()?;
            a.set_label(site)?;
            a.push(rbp)?;
            a.mov(rbp, rsp)?;
            a.push(rbx)?;
            a.push(r14)?;
            a.mov(r14, rdi)?;
            a.cmp(dword_ptr(rdi + 0x18), 2)?;
            a.jne(exit)?;
            a.mov(edi, item.size)?;
            a.call(ALLOCATOR)?;
            a.mov(rbx, rax)?;
            a.mov(rdi, rax)?;
            a.call(constructor)?;
            lea_rip(a, rax, ITEM_VTABLE)?;
            a.mov(qword_ptr(rbx), rax)?;
            let [copied, constant] = item.tail();
            a.mov(edx, dword_ptr(r14 + 0x14))?;
            a.mov(dword_ptr(rbx + copied), edx)?;
            a.mov(dword_ptr(rbx + constant), 1000)?;
            a.lea(rdi, ptr(rbp - 0x20))?;
            a.call(helper)?;
            lea_rip(a, rax, POOL_SLOT)?;
            a.mov(rdi, qword_ptr(rax))?;
            a.mov(rsi, rbx)?;
            a.set_label(enqueue)?;
            a.call(ADD_WORK_ITEM)?;
            a.mov(eax, 1)?;
            a.set_label(&mut exit)?;
            a.pop(r14)?;
            a.pop(rbx)?;
            a.pop(rbp)?;
            a.ret()
        });
        Site {
            code,
            site,
            enqueue,
        }
    }

    fn x64_constructor(a: &mut CodeAssembler, item: &Item) -> Result<(), IcedError> {
        a.mov(edx, dword_ptr(rbx + 0x14))?;
        a.mov(rsi, rax)?;
        a.mov(dword_ptr(rax + item.refcount), 1)?;
        a.mov(qword_ptr(rax + 0x10), 0)?;
        a.xor(eax, eax)?;
        a.mov(word_ptr(rsi + 0x22), ax)?;
        lea_rip(a, rax, TIMER_VTABLE)?;
        for offset in item.timer_vptrs {
            a.mov(qword_ptr(rsi + offset), rax)?;
        }
        lea_rip(a, rax, ITEM_VTABLE)?;
        a.mov(qword_ptr(rsi), rax)?;
        for &(offset, width) in item.sentinels {
            match width {
                8 => a.mov(qword_ptr(rsi + offset), -1)?,
                _ => a.mov(dword_ptr(rsi + offset), -1)?,
            }
        }
        let [copied, constant] = item.tail();
        a.mov(dword_ptr(rsi + copied), edx)?;
        a.mov(dword_ptr(rsi + constant), 1000)
    }

    #[test]
    fn decodes_the_i686_site_from_the_function_entry() {
        let (site, entry) = x86_site_and_entry();
        assert_eq!(decoded(32, BASE, &site.code, entry), Ok(X86_ITEM.decoded()));
    }

    #[test]
    fn decodes_the_x86_64_site() {
        let site = x64_site_pool_first();
        assert_eq!(
            decoded(64, BASE, &site.code, site.site),
            Ok(X64_ITEM.decoded())
        );
    }

    #[test]
    fn decodes_the_x86_64_site_with_the_pool_load_after_the_allocation() {
        let site = x64_site_pool_last();
        assert_eq!(
            decoded(64, BASE, &site.code, site.site),
            Ok(X64_LARGER_ITEM.decoded())
        );
    }

    #[test]
    fn decodes_the_x86_64_site_with_an_outlined_constructor() {
        let site = x64_site_outlined_constructor();
        let decoded = decoded(64, BASE, &site.code, site.site);
        assert_eq!(decoded, Ok(X64_LARGER_ITEM.decoded()));
    }

    #[test]
    fn a_truncated_site_fails_closed() {
        for (bitness, site) in [(32, x86_site()), (64, x64_site_pool_first())] {
            let cut = &site.code[..site.enqueue - BASE];
            assert_eq!(
                decoded(bitness, BASE, cut, site.site),
                Err("no enqueue call after the work item is filled in")
            );
        }
    }

    #[test]
    fn a_site_outside_the_code_region_fails_closed() {
        let site = x64_site_pool_first();
        let end = BASE + site.code.len();
        assert!(decoded(64, BASE, &site.code, BASE - 1).is_err());
        assert!(decoded(64, BASE, &site.code, end).is_err());
    }

    #[test]
    fn an_i686_site_entered_past_its_pic_prologue_fails_closed() {
        // Starting past the get_pc_thunk call leaves every global unresolved.
        let site = x86_site();
        let body = &site.code[site.site - BASE..];
        assert_eq!(
            decoded(32, site.site, body, site.site),
            Err("no dereferenced pool global at the site")
        );
    }

    // arm64

    /// `bl` from `from` to `to`.
    fn bl(from: usize, to: usize) -> u32 {
        0x9400_0000 | (((to as i64 - from as i64) / 4) as u32 & 0x03FF_FFFF)
    }

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn reads_an_inline_constructed_item_and_a_got_pool() {
        let mut words = vec![
            0xD280_1D00, // mov x0, #0xe8
            bl(4, 0x200),
            0xAA00_03E1, // mov x1, x0
            0x5280_0034, // mov w20, #1
            0xB900_0834, // str w20, [x1, #8]
            0xB000_0000, // adrp x0, +0x1000
            0x9110_0000, // add x0, x0, #0x400
            0xA904_003F, // stp xzr, x0, [x1, #0x40]
            0xA906_003F, // stp xzr, x0, [x1, #0x60]
            0xA908_003F, // stp xzr, x0, [x1, #0x80]
            0x9280_0005, // mov x5, #-1
            0xB900_D825, // str w5, [x1, #0xd8]
            0xB000_0002, // adrp x2, +0x1000
            0xF940_2442, // ldr x2, [x2, #0x48]
            0xF940_0040, // ldr x0, [x2]
            bl(0x3c, 0x300),
            0xD65F_03C0, // ret
        ];
        words.resize(0x100, 0xD503_201F);
        let got = |entry: usize| (entry == 0x1048).then_some(0x2000);
        let site = decode::<Arm64>(0x10_0000, &bytes(&words), 0x10_0000, &got).unwrap();
        assert_eq!(
            site,
            WorkItemSite {
                pool_slot: 0x10_2000,
                timer_vtable: 0x10_1400,
                item_size: 0xe8,
                timer_vptr_offsets: vec![0x48, 0x68, 0x88],
                refcount_offset: 8,
                sentinel_offsets: vec![(0xd8, 4)],
                add_work_item: 0x10_0300,
            }
        );
    }

    #[test]
    fn reads_the_item_layout_from_the_base_constructor() {
        let mut words = vec![
            0x5280_1D00, // mov w0, #0xe8
            bl(4, 0x200),
            0xAA00_03F4, // mov x20, x0
            bl(12, 0x100),
            0xB000_0008, // adrp x8, +0x1000
            0x9101_E108, // add x8, x8, #0x78
            0xF940_0100, // ldr x0, [x8]
            0xAA14_03E1, // mov x1, x20
            bl(32, 0x300),
            0xD65F_03C0, // ret
        ];
        words.resize(0x40, 0xD503_201F);
        words.extend([
            0x5280_0028, // mov w8, #1
            0xB900_0808, // str w8, [x0, #8]
            0xB000_0008, // adrp x8, +0x1000
            0x9110_0108, // add x8, x8, #0x400
            0xF900_2008, // str x8, [x0, #0x40]
            0xF900_3008, // str x8, [x0, #0x60]
            0xF900_4008, // str x8, [x0, #0x80]
            0x1280_0008, // mov w8, #-1
            0xB900_D808, // str w8, [x0, #0xd8]
            0xD65F_03C0, // ret
        ]);
        words.resize(0x100, 0xD503_201F);
        let site = decode::<Arm64>(0x10_0000, &bytes(&words), 0x10_0000, &|_| None).unwrap();
        assert_eq!(
            site,
            WorkItemSite {
                pool_slot: 0x10_1078,
                timer_vtable: 0x10_1400,
                item_size: 0xe8,
                timer_vptr_offsets: vec![0x40, 0x60, 0x80],
                refcount_offset: 8,
                sentinel_offsets: vec![(0xd8, 4)],
                add_work_item: 0x10_0300,
            }
        );
    }
}
