//! A machine-neutral view of a traced function body.
//!
//! Each architecture lowers the instructions its tracer reaches
//! ([`crate::arm64::trace`], [`crate::x86::trace`]) into [`Fact`]s: what an
//! instruction loads, stores, compares, computes and calls, with the
//! provenance of every value involved. Queries over a [`Body`] of facts
//! then read the same on every architecture that lowers into them.

use std::ops::Range;

mod arm64;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
mod x86;

pub use arm64::Arm64;
#[cfg(any(feature = "runtime-semantic", feature = "tools"))]
pub use x86::{Win64, X86, X86_64};

/// Where a value came from, as far as a tracer follows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// Entry argument `n`, in the calling convention's order.
    Argument(u8),
    Constant(u64),
    /// The value returned by the call at this code offset.
    Returned(usize),
    /// Entry argument `n` plus a constant: a pointer into its object.
    ArgumentPlus(u8, u64),
    /// A stack address, in the tracer's stack coordinates.
    Stack(i64),
    /// An image offset: a string, a global or a code location.
    Address(i64),
    /// A 4-byte or pointer-sized value loaded from entry argument `n` plus
    /// an offset: a field of the argument's object.
    Field(u8, u64),
    /// A 4-byte or pointer-sized value loaded from an image offset: a global
    /// variable, or the GOT entry that points at one.
    Global(i64),
    /// A 4-byte or pointer-sized value read by the load at this code offset,
    /// through a base no other origin describes.
    Loaded(usize),
}

impl Origin {
    /// The pointer `by` bytes past this one.
    pub fn plus(self, by: i64) -> Option<Self> {
        match self {
            Self::Argument(_) if by == 0 => Some(self),
            Self::Argument(argument) => Some(Self::ArgumentPlus(argument, by as u64)),
            Self::ArgumentPlus(argument, offset) => {
                Some(Self::ArgumentPlus(argument, offset.wrapping_add(by as u64)))
            }
            Self::Address(address) => Some(Self::Address(address.wrapping_add(by))),
            Self::Stack(offset) => Some(Self::Stack(offset.wrapping_add(by))),
            _ => None,
        }
    }

    /// The offset into entry argument `argument` this pointer names.
    pub fn into_argument(self, argument: u8) -> Option<i64> {
        match self {
            Self::Argument(a) if a == argument => Some(0),
            Self::ArgumentPlus(a, offset) if a == argument => Some(offset as i64),
            _ => None,
        }
    }
}

/// A general register, in the architecture's own numbering.
pub type Reg = u8;

/// A value an instruction reads or writes: the register holding it, if any,
/// and its provenance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Value {
    pub register: Option<Reg>,
    pub origin: Option<Origin>,
}

impl Value {
    pub fn is(&self, origin: Origin) -> bool {
        self.origin == Some(origin)
    }

    pub fn constant(&self) -> Option<u64> {
        match self.origin {
            Some(Origin::Constant(value)) => Some(value),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessKind {
    Load,
    Store,
}

/// The index of an indexed memory operand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Index {
    /// The scale the index is multiplied by, where the encoding gives it.
    pub scale: Option<u8>,
    /// The index's value, when it is a known constant.
    pub constant: Option<u64>,
}

/// One memory access.
#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub kind: AccessKind,
    pub base: Value,
    pub displacement: i64,
    pub index: Option<Index>,
    pub size: u8,
    /// A floating-point or vector register is loaded or stored.
    pub float: bool,
    /// For a load the register written, for a store the value stored.
    pub value: Value,
    /// The displacement from the current stack pointer, for an access
    /// through it.
    pub stack: Option<i64>,
}

impl Access {
    pub fn is_load(&self) -> bool {
        self.kind == AccessKind::Load
    }

    pub fn is_store(&self) -> bool {
        self.kind == AccessKind::Store
    }

    /// The address accessed, when the base and any index are known.
    pub fn address(&self) -> Option<Origin> {
        let index = match self.index {
            None => 0,
            Some(Index {
                constant: Some(value),
                scale,
            }) => (value as i64).wrapping_mul(i64::from(scale.unwrap_or(1))),
            Some(_) => return None,
        };
        self.base
            .origin?
            .plus(self.displacement.wrapping_add(index))
    }

    /// The offset into entry argument `argument` accessed.
    pub fn argument_field(&self, argument: u8) -> Option<i64> {
        self.address()?.into_argument(argument)
    }
}

/// What a comparison or test checks its left value against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Against {
    Constant(u64),
    /// A bit test: a mask, where the encoding gives it.
    Bits(Option<u64>),
    Value(Value),
}

#[derive(Clone, Copy, Debug)]
pub struct Compare {
    pub left: Value,
    pub right: Against,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Op {
    /// A register set to the immediate or copied from the source.
    Move,
    Add,
    Sub,
    And,
    Or,
    Shl,
    Shr,
    /// `width` bits taken from the bit position in the immediate.
    Extract(u8),
    Mul,
    /// `source + (other << n)`.
    ShiftedAdd(u8),
    /// `base + index * scale + immediate`, with `same` when base and index
    /// are one register.
    ScaledIndex {
        scale: u8,
        base: bool,
        same: bool,
    },
}

/// An arithmetic or logic instruction.
#[derive(Clone, Copy, Debug)]
pub struct Arith {
    pub op: Op,
    pub destination: Option<Reg>,
    pub source: Value,
    pub immediate: Option<u64>,
}

/// A transfer of control out of the function's straight line: a call, or a
/// jump that is not conditional.
#[derive(Clone, Copy, Debug)]
pub struct Call {
    /// The target code offset of a direct transfer.
    pub target: Option<usize>,
    /// A jump rather than a call.
    pub tail: bool,
    /// The vtable slot offset a virtual call reads its target from.
    pub slot: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Float {
    /// Double to single precision.
    Narrow,
    /// Single to double precision.
    Widen,
    Compare,
}

/// What one instruction does, with the provenance in effect before it.
#[derive(Clone, Debug, Default)]
pub struct Fact {
    pub offset: usize,
    pub accesses: Vec<Access>,
    pub compare: Option<Compare>,
    pub arith: Option<Arith>,
    pub call: Option<Call>,
    /// What each argument register held.
    pub arguments: [Option<Origin>; 8],
    /// Stack slots holding a known value, in the coordinates of
    /// [`Origin::Stack`].
    pub slots: Vec<(i64, Origin)>,
    /// Entry arguments held in a callee-saved register or a stack slot, as
    /// a bit mask.
    pub kept: u16,
    /// A constant the instruction uses or materializes.
    pub constant: Option<u64>,
    /// An image address the instruction forms, as for a string.
    pub address: Option<i64>,
    pub float: Option<Float>,
    pub byte_swap: bool,
    pub conditional: bool,
    pub ret: bool,
    /// What a return hands back: the return register's value at `ret`.
    pub result: Option<Origin>,
    /// Frame-pointer setup or teardown.
    pub frame: bool,
    /// Registers the instruction overwrites.
    pub writes: [Option<Reg>; 3],
}

impl Fact {
    pub fn loads(&self) -> impl Iterator<Item = &Access> {
        self.accesses.iter().filter(|access| access.is_load())
    }

    pub fn stores(&self) -> impl Iterator<Item = &Access> {
        self.accesses.iter().filter(|access| access.is_store())
    }

    /// A call, not a jump.
    pub fn is_call(&self) -> bool {
        self.call.is_some_and(|call| !call.tail)
    }

    /// A direct call, or a direct jump leaving as a tail call.
    pub fn is_direct_transfer(&self) -> bool {
        self.call.is_some_and(|call| call.target.is_some())
    }

    /// A call through a register or memory.
    pub fn is_indirect_call(&self) -> bool {
        self.call
            .is_some_and(|call| !call.tail && call.target.is_none())
    }

    pub fn target(&self) -> Option<usize> {
        self.call?.target
    }

    pub fn virtual_slot(&self) -> Option<i64> {
        self.call.filter(|call| !call.tail)?.slot
    }

    /// What argument position `position` holds before this instruction.
    pub fn argument(&self, position: usize) -> Option<Origin> {
        self.arguments.get(position).copied().flatten()
    }

    pub fn constant_argument(&self, position: usize) -> Option<u64> {
        match self.argument(position) {
            Some(Origin::Constant(value)) => Some(value),
            _ => None,
        }
    }

    /// A call or tail call whose argument `position` holds entry argument
    /// `argument`.
    pub fn passes_argument(&self, position: usize, argument: u8) -> bool {
        self.call.is_some() && self.argument(position) == Some(Origin::Argument(argument))
    }

    pub fn slot(&self, offset: i64) -> Option<Origin> {
        self.slots
            .iter()
            .find(|&&(slot, _)| slot == offset)
            .map(|&(_, origin)| origin)
    }

    /// Whether entry argument `argument` is held in a callee-saved register
    /// or a frame slot here, or stored into one, at any width, by this
    /// instruction.
    pub fn keeps(&self, argument: u8) -> bool {
        (argument < 16 && self.kept & (1 << argument) != 0)
            || self.stores().any(|access| {
                matches!(access.base.origin, Some(Origin::Stack(_)))
                    && access.value.is(Origin::Argument(argument))
            })
    }

    pub fn writes(&self, register: Reg) -> bool {
        self.writes.contains(&Some(register))
    }

    /// A load of `size` bytes at displacement `offset`, through any base.
    pub fn is_load(&self, offset: i64, size: u8) -> bool {
        self.loads()
            .any(|load| !load.float && load.displacement == offset && load.size == size)
    }

    /// The offset of a `size`-byte load from entry argument `argument`.
    pub fn argument_field_load(&self, argument: u8, size: u8) -> Option<i64> {
        self.loads()
            .filter(|load| !load.float && load.size == size)
            .find_map(|load| load.argument_field(argument))
    }

    /// The offset of a `size`-byte store into entry argument `argument`.
    pub fn argument_field_store(&self, argument: u8, size: u8) -> Option<i64> {
        self.stores()
            .filter(|store| !store.float && store.size == size)
            .find_map(|store| store.argument_field(argument))
    }

    pub fn loads_from_argument(&self, argument: u8, offset: i64, size: u8) -> bool {
        self.argument_field_load(argument, size) == Some(offset)
    }

    pub fn stores_to_argument(&self, argument: u8, offset: i64, size: u8) -> bool {
        self.stores().any(|store| {
            !store.float && store.size == size && store.argument_field(argument) == Some(offset)
        })
    }

    /// A store of `value` into entry argument `argument` at `offset`.
    pub fn stores_into_argument(&self, argument: u8, offset: i64, size: u8, value: Origin) -> bool {
        self.stores().any(|store| {
            !store.float
                && store.size == size
                && store.argument_field(argument) == Some(offset)
                && store.value.is(value)
        })
    }

    /// A 32-bit store of the constant -1.
    pub fn stores_minus_one32(&self) -> bool {
        self.stores().any(|store| {
            store.size == 4
                && store
                    .value
                    .constant()
                    .is_some_and(|value| value as u32 == u32::MAX)
        })
    }

    /// The value tested against zero.
    pub fn zero_test(&self) -> Option<Value> {
        match self.compare? {
            Compare {
                left,
                right: Against::Constant(0),
            } => Some(left),
            _ => None,
        }
    }

    /// Whether the instruction tests entry argument `argument` against zero,
    /// whole or through a bit mask (a flag's low byte or bit).
    pub fn tests_argument(&self, argument: u8) -> bool {
        self.compare.is_some_and(|compare| {
            matches!(compare.right, Against::Constant(0) | Against::Bits(_))
                && compare.left.is(Origin::Argument(argument))
        })
    }

    /// A comparison with `value`; a 32-bit constant also matches its
    /// sign-extended form.
    pub fn compares_constant(&self, value: u64) -> bool {
        match self.compare {
            Some(Compare {
                right: Against::Constant(constant),
                ..
            }) => same_constant(constant, value),
            _ => false,
        }
    }

    /// A comparison of `value` against the constant `constant`.
    pub fn compares_with(&self, origin: Origin, constant: u64) -> bool {
        self.compares_constant(constant) && self.compare.is_some_and(|c| c.left.is(origin))
    }

    /// A zero or one comparison, or a bit test: a flag check.
    pub fn is_gate(&self) -> bool {
        self.compares_constant(0)
            || self.compares_constant(1)
            || matches!(
                self.compare,
                Some(Compare {
                    right: Against::Bits(_),
                    ..
                })
            )
    }

    /// A comparison of two values, neither a constant.
    pub fn compares_values(&self) -> Option<(Value, Value)> {
        match self.compare? {
            Compare {
                left,
                right: Against::Value(right),
            } => Some((left, right)),
            _ => None,
        }
    }

    /// A comparison of two values, one of them entry argument `argument`.
    pub fn compares_argument(&self, argument: u8) -> bool {
        self.compares_values().is_some_and(|(left, right)| {
            left.is(Origin::Argument(argument)) || right.is(Origin::Argument(argument))
        })
    }

    /// An arithmetic instruction of kind `op` with the immediate `value`.
    pub fn arith(&self, op: Op, value: u64) -> bool {
        self.arith
            .is_some_and(|arith| arith.op == op && arith.immediate == Some(value))
    }

    /// Whether the instruction subtracts one from its operand.
    pub fn decrements(&self) -> bool {
        self.arith(Op::Sub, 1)
            || self.arith.is_some_and(|arith| {
                arith.op == Op::Add
                    && arith
                        .immediate
                        .is_some_and(|value| value as u32 == u32::MAX)
            })
    }

    /// A left shift by `shift`, alone or folded into an add.
    pub fn shifts_left(&self, shift: u8) -> bool {
        self.arith(Op::Shl, u64::from(shift))
            || self
                .arith
                .is_some_and(|arith| arith.op == Op::ShiftedAdd(shift))
    }
}

/// Whether `constant` as an instruction encodes it is `value`: equal, or
/// the same 32-bit value sign- or zero-extended.
pub fn same_constant(constant: u64, value: u64) -> bool {
    constant == value
        || (value >> 32 == 0
            && constant as u32 == value as u32
            && matches!(constant >> 32, 0 | 0xFFFF_FFFF))
}

/// An architecture that lowers its traced code into facts.
pub trait Isa: 'static {
    /// Instruction alignment in bytes.
    const ALIGN: usize;
    /// Pointer size in bytes.
    const POINTER: u8;
    /// Registers holding the integer arguments, in order.
    const ARGUMENTS: &'static [Reg];
    /// The register a call returns its value in.
    const RETURN: Reg;
    /// Whether a small class such as `CSteamID` is returned through a
    /// hidden pointer passed as argument 0, rather than in [`Self::RETURN`].
    const CLASS_IN_MEMORY: bool = false;
    /// Whether a method returns such a class through a hidden pointer
    /// passed right after `this`, and returns that pointer.
    const RESULT_AFTER_THIS: bool = false;

    /// The facts of every instruction a path from `entry` reaches within
    /// `len` bytes, in address order.
    fn lower(code: &[u8], entry: usize, len: usize) -> Vec<Fact>;

    /// Whether the function at `entry` takes its first arguments in
    /// registers where the platform's default convention passes them on the
    /// stack: GCC's regparm(3) local copies on i386.
    fn regparm(_code: &[u8], _entry: usize) -> bool {
        false
    }

    /// Whether a direct call or jump in `code` targets `offset`.
    fn has_direct_caller(code: &[u8], offset: usize) -> bool;

    /// Whether an instruction decoded straight from `entry` within `len`
    /// bytes may give a fact the constant `value`: what
    /// [`Body::has_constant`] needs, without tracing, so a check can turn
    /// down most candidates cheaply.
    fn mentions_constant(code: &[u8], entry: usize, len: usize, value: u64) -> bool;

    /// Offsets in `code` at or just before an indirect call through one of
    /// the vtable slot offsets `slots`, shortly after a pointer load from a
    /// displacement in `this_field`: the object whose vtable is called, read
    /// from a field. Found from the bytes alone, as where a decoder that
    /// looks for such calls starts tracing.
    fn slot_calls(code: &[u8], slots: &[i64], this_field: Range<i64>) -> Vec<usize>;
}

/// The facts a function entry reaches within a window.
pub struct Body {
    pub facts: Vec<Fact>,
    /// Pointer size in bytes.
    pub pointer: u8,
}

impl Body {
    pub fn new<I: Isa>(code: &[u8], offset: usize, len: usize) -> Option<Self> {
        if !offset.is_multiple_of(I::ALIGN) || offset >= code.len() {
            return None;
        }
        Some(Self {
            facts: I::lower(code, offset, len),
            pointer: I::POINTER,
        })
    }

    /// `wide` in a 64-bit build, `narrow` in a 32-bit one: a layout offset
    /// that follows the pointer size.
    pub fn sized<T>(&self, wide: T, narrow: T) -> T {
        if self.pointer == 8 {
            wide
        } else {
            narrow
        }
    }

    /// The byte offset of vtable slot `index`.
    pub fn vtable_slot(&self, index: i64) -> i64 {
        index * i64::from(self.pointer)
    }

    pub fn any(&self, predicate: impl Fn(&Fact) -> bool) -> bool {
        self.facts.iter().any(predicate)
    }

    /// Whether the body consumes entry argument `argument`: reads it or
    /// through it, compares it, computes from it or keeps it. Passing it on
    /// in the register it arrived in does not count, since a register the
    /// body never touches is indistinguishable from one it forwards.
    pub fn reads(&self, argument: u8) -> bool {
        let from = |value: &Value| {
            value
                .origin
                .is_some_and(|origin| origin.into_argument(argument).is_some())
        };
        self.any(|fact| {
            fact.keeps(argument)
                || fact
                    .accesses
                    .iter()
                    .any(|access| from(&access.base) || from(&access.value))
                || fact.compare.is_some_and(|compare| {
                    from(&compare.left)
                        || matches!(compare.right, Against::Value(right) if from(&right))
                })
                || fact.arith.is_some_and(|arith| from(&arith.source))
        })
    }

    pub fn count(&self, predicate: impl Fn(&Fact) -> bool) -> usize {
        self.facts.iter().filter(|fact| predicate(fact)).count()
    }

    pub fn positions(&self, predicate: impl Fn(&Fact) -> bool) -> std::vec::IntoIter<usize> {
        self.facts
            .iter()
            .enumerate()
            .filter(|(_, fact)| predicate(fact))
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Whether `predicate` holds within `distance` facts after `index`.
    pub fn follows(
        &self,
        index: usize,
        distance: usize,
        predicate: impl Fn(&Fact) -> bool,
    ) -> bool {
        self.facts
            .iter()
            .skip(index + 1)
            .take(distance)
            .any(predicate)
    }

    /// Whether `predicate` holds within `distance` facts before `index`.
    pub fn precedes(
        &self,
        index: usize,
        distance: usize,
        predicate: impl Fn(&Fact) -> bool,
    ) -> bool {
        self.facts[index.saturating_sub(distance)..index]
            .iter()
            .any(predicate)
    }

    /// The facts other than frame-pointer setup and teardown.
    pub fn without_frame(&self) -> impl Iterator<Item = &Fact> {
        self.facts.iter().filter(|fact| !fact.frame)
    }

    /// Whether an instruction uses or materializes `value`.
    pub fn has_constant(&self, value: u64) -> bool {
        self.any(|fact| {
            fact.constant
                .is_some_and(|constant| same_constant(constant, value))
        })
    }

    /// Whether any instruction loads `size` bytes at displacement `offset`.
    pub fn has_load(&self, offset: i64, size: u8) -> bool {
        self.any(|fact| fact.is_load(offset, size))
    }

    /// Whether entry argument `argument` is kept past calls.
    pub fn keeps(&self, argument: u8) -> bool {
        self.any(|fact| fact.keeps(argument))
    }

    pub fn tests_argument(&self, argument: u8) -> bool {
        self.any(|fact| fact.tests_argument(argument))
    }

    /// Whether the value read at `index` is compared with `value`, in the
    /// same instruction or within three after it, or, for a field of an
    /// entry argument, within eight after it through register copies.
    pub fn compared_with(&self, index: usize, value: u64) -> bool {
        let matches = |fact: &Fact| fact.compares_constant(value);
        if matches(&self.facts[index]) || self.follows(index, 3, matches) {
            return true;
        }
        let fields: Vec<Origin> = self.facts[index]
            .loads()
            .filter_map(|load| match load.address()? {
                Origin::Argument(argument) => Some(Origin::Field(argument, 0)),
                Origin::ArgumentPlus(argument, offset) => Some(Origin::Field(argument, offset)),
                _ => None,
            })
            .collect();
        !fields.is_empty()
            && self.follows(index, 8, |fact| {
                matches(fact)
                    && fact
                        .compare
                        .and_then(|compare| compare.left.origin)
                        .is_some_and(|origin| fields.contains(&origin))
            })
    }

    /// Whether the value read at `index` is checked as a flag, in the same
    /// instruction or within `distance` after it.
    pub fn gated(&self, index: usize, distance: usize) -> bool {
        self.facts[index].is_gate() || self.follows(index, distance, Fact::is_gate)
    }

    /// The load that last wrote `register` before `index`, if nothing
    /// overwrote it since.
    pub fn defining_load(&self, index: usize, register: Reg) -> Option<&Access> {
        for fact in self.facts[..index].iter().rev() {
            if let Some(load) = fact
                .loads()
                .find(|load| load.value.register == Some(register))
            {
                return Some(load);
            }
            if fact.writes(register) {
                return None;
            }
        }
        None
    }

    /// The access a compared value comes from: its defining load, or the
    /// instruction's own memory operand.
    fn compared_load(&self, index: usize, value: Value) -> Option<&Access> {
        match value.register {
            Some(register) => self.defining_load(index, register),
            None => self.facts[index].loads().next(),
        }
    }

    /// Whether the value the load at `index` wrote is compared with entry
    /// argument `argument` within `distance` facts, before anything
    /// rewrites it, or the load is itself that comparison.
    pub fn compares_load_with_argument(&self, index: usize, distance: usize, argument: u8) -> bool {
        let load = &self.facts[index];
        if load.compares_argument(argument) {
            return true;
        }
        let Some(loaded) = load.loads().find_map(|load| load.value.register) else {
            return false;
        };
        for fact in self.facts.iter().skip(index + 1).take(distance) {
            if let Some((left, right)) = fact.compares_values() {
                let wanted = Origin::Argument(argument);
                if (left.register == Some(loaded) && right.is(wanted))
                    || (right.register == Some(loaded) && left.is(wanted))
                {
                    return true;
                }
            }
            if fact.writes(loaded) && fact.compare.is_none() {
                return false;
            }
        }
        false
    }

    /// Whether two `size`-byte fields of entry argument `argument` are
    /// compared with each other.
    pub fn compares_argument_fields(&self, argument: u8, size: u8) -> bool {
        self.facts.iter().enumerate().any(|(index, fact)| {
            fact.compares_values().is_some_and(|(left, right)| {
                [left, right].iter().all(|&value| {
                    self.compared_load(index, value).is_some_and(|load| {
                        load.size == size && load.argument_field(argument).is_some()
                    })
                })
            })
        })
    }

    /// The number of distinct byte fields of entry argument `argument` read
    /// and then checked as flags.
    pub fn byte_gates_on_argument(&self, argument: u8) -> usize {
        let mut fields = self
            .positions(|fact| fact.argument_field_load(argument, 1).is_some())
            .filter(|&index| self.gated(index, 3))
            .filter_map(|index| self.facts[index].argument_field_load(argument, 1))
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields.dedup();
        fields.len()
    }

    pub fn byte_gate_on_argument(&self, argument: u8) -> bool {
        self.byte_gates_on_argument(argument) > 0
    }

    /// A 32-bit field of entry argument `argument` compared with `value`.
    pub fn field_compared_on_argument(&self, argument: u8, value: u64) -> bool {
        self.positions(|fact| fact.argument_field_load(argument, 4).is_some())
            .any(|index| self.compared_with(index, value))
    }

    /// The number of distinct pointer fields of entry argument 0 written
    /// with zero (`zero`), or with a value that is not a constant.
    pub fn owner_pointer_stores(&self, zero: bool) -> usize {
        let mut fields = self
            .facts
            .iter()
            .flat_map(|fact| fact.stores())
            .filter(|store| !store.float && store.size == self.pointer)
            .filter(|store| match store.value.origin {
                Some(Origin::Constant(0)) => zero,
                Some(Origin::Constant(_)) => false,
                _ => !zero,
            })
            .filter_map(|store| store.argument_field(0))
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields.dedup();
        fields.len()
    }

    /// The number of distinct pointer fields of entry argument `argument`
    /// read.
    pub fn pointer_fields_read(&self, argument: u8) -> usize {
        let mut fields = self
            .facts
            .iter()
            .filter_map(|fact| fact.argument_field_load(argument, self.pointer))
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields.dedup();
        fields.len()
    }

    /// An add of a constant in `range` to a register other than the stack
    /// pointer, or such a constant moved into a register: a sub-object
    /// offset inside a large owner.
    pub fn adds_field_offset(&self, range: std::ops::Range<u64>) -> bool {
        self.any(|fact| {
            fact.arith.is_some_and(|arith| {
                matches!(arith.op, Op::Add | Op::Move)
                    && arith.immediate.is_some_and(|value| range.contains(&value))
            })
        })
    }

    /// A multiplication by `size`, as a multiply, a stride or a
    /// shift-and-add sequence.
    pub fn scales_by(&self, size: u64) -> bool {
        if self.has_constant(size) || self.any(|fact| fact.arith(Op::Mul, size)) {
            return true;
        }
        if size.is_power_of_two() {
            return self.any(|fact| fact.shifts_left(size.trailing_zeros() as u8));
        }
        // `lea r, [r + k*r]` (or `[8*r]` and a subtraction for 7) and a
        // shift.
        let (factor, shift) = match size {
            0x48 => (9, 3),
            0x50 => (5, 4),
            0x38 => (7, 3),
            0x18 => (3, 3),
            0x30 => (3, 4),
            0x60 => (3, 5),
            _ => return false,
        };
        self.positions(|fact| {
            fact.arith.is_some_and(|arith| match arith.op {
                Op::ScaledIndex { scale, same, .. } => same && scale + 1 == factor,
                _ => false,
            }) || factor == 7
                && fact.arith.is_some_and(|arith| {
                    arith.op
                        == Op::ScaledIndex {
                            scale: 8,
                            base: false,
                            same: false,
                        }
                })
        })
        .any(|index| {
            // The shift, alone or as the scale of an indexed `lea`.
            self.follows(index, 3, |fact| {
                fact.arith(Op::Shl, shift)
                    || fact.arith.is_some_and(|arith| {
                        matches!(arith.op, Op::ScaledIndex { scale, same: false, .. }
                            if u64::from(scale) == 1 << shift)
                    })
            }) || factor == 7
                && self.follows(index, 3, |fact| {
                    fact.arith.is_some_and(|arith| arith.op == Op::Sub)
                })
        })
    }

    /// A `CUtlVector` read off `this`: a 32-bit count at or past 0x800 and,
    /// a pointer and two counts before it, the element pointer, through one
    /// base. Returns the count's offset.
    pub fn vector_count(&self) -> Option<i64> {
        let loads = || self.facts.iter().flat_map(|fact| fact.loads());
        let distance = i64::from(self.pointer) + 8;
        let pointer = |load: &&Access| !load.float && load.size == self.pointer;
        loads().find_map(|count| {
            if count.float || count.size != 4 {
                return None;
            }
            if let Some(field) = count.argument_field(0).filter(|&field| field >= 0x800) {
                if loads()
                    .filter(pointer)
                    .any(|base| base.argument_field(0) == Some(field - distance))
                {
                    return Some(field);
                }
            }
            // Read through another copy of the pointer.
            let register = count.base.register?;
            (count.displacement >= 0x800
                && loads().filter(pointer).any(|base| {
                    base.base.register == Some(register)
                        && base.displacement == count.displacement - distance
                }))
            .then_some(count.displacement)
        })
    }

    /// Whether one base carries `size`-byte stores at every offset of
    /// `stores` and byte accesses at every offset of `accesses`.
    pub fn byte_fields_on_one_base(&self, stores: &[(i64, u8)], accesses: &[i64]) -> bool {
        let all = || self.facts.iter().flat_map(|fact| fact.accesses.iter());
        let same = |a: &Value, b: &Value| {
            (a.origin.is_some() && a.origin == b.origin)
                || (a.register.is_some() && a.register == b.register)
        };
        all().filter(|access| access.is_store()).any(|candidate| {
            let base = candidate.base;
            stores.iter().all(|&(offset, size)| {
                all().any(|store| {
                    store.is_store()
                        && !store.float
                        && same(&store.base, &base)
                        && store.displacement == offset
                        && store.size == size
                })
            }) && accesses.iter().all(|&offset| {
                all().any(|access| {
                    !access.float
                        && same(&access.base, &base)
                        && access.displacement == offset
                        && access.size == 1
                })
            })
        })
    }
}
