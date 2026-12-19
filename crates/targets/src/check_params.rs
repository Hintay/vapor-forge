//! Check parameters: layout offsets, sizes, constants, thresholds and scan
//! windows a body check reads from its target's `check = { … }` entry in
//! place of its built-in values. A hotfix may change them; it cannot change
//! what a check requires.

use std::ops::Range;

pub use crate::recipe::syntax::CheckValue;

/// The parameters of one target's check, in the order written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckParams(Vec<(String, CheckValue)>);

/// Parameters of a target whose entry sets none.
pub static NO_PARAMS: CheckParams = CheckParams(Vec::new());

impl CheckParams {
    /// Parse the value of a `check` key.
    pub fn parse(text: &str) -> Result<Self, String> {
        crate::recipe::syntax::parse_check(text).map(Self)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&CheckValue> {
        self.0
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &CheckValue)> {
        self.0.iter().map(|(key, value)| (key.as_str(), value))
    }
}

/// Largest integer a parameter may hold.
const MAX_INTEGER: u64 = u32::MAX as u64;

/// Largest scan window, in bytes, past a function's entry.
const MAX_WINDOW: u64 = 0x4000;

/// Most values a list parameter may hold.
const MAX_VALUES: usize = 16;

/// What a parameter holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// An offset, size, constant or count.
    Integer,
    /// Bytes scanned past the entry.
    Window,
    /// A half-open range `[start, end]`.
    Range,
    /// Any number of integers.
    Values,
    /// Exactly this many integers, in a fixed order.
    Fields(usize),
}

/// One parameter a check reads.
#[derive(Clone, Copy, Debug)]
pub struct ParamSpec {
    pub key: &'static str,
    pub kind: Kind,
}

impl ParamSpec {
    pub const fn integer(key: &'static str) -> Self {
        Self {
            key,
            kind: Kind::Integer,
        }
    }

    pub const fn window(key: &'static str) -> Self {
        Self {
            key,
            kind: Kind::Window,
        }
    }

    pub const fn range(key: &'static str) -> Self {
        Self {
            key,
            kind: Kind::Range,
        }
    }

    pub const fn values(key: &'static str) -> Self {
        Self {
            key,
            kind: Kind::Values,
        }
    }

    pub const fn fields(key: &'static str, count: usize) -> Self {
        Self {
            key,
            kind: Kind::Fields(count),
        }
    }
}

impl Kind {
    fn accepts(self, value: &CheckValue) -> Result<(), String> {
        let integers = |values: &[u64]| match values.iter().find(|&&value| value > MAX_INTEGER) {
            Some(value) => Err(format!("{value:#x} exceeds {MAX_INTEGER:#x}")),
            None => Ok(()),
        };
        match (self, value) {
            (Self::Integer, CheckValue::Integer(value)) => integers(&[*value]),
            (Self::Window, CheckValue::Integer(value)) => {
                if (1..=MAX_WINDOW).contains(value) {
                    Ok(())
                } else {
                    Err(format!("window {value:#x} is outside 1..={MAX_WINDOW:#x}"))
                }
            }
            (Self::Range, CheckValue::List(values)) => match values.as_slice() {
                [start, end] if start < end => integers(values),
                _ => Err("expected [start, end] with start below end".to_owned()),
            },
            (Self::Values, CheckValue::List(values)) => {
                if values.is_empty() || values.len() > MAX_VALUES {
                    Err(format!("expected 1 to {MAX_VALUES} values"))
                } else {
                    integers(values)
                }
            }
            (Self::Fields(count), CheckValue::List(values)) => {
                if values.len() == count {
                    integers(values)
                } else {
                    Err(format!("expected {count} values"))
                }
            }
            (Self::Integer | Self::Window, CheckValue::List(_)) => {
                Err("expected an integer".to_owned())
            }
            (_, CheckValue::Integer(_)) => Err("expected an array".to_owned()),
        }
    }
}

/// Check that `params` sets only parameters `specs` declares, each with a
/// value of its kind.
pub fn validate(specs: &[ParamSpec], params: &CheckParams) -> Result<(), String> {
    for (key, value) in params.iter() {
        let spec = specs
            .iter()
            .find(|spec| spec.key == key)
            .ok_or_else(|| format!("unknown check parameter {key:?}"))?;
        spec.kind
            .accepts(value)
            .map_err(|error| format!("check parameter {key:?}: {error}"))?;
    }
    Ok(())
}

/// Where a check finds the parameters of a target.
pub trait CheckSource {
    fn check_params(&self, module: &str, name: &str) -> &CheckParams;
}

/// Every check with its built-in values.
pub struct BuiltIn;

impl CheckSource for BuiltIn {
    fn check_params(&self, _module: &str, _name: &str) -> &CheckParams {
        &NO_PARAMS
    }
}

/// The parameters of one check as it runs: the target's values over the
/// check's built-in ones.
#[derive(Clone, Copy)]
pub struct Params<'a> {
    specs: &'static [ParamSpec],
    values: &'a CheckParams,
}

impl<'a> Params<'a> {
    pub fn new(specs: &'static [ParamSpec], values: &'a CheckParams) -> Self {
        Self { specs, values }
    }

    fn value(&self, key: &str, kind: Kind) -> Option<&'a CheckValue> {
        debug_assert!(
            self.specs
                .iter()
                .any(|spec| spec.key == key && spec.kind == kind),
            "check reads undeclared parameter {key:?} as {kind:?}"
        );
        self.values.get(key)
    }

    /// An offset, size or constant.
    pub fn int(&self, key: &str, default: u64) -> u64 {
        match self.value(key, Kind::Integer) {
            Some(CheckValue::Integer(value)) => *value,
            _ => default,
        }
    }

    /// A field offset.
    pub fn offset(&self, key: &str, default: i64) -> i64 {
        match self.value(key, Kind::Integer) {
            Some(CheckValue::Integer(value)) => *value as i64,
            _ => default,
        }
    }

    /// A count threshold.
    pub fn count(&self, key: &str, default: usize) -> usize {
        match self.value(key, Kind::Integer) {
            Some(CheckValue::Integer(value)) => *value as usize,
            _ => default,
        }
    }

    /// The scan window named `key`.
    pub fn window_of(&self, key: &str, default: usize) -> usize {
        match self.value(key, Kind::Window) {
            Some(CheckValue::Integer(value)) => *value as usize,
            _ => default,
        }
    }

    /// The check's scan window.
    pub fn window(&self, default: usize) -> usize {
        self.window_of("window", default)
    }

    pub fn range(&self, key: &str, default: Range<u64>) -> Range<u64> {
        match self.value(key, Kind::Range) {
            Some(CheckValue::List(values)) => match values[..] {
                [start, end] => start..end,
                _ => default,
            },
            _ => default,
        }
    }

    /// A range of field offsets.
    pub fn offsets(&self, key: &str, default: Range<i64>) -> Range<i64> {
        match self.value(key, Kind::Range) {
            Some(CheckValue::List(values)) => match values[..] {
                [start, end] => start as i64..end as i64,
                _ => default,
            },
            _ => default,
        }
    }

    pub fn values(&self, key: &str, default: &[u64]) -> Vec<u64> {
        match self.value(key, Kind::Values) {
            Some(CheckValue::List(values)) => values.clone(),
            _ => default.to_vec(),
        }
    }

    pub fn fields<const N: usize>(&self, key: &str, default: [u64; N]) -> [u64; N] {
        match self.value(key, Kind::Fields(N)) {
            Some(CheckValue::List(values)) => values.as_slice().try_into().unwrap_or(default),
            _ => default,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECS: &[ParamSpec] = &[
        ParamSpec::window("window"),
        ParamSpec::integer("has_bits"),
        ParamSpec::range("account"),
        ParamSpec::values("sizes"),
        ParamSpec::fields("handles", 2),
    ];

    fn checked(text: &str) -> Result<CheckParams, String> {
        let params = CheckParams::parse(text)?;
        validate(SPECS, &params)?;
        Ok(params)
    }

    #[test]
    fn values_replace_the_defaults() {
        let params = checked(
            "{ window = 0x300, has_bits = 0x18, account = [0x100, 0x2000], sizes = [1], \
             handles = [8, 0xC] }",
        )
        .unwrap();
        let params = Params::new(SPECS, &params);
        assert_eq!(params.window(0x200), 0x300);
        assert_eq!(params.int("has_bits", 0x10), 0x18);
        assert_eq!(params.offsets("account", 0..1), 0x100..0x2000);
        assert_eq!(params.values("sizes", &[2, 3]), [1]);
        assert_eq!(params.fields("handles", [4, 8]), [8, 0xC]);

        let params = Params::new(SPECS, &NO_PARAMS);
        assert_eq!(params.int("has_bits", 0x10), 0x10);
        assert_eq!(params.fields("handles", [4, 8]), [4, 8]);
    }

    #[test]
    fn values_must_fit_their_kind() {
        for (text, error) in [
            ("{ getters = 8 }", "unknown check parameter \"getters\""),
            ("{ has_bits = -1 }", "negative value"),
            ("{ has_bits = 0x1_0000_0000 }", "exceeds"),
            ("{ window = 0 }", "outside"),
            ("{ window = 0x8000 }", "outside"),
            ("{ account = [0x100, 0x100] }", "start below end"),
            ("{ account = 0x100 }", "expected an array"),
            ("{ sizes = [] }", "values"),
            ("{ handles = [4] }", "expected 2 values"),
            ("{ has_bits = [4] }", "expected an integer"),
            ("{ has_bits = \"x\" }", "expected an integer"),
            ("{ has_bits = 1, has_bits = 2 }", "duplicate key"),
            ("[1]", "inline table"),
        ] {
            let result = checked(text);
            assert!(
                result
                    .as_ref()
                    .is_err_and(|message| message.contains(error)),
                "{text}: {result:?}"
            );
        }
    }
}
