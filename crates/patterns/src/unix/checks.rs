//! Body checks: evidence that a resolved pattern is the function it names.
//!
//! Checks are registered per library and platform. The runtime
//! checks every resolved hook target against them, and `vapor-forge-pattern-scan`
//! reports the same evidence for sample binaries.

#[macro_use]
mod ipc;
pub mod arm64;
pub mod x86;

use std::borrow::Cow;

use crate::registry::PatternArchitecture;
use crate::scan::{group_variants, PatternRef};
use x86::Isa;

/// Body check of one pattern entry.
pub struct BodyCheck {
    pub name: &'static str,
    /// Report label; `"{name} body"` when unset.
    label: Option<&'static str>,
    evidence: fn(&[u8], usize) -> Option<Evidence>,
    detail: Detail,
}

/// What an accepted body is reported as.
#[derive(Clone, Copy)]
enum Detail {
    Fixed(&'static str),
    /// Read from the accepted body, for checks that accept several shapes.
    Derived(fn(&[u8], usize) -> Option<&'static str>),
}

impl BodyCheck {
    const fn new(
        name: &'static str,
        evidence: fn(&[u8], usize) -> Option<Evidence>,
        detail: &'static str,
    ) -> Self {
        Self {
            name,
            label: None,
            evidence,
            detail: Detail::Fixed(detail),
        }
    }

    const fn derived(
        name: &'static str,
        evidence: fn(&[u8], usize) -> Option<Evidence>,
        detail: fn(&[u8], usize) -> Option<&'static str>,
    ) -> Self {
        Self {
            name,
            label: None,
            evidence,
            detail: Detail::Derived(detail),
        }
    }

    const fn labelled(self, label: &'static str) -> Self {
        Self {
            label: Some(label),
            ..self
        }
    }

    pub fn label(&self) -> Cow<'static, str> {
        match self.label {
            Some(label) => Cow::Borrowed(label),
            None => Cow::Owned(format!("{} body", self.name)),
        }
    }

    /// The detail of a body at `offset` that holds every piece of evidence.
    pub fn accept(&self, code: &[u8], offset: usize) -> Option<&'static str> {
        if !(self.evidence)(code, offset)?.is_complete() {
            return None;
        }
        self.accepted_detail(code, offset)
    }

    /// Like [`Self::accept`], naming the missing evidence on failure.
    fn check(&self, code: &[u8], offset: usize) -> Result<&'static str, String> {
        match (self.evidence)(code, offset) {
            Some(evidence) if evidence.is_complete() => self
                .accepted_detail(code, offset)
                .ok_or_else(|| evidence.describe()),
            Some(evidence) => Err(evidence.describe()),
            None => Err("check failed".to_owned()),
        }
    }

    fn accepted_detail(&self, code: &[u8], offset: usize) -> Option<&'static str> {
        match self.detail {
            Detail::Fixed(detail) => Some(detail),
            Detail::Derived(detail) => detail(code, offset),
        }
    }
}

#[derive(Debug, Default)]
struct Evidence {
    missing: Vec<&'static str>,
}

impl Evidence {
    fn required<const N: usize>(requirements: [(&'static str, bool); N]) -> Self {
        let mut evidence = Self::default();
        for (label, present) in requirements {
            evidence.require(label, present);
        }
        evidence
    }

    fn require(&mut self, label: &'static str, present: bool) {
        if !present {
            self.missing.push(label);
        }
    }

    fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    fn describe(&self) -> String {
        if self.missing.is_empty() {
            "check failed".to_owned()
        } else {
            format!("missing {}", self.missing.join(", "))
        }
    }
}

/// Checks registered for one library and platform. Windows has none here:
/// its targets are checked by [`crate::windows`].
pub fn table(module: &str, platform: PatternArchitecture) -> &'static [BodyCheck] {
    match platform {
        PatternArchitecture::X86 => x86::table(module, Isa::X86),
        PatternArchitecture::X86_64 => x86::table(module, Isa::X86_64),
        PatternArchitecture::MacosArm64 => arm64::table(module, arm64::Platform::Macos),
        PatternArchitecture::LinuxArm64 => arm64::table(module, arm64::Platform::Linux),
        PatternArchitecture::Win64 => &[],
    }
}

/// The body check registered for one pattern entry, if any.
pub fn find(module: &str, platform: PatternArchitecture, name: &str) -> Option<&'static BodyCheck> {
    table(module, platform)
        .iter()
        .find(|check| check.name == name)
}

/// Check `name` against the checks of one table; the error names the
/// missing evidence.
fn check_registered(
    checks: &[BodyCheck],
    name: &str,
    code: &[u8],
    offset: usize,
) -> Result<(), String> {
    checks
        .iter()
        .find(|check| check.name == name)
        .ok_or_else(|| format!("{name} has no check"))?
        .check(code, offset)
        .map(drop)
}

/// Check a resolved target in live code; the error names the missing
/// evidence.
pub fn check(
    module: &str,
    platform: PatternArchitecture,
    name: &str,
    code: &[u8],
    offset: usize,
) -> Result<(), String> {
    match platform {
        PatternArchitecture::X86 => x86::check(module, Isa::X86, name, code, offset),
        PatternArchitecture::X86_64 => x86::check(module, Isa::X86_64, name, code, offset),
        _ => check_registered(table(module, platform), name, code, offset),
    }
}

pub fn has_check(module: &str, platform: PatternArchitecture, name: &str) -> bool {
    match platform {
        PatternArchitecture::X86 => x86::has_check(module, Isa::X86, name),
        PatternArchitecture::X86_64 => x86::has_check(module, Isa::X86_64, name),
        _ => find(module, platform, name).is_some(),
    }
}

/// Report every pattern group of `module` that has no check.
/// Returns true when any is missing.
pub fn scan_coverage(
    module: &str,
    platform: PatternArchitecture,
    variants: &[PatternRef<'_>],
) -> bool {
    let mut failed = false;
    for group in group_variants(variants) {
        let entry = group[0];
        if !has_check(module, platform, entry.name) {
            println!("  FAIL {:<58} required (no check registered)", entry.name);
            failed = true;
        }
    }
    failed
}
