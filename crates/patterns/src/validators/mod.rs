//! Body validators: evidence that a resolved pattern is the function it names.
//!
//! Validators are registered per library and instruction set. The runtime
//! checks every resolved hook target against them, and `vapor-forge-pattern-scan`
//! reports the same evidence for sample binaries.

pub mod arm64;
pub mod x86;

use crate::scan::CodeArch;
use x86::SemanticArch;

/// Body validator of one pattern entry: returns evidence on success.
pub type SemanticValidator = fn(&[u8], usize) -> Option<&'static str>;

pub struct SemanticCheck {
    pub name: &'static str,
    pub label: &'static str,
    pub validate: SemanticValidator,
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

    #[cfg(feature = "tools")]
    fn reject(&mut self, label: &'static str, present: bool) {
        if present {
            self.missing.push(label);
        }
    }

    fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    fn describe(&self) -> String {
        if self.missing.is_empty() {
            "semantic validation failed".to_owned()
        } else {
            format!("missing {}", self.missing.join(", "))
        }
    }
}

fn evidence_result(evidence: Option<Evidence>, detail: &'static str) -> Option<&'static str> {
    evidence?.is_complete().then_some(detail)
}

/// Validators registered for one library and instruction set.
pub fn checks(module: &str, arch: CodeArch) -> &'static [SemanticCheck] {
    match arch {
        CodeArch::X86 => x86::checks(module, SemanticArch::X86),
        CodeArch::X86_64 => x86::checks(module, SemanticArch::X86_64),
        CodeArch::Arm64 => arm64::checks(module),
    }
}

/// The body validator registered for one pattern entry, if any.
pub fn validator(module: &str, arch: CodeArch, name: &str) -> Option<SemanticValidator> {
    checks(module, arch)
        .iter()
        .find(|check| check.name == name)
        .map(|check| check.validate)
}

/// Validate a resolved target in live code; the error names the missing
/// evidence.
pub fn validate_live_pattern(
    module: &str,
    arch: CodeArch,
    name: &str,
    code: &[u8],
    offset: usize,
) -> Result<(), String> {
    match arch {
        CodeArch::X86 => x86::validate_live(module, SemanticArch::X86, name, code, offset),
        CodeArch::X86_64 => x86::validate_live(module, SemanticArch::X86_64, name, code, offset),
        CodeArch::Arm64 => arm64::validate_live(module, name, code, offset),
    }
}

pub fn has_live_validator(module: &str, arch: CodeArch, name: &str) -> bool {
    match arch {
        CodeArch::X86 => x86::has_live(module, SemanticArch::X86, name),
        CodeArch::X86_64 => x86::has_live(module, SemanticArch::X86_64, name),
        CodeArch::Arm64 => validator(module, arch, name).is_some(),
    }
}
