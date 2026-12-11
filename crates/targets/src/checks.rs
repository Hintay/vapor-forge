//! Body checks: evidence that a located function is the target it names.
//!
//! Checks are registered per library and platform, over the facts
//! [`crate::flow`] lowers each architecture's code into. The runtime checks
//! every located hook target against them, and `vapor-forge-target-scan`
//! reports the same evidence for sample binaries.

#[macro_use]
mod ipc;
mod flow;
mod windows;

use std::borrow::Cow;

use crate::check_params::{CheckSource, ParamSpec, Params};
use crate::flow::{Arm64, Win64, X86, X86_64};
use crate::registry::Architecture;
use crate::scan::{group_variants, CodeArch, PatternRef};
use flow::Platform;

/// Evidence of one body: the code, the entry's offset in it and the check's
/// parameters.
type EvidenceFn = fn(&[u8], usize, &Context) -> Option<Evidence>;

/// Body check of one pattern entry.
pub struct BodyCheck {
    pub name: &'static str,
    /// Report label; `"{name} body"` when unset.
    label: Option<&'static str>,
    evidence: EvidenceFn,
    detail: Detail,
    /// The parameters a target's entry may set.
    params: &'static [ParamSpec],
}

/// What an accepted body is reported as.
#[derive(Clone, Copy)]
enum Detail {
    Fixed(&'static str),
    /// Read from the accepted body, for checks that accept several shapes.
    Derived(fn(&[u8], usize, &Context) -> Option<&'static str>),
}

/// The image checked code comes from, for what the code alone cannot show.
pub trait CodeImage {
    /// The end, as a code offset, of the function entered at `offset`, from
    /// the image's function table.
    fn function_end(&self, offset: usize) -> Option<usize>;

    /// Whether the function at code offset `offset` passes the identity
    /// check of target `name` of `module`.
    fn identity(&self, module: &str, name: &str, offset: usize) -> bool;
}

/// Where a checked body comes from: the parameters and image a check reads
/// besides the code.
#[derive(Clone, Copy)]
pub struct Site<'a> {
    pub module: &'a str,
    pub platform: Architecture,
    pub source: &'a dyn CheckSource,
    /// The image, when the caller has one whose function table bounds each
    /// body and whose identity checks apply to the callees a check reads.
    pub image: Option<&'a dyn CodeImage>,
}

impl<'a> Site<'a> {
    pub fn new(module: &'a str, platform: Architecture, source: &'a dyn CheckSource) -> Self {
        Self {
            module,
            platform,
            source,
            image: None,
        }
    }

    pub fn with_image(self, image: &'a dyn CodeImage) -> Self {
        Self {
            image: Some(image),
            ..self
        }
    }
}

/// What a check reads besides the code: its own parameters, and those of
/// the other targets it checks a callee against.
pub(super) struct Context<'a> {
    params: Params<'a>,
    site: Site<'a>,
}

impl<'a> Context<'a> {
    fn new(check: &BodyCheck, site: Site<'a>) -> Self {
        Self {
            params: Params::new(
                check.params,
                site.source.check_params(site.module, check.name),
            ),
            site,
        }
    }

    /// Whether `offset` holds every piece of evidence of target `name`'s
    /// check, with that target's parameters, and passes its identity check
    /// when the image is known.
    fn accepts(&self, name: &str, code: &[u8], offset: usize) -> bool {
        let site = self.site;
        find(site.module, site.platform, name).is_some_and(|check| {
            check
                .accept_with(code, offset, &Context::new(check, site))
                .is_some()
                && site
                    .image
                    .is_none_or(|image| image.identity(site.module, name, offset))
        })
    }

    /// `window` bytes from `offset`, or fewer when the function table
    /// ends the function sooner.
    fn limit(&self, offset: usize, window: usize) -> usize {
        match self.site.image.and_then(|image| image.function_end(offset)) {
            Some(end) => window.min(end.saturating_sub(offset)),
            None => window,
        }
    }

    /// The body at `offset` within the check's `window` parameter, or
    /// `default` bytes.
    fn body<I: crate::flow::Isa>(
        &self,
        code: &[u8],
        offset: usize,
        default: usize,
    ) -> Option<crate::flow::Body> {
        self.body_within::<I>(code, offset, self.window(default))
    }

    /// The body at `offset` within `window` bytes.
    fn body_within<I: crate::flow::Isa>(
        &self,
        code: &[u8],
        offset: usize,
        window: usize,
    ) -> Option<crate::flow::Body> {
        crate::flow::Body::new::<I>(code, offset, self.limit(offset, window))
    }

    /// Whether the code is an MSVC build.
    fn windows(&self) -> bool {
        self.site.platform == Architecture::Win64
    }
}

/// A check reads its own parameters through the context.
impl<'a> std::ops::Deref for Context<'a> {
    type Target = Params<'a>;

    fn deref(&self) -> &Params<'a> {
        &self.params
    }
}

impl BodyCheck {
    const fn new(name: &'static str, evidence: EvidenceFn, detail: &'static str) -> Self {
        Self {
            name,
            label: None,
            evidence,
            detail: Detail::Fixed(detail),
            params: &[],
        }
    }

    const fn derived(
        name: &'static str,
        evidence: EvidenceFn,
        detail: fn(&[u8], usize, &Context) -> Option<&'static str>,
    ) -> Self {
        Self {
            name,
            label: None,
            evidence,
            detail: Detail::Derived(detail),
            params: &[],
        }
    }

    const fn labelled(self, label: &'static str) -> Self {
        Self {
            label: Some(label),
            ..self
        }
    }

    /// Declare the parameters the check reads.
    const fn with(self, params: &'static [ParamSpec]) -> Self {
        Self { params, ..self }
    }

    /// The parameters a target's entry may set for this check.
    pub fn params(&self) -> &'static [ParamSpec] {
        self.params
    }

    pub fn label(&self) -> Cow<'static, str> {
        match self.label {
            Some(label) => Cow::Borrowed(label),
            None => Cow::Owned(format!("{} body", self.name)),
        }
    }

    fn accept_with(&self, code: &[u8], offset: usize, context: &Context) -> Option<&'static str> {
        if !(self.evidence)(code, offset, context)?.is_complete() {
            return None;
        }
        self.accepted_detail(code, offset, context)
    }

    /// Like [`Self::accept_with`], naming the missing evidence on failure.
    fn check(&self, code: &[u8], offset: usize, context: &Context) -> Result<&'static str, String> {
        match (self.evidence)(code, offset, context) {
            Some(evidence) if evidence.is_complete() => self
                .accepted_detail(code, offset, context)
                .ok_or_else(|| evidence.describe()),
            Some(evidence) => Err(evidence.describe()),
            None => Err("check failed".to_owned()),
        }
    }

    fn accepted_detail(
        &self,
        code: &[u8],
        offset: usize,
        context: &Context,
    ) -> Option<&'static str> {
        match self.detail {
            Detail::Fixed(detail) => Some(detail),
            Detail::Derived(detail) => detail(code, offset, context),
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

/// Whether the `IClientConfigStore` uint64 wrapper at `offset` serializes
/// its store, key and 8-byte value; the error names what is missing.
pub fn config_store_abi(arch: CodeArch, code: &[u8], offset: usize) -> Result<(), String> {
    let evidence = match arch {
        CodeArch::X86 => ipc::config_store::<X86>(code, offset),
        CodeArch::X86_64 => ipc::config_store::<X86_64>(code, offset),
        CodeArch::Arm64 => ipc::config_store::<Arm64>(code, offset),
    }
    .ok_or("the wrapper is outside the code")?;
    match evidence.is_complete() {
        true => Ok(()),
        false => Err(evidence.describe()),
    }
}

/// Checks registered for one library and platform.
pub fn table(module: &str, platform: Architecture) -> &'static [BodyCheck] {
    match platform {
        Architecture::X86 => flow::table::<X86>(module, Platform::Linux),
        Architecture::X86_64 => flow::table::<X86_64>(module, Platform::Linux),
        Architecture::MacosArm64 => flow::table::<Arm64>(module, Platform::Macos),
        Architecture::MacosX86_64 => flow::table::<X86_64>(module, Platform::Macos),
        Architecture::LinuxArm64 => flow::table::<Arm64>(module, Platform::Linux),
        Architecture::Win64 => flow::table::<Win64>(module, Platform::Windows),
    }
}

/// The body check registered for one pattern entry, if any.
pub fn find(module: &str, platform: Architecture, name: &str) -> Option<&'static BodyCheck> {
    table(module, platform)
        .iter()
        .find(|check| check.name == name)
}

/// Check a located target, with the parameters and image `site` gives it;
/// the error names the missing evidence.
pub fn check(site: Site, name: &str, code: &[u8], offset: usize) -> Result<(), String> {
    let check =
        find(site.module, site.platform, name).ok_or_else(|| format!("{name} has no check"))?;
    check
        .check(code, offset, &Context::new(check, site))
        .map(drop)
}

/// The detail of a body of target `name` at `offset` that holds every piece
/// of evidence, with the parameters and image `site` gives it.
pub fn accept(site: Site, name: &str, code: &[u8], offset: usize) -> Option<&'static str> {
    let check = find(site.module, site.platform, name)?;
    check.accept_with(code, offset, &Context::new(check, site))
}

pub fn has_check(module: &str, platform: Architecture, name: &str) -> bool {
    find(module, platform, name).is_some()
}

/// Report every pattern group of `module` that has no check.
/// Returns true when any is missing.
pub fn scan_coverage(module: &str, platform: Architecture, variants: &[PatternRef<'_>]) -> bool {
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
