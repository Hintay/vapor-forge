//! What a Windows target's address must be, whether a recipe or a hotfix
//! pattern located it: a function entry in `.pdata` unless the target is a
//! leaf, then the shared body and identity checks.

use super::{names, Analysis, TRACE_WINDOW};
use crate::check_params::CheckSource;
use crate::checks::{self, Site};
use crate::cnet_packet::{self, PacketFields};
use crate::depot_key_loader;
use crate::flow::{Body, Win64};
use crate::identity;
use crate::registry::Architecture;

/// Leaf targets: they have no `.pdata` entry of their own.
const LEAF_TARGETS: [&str; 2] = [names::CUSER_GET_STEAM_ID, names::GET_APP_ID];

impl Analysis<'_> {
    /// Check that `function` is the target `name` of `module`, with the
    /// parameters `source` gives it: a function entry, unless the target is
    /// a leaf, whose body and identity pass the target's checks.
    pub(super) fn check(
        &self,
        module: &str,
        name: &str,
        function: u32,
        source: &dyn CheckSource,
    ) -> Result<(), String> {
        if !checks::has_check(module, Architecture::Win64, name) {
            return Err(format!("{name} has no check"));
        }
        if !LEAF_TARGETS.contains(&name) {
            self.check_entry(function)?;
        }
        let offset = self
            .text
            .offset(function)
            .ok_or_else(|| format!("0x{function:x} is outside .text"))?;
        let site = Site::new(module, Architecture::Win64, source).with_image(self);
        checks::check(site, name, self.text.bytes, offset)
            .and_then(|()| {
                identity::check(&self.image, module, name, u64::from(function)).map(drop)
            })
            .map_err(|error| format!("0x{function:x} is not {name}: {error}"))
    }

    /// `function` is a function entry, as every target is.
    pub(super) fn check_entry(&self, function: u32) -> Result<(), String> {
        if self.function_containing(function) == Some(function) {
            Ok(())
        } else {
            Err(format!("0x{function:x} is not a function entry"))
        }
    }

    /// `function` does not start inside another function's code. A leaf
    /// function has no `.pdata` entry, so not being in the table is allowed.
    pub(super) fn check_not_inside(&self, function: u32) -> Result<(), String> {
        match self.function_containing(function) {
            Some(start) if start != function => Err(format!(
                "0x{function:x} is inside the function at 0x{start:x}"
            )),
            _ => Ok(()),
        }
    }

    /// `CNetPacket::Init` stores its arguments as the packet fields; returns
    /// their offsets.
    pub(super) fn packet_init_fields(&self, function: u32) -> Option<PacketFields> {
        let offset = self.text.offset(function)?;
        cnet_packet::decode_init::<Win64>(self.text.bytes, offset).ok()
    }

    /// The loader reserves its third argument and fills it through the
    /// config-store read and put-position sequence.
    pub(super) fn depot_key_calls(
        &self,
        function: u32,
    ) -> Option<depot_key_loader::KeyBufferCalls> {
        depot_key_loader::decode::<Win64>(
            self.text.base as usize,
            self.text.bytes,
            function as usize,
        )
        .ok()
    }

    pub(super) fn reads_arguments(&self, function: u32, arguments: &[u8]) -> bool {
        self.text
            .offset(function)
            .and_then(|offset| Body::new::<Win64>(self.text.bytes, offset, TRACE_WINDOW))
            .is_some_and(|body| arguments.iter().all(|&argument| body.reads(argument)))
    }

    /// Whether `name` is a leaf target, which has no `.pdata` entry and so
    /// is outside a sweep of the function entries.
    pub fn is_leaf_target(name: &str) -> bool {
        LEAF_TARGETS.contains(&name)
    }
}
