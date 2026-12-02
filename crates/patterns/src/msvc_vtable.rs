//! MSVC x64 RTTI and IPC-interface discovery for Windows `steamclient64.dll`.
//!
//! Each `IClient*` interface has a client-side IPC proxy class named
//! `I<Interface>Map`. Its virtual methods serialize the call: every wrapper
//! references the method name and the interface name as string literals and
//! stores the method's hash as a 32-bit immediate. Naming the proxy slots
//! gives the interface's slot layout, which the implementation class
//! (`CUser` for `IClientUser`, ...) shares in the vtable of its interface
//! subobject. The subobject is located through the class hierarchy recorded
//! in RTTI.
//!
//! The same code reads a DLL from disk ([`PeImage::from_file`]) and a module
//! mapped into the current process ([`PeImage::from_mapped`]).

use std::collections::HashMap;

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind};

/// Upper bound on instructions decoded from one proxy wrapper.
const WRAPPER_SCAN_INSTRUCTIONS: usize = 160;
const STRING_MAX: usize = 96;
/// The `signature` field of an x64 Complete Object Locator.
const COL_SIGNATURE_X64: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeSection {
    pub name: [u8; 8],
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
}

impl PeSection {
    pub fn name(&self) -> &str {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        std::str::from_utf8(&self.name[..end]).unwrap_or("")
    }

    fn contains(&self, rva: u32) -> bool {
        rva >= self.rva && rva - self.rva < self.virtual_size
    }
}

/// A 64-bit PE image, read either in file layout or as mapped in memory.
pub struct PeImage<'a> {
    bytes: &'a [u8],
    mapped: bool,
    /// The address the image's absolute pointers are relative to: the
    /// preferred base for a file, the load address for a mapped module.
    base: u64,
    sections: Vec<PeSection>,
}

impl<'a> PeImage<'a> {
    /// Parse a DLL read from disk. Absolute pointers are resolved against the
    /// preferred image base.
    pub fn from_file(bytes: &'a [u8]) -> Result<Self, String> {
        let (preferred_base, sections) = parse_headers(bytes)?;
        Ok(Self {
            bytes,
            mapped: false,
            base: preferred_base,
            sections,
        })
    }

    /// Parse a module mapped at `base`; `bytes` covers its whole image.
    pub fn from_mapped(bytes: &'a [u8], base: u64) -> Result<Self, String> {
        let (_, sections) = parse_headers(bytes)?;
        Ok(Self {
            bytes,
            mapped: true,
            base,
            sections,
        })
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn sections(&self) -> &[PeSection] {
        &self.sections
    }

    pub fn section(&self, name: &str) -> Option<&PeSection> {
        self.sections.iter().find(|section| section.name() == name)
    }

    fn section_of(&self, rva: u32) -> Option<&PeSection> {
        self.sections.iter().find(|section| section.contains(rva))
    }

    /// Bytes at `rva`, limited to the section holding it.
    pub fn slice(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let section = self.section_of(rva)?;
        let within = (rva - section.rva) as usize;
        let available = if self.mapped {
            section.virtual_size as usize - within
        } else {
            (section.raw_size as usize).checked_sub(within)?
        };
        let start = if self.mapped {
            rva as usize
        } else {
            section.raw_offset as usize + within
        };
        let len = len.min(available);
        self.bytes.get(start..start.checked_add(len)?)
    }

    fn u32_at(&self, rva: u32) -> Option<u32> {
        let bytes = self.slice(rva, 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn i32_at(&self, rva: u32) -> Option<i32> {
        self.u32_at(rva).map(|value| value as i32)
    }

    fn u64_at(&self, rva: u32) -> Option<u64> {
        let bytes = self.slice(rva, 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    fn cstring(&self, rva: u32, max: usize) -> Option<&'a str> {
        let bytes = self.slice(rva, max + 1)?;
        let end = bytes.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }
}

/// One `.pdata` entry: a function or a chained fragment of one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RuntimeFunction {
    begin: u32,
    end: u32,
    unwind: u32,
}

/// `UNW_FLAG_CHAININFO`: the entry continues the function of another entry.
const UNWIND_CHAIN_INFO: u8 = 0x4;

impl<'a> PeImage<'a> {
    fn runtime_functions(&self) -> Vec<RuntimeFunction> {
        let Some(pdata) = self.section(".pdata").copied() else {
            return Vec::new();
        };
        (0..pdata.virtual_size / 12)
            .map_while(|index| {
                let rva = pdata.rva + 12 * index;
                let entry = RuntimeFunction {
                    begin: self.u32_at(rva)?,
                    end: self.u32_at(rva + 4)?,
                    unwind: self.u32_at(rva + 8)?,
                };
                (entry.begin != 0).then_some(entry)
            })
            .collect()
    }

    /// Entry of the function whose code covers `rva`, following chained
    /// unwind information back to the primary entry.
    pub fn function_containing(&self, rva: u32) -> Option<u32> {
        self.function_index().function_containing(self, rva)
    }

    /// A sorted view of `.pdata` for repeated lookups.
    pub fn function_index(&self) -> FunctionIndex {
        FunctionIndex {
            entries: self.runtime_functions(),
        }
    }

    /// RVAs of NUL-terminated `text` stored as a whole string.
    pub fn string_rvas(&self, text: &str) -> Vec<u32> {
        let mut needle = text.as_bytes().to_vec();
        needle.push(0);
        let mut out = Vec::new();
        for section in &self.sections {
            let Some(bytes) = self.slice(section.rva, section.virtual_size as usize) else {
                continue;
            };
            let mut start = 0;
            while let Some(found) = memchr::memmem::find(&bytes[start..], &needle) {
                let at = start + found;
                if at == 0 || bytes[at - 1] == 0 {
                    out.push(section.rva + at as u32);
                }
                start = at + 1;
            }
        }
        out
    }

    /// RVAs of NUL-terminated strings ending in `suffix`.
    pub fn string_rvas_ending(&self, suffix: &str) -> Vec<u32> {
        let mut needle = suffix.as_bytes().to_vec();
        needle.push(0);
        let mut out = Vec::new();
        for section in &self.sections {
            let Some(bytes) = self.slice(section.rva, section.virtual_size as usize) else {
                continue;
            };
            let mut start = 0;
            while let Some(found) = memchr::memmem::find(&bytes[start..], &needle) {
                let at = start + found;
                let begin = bytes[..at]
                    .iter()
                    .rposition(|&byte| byte == 0)
                    .map_or(0, |nul| nul + 1);
                out.push(section.rva + begin as u32);
                start = at + 1;
            }
        }
        out
    }

    /// Every RIP-relative `lea` and `call rel32` site in `.text`, indexed by
    /// target. Each byte offset is tried, so sites inside other instructions
    /// are included and lookups must filter by the function they land in.
    pub fn code_references(&self) -> CodeReferences {
        let text = self.section(".text").copied();
        let code = text.and_then(|text| self.slice(text.rva, text.virtual_size as usize));
        let (Some(text), Some(code)) = (text, code) else {
            return CodeReferences {
                leas: Vec::new(),
                calls: Vec::new(),
            };
        };
        // Counted first so the index holds no spare capacity.
        let (mut lea_count, mut call_count) = (0, 0);
        code_sites(code, text.rva, |is_call, _, _| match is_call {
            true => call_count += 1,
            false => lea_count += 1,
        });
        let mut leas = Vec::with_capacity(lea_count);
        let mut calls = Vec::with_capacity(call_count);
        code_sites(code, text.rva, |is_call, target, site| match is_call {
            true => calls.push((target, site)),
            false => leas.push((target, site)),
        });
        leas.sort_unstable();
        calls.sort_unstable();
        CodeReferences { leas, calls }
    }
}

/// Visit every RIP-relative `lea` (`is_call` false) and `call rel32` in
/// `code` mapped at `base`, as `(is_call, target, site)`.
fn code_sites(code: &[u8], base: u32, mut visit: impl FnMut(bool, u32, u32)) {
    let rel32 = |at: usize| {
        i64::from(i32::from_le_bytes([
            code[at],
            code[at + 1],
            code[at + 2],
            code[at + 3],
        ]))
    };
    for at in 0..code.len().saturating_sub(5) {
        let rva = base + at as u32;
        // REX.W (+R) 8D /r with mod=00 rm=101: lea r64, [rip + disp32].
        if at < code.len().saturating_sub(7)
            && matches!(code[at], 0x48 | 0x4c)
            && code[at + 1] == 0x8d
            && code[at + 2] & 0xc7 == 0x05
        {
            if let Ok(target) = u32::try_from(i64::from(rva) + 7 + rel32(at + 3)) {
                visit(false, target, rva);
            }
        }
        if code[at] == 0xe8 {
            if let Ok(target) = u32::try_from(i64::from(rva) + 5 + rel32(at + 1)) {
                visit(true, target, rva);
            }
        }
    }
}

/// `(target, site)` pairs of `.text` code references, sorted by target.
/// Eight bytes per site: a few MB for steamclient64.dll.
pub struct CodeReferences {
    leas: Vec<(u32, u32)>,
    calls: Vec<(u32, u32)>,
}

impl CodeReferences {
    /// Sites of RIP-relative `lea` instructions loading one of `targets`, in
    /// address order.
    pub fn lea_sites(&self, targets: &[u32]) -> Vec<u32> {
        let mut sites: Vec<u32> = targets
            .iter()
            .flat_map(|&target| Self::sites(&self.leas, target))
            .collect();
        sites.sort_unstable();
        sites.dedup();
        sites
    }

    /// Sites of `call rel32` instructions to `target`, in address order.
    pub fn call_sites(&self, target: u32) -> impl ExactSizeIterator<Item = u32> + '_ {
        Self::sites(&self.calls, target)
    }

    fn sites(pairs: &[(u32, u32)], target: u32) -> impl ExactSizeIterator<Item = u32> + '_ {
        let start = pairs.partition_point(|&(entry, _)| entry < target);
        let end = start + pairs[start..].partition_point(|&(entry, _)| entry == target);
        pairs[start..end].iter().map(|&(_, site)| site)
    }
}

/// Sorted `.pdata` entries.
pub struct FunctionIndex {
    entries: Vec<RuntimeFunction>,
}

impl FunctionIndex {
    fn entry_containing(&self, rva: u32) -> Option<&RuntimeFunction> {
        let index = self
            .entries
            .partition_point(|entry| entry.begin <= rva)
            .checked_sub(1)?;
        let entry = &self.entries[index];
        (rva < entry.end).then_some(entry)
    }

    pub fn function_containing(&self, image: &PeImage<'_>, rva: u32) -> Option<u32> {
        let mut entry = *self.entry_containing(rva)?;
        for _ in 0..32 {
            let info = image.slice(entry.unwind, 4)?;
            if info[0] >> 3 & UNWIND_CHAIN_INFO == 0 {
                return Some(entry.begin);
            }
            // The parent entry follows the unwind codes, padded to an even count.
            let codes = u32::from(info[2]).next_multiple_of(2);
            let parent = entry.unwind + 4 + 2 * codes;
            let begin = image.u32_at(parent)?;
            entry = *self.entry_containing(begin)?;
        }
        None
    }

    /// Start of every `.pdata` entry, including chained ones.
    pub fn begins(&self) -> impl Iterator<Item = u32> + '_ {
        self.entries.iter().map(|entry| entry.begin)
    }

    /// End of the code of the function starting at `begin`: its entry and the
    /// chained entries that directly follow it.
    pub fn extent(&self, image: &PeImage<'_>, begin: u32) -> Option<u32> {
        let mut end = self.end_of(begin)?;
        while let Some(next) = self.end_of(end) {
            if self.function_containing(image, end) != Some(begin) {
                break;
            }
            end = next;
        }
        Some(end)
    }

    /// End of the `.pdata` entry starting at `begin`.
    pub fn end_of(&self, begin: u32) -> Option<u32> {
        self.entry_containing(begin)
            .filter(|entry| entry.begin == begin)
            .map(|entry| entry.end)
    }
}

fn parse_headers(bytes: &[u8]) -> Result<(u64, Vec<PeSection>), String> {
    let read_u16 = |offset: usize| -> Result<u16, String> {
        bytes
            .get(offset..offset + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| "PE header is truncated".to_owned())
    };
    let read_u32 = |offset: usize| -> Result<u32, String> {
        bytes
            .get(offset..offset + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "PE header is truncated".to_owned())
    };
    if bytes.get(..2) != Some(b"MZ") {
        return Err("missing MZ signature".to_owned());
    }
    let pe = read_u32(0x3c)? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("missing PE signature".to_owned());
    }
    let section_count = read_u16(pe + 6)? as usize;
    let optional_size = read_u16(pe + 20)? as usize;
    let optional = pe + 24;
    if read_u16(optional)? != 0x20b {
        return Err("not a PE32+ image".to_owned());
    }
    let image_base = bytes
        .get(optional + 24..optional + 32)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap_or_default()))
        .ok_or_else(|| "PE header is truncated".to_owned())?;
    let mut sections = Vec::with_capacity(section_count);
    let mut offset = optional + optional_size;
    for _ in 0..section_count {
        let mut name = [0u8; 8];
        name.copy_from_slice(
            bytes
                .get(offset..offset + 8)
                .ok_or_else(|| "section table is truncated".to_owned())?,
        );
        sections.push(PeSection {
            name,
            virtual_size: read_u32(offset + 8)?,
            rva: read_u32(offset + 12)?,
            raw_size: read_u32(offset + 16)?,
            raw_offset: read_u32(offset + 20)?,
        });
        offset += 40;
    }
    Ok((image_base, sections))
}

/// A vtable tagged with a Complete Object Locator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RttiVtable {
    pub vtable_rva: u32,
    /// Offset of the subobject this vtable belongs to within the class.
    pub subobject_offset: u32,
    /// Decorated type name, e.g. `.?AVCUser@@`.
    pub type_name: String,
    pub hierarchy_rva: u32,
    pub slots: Vec<u32>,
}

/// Every COL-tagged vtable in `.rdata`.
pub fn rtti_vtables(image: &PeImage<'_>) -> Vec<RttiVtable> {
    let Some(rdata) = image.section(".rdata").copied() else {
        return Vec::new();
    };
    let Some(rdata_bytes) = image.slice(rdata.rva, rdata.virtual_size as usize) else {
        return Vec::new();
    };
    let text = image.section(".text").copied();
    // Words inside `.rdata` come from its bytes; a table running past its
    // end is read through the image.
    let word = |rva: u32| -> Option<u64> {
        let at = rva.checked_sub(rdata.rva)? as usize;
        match rdata_bytes.get(at..at + 8) {
            Some(bytes) => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
            None => image.u64_at(rva),
        }
    };
    let image_rva = |pointer: u64| u32::try_from(pointer.checked_sub(image.base)?).ok();
    let mut out = Vec::new();
    let mut rva = rdata.rva;
    let end = rdata.rva + rdata.virtual_size;
    while rva + 16 <= end {
        let entry = rva;
        rva += 8;
        // The locator reads fail for an RVA outside every section.
        let Some(col) = word(entry).and_then(image_rva) else {
            continue;
        };
        let Some(locator) = complete_object_locator(image, col) else {
            continue;
        };
        let vtable_rva = entry + 8;
        let mut slots = Vec::new();
        while let Some(target) = word(vtable_rva + 8 * slots.len() as u32)
            .and_then(image_rva)
            .filter(|&target| text.is_some_and(|text| text.contains(target)))
        {
            slots.push(target);
        }
        if slots.is_empty() {
            continue;
        }
        out.push(RttiVtable {
            vtable_rva,
            subobject_offset: locator.offset,
            type_name: locator.type_name,
            hierarchy_rva: locator.hierarchy_rva,
            slots,
        });
    }
    out
}

struct CompleteObjectLocator {
    offset: u32,
    type_name: String,
    hierarchy_rva: u32,
}

fn complete_object_locator(image: &PeImage<'_>, col: u32) -> Option<CompleteObjectLocator> {
    if image.u32_at(col)? != COL_SIGNATURE_X64 || image.u32_at(col + 20)? != col {
        return None;
    }
    let offset = image.u32_at(col + 4)?;
    let type_descriptor = image.u32_at(col + 12)?;
    let hierarchy_rva = image.u32_at(col + 16)?;
    let type_name = image.cstring(type_descriptor.checked_add(16)?, 512)?;
    type_name.starts_with(".?A").then(|| CompleteObjectLocator {
        offset,
        type_name: type_name.to_owned(),
        hierarchy_rva,
    })
}

/// Displacement of the base class `base_type_name` within the class whose
/// hierarchy descriptor is at `hierarchy_rva`. Only non-virtual bases are
/// resolved.
pub fn base_class_offset(
    image: &PeImage<'_>,
    hierarchy_rva: u32,
    base_type_name: &str,
) -> Option<u32> {
    let count = image.u32_at(hierarchy_rva + 8)?;
    let array = image.u32_at(hierarchy_rva + 12)?;
    (0..count.min(4096)).find_map(|index| {
        let descriptor = image.u32_at(array + 4 * index)?;
        let type_descriptor = image.u32_at(descriptor)?;
        let name = image.cstring(type_descriptor.checked_add(16)?, 512)?;
        let mdisp = image.i32_at(descriptor + 8)?;
        let pdisp = image.i32_at(descriptor + 12)?;
        (name == base_type_name && pdisp == -1)
            .then_some(u32::try_from(mdisp).ok())
            .flatten()
    })
}

/// One named slot of an IPC interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceMethod {
    pub slot: usize,
    pub name: String,
    pub func_hash: u32,
    /// The proxy wrapper serializing the call.
    pub wrapper_rva: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceLayout {
    pub name: String,
    pub proxy_vtable_rva: u32,
    pub slot_count: usize,
    pub methods: Vec<InterfaceMethod>,
}

impl InterfaceLayout {
    /// Slots carrying `method`; overloads share a name.
    pub fn slots_of(&self, method: &str) -> Vec<usize> {
        self.methods
            .iter()
            .filter(|entry| entry.name == method)
            .map(|entry| entry.slot)
            .collect()
    }
}

/// Name every slot of `interface` (e.g. `IClientUser`) from its IPC proxy.
pub fn interface_layout(
    image: &PeImage<'_>,
    vtables: &[RttiVtable],
    interface: &str,
) -> Option<InterfaceLayout> {
    let proxy_type = format!(".?AV{interface}Map@@");
    let mut proxies = vtables
        .iter()
        .filter(|vtable| vtable.type_name == proxy_type && vtable.subobject_offset == 0);
    let proxy = proxies.next()?;
    if proxies.next().is_some() {
        return None;
    }
    let methods = proxy
        .slots
        .iter()
        .enumerate()
        .filter_map(|(slot, &wrapper_rva)| {
            let (name, func_hash) = decode_wrapper(image, wrapper_rva, interface)?;
            Some(InterfaceMethod {
                slot,
                name,
                func_hash,
                wrapper_rva,
            })
        })
        .collect();
    Some(InterfaceLayout {
        name: interface.to_owned(),
        proxy_vtable_rva: proxy.vtable_rva,
        slot_count: proxy.slots.len(),
        methods,
    })
}

/// The vtable `class` (e.g. `CUser`) uses for its `interface` subobject.
pub fn implementation_vtable<'v>(
    image: &PeImage<'_>,
    vtables: &'v [RttiVtable],
    class: &str,
    interface: &str,
) -> Option<&'v RttiVtable> {
    let class_type = format!(".?AV{class}@@");
    let interface_type = format!(".?AV{interface}@@");
    let mut matches = vtables.iter().filter(|vtable| {
        vtable.type_name == class_type
            && base_class_offset(image, vtable.hierarchy_rva, &interface_type)
                == Some(vtable.subobject_offset)
    });
    let found = matches.next()?;
    matches.next().is_none().then_some(found)
}

/// Method name and hash a proxy wrapper serializes, if it names `interface`.
fn decode_wrapper(image: &PeImage<'_>, rva: u32, interface: &str) -> Option<(String, u32)> {
    let code = image.slice(rva, 0x800)?;
    let mut decoder = Decoder::with_ip(64, code, u64::from(rva), DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut method = None;
    // The most recent method-shaped literal; the wrapper loads the method
    // name right before the interface name, both arguments of one call.
    let mut last_literal: Option<&str> = None;
    let mut names_interface = false;
    let mut func_hash = None;
    for _ in 0..WRAPPER_SCAN_INSTRUCTIONS {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() || instruction.mnemonic() == Mnemonic::Ret {
            break;
        }
        if instruction.mnemonic() == Mnemonic::Lea && instruction.is_ip_rel_memory_operand() {
            let target = instruction.ip_rel_memory_address();
            if let Some(text) = u32::try_from(target)
                .ok()
                .and_then(|target| image.cstring(target, STRING_MAX))
            {
                if text == interface {
                    if !names_interface {
                        method = last_literal.map(str::to_owned);
                    }
                    names_interface = true;
                } else if is_method_shape(text) {
                    last_literal = Some(text);
                }
            }
        }
        if func_hash.is_none()
            && instruction.mnemonic() == Mnemonic::Mov
            && instruction.op_count() == 2
            && instruction.op0_kind() == OpKind::Memory
            && instruction.op1_kind() == OpKind::Immediate32
            && instruction.memory_size().size() == 4
        {
            func_hash = Some(instruction.immediate32());
        }
        if names_interface && method.is_some() && func_hash.is_some() {
            break;
        }
    }
    names_interface.then_some(())?;
    Some((method?, func_hash?))
}

fn is_method_shape(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= STRING_MAX
        && !text.starts_with("IClient")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && text
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
}

/// Interface layouts keyed by name, for the interfaces present in `image`.
pub fn interface_layouts(
    image: &PeImage<'_>,
    vtables: &[RttiVtable],
    interfaces: &[&str],
) -> HashMap<String, InterfaceLayout> {
    interfaces
        .iter()
        .filter_map(|&interface| {
            interface_layout(image, vtables, interface).map(|layout| (interface.to_owned(), layout))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use iced_x86::code_asm::*;

    use super::*;

    const BASE: u64 = 0x1_8000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const RDATA_RVA: u32 = 0x4000;
    const IMAGE_SIZE: usize = 0x8000;

    /// A mapped image with `.text` and `.rdata`, built field by field.
    struct Builder {
        bytes: Vec<u8>,
        rdata_cursor: u32,
        text_cursor: u32,
    }

    impl Builder {
        fn new() -> Self {
            let mut bytes = vec![0u8; IMAGE_SIZE];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
            bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
            bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
            bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
            bytes[0x98 + 24..0x98 + 32].copy_from_slice(&BASE.to_le_bytes());
            let table = 0x98 + 0xf0;
            for (index, (name, rva, size)) in [
                (b".text\0\0\0", TEXT_RVA, 0x3000u32),
                (b".rdata\0\0", RDATA_RVA, 0x4000u32),
            ]
            .into_iter()
            .enumerate()
            {
                let entry = table + 40 * index;
                bytes[entry..entry + 8].copy_from_slice(name);
                bytes[entry + 8..entry + 12].copy_from_slice(&size.to_le_bytes());
                bytes[entry + 12..entry + 16].copy_from_slice(&rva.to_le_bytes());
                bytes[entry + 16..entry + 20].copy_from_slice(&size.to_le_bytes());
                bytes[entry + 20..entry + 24].copy_from_slice(&rva.to_le_bytes());
            }
            Self {
                bytes,
                rdata_cursor: RDATA_RVA,
                text_cursor: TEXT_RVA,
            }
        }

        fn put(&mut self, rva: u32, data: &[u8]) {
            self.bytes[rva as usize..rva as usize + data.len()].copy_from_slice(data);
        }

        fn rdata(&mut self, data: &[u8]) -> u32 {
            self.rdata_cursor = (self.rdata_cursor + 7) & !7;
            let rva = self.rdata_cursor;
            self.put(rva, data);
            self.rdata_cursor += data.len() as u32;
            rva
        }

        fn type_descriptor(&mut self, name: &str) -> u32 {
            let mut data = vec![0u8; 16];
            data.extend_from_slice(name.as_bytes());
            data.push(0);
            self.rdata(&data)
        }

        /// Hierarchy descriptor listing `bases` as (type descriptor, mdisp).
        fn hierarchy(&mut self, bases: &[(u32, i32)]) -> u32 {
            let descriptors: Vec<u32> = bases
                .iter()
                .map(|&(type_descriptor, mdisp)| {
                    let mut data = Vec::new();
                    data.extend_from_slice(&type_descriptor.to_le_bytes());
                    data.extend_from_slice(&0u32.to_le_bytes());
                    data.extend_from_slice(&mdisp.to_le_bytes());
                    data.extend_from_slice(&(-1i32).to_le_bytes());
                    data.extend_from_slice(&0i32.to_le_bytes());
                    data.extend_from_slice(&0u32.to_le_bytes());
                    self.rdata(&data)
                })
                .collect();
            let array: Vec<u8> = descriptors.iter().flat_map(|d| d.to_le_bytes()).collect();
            let array = self.rdata(&array);
            let mut data = Vec::new();
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&(bases.len() as u32).to_le_bytes());
            data.extend_from_slice(&array.to_le_bytes());
            self.rdata(&data)
        }

        /// A vtable of `slots` tagged with a locator; returns the vtable RVA.
        fn vtable(
            &mut self,
            type_descriptor: u32,
            hierarchy: u32,
            offset: u32,
            slots: &[u32],
        ) -> u32 {
            self.rdata_cursor = (self.rdata_cursor + 7) & !7;
            let col = self.rdata_cursor;
            let mut data = Vec::new();
            for value in [1u32, offset, 0, type_descriptor, hierarchy, col] {
                data.extend_from_slice(&value.to_le_bytes());
            }
            self.rdata(&data);
            let mut table = (BASE + u64::from(col)).to_le_bytes().to_vec();
            for &slot in slots {
                table.extend_from_slice(&(BASE + u64::from(slot)).to_le_bytes());
            }
            // A null entry ends the slot list.
            table.extend_from_slice(&0u64.to_le_bytes());
            self.rdata(&table) + 8
        }

        fn code(&mut self, bytes: &[u8]) -> u32 {
            let rva = self.text_cursor;
            self.put(rva, bytes);
            self.text_cursor += ((bytes.len() as u32) + 15) & !15;
            rva
        }

        /// An IPC proxy wrapper in the shape the client build uses: the hash
        /// is stored as an immediate and both names are loaded RIP-relative.
        fn wrapper(&mut self, method: &str, interface: &str, hash: u32) -> u32 {
            let rva = self.text_cursor;
            let mut a = CodeAssembler::new(64).unwrap();
            let mut method_label = a.create_label();
            let mut interface_label = a.create_label();
            a.push(rbp).unwrap();
            a.mov(rbp, rsp).unwrap();
            a.mov(dword_ptr(rsp + 0x48), hash).unwrap();
            a.lea(rbx, ptr(method_label)).unwrap();
            a.lea(r9, ptr(interface_label)).unwrap();
            a.pop(rbp).unwrap();
            a.ret().unwrap();
            a.set_label(&mut method_label).unwrap();
            a.db(method.as_bytes()).unwrap();
            a.db(&[0]).unwrap();
            a.set_label(&mut interface_label).unwrap();
            a.db(interface.as_bytes()).unwrap();
            a.db(&[0]).unwrap();
            let code = a.assemble(BASE + u64::from(rva)).unwrap();
            self.code(&code)
        }
    }

    fn sample() -> Vec<u8> {
        let mut b = Builder::new();
        let names = ["GetSteamID", "GetSubscribedApps"];
        let wrappers: Vec<u32> = names
            .iter()
            .enumerate()
            .map(|(index, name)| b.wrapper(name, "IClientUser", 0x1000 + index as u32))
            .collect();
        let impl0 = b.code(&[0xc3]);
        let impl1 = b.code(&[0xc3]);
        let other = b.code(&[0xc3]);

        let proxy_td = b.type_descriptor(".?AVIClientUserMap@@");
        let proxy_hierarchy = b.hierarchy(&[(proxy_td, 0)]);
        b.vtable(proxy_td, proxy_hierarchy, 0, &wrappers);

        let class_td = b.type_descriptor(".?AVCUser@@");
        let iface_td = b.type_descriptor(".?AVIClientUser@@");
        let other_td = b.type_descriptor(".?AVIOther@@");
        let hierarchy = b.hierarchy(&[(class_td, 0), (other_td, 0), (iface_td, 0x40)]);
        b.vtable(class_td, hierarchy, 0, &[other]);
        b.vtable(class_td, hierarchy, 0x40, &[impl0, impl1]);
        b.bytes
    }

    #[test]
    fn names_proxy_slots_and_finds_the_implementation_vtable() {
        let bytes = sample();
        let image = PeImage::from_mapped(&bytes, BASE).unwrap();
        let vtables = rtti_vtables(&image);

        let layout = interface_layout(&image, &vtables, "IClientUser").unwrap();
        assert_eq!(layout.slot_count, 2);
        assert_eq!(layout.slots_of("GetSubscribedApps"), [1]);
        assert_eq!(layout.methods[0].name, "GetSteamID");
        assert_eq!(layout.methods[0].func_hash, 0x1000);

        let implementation =
            implementation_vtable(&image, &vtables, "CUser", "IClientUser").unwrap();
        assert_eq!(implementation.subobject_offset, 0x40);
        assert_eq!(implementation.slots.len(), 2);
    }

    #[test]
    fn rejects_non_pe_input() {
        assert!(PeImage::from_file(b"not a pe").is_err());
    }
}
