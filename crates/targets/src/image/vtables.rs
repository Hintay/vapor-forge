//! RTTI vtables by class name. Itanium images are searched from the type
//! name: the typeinfo pointing at the name, then the vtables pointing at the
//! typeinfo. MSVC images list every vtable tagged with a Complete Object
//! Locator once, on first use.

use super::{single, Abi, Image};
use crate::msvc_vtable::{base_class_offset, rtti_vtables, RttiVtable};

/// Largest subobject offset a vtable's offset-to-top may give.
const MAX_SUBOBJECT_OFFSET: i64 = 0x10_0000;
/// Longest base-class path followed through Itanium typeinfos.
const MAX_BASE_DEPTH: usize = 16;
const MAX_BASES: u32 = 64;
const MAX_SLOTS: usize = 2000;
const TYPE_NAME_MAX: usize = 512;

/// A vtable of a class: the primary one, or one of a base subobject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Vtable {
    /// The first slot: the address objects store as their vtable pointer.
    pub address: u64,
    /// Minus the offset of the subobject the vtable belongs to; 0 for the
    /// primary vtable.
    pub offset_to_top: i64,
    /// Slot contents, as stored: thunks are not followed.
    pub slots: Vec<u64>,
}

impl Vtable {
    pub fn subobject_offset(&self) -> u64 {
        self.offset_to_top.unsigned_abs()
    }
}

impl From<&RttiVtable> for Vtable {
    fn from(vtable: &RttiVtable) -> Self {
        Self {
            address: u64::from(vtable.vtable_rva),
            offset_to_top: -i64::from(vtable.subobject_offset),
            slots: vtable.slots.iter().map(|&slot| u64::from(slot)).collect(),
        }
    }
}

/// Itanium mangled name of `class`, `C` or `a::b::C`.
fn itanium_name(class: &str) -> String {
    let parts: Vec<&str> = class.split("::").collect();
    let encoded: String = parts
        .iter()
        .map(|part| format!("{}{part}", part.len()))
        .collect();
    if parts.len() == 1 {
        encoded
    } else {
        format!("N{encoded}E")
    }
}

/// MSVC decorated name of a class outside any namespace.
fn msvc_name(class: &str) -> String {
    format!(".?AV{class}@@")
}

impl Image<'_> {
    /// Every COL-tagged vtable of a PE image; empty for other formats.
    pub fn msvc_vtables(&self) -> &[RttiVtable] {
        self.msvc_vtables
            .get_or_init(|| self.pe.as_ref().map(rtti_vtables).unwrap_or_default())
    }

    /// Every vtable of `class`, by address.
    pub fn vtables_of(&self, class: &str) -> Vec<Vtable> {
        match self.abi() {
            Abi::Msvc => {
                let name = msvc_name(class);
                self.msvc_vtables()
                    .iter()
                    .filter(|vtable| vtable.type_name == name)
                    .map(Vtable::from)
                    .collect()
            }
            Abi::Itanium => {
                let cached = self.vtables.borrow().get(class).cloned();
                let vtables = cached.unwrap_or_else(|| {
                    let mut vtables: Vec<Vtable> = self
                        .typeinfos(class)
                        .into_iter()
                        .flat_map(|typeinfo| self.itanium_vtables(typeinfo))
                        .collect();
                    vtables.sort_unstable_by_key(|vtable| vtable.address);
                    vtables.dedup();
                    let vtables: std::rc::Rc<[Vtable]> = vtables.into();
                    self.vtables
                        .borrow_mut()
                        .insert(class.to_owned(), vtables.clone());
                    vtables
                });
                vtables.to_vec()
            }
        }
    }

    /// The primary vtable of `class`.
    pub fn primary_vtable(&self, class: &str) -> Result<Vtable, String> {
        let primary = self
            .vtables_of(class)
            .into_iter()
            .filter(|vtable| vtable.offset_to_top == 0);
        single(primary, &format!("{class} primary vtables"))
    }

    /// The vtable `class` uses for its `base` subobject, `base` being a
    /// non-virtual base class.
    pub fn subobject_vtable(&self, class: &str, base: &str) -> Option<Vtable> {
        let mut matches = match self.abi() {
            Abi::Msvc => {
                let pe = self.pe.as_ref()?;
                let (class, base) = (msvc_name(class), msvc_name(base));
                self.msvc_vtables()
                    .iter()
                    .filter(|vtable| {
                        vtable.type_name == class
                            && base_class_offset(pe, vtable.hierarchy_rva, &base)
                                == Some(vtable.subobject_offset)
                    })
                    .map(Vtable::from)
                    .collect::<Vec<_>>()
            }
            Abi::Itanium => {
                let base_name = itanium_name(base);
                let offsets: Vec<i64> = self
                    .typeinfos(class)
                    .into_iter()
                    .filter_map(|typeinfo| self.base_offset(typeinfo, &base_name, 0))
                    .collect();
                self.vtables_of(class)
                    .into_iter()
                    .filter(|vtable| offsets.contains(&-vtable.offset_to_top))
                    .collect()
            }
        }
        .into_iter();
        let found = matches.next()?;
        matches.next().is_none().then_some(found)
    }

    /// Typeinfos naming `class`.
    fn typeinfos(&self, class: &str) -> Vec<u64> {
        let word = self.arch.word_size() as u64;
        let mut typeinfos: Vec<u64> = self
            .strings(&itanium_name(class))
            .into_iter()
            .flat_map(|name| self.pointers_to(name))
            .filter_map(|slot| slot.checked_sub(word))
            .collect();
        typeinfos.sort_unstable();
        typeinfos.dedup();
        typeinfos
    }

    /// The type name a typeinfo points at.
    fn typeinfo_name(&self, typeinfo: u64) -> Option<&str> {
        let word = self.arch.word_size() as u64;
        let name = self.string_at(self.pointer_at(typeinfo + word)?, TYPE_NAME_MAX)?;
        let mangled = name.starts_with('N') && name.ends_with('E')
            || name
                .split_at_checked(name.find(|c: char| !c.is_ascii_digit())?)
                .is_some_and(|(digits, rest)| digits.parse() == Ok(rest.len()));
        mangled.then_some(name)
    }

    /// Vtables whose typeinfo slot holds `typeinfo`: an offset-to-top word,
    /// the typeinfo pointer, then the code pointers of the slots.
    fn itanium_vtables(&self, typeinfo: u64) -> Vec<Vtable> {
        let word = self.arch.word_size() as u64;
        let mut out = Vec::new();
        for slot in self.pointers_to(typeinfo) {
            let Some(header) = slot.checked_sub(word) else {
                continue;
            };
            if self.is_pointer_slot(header) {
                continue;
            }
            let Some(offset_to_top) = self
                .signed_word_at(header)
                .filter(|offset| (-MAX_SUBOBJECT_OFFSET..=0).contains(offset))
            else {
                continue;
            };
            let address = slot + word;
            let slots: Vec<u64> = (0..MAX_SLOTS as u64)
                .map_while(|index| self.code_pointer_at(address + index * word))
                .collect();
            if !slots.is_empty() {
                out.push(Vtable {
                    address,
                    offset_to_top,
                    slots,
                });
            }
        }
        out
    }

    /// Offset of the non-virtual base named `base` (mangled) in the class
    /// of `typeinfo`, through single (`__si_class_type_info`) and multiple
    /// (`__vmi_class_type_info`) inheritance.
    fn base_offset(&self, typeinfo: u64, base: &str, depth: usize) -> Option<i64> {
        if depth > MAX_BASE_DEPTH {
            return None;
        }
        let word = self.arch.word_size() as u64;
        let fields = typeinfo + 2 * word;
        let parent = self
            .pointer_at(fields)
            .filter(|&parent| self.typeinfo_name(parent).is_some());
        if let Some(parent) = parent {
            if self.typeinfo_name(parent) == Some(base) {
                return Some(0);
            }
            return self.base_offset(parent, base, depth + 1);
        }
        let flags = self.u32_at(fields)?;
        let count = self.u32_at(fields + 4)?;
        if flags > 3 || !(1..=MAX_BASES).contains(&count) {
            return None;
        }
        (0..u64::from(count)).find_map(|index| {
            let entry = fields + 8 + index * 2 * word;
            let parent = self.pointer_at(entry)?;
            let offset_flags = self.signed_word_at(entry + word)?;
            // Bit 0 marks a virtual base, whose offset is not constant.
            if offset_flags & 1 != 0 {
                return None;
            }
            let offset = offset_flags >> 8;
            if self.typeinfo_name(parent)? == base {
                Some(offset)
            } else {
                Some(offset + self.base_offset(parent, base, depth + 1)?)
            }
        })
    }
}
