//! IPC interfaces by name. Each `IClient*` interface has a client-side
//! proxy class, `<Interface>Map`, whose virtual methods serialize the call:
//! every wrapper loads the method name and the interface name as string
//! literals and stores or builds the method's 32-bit hash. Naming the proxy
//! slots gives the interface's slot layout, which the implementation class
//! (`CUser` for `IClientUser`, ...) shares in the vtable of its interface
//! subobject.

use std::rc::Rc;

use super::{single, Event, Image};

/// Upper bound on bytes and instructions decoded from one proxy wrapper.
const WRAPPER_WINDOW: u64 = 0x800;
const WRAPPER_INSTRUCTIONS: usize = 160;
const STRING_MAX: usize = 96;

/// One named slot of an IPC interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceMethod {
    pub slot: usize,
    pub name: String,
    pub func_hash: u32,
    /// The proxy wrapper serializing the call.
    pub wrapper: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Interface {
    pub name: String,
    pub proxy_vtable: u64,
    pub slot_count: usize,
    pub methods: Vec<InterfaceMethod>,
}

impl Interface {
    /// Slots carrying `method`; overloads share a name.
    pub fn slots_of(&self, method: &str) -> Vec<usize> {
        self.methods
            .iter()
            .filter(|entry| entry.name == method)
            .map(|entry| entry.slot)
            .collect()
    }
}

impl Image<'_> {
    /// The slot layout of `interface` (e.g. `IClientUser`), named from its
    /// IPC proxy.
    pub fn interface(&self, interface: &str) -> Result<Rc<Interface>, String> {
        let cached = self.interfaces.borrow().get(interface).cloned();
        let layout = cached.unwrap_or_else(|| {
            let layout = self.read_interface(interface).map(Rc::new);
            self.interfaces
                .borrow_mut()
                .insert(interface.to_owned(), layout.clone());
            layout
        });
        layout.ok_or_else(|| format!("{interface} proxy vtable not found"))
    }

    /// The proxy wrapper serializing `interface::method`.
    pub fn proxy_method(&self, interface: &str, method: &str) -> Result<u64, String> {
        let layout = self.interface(interface)?;
        let wrappers = layout.methods.iter().filter(|entry| entry.name == method);
        single(wrappers, &format!("{interface}::{method} proxy slots")).map(|entry| entry.wrapper)
    }

    /// `class`'s implementation of `interface::method`, and the offset of the
    /// interface subobject its `this` points at.
    pub fn implementation(
        &self,
        class: &str,
        interface: &str,
        method: &str,
    ) -> Result<(u64, u64), String> {
        let (entry, subobject) = self.implementation_entry(class, interface, method)?;
        Ok((self.thunk_target(entry), subobject))
    }

    /// The offset from a `class` object to the `this` its implementation of
    /// `interface::method` receives: the interface subobject's when the vtable
    /// entry runs the implementation with `this` as it is, 0 when the entry
    /// is a thunk that moves `this` to the class first.
    pub fn implementation_receiver(
        &self,
        class: &str,
        interface: &str,
        method: &str,
    ) -> Result<u64, String> {
        let (entry, subobject) = self.implementation_entry(class, interface, method)?;
        Ok(if self.thunk(entry).1 { 0 } else { subobject })
    }

    /// The `class` vtable entry for `interface::method`, and the offset of the
    /// interface subobject that vtable belongs to.
    fn implementation_entry(
        &self,
        class: &str,
        interface: &str,
        method: &str,
    ) -> Result<(u64, u64), String> {
        let layout = self.interface(interface)?;
        let slot = single(
            layout.slots_of(method),
            &format!("{interface}::{method} slots"),
        )?;
        let vtable = self
            .subobject_vtable(class, interface)
            .ok_or_else(|| format!("{class} vtable for {interface} not found"))?;
        let entry = *vtable
            .slots
            .get(slot)
            .ok_or_else(|| format!("{class} vtable has no slot {slot}"))?;
        Ok((entry, vtable.subobject_offset()))
    }

    fn read_interface(&self, interface: &str) -> Option<Interface> {
        let proxy = self.primary_vtable(&format!("{interface}Map")).ok()?;
        let methods = proxy
            .slots
            .iter()
            .enumerate()
            .filter_map(|(slot, &wrapper)| {
                let (name, func_hash) = self.decode_wrapper(wrapper, interface)?;
                Some(InterfaceMethod {
                    slot,
                    name,
                    func_hash,
                    wrapper,
                })
            })
            .collect();
        Some(Interface {
            name: interface.to_owned(),
            proxy_vtable: proxy.address,
            slot_count: proxy.slots.len(),
            methods,
        })
    }

    /// Method name and hash a proxy wrapper serializes, if it names
    /// `interface`. The method name is the literal loaded right before the
    /// interface name, or else the first one after it. Where the image knows
    /// the wrapper's extent, only its own code is read.
    pub fn decode_wrapper(&self, wrapper: u64, interface: &str) -> Option<(String, u32)> {
        let window = wrapper.saturating_add(WRAPPER_WINDOW);
        let end = self
            .function_end(wrapper)
            .map_or(window, |end| end.min(window));
        let mut method = None;
        let mut last_literal = None;
        let mut names_interface = false;
        let mut func_hash = None;
        self.walk(wrapper, end, WRAPPER_INSTRUCTIONS, |event| {
            match event {
                Event::Return { .. } => return false,
                Event::Load { target, .. } => match self.string_at(target, STRING_MAX) {
                    Some(text) if text == interface => {
                        if !names_interface {
                            method = last_literal;
                        }
                        names_interface = true;
                    }
                    Some(text) if is_method_shape(text) => {
                        if names_interface && method.is_none() {
                            method = Some(text);
                        }
                        last_literal = Some(text);
                    }
                    _ => {}
                },
                Event::Immediate32 { value, .. } if func_hash.is_none() => {
                    func_hash = Some(value);
                }
                _ => {}
            }
            !(names_interface && method.is_some() && func_hash.is_some())
        });
        names_interface.then_some(())?;
        Some((method?.to_owned(), func_hash?))
    }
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
