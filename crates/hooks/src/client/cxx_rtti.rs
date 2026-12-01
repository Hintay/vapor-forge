//! C++ object headers for the objects VF hands to Steam.
//!
//! Steam treats these as polymorphic C++ objects. Some builds read
//! `typeid(*object).name()` before dispatching to them (for example
//! `CInternalCallbacks::DispatchCallback` in 1794536281), which follows the
//! Itanium ABI layout: the word before the address point is the type_info
//! pointer and the word before that is offset-to-top. A bare function-pointer
//! table would hand Steam whatever memory precedes it.

#[cfg(not(windows))]
use core::ffi::{c_char, c_void, CStr};

/// The part of `std::type_info` Steam reads: the name pointer after the
/// type_info's own vtable pointer. Nothing calls through that vtable pointer.
#[cfg(not(windows))]
#[repr(C)]
pub(crate) struct TypeInfo {
    vtable: *const c_void,
    name: *const c_char,
}

#[cfg(not(windows))]
// SAFETY: both fields point to immutable process-lifetime data.
unsafe impl Sync for TypeInfo {}

#[cfg(not(windows))]
impl TypeInfo {
    /// `name` is an Itanium-mangled type name without a leading `*`.
    pub(crate) const fn new(name: &'static CStr) -> Self {
        Self {
            vtable: core::ptr::null(),
            name: name.as_ptr(),
        }
    }

    #[cfg(test)]
    pub(crate) fn name(&self) -> &'static CStr {
        // SAFETY: `name` comes from a `&'static CStr`.
        unsafe { CStr::from_ptr(self.name) }
    }
}

/// A primary vtable: offset-to-top, the type_info pointer, then the virtual
/// functions. Objects store [`CxxVtable::address_point`].
#[cfg(not(windows))]
#[repr(C)]
pub(crate) struct CxxVtable<T> {
    offset_to_top: isize,
    type_info: *const TypeInfo,
    entries: T,
}

#[cfg(not(windows))]
// SAFETY: the type_info pointer refers to an immutable static, and the entries
// are function pointers.
unsafe impl<T: Sync> Sync for CxxVtable<T> {}

#[cfg(not(windows))]
impl<T> CxxVtable<T> {
    pub(crate) const fn new(type_info: &'static TypeInfo, entries: T) -> Self {
        Self {
            offset_to_top: 0,
            type_info,
            entries,
        }
    }

    /// The address an object's vtable pointer must hold.
    pub(crate) const fn address_point(&'static self) -> *const T {
        &self.entries
    }
}

/// MSVC x64 RTTI for a single class without bases, as `typeid` reads it.
///
/// The word before the vtable's address point holds the Complete Object
/// Locator. The locator stores 32-bit offsets from an image base it recovers
/// as its own address minus its `self_offset`. One static block keeps every
/// record, so the block start serves as that base and each offset is a field
/// offset.
#[cfg(windows)]
pub(crate) mod msvc {
    use core::ffi::c_void;
    use core::mem::offset_of;

    #[repr(C)]
    struct CompleteObjectLocator {
        signature: u32,
        offset: u32,
        constructor_displacement_offset: u32,
        type_descriptor: u32,
        class_descriptor: u32,
        self_offset: u32,
    }

    /// `type_info::name()` caches the undecorated name in `spare` on first
    /// use, so the descriptor must be writable.
    #[repr(C)]
    struct TypeDescriptor<const N: usize> {
        vftable: *const c_void,
        spare: core::cell::UnsafeCell<*mut c_void>,
        name: [u8; N],
    }

    #[repr(C)]
    struct ClassHierarchyDescriptor {
        signature: u32,
        attributes: u32,
        base_class_count: u32,
        base_class_array: u32,
    }

    #[repr(C)]
    struct BaseClassDescriptor {
        type_descriptor: u32,
        contained_bases: u32,
        member_displacement: i32,
        vbtable_displacement: i32,
        vbtable_offset: i32,
        attributes: u32,
        class_descriptor: u32,
    }

    /// RTTI records followed by the vtable whose entries are `T`. The locator
    /// is the block's first field, so the block address is the locator's.
    #[repr(C)]
    pub(crate) struct Vtable<T, const N: usize> {
        locator: CompleteObjectLocator,
        type_descriptor: TypeDescriptor<N>,
        hierarchy: ClassHierarchyDescriptor,
        base_class_array: [u32; 1],
        base_class: BaseClassDescriptor,
        locator_pointer: *const c_void,
        entries: T,
    }

    // SAFETY: the pointers refer to the block itself. Only the MSVC runtime
    // writes `spare`, and it does so with an atomic compare-exchange.
    unsafe impl<T: Sync, const N: usize> Sync for Vtable<T, N> {}

    impl<T, const N: usize> Vtable<T, N> {
        /// `name` is the decorated name with its NUL, e.g.
        /// `.?AVInternalCallback@VaporForge@@\0`. `this` is the static being
        /// initialized; only its address is taken.
        pub(crate) const fn new(this: &'static Self, name: &[u8; N], entries: T) -> Self {
            Self {
                locator: CompleteObjectLocator {
                    signature: 1,
                    offset: 0,
                    constructor_displacement_offset: 0,
                    type_descriptor: offset_of!(Self, type_descriptor) as u32,
                    class_descriptor: offset_of!(Self, hierarchy) as u32,
                    self_offset: offset_of!(Self, locator) as u32,
                },
                type_descriptor: TypeDescriptor {
                    vftable: core::ptr::null(),
                    spare: core::cell::UnsafeCell::new(core::ptr::null_mut()),
                    name: *name,
                },
                hierarchy: ClassHierarchyDescriptor {
                    signature: 0,
                    attributes: 0,
                    base_class_count: 1,
                    base_class_array: offset_of!(Self, base_class_array) as u32,
                },
                base_class_array: [offset_of!(Self, base_class) as u32],
                base_class: BaseClassDescriptor {
                    type_descriptor: offset_of!(Self, type_descriptor) as u32,
                    contained_bases: 0,
                    member_displacement: 0,
                    vbtable_displacement: -1,
                    vbtable_offset: 0,
                    attributes: 0,
                    class_descriptor: offset_of!(Self, hierarchy) as u32,
                },
                // The locator is the first field, so its address is the block's.
                locator_pointer: (this as *const Self).cast(),
                entries,
            }
        }

        /// The address an object's vtable pointer must hold.
        pub(crate) const fn address_point(&'static self) -> *const T {
            &self.entries
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        static VTABLE: Vtable<[usize; 2], 8> = Vtable::new(&VTABLE, b".?AVA@@\0", [1, 2]);

        #[test]
        fn locator_precedes_the_address_point_and_resolves_the_type_name() {
            let words = VTABLE.address_point().cast::<usize>();
            // SAFETY: the word before the entries is the block's locator pointer.
            let locator = unsafe { *words.sub(1) } as *const u8;
            let read = |at: usize| {
                // SAFETY: offsets come from the locator inside the static block.
                unsafe { locator.add(at).cast::<u32>().read_unaligned() }
            };
            assert_eq!(read(0), 1);
            // SAFETY: the image base is the locator minus its self offset.
            let base = unsafe { locator.sub(read(20) as usize) };
            // SAFETY: the type descriptor offset points into the same block.
            let name = unsafe { base.add(read(12) as usize + 16) };
            // SAFETY: the name is NUL-terminated inside the block.
            let name = unsafe { core::ffi::CStr::from_ptr(name.cast()) };
            assert_eq!(name.to_bytes(), b".?AVA@@");
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    static TYPE: TypeInfo = TypeInfo::new(c"N10VaporForge4TestE");
    static VTABLE: CxxVtable<[usize; 2]> = CxxVtable::new(&TYPE, [1, 2]);

    #[test]
    fn address_point_is_preceded_by_type_info_and_offset_to_top() {
        let words = VTABLE.address_point().cast::<usize>();
        // SAFETY: `CxxVtable` is `repr(C)`; the two words before the entries
        // are its own fields.
        let (type_info, offset_to_top, first) = unsafe {
            (
                *words.sub(1) as *const TypeInfo,
                *words.sub(2) as isize,
                *words,
            )
        };
        assert_eq!(offset_to_top, 0);
        assert_eq!(first, 1);
        // SAFETY: the pointer was just read from the static vtable.
        let name = unsafe { &*type_info }.name();
        assert_eq!(name, c"N10VaporForge4TestE");
        assert_ne!(name.to_bytes()[0], b'*');
    }
}
