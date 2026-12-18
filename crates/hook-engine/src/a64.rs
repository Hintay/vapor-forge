//! AArch64 detour backend.
//!
//! The first instruction of the target becomes a `B` to a thunk placed within
//! ±128 MiB; the thunk jumps to the replacement. The trampoline returned as
//! the original entry runs the relocated first instruction and resumes at
//! `target + 4`.

pub(crate) mod relocate;
pub(crate) mod vm;

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

use thiserror::Error;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum DetourError {
    #[error("hook target is not 4-byte aligned")]
    UnalignedTarget,
    #[error(transparent)]
    Relocate(#[from] relocate::RelocateError),
    #[error("no executable memory within branch range of the target")]
    NoNearbyMemory,
    #[error("failed to write the hook site")]
    PatchFailed,
}

/// Function pointers the AArch64 backend can hook.
///
/// # Safety
/// Implementors must be plain function pointer types.
pub unsafe trait Function: Copy + 'static {
    /// # Safety
    /// `ptr` must point to a function with this exact signature.
    unsafe fn from_ptr(ptr: *const ()) -> Self;
    fn to_ptr(&self) -> *const ();
}

macro_rules! impl_function {
    ($($arg:ident),*) => {
        // SAFETY: implemented only for function pointer types.
        unsafe impl<Ret: 'static, $($arg: 'static),*> Function for unsafe extern "C" fn($($arg),*) -> Ret {
            unsafe fn from_ptr(ptr: *const ()) -> Self {
                // SAFETY: caller guarantees `ptr` has this signature.
                unsafe { core::mem::transmute::<*const (), Self>(ptr) }
            }
            fn to_ptr(&self) -> *const () {
                *self as *const ()
            }
        }
        // SAFETY: implemented only for function pointer types.
        unsafe impl<Ret: 'static, $($arg: 'static),*> Function for extern "C" fn($($arg),*) -> Ret {
            unsafe fn from_ptr(ptr: *const ()) -> Self {
                // SAFETY: caller guarantees `ptr` has this signature.
                unsafe { core::mem::transmute::<*const (), Self>(ptr) }
            }
            fn to_ptr(&self) -> *const () {
                *self as *const ()
            }
        }
    };
}

impl_function!();
impl_function!(A);
impl_function!(A, B);
impl_function!(A, B, C);
impl_function!(A, B, C, D);
impl_function!(A, B, C, D, E);
impl_function!(A, B, C, D, E, F);
impl_function!(A, B, C, D, E, F, G);
impl_function!(A, B, C, D, E, F, G, H);
impl_function!(A, B, C, D, E, F, G, H, I);
impl_function!(A, B, C, D, E, F, G, H, I, J);
impl_function!(A, B, C, D, E, F, G, H, I, J, K);
impl_function!(A, B, C, D, E, F, G, H, I, J, K, L);
impl_function!(A, B, C, D, E, F, G, H, I, J, K, L, M);
impl_function!(A, B, C, D, E, F, G, H, I, J, K, L, M, N);

/// An inline hook on one function. Creating it builds the trampoline and
/// thunk; the target is only modified by [`GenericDetour::enable`].
pub struct GenericDetour<T: Function> {
    target: u64,
    original: u32,
    patch: u32,
    trampoline: u64,
    enabled: AtomicBool,
    _function: PhantomData<T>,
}

impl<T: Function> GenericDetour<T> {
    /// # Safety
    /// `target` must be the entry of a mapped function whose first
    /// instruction is not a branch target inside the function.
    pub unsafe fn new(target: T, detour: T) -> Result<Self, DetourError> {
        let target = target.to_ptr() as u64;
        if !target.is_multiple_of(4) {
            return Err(DetourError::UnalignedTarget);
        }
        // SAFETY: caller guarantees `target` is a mapped instruction.
        let original = unsafe { (target as *const u32).read_volatile() };
        let body = relocate::build_trampoline(original, target)?;
        let trampoline = vm::place_near(target, &body).ok_or(DetourError::NoNearbyMemory)?;
        let thunk = vm::place_near(target, &relocate::build_jump_thunk(detour.to_ptr() as u64))
            .ok_or(DetourError::NoNearbyMemory)?;
        let patch =
            relocate::encode_branch(target, thunk.address).ok_or(DetourError::NoNearbyMemory)?;
        Ok(Self {
            target,
            original,
            patch,
            trampoline: trampoline.address,
            enabled: AtomicBool::new(false),
            _function: PhantomData,
        })
    }

    /// # Safety
    /// The replacement must be ready to receive calls.
    pub unsafe fn enable(&self) -> Result<(), DetourError> {
        // SAFETY: `target` was validated as an aligned instruction in `new`.
        if !unsafe { vm::write_instruction(self.target, self.patch) } {
            return Err(DetourError::PatchFailed);
        }
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    /// # Safety
    /// No caller may depend on the replacement staying installed.
    pub unsafe fn disable(&self) -> Result<(), DetourError> {
        // SAFETY: `target` was validated as an aligned instruction in `new`.
        if !unsafe { vm::write_instruction(self.target, self.original) } {
            return Err(DetourError::PatchFailed);
        }
        self.enabled.store(false, Ordering::Release);
        Ok(())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Entry point that runs the original function.
    pub fn trampoline(&self) -> &() {
        // SAFETY: the trampoline stays mapped for the process lifetime; the
        // reference only carries its address.
        unsafe { &*(self.trampoline as *const ()) }
    }
}

// SAFETY: the detour holds addresses only; patching is internally serialized
// by the kernel's VM map lock and atomic word stores.
unsafe impl<T: Function> Send for GenericDetour<T> {}
// SAFETY: see the `Send` implementation.
unsafe impl<T: Function> Sync for GenericDetour<T> {}

#[cfg(test)]
mod tests {
    use super::GenericDetour;

    /// Machine code in an RX page whose maximum protection allows writes,
    /// like the text of a dylib mapped by dyld, so detour writes take the
    /// same path as for Steam's images. Every function starts with a
    /// PC-relative instruction the trampoline must relocate.
    const FIXTURE: &[u32] = &[
        // 0x00 adr_first(x): adr x1, value; ldr w1, [x1]; add w0, w0, w1; ret
        0x1000_0081,
        0xB940_0021,
        0x0B01_0000,
        0xD65F_03C0,
        1000,
        // 0x14 cbz_first(x): cbz w0, 1f; mov w0, #7; ret; 1: mov w0, #9; ret
        0x3400_0060,
        0x5280_00E0,
        0xD65F_03C0,
        0x5280_0120,
        0xD65F_03C0,
        // 0x28 bl_first: bl report_lr; br x9
        0x9400_0002,
        0xD61F_0120,
        // 0x30 report_lr: mov x0, x30; ret
        0xAA1E_03E0,
        0xD65F_03C0,
        // 0x38 ldr_first: ldr x0, value; ret; value: .quad
        0x5800_0040,
        0xD65F_03C0,
        0x5566_7788,
        0x1122_3344,
    ];
    const ADR_FIRST: usize = 0x00;
    const CBZ_FIRST: usize = 0x14;
    const BL_FIRST: usize = 0x28;
    const LDR_FIRST: usize = 0x38;

    fn map_fixture() -> usize {
        let page = super::vm::page_size() as usize;
        // SAFETY: a fresh private anonymous page; it stays mapped for the
        // rest of the test process.
        let base = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        // SAFETY: the page is writable and larger than the fixture.
        unsafe {
            core::ptr::copy_nonoverlapping(FIXTURE.as_ptr(), base.cast::<u32>(), FIXTURE.len());
            assert_eq!(
                libc::mprotect(base, page, libc::PROT_READ | libc::PROT_EXEC),
                0
            );
            super::vm::invalidate_icache(base as u64, page as u64);
        }
        base as usize
    }

    type U32Fn = unsafe extern "C" fn(u32) -> u32;
    type VoidFn = unsafe extern "C" fn();
    type U64Fn = unsafe extern "C" fn() -> u64;

    static mut ADR_DETOUR: Option<GenericDetour<U32Fn>> = None;

    unsafe extern "C" fn adr_replacement(x: u32) -> u32 {
        // SAFETY: the slot is written before enable and never moved.
        let detour = unsafe { (*core::ptr::addr_of!(ADR_DETOUR)).as_ref().unwrap() };
        // SAFETY: the trampoline runs the original with the same signature.
        let original: U32Fn = unsafe { core::mem::transmute(detour.trampoline()) };
        // SAFETY: calling the original through its trampoline.
        unsafe { original(x) + 1 }
    }

    #[test]
    fn hooks_and_unhooks_a_mapped_image() {
        let base = map_fixture();
        // SAFETY: fixture functions match the declared signatures.
        unsafe {
            let target: U32Fn = core::mem::transmute(base + ADR_FIRST);
            assert_eq!(target(5), 1005);
            ADR_DETOUR = Some(GenericDetour::new(target, adr_replacement as U32Fn).unwrap());
            let detour = (*core::ptr::addr_of!(ADR_DETOUR)).as_ref().unwrap();
            assert_eq!(target(5), 1005, "creation must not patch the target");
            detour.enable().unwrap();
            assert_eq!(target(5), 1006);
            detour.disable().unwrap();
            assert_eq!(target(5), 1005);
        }
    }

    #[test]
    fn trampolines_preserve_pc_relative_first_instructions() {
        unsafe extern "C" fn unused_u32(_: u32) -> u32 {
            0
        }
        unsafe extern "C" fn unused_void() {}
        unsafe extern "C" fn unused_u64() -> u64 {
            0
        }
        let base = map_fixture();
        // SAFETY: fixture functions match the declared signatures. The hooks
        // stay disabled; only the trampolines are called.
        unsafe {
            let target: U32Fn = core::mem::transmute(base + CBZ_FIRST);
            let cbz = GenericDetour::new(target, unused_u32 as U32Fn).unwrap();
            let cbz: U32Fn = core::mem::transmute(cbz.trampoline());
            assert_eq!(cbz(0), 9);
            assert_eq!(cbz(1), 7);

            let target: U64Fn = core::mem::transmute(base + LDR_FIRST);
            let ldr = GenericDetour::new(target, unused_u64 as U64Fn).unwrap();
            let ldr: U64Fn = core::mem::transmute(ldr.trampoline());
            assert_eq!(ldr(), 0x1122_3344_5566_7788);

            // Entered with the return address in x9; reports the link
            // register its callee observed.
            let target: VoidFn = core::mem::transmute(base + BL_FIRST);
            let bl = GenericDetour::new(target, unused_void as VoidFn).unwrap();
            let entry = bl.trampoline() as *const () as u64;
            let observed_lr: u64;
            core::arch::asm!(
                "adr x9, 2f",
                "br {entry}",
                "2:",
                entry = in(reg) entry,
                out("x0") observed_lr,
                out("x9") _,
                out("x16") _,
                out("x17") _,
                out("x30") _,
            );
            assert_eq!(observed_lr, (base + BL_FIRST + 4) as u64);
        }
    }
}
