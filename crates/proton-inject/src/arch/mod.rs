// Architecture-specific pieces of the Wine integration: TEB access, calls into
// PE code, and the entry used when PE code calls a hook.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::*;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

/// TEB offsets shared by x86_64 and ARM64EC, which both use the x64 layout.
pub const TEB_CLIENT_PROCESS: usize = 0x40;
pub const TEB_CLIENT_THREAD: usize = 0x48;
pub const TEB_PEB: usize = 0x60;

/// Call a PE function from a Wine thread with up to eight integer or pointer
/// arguments.
///
/// # Safety
/// `function` must be a PE function whose parameters match `args`.
pub unsafe fn call_pe<const N: usize>(function: usize, args: [usize; N]) -> usize {
    const { assert!(N <= 8) };
    let mut all = [0; 8];
    all[..N].copy_from_slice(&args);
    // SAFETY: forwarded caller contract; extra arguments are ignored.
    unsafe { call_pe8(function, all) }
}

/// Define a hook with the calling convention of the PE code that calls it:
/// the Microsoft x64 ABI on x86_64, AAPCS64 (which ARM64EC follows for
/// integer arguments) on aarch64.
macro_rules! pe_abi {
    (
        $(#[$meta:meta])*
        $vis:vis unsafe fn $name:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? $body:block
    ) => {
        #[cfg(target_arch = "x86_64")]
        $(#[$meta])*
        $vis unsafe extern "win64" fn $name($($arg: $ty),*) $(-> $ret)? $body

        #[cfg(target_arch = "aarch64")]
        $(#[$meta])*
        $vis unsafe extern "C" fn $name($($arg: $ty),*) $(-> $ret)? $body
    };
}
pub(crate) use pe_abi;
