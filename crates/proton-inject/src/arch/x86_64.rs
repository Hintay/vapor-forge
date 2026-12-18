// x86_64 Wine: the TEB lives at the gs base and PE code uses the Microsoft x64
// ABI.

/// Wine's directory of PE modules for the host architecture.
pub const PE_DIR: &str = "x86_64-windows";

const TEB_SELF: usize = 0x30;

/// The current thread's TEB. Must run on a Wine thread, where the gs base
/// holds the TEB.
pub fn teb() -> usize {
    let teb: usize;
    // SAFETY: on Wine threads the gs base is the TEB and TEB.NtTib.Self is at
    // 0x30.
    unsafe {
        core::arch::asm!(
            "mov {teb}, qword ptr gs:[{offset}]",
            teb = out(reg) teb,
            offset = const TEB_SELF,
            options(nostack, readonly, preserves_flags)
        );
    }
    teb
}

/// Call a PE function with up to eight integer arguments. Unused arguments
/// are ignored by the callee.
///
/// # Safety
/// `function` must be a PE function taking at most eight integer or pointer
/// arguments that are valid for it.
pub unsafe fn call_pe8(function: usize, args: [usize; 8]) -> usize {
    type Function =
        unsafe extern "win64" fn(usize, usize, usize, usize, usize, usize, usize, usize) -> usize;
    // SAFETY: the caller guarantees a Microsoft x64 ABI function.
    let function: Function = unsafe { core::mem::transmute(function) };
    let [a, b, c, d, e, f, g, h] = args;
    // SAFETY: forwarded caller contract.
    unsafe { function(a, b, c, d, e, f, g, h) }
}

/// The address PE code calls for `hook`, which already uses the PE ABI.
pub fn hook_entry(hook: usize) -> Option<usize> {
    Some(hook)
}
