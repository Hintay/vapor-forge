// aarch64 Wine: PE code (ARM64 and ARM64EC) keeps the TEB in x18, which Linux
// code treats as an ordinary register. Wine's Unix side reads the TEB through
// pthread data instead, exported from ntdll.so as NtCurrentTeb, so the TEB is
// available from both PE and Unix contexts. x18 only has to hold the TEB while
// PE code runs: when this library calls PE code and when a hook returns to it.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Wine's directory of PE modules for the host architecture.
pub const PE_DIR: &str = "aarch64-windows";

static CURRENT_TEB: AtomicUsize = AtomicUsize::new(0);

/// The current thread's TEB, or 0 on a thread Wine did not create.
pub fn teb() -> usize {
    let mut function = CURRENT_TEB.load(Ordering::Acquire);
    if function == 0 {
        let Some(found) = crate::pe_context::unix_ntdll_symbol(b"NtCurrentTeb") else {
            return 0;
        };
        CURRENT_TEB.store(found, Ordering::Release);
        function = found;
    }
    // SAFETY: ntdll.so exports `TEB *NtCurrentTeb(void)` with the C ABI.
    let function: unsafe extern "C" fn() -> usize = unsafe { core::mem::transmute(function) };
    // SAFETY: NtCurrentTeb only reads thread-specific data.
    unsafe { function() }
}

/// Call a PE function with up to eight integer arguments and x18 holding the
/// TEB. Unused arguments are ignored by the callee.
///
/// # Safety
/// `function` must be an ARM64 or ARM64EC function taking at most eight
/// integer or pointer arguments that are valid for it.
pub unsafe fn call_pe8(function: usize, args: [usize; 8]) -> usize {
    let teb = teb();
    let result: usize;
    // SAFETY: the callee follows AAPCS64 for these integer arguments. x18 is
    // overwritten with the TEB. x23, x24 and x28 are not preserved by
    // ARM64EC callees, since the emulator may reuse them while running x64
    // code.
    unsafe {
        core::arch::asm!(
            "mov x18, x17",
            "blr x16",
            inout("x16") function => _,
            inout("x17") teb => _,
            inlateout("x0") args[0] => result,
            inlateout("x1") args[1] => _,
            inlateout("x2") args[2] => _,
            inlateout("x3") args[3] => _,
            inlateout("x4") args[4] => _,
            inlateout("x5") args[5] => _,
            inlateout("x6") args[6] => _,
            inlateout("x7") args[7] => _,
            out("x18") _,
            out("x23") _,
            out("x24") _,
            out("x28") _,
            clobber_abi("C"),
        );
    }
    result
}

/// Build the address PE code calls for `hook`: an entry that keeps the
/// caller's x18 across the hook, whose Linux code may reuse the register.
/// Hooks take at most eight arguments, all passed in registers.
pub fn hook_entry(hook: usize) -> Option<usize> {
    let code = [
        0xa9bf_7bf2, // stp x18, x30, [sp, #-16]!
        0x5800_00b0, // ldr x16, hook (the literal below)
        0xd63f_0200, // blr x16
        0xa8c1_7bf2, // ldp x18, x30, [sp], #16
        0xd65f_03c0, // ret
        0xd503_201f, // nop, aligning the literal
        hook as u32,
        (hook >> 32) as u32,
    ];
    vapor_forge_hook_engine::detour::place_code_near(hook, &code)
}
