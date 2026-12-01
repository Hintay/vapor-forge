//! i686 bridging for SteamUI functions GCC compiled with regparm(3): the
//! first three arguments arrive in `eax`, `edx` and `ecx`, and the caller
//! cleans the stack.

use core::ffi::c_void;

/// Hook entry for `CSteamUIAppController::FillInAppOverview`: passes the
/// register arguments to the cdecl hook.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn fill_in_app_overview_entry() {
    // At entry esp is 12 modulo 16; three pushes realign it for the call.
    core::arch::naked_asm!(
        "push ecx",
        "push edx",
        "push eax",
        "call {hook}",
        "add esp, 12",
        "ret",
        hook = sym super::hk_fill_in_app_overview,
    );
}

/// Call the regparm(3) `function` with `first`, `second` and `third`.
///
/// # Safety
/// `function` must be a regparm(3) function taking three pointer arguments.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn call3(
    _function: usize,
    _first: *mut c_void,
    _second: *mut c_void,
    _third: *mut c_void,
) {
    // The callee returns straight to our caller, which pops the arguments.
    core::arch::naked_asm!(
        "mov eax, [esp + 8]",
        "mov edx, [esp + 12]",
        "mov ecx, [esp + 16]",
        "jmp dword ptr [esp + 4]",
    );
}

#[cfg(test)]
mod tests {
    use super::call3;
    use core::ffi::c_void;

    /// regparm(3): stores the second and third arguments through the first.
    #[unsafe(naked)]
    unsafe extern "C" fn store_two() {
        core::arch::naked_asm!("mov [eax], edx", "mov [eax + 4], ecx", "ret");
    }

    #[test]
    fn passes_arguments_in_eax_edx_ecx() {
        let mut slots = [0u32; 2];
        // SAFETY: store_two is regparm(3) and writes two words to `slots`.
        unsafe {
            call3(
                store_two as *const () as usize,
                slots.as_mut_ptr().cast::<c_void>(),
                0x1111 as *mut c_void,
                0x2222 as *mut c_void,
            );
        }
        assert_eq!(slots, [0x1111, 0x2222]);
    }
}
