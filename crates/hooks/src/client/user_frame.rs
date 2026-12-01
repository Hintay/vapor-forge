//! `CUser::RunFrame`, Steam's per-frame user update on the engine thread.
//! Windows runs queued package work from here.

use core::ffi::c_void;

use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_hook_engine::original::detour_or_return;

pub(crate) const USER_RUN_FRAME_NAME: &str = "CUser::RunFrame";

pub(crate) type UserRunFrameFn = unsafe extern "C" fn(*mut c_void);

pub(crate) static mut USER_RUN_FRAME_DETOUR: Option<Detour<UserRunFrameFn>> = None;

pub(crate) unsafe extern "C" fn hk_user_run_frame(this: *mut c_void) {
    // SAFETY: USER_RUN_FRAME_DETOUR is set before the hook is enabled.
    let original = detour_or_return!(USER_RUN_FRAME_NAME, USER_RUN_FRAME_DETOUR);
    super::package::run_frame_work(this);
    // SAFETY: forwards Steam's own receiver to the original frame update.
    unsafe { original(this) };
}
