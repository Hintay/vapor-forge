//! `IClientUtils::GetAppID` as answered to IPC callers.
//!
//! `CSteamEngine` implements `IClientUtils` as a secondary base, and the IPC
//! dispatcher reaches `GetAppID` only through that vtable entry. A game's
//! in-process networking takes its local AppId from this call and checks peer
//! relay certificates against it, so an avatared app reports its avatar here.

use core::ffi::c_void;
use std::collections::HashMap;
use std::sync::Mutex;

use tracing::{info, warn};
use vapor_forge_config::AppId;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_hook_engine::original::original_detour;

pub(crate) const GET_APP_ID_NAME: &str = "CSteamEngine::GetAppID";

pub(crate) type GetAppIdFn = unsafe extern "C" fn(*mut c_void) -> u32;

pub(crate) static mut GET_APP_ID_DETOUR: Option<Detour<GetAppIdFn>> = None;

/// Avatar reported for each real AppId, so each mapping is logged once.
static LOGGED: Mutex<Option<HashMap<u32, u32>>> = Mutex::new(None);

fn original_get_app_id() -> Option<GetAppIdFn> {
    // SAFETY: installation stores the detour before enabling it.
    unsafe { original_detour(GET_APP_ID_NAME, std::ptr::addr_of!(GET_APP_ID_DETOUR)) }
}

pub(crate) unsafe extern "C" fn hk_get_app_id(this: *mut c_void) -> u32 {
    let Some(original) = original_get_app_id() else {
        warn!("CSteamEngine::GetAppID original function is unavailable");
        return 0;
    };
    // SAFETY: forwarding the dispatcher's own object pointer.
    let real = unsafe { original(this) };
    if real == 0 {
        return real;
    }
    let runtime = super::install::runtime_snapshot();
    let presented = presented_app_id(real, &runtime.avatar_map);
    if presented != real {
        log_mapping(real, presented);
    }
    presented
}

fn presented_app_id(real: u32, avatar_map: &HashMap<AppId, AppId>) -> u32 {
    match vapor_forge_features::app_avatar::get_avatar(AppId(real), avatar_map) {
        Some(avatar) if avatar.0 != 0 => avatar.0,
        _ => real,
    }
}

fn log_mapping(real: u32, avatar: u32) {
    let mut logged = LOGGED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if logged.get_or_insert_with(HashMap::new).insert(real, avatar) != Some(avatar) {
        info!(real, avatar, "app-avatar: GetAppID reports avatar");
    }
}

#[cfg(test)]
mod tests {
    use super::presented_app_id;
    use std::collections::HashMap;
    use vapor_forge_config::AppId;

    #[test]
    fn avatared_apps_report_the_avatar() {
        let map = HashMap::from([(AppId(4_370_210), AppId(480))]);
        assert_eq!(presented_app_id(4_370_210, &map), 480);
        assert_eq!(presented_app_id(570, &map), 570);
    }
}
