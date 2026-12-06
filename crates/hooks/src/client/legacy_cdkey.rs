use core::ffi::c_void;

use tracing::debug;
use vapor_forge_config::AppId;
use vapor_forge_features::apps::AppAuthority;
use vapor_forge_hook_engine::detour::Detour;
use vapor_forge_hook_engine::original::detour_or_return;

use super::install::config;

pub(crate) const REQUIRES_LEGACY_CDKEY_NAME: &str = "IClientUser::RequiresLegacyCDKey";

/// `bool RequiresLegacyCDKey(AppId_t appId, bool *pbHasKey)`.
pub(crate) type RequiresLegacyCdKeyFn = unsafe extern "C" fn(*mut c_void, u32, *mut bool) -> bool;

pub(crate) static mut REQUIRES_LEGACY_CDKEY_DETOUR: Option<Detour<RequiresLegacyCdKeyFn>> = None;

/// Controlled apps never report a legacy CD key requirement. The launch flow
/// then skips its `GettingLegacyKey` task and no `ClientGetLegacyGameKey`
/// request is sent for them.
fn suppresses_legacy_cdkey(authority: AppAuthority) -> bool {
    authority.is_controlled()
}

// ---------------------------------------------------------------------------
// Hook: IClientUser::RequiresLegacyCDKey
// ---------------------------------------------------------------------------

pub(crate) unsafe extern "C" fn hk_requires_legacy_cdkey(
    this: *mut c_void,
    app_id: u32,
    has_key: *mut bool,
) -> bool {
    let original = detour_or_return!(
        REQUIRES_LEGACY_CDKEY_NAME,
        REQUIRES_LEGACY_CDKEY_DETOUR,
        false
    );
    if crate::capability::is_ready(crate::capability::Capability::LegacyCdKeyControl) {
        let cfg = config();
        let authority = vapor_forge_features::apps::classify_app(&cfg, AppId(app_id));
        if suppresses_legacy_cdkey(authority) {
            if !has_key.is_null() {
                // SAFETY: Steam passes a writable flag that the original function
                // also clears before returning.
                unsafe { *has_key = false };
            }
            debug!(
                app_id,
                "legacy-cdkey: controlled app reports no CD key requirement"
            );
            return false;
        }
    }
    // SAFETY: forwards Steam's untouched query with the original arguments.
    unsafe { original(this, app_id, has_key) }
}

#[cfg(test)]
mod tests {
    use super::suppresses_legacy_cdkey;
    use vapor_forge_config::AppCategory;
    use vapor_forge_features::apps::{AppAuthority, OwnershipState};

    #[test]
    fn only_controlled_apps_are_suppressed() {
        let controlled = AppAuthority::Controlled {
            category: AppCategory::Inject,
            ownership: OwnershipState::Owned,
        };
        assert!(suppresses_legacy_cdkey(controlled));
        assert!(!suppresses_legacy_cdkey(AppAuthority::Uncontrolled));
    }
}
