#![forbid(unsafe_code)]

use std::sync::Once;

use tracing::info;

static STEAMUI_BATCH_INSTALL_ONCE: Once = Once::new();

/// Called from la_activity after steamui.so reaches a consistent loader state.
/// Safe to call multiple times; installs only once.
pub(super) fn install_hook_batch() {
    STEAMUI_BATCH_INSTALL_ONCE.call_once(|| {
        info!("hook-install: steamui batch started");
        let installed = super::platform::install_steamui();
        info!(installed, "hook-install: steamui batch finished");
    });
}
