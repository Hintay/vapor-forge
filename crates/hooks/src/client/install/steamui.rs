#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

use tracing::{info, warn};

static STEAMUI_BATCH_INSTALL_ONCE: Once = Once::new();
pub(super) static STEAMUI_BATCH_FINISHED: AtomicBool = AtomicBool::new(false);

/// Called from la_activity after steamui.so reaches a consistent loader state.
/// Safe to call multiple times; installs only once.
pub(super) fn install_hook_batch() {
    STEAMUI_BATCH_INSTALL_ONCE.call_once(|| {
        info!("hook-install: steamui batch started");
        #[cfg(windows)]
        {
            let installed = match crate::ui::install::windows::install() {
                Ok(installed) => installed,
                Err(reason) => {
                    warn!(reason, "hook-install: steamui hooks skipped");
                    super::disable_hook_batch_capabilities(super::HookBatch::SteamUi, reason);
                    false
                }
            };
            STEAMUI_BATCH_FINISHED.store(true, Ordering::Release);
            info!(installed, "hook-install: steamui batch finished");
        }
        #[cfg(not(windows))]
        {
            let Some(ui_code) = crate::ui::install::get_steamui_code() else {
                warn!(
                "hook-install: steamui.so executable mapping unavailable, skipping steamui hooks"
            );
                super::disable_hook_batch_capabilities(
                    super::HookBatch::SteamUi,
                    "steamui executable mapping is unavailable",
                );
                STEAMUI_BATCH_FINISHED.store(true, Ordering::Release);
                info!(installed = false, "hook-install: steamui batch finished");
                return;
            };
            let Some(registry) = super::load_pattern_registry("steamui", &ui_code) else {
                warn!("hook-install: steamui pattern target rejected");
                super::disable_hook_batch_capabilities(
                    super::HookBatch::SteamUi,
                    "steamui pattern target is unavailable",
                );
                STEAMUI_BATCH_FINISHED.store(true, Ordering::Release);
                info!(installed = false, "hook-install: steamui batch finished");
                return;
            };
            let installed = crate::ui::install::install(&ui_code, &registry);
            STEAMUI_BATCH_FINISHED.store(true, Ordering::Release);
            info!(installed, "hook-install: steamui batch finished");
        }
    });
}
