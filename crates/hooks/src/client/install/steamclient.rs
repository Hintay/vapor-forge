#![forbid(unsafe_code)]

use std::sync::Once;

use tracing::info;

static STEAMCLIENT_BATCH_INSTALL_ONCE: Once = Once::new();

pub(super) fn install_hook_batch() {
    STEAMCLIENT_BATCH_INSTALL_ONCE.call_once(|| {
        info!("hook-install: steamclient batch started");
        super::platform::install_steamclient();
        info!("hook-install: steamclient batch finished");
    });
}
