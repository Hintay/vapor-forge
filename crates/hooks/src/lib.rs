#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(all(windows, not(target_arch = "x86_64")))]
compile_error!("the Windows runtime targets x86_64 Steam only");

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod account_downlink_worker;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod achievement_worker;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) mod capability;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod client;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod cloud_backend;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) mod context_signal;
#[cfg(test)]
mod cumulus_sim;
#[cfg(any(
    all(
        any(target_os = "linux", target_os = "macos", windows),
        debug_assertions
    ),
    all(test, target_family = "unix")
))]
#[cfg_attr(
    all(not(any(target_os = "linux", target_os = "macos", windows)), test),
    allow(dead_code)
)]
pub(crate) mod debug_api;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) mod hook_report;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod ipc_server;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod netpacket;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) mod packet_capture;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod pattern_resolver;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod platform;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod playtime_worker;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
pub(crate) mod stats_merge;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod sync_journal;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod ui;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod vtable_scan;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod watcher;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use client::install::{
    ensure_runtime_initialized, install_hook_batch, is_hook_batch_finished, HookBatch,
};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use vapor_forge_hook_engine::detour::restore_trampoline_pages_rx;
