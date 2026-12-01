//! Windows entry point for vapor-forge.
//!
//! The library is loaded into `steam.exe` as `version.dll`. On process attach
//! it registers for DLL load notifications; once Steam loads its client
//! modules the runtime is brought up on a worker thread, outside the loader
//! lock.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(windows)]
mod windows;
