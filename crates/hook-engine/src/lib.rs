//! Generic detour and VMT hooking mechanics: pattern-resolved trampoline
//! creation, PIC repair, trampoline page protection, and vtable slot swapping.
//!
//! This crate carries no knowledge of Steam's classes, interfaces, or modules;
//! callers supply opaque installation plans validated against their target
//! module's executable range.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
mod a64;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod detour;
#[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
#[path = "detour_a64.rs"]
pub mod detour;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
mod linux_vm;
#[cfg(target_os = "macos")]
mod mach;
pub mod original;
pub mod os_mem;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod pic_thunk;
pub mod plan;
pub mod vmt;
