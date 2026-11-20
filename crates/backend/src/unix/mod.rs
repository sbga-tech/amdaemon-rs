//! The Unix implementation of the backend (Linux and macOS), one file per interface: what a Unix machine offers
//! beyond the portable defaults, selected on Unix by [`Backend::default`](crate::Backend::default). Linux-only parts
//! are in `crate::linux`, macOS-only parts in `crate::macos`.
//!
//! No `unsafe`: the system interfaces are reached through `rustix`, `netdev` and `hidapi`.

#[cfg(feature = "adapters")]
pub mod adapters;
#[cfg(feature = "fs")]
pub(crate) mod fs;
#[cfg(all(feature = "hid", any(target_os = "linux", target_os = "macos")))]
pub mod hid;
#[cfg(feature = "system")]
pub mod system;
