//! The Windows implementation of the backend, one file per interface: the operating-system services, devices and
//! vendor DLLs of a cabinet, selected on Windows by [`Backend::default`](crate::Backend::default).
//!
//! Every `unsafe` block of the backend lives here, each with a `// SAFETY:` comment. Crates
//! are used wherever they behave like the original; the raw `windows-sys` calls that remain have no equivalent
//! crate.

#[cfg(feature = "adapters")]
pub mod adapters;
#[cfg(feature = "clock")]
pub(crate) mod clock;
#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "hid")]
pub mod hid;
#[cfg(feature = "hwm")]
pub mod hwm;
#[cfg(feature = "icmp")]
pub mod icmp;
#[cfg(feature = "ipc")]
pub mod ipc;
#[cfg(feature = "keychip")]
pub mod keychip;
#[cfg(feature = "preload")]
pub mod preload;
#[cfg(feature = "registry")]
pub mod registry;
#[cfg(feature = "services")]
pub mod services;
#[cfg(feature = "system")]
pub mod system;
#[cfg(feature = "thinca")]
pub mod thinca;
#[cfg(feature = "tls")]
pub(crate) mod tls;
#[cfg(feature = "video")]
pub mod video;

#[cfg(feature = "serial")]
pub(crate) mod serial;
#[cfg(feature = "hid")]
mod util;
