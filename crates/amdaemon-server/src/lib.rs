//! Faithful Rust recreation of `amdaemonExe Ver.91f83d14` (May 20 2024) as a library: the daemon side of the
//! daemon ↔ game protocol and the daemon's internal behaviour, derived from the binary (`spec/`). It owns no process:
//! the `amdaemon` executable (`amdaemon-bin`) or any other host supplies the platform parts and runs it.
//!
//! - [`amdaemon_proto`]: the protocol both ends share: byte images of `ServerData` / `ClientData` / the ServerIO
//!   body with their checked block views, the relation table, Messenger session crypto, framing, publication
//!   streams, and the exchange the App works through (`amdaemon_proto::transport`: the original's `amdipc`, or
//!   another a host supplies).
//! - [`backend`]: external interfaces shared with libam: processes, services, DLLs, devices and the IPC objects.
//! - [`controllers`]: the 27 `amdaemon::server` controllers, built against the [`libam`] facade traits.
//! - [`daemon`]: `wWinMain`, the `App` lifecycle (run as the original's paced loop, or stepped by a host),
//!   the `arcade::Manager` event hub and the seams of the daemon's own services: clock, window, console,
//!   fatal-condition policy, single-instance lock and log. These are not external backends.
//! - [`executor`], [`manager`]: shared controller framework.
//!
//! Diagnostics are `tracing` events; the process host installs the subscriber ([`daemon::log::subscriber`]).
//! This crate contains no `unsafe` code and no platform `cfg`.

pub mod controllers;
pub mod daemon;
pub mod executor;
pub mod manager;

#[cfg(test)]
mod mock;
