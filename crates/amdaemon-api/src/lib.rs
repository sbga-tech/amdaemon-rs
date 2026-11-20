//! `amdaemon_api.dll`: the flat C interface the managed wrapper `AMDaemon.NET.dll` binds, on top of
//! [`amdaemon_client`] (`spec/api/`).
//!
//! The export names, ordinals and parameter types are those of `amdaemonApi Ver.a8720a20` (`spec/api/exports.toml`):
//! 669 functions the wrapper imports by name. Each export forwards to the client library, which speaks the
//! 2024 protocol (`amdaemonLib Ver.91f83d14`) to the daemon. The interface rules the wrapper relies on:
//!
//! * the first call of any export creates the library state ([`state`]);
//! * objects are handed out as opaque handles that stay valid for the life of the process;
//! * text comes back as a pointer to UTF-16 that stays valid until the next export returning text through the
//!   shared buffer (or, for text owned by an object, while that object lives);
//! * failures are queued as exception records for the wrapper's exception hook, and the export returns the
//!   original's fallback value;
//! * callbacks are bridged into queues the wrapper polls (`*_register` / `*_check` / `*_done`).
//!
//! Every platform builds the interface; where the platform has no IPC objects the client never becomes ready.

mod abi;
mod exports;
mod state;
