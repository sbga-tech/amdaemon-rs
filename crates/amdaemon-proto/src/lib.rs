//! The amdaemon 2024 protocol (`amdaemonExe Ver.91f83d14`) as both ends of the connection use it: the daemon
//! (`amdaemon-server`) and the game-side library (`amdaemon-client`).
//!
//! Layers, bottom up (`spec/ipc/{transport,messenger_crypto,server}.md`). The OS objects underneath (named pipes,
//! sections, mutexes, same-logon memory protection) are backend's `ipc` interface ([`backend::ipc::IpcPlatform`]).
//!
//! * [`mutex`] — the recursive-lock accounting of the named mutexes.
//! * [`shared_memory`], [`serverio`], [`backup`] — size-stamped named sections, the ServerIO publisher and the
//!   protected Backup object.
//! * [`frame`], [`crypto`], [`messenger`] — 16-byte-header frames, the P-256/AES-GCM session and the Messenger
//!   state machine.
//! * [`relation`], [`header`], [`delta`], [`stream`] — relation index allocation, the application message format,
//!   delta publication and the publication streams of both ends.
//! * [`schema`] — byte images of `ServerData` / `ClientData` / the ServerIO body and the checked `zero-schema`
//!   views of every block placed in them.
//! * [`transport`] — the exchange each end's controllers work through, and [`transport::amdipc`], the original's
//!   on the layers above: the daemon's [`Server`](transport::amdipc::Server) and the game's
//!   [`Client`](transport::amdipc::Client).
//!
//! Dead in the original binary and therefore not implemented: the AES-CBC record mode, and the shared-memory
//! Messenger channel (`mode == 1`). Both Messenger factories pass mode 0.
//!
//! Diagnostics are `tracing` events; the process that links the crate installs the subscriber.

#![forbid(unsafe_code)]

pub mod backup;
pub mod crypto;
pub mod delta;
pub mod frame;
pub mod header;
pub mod messenger;
pub mod mutex;
pub mod relation;
pub mod schema;
pub mod serverio;
pub mod shared_memory;
pub mod stream;
pub mod transport;
