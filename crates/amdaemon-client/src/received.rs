//! Reading the roots the daemon writes.
//!
//! The received `ServerData` and ServerIO body are bytes from another process. A block that does not satisfy its
//! schema is read as zeroes (every daemon-written block is valid when zeroed) and logged, so a facade never fails
//! because the daemon published something unexpected.

use std::sync::LazyLock;

use amdaemon_proto::schema::image::{ServerIoMirror, ServerMirror};

/// A zeroed `ServerData`, the fallback of an invalid received block.
pub(crate) static ZERO_SERVER: LazyLock<ServerMirror> = LazyLock::new(ServerMirror::new);

/// A zeroed ServerIO body, the fallback of an invalid received block.
pub(crate) static ZERO_SERVER_IO: LazyLock<ServerIoMirror> = LazyLock::new(ServerIoMirror::new);

/// The read view of a daemon-written `ServerData` block of `$server` (a [`ServerMirror`]); invalid bytes read as
/// zeroes.
macro_rules! received {
    ($server:expr, $block:ident) => {
        match $server.$block() {
            Ok(view) => view,
            Err(error) => {
                tracing::warn!(%error, "received ServerData block is invalid; reading it as zeroes");
                $crate::received::ZERO_SERVER.$block().expect("a zeroed daemon block satisfies its schema")
            }
        }
    };
}
pub(crate) use received;

/// The read view of a ServerIO block of `$server_io` (a [`ServerIoMirror`]); invalid bytes read as zeroes.
macro_rules! received_io {
    ($server_io:expr, $block:ident) => {
        match $server_io.$block() {
            Ok(view) => view,
            Err(error) => {
                tracing::warn!(%error, "received ServerIO block is invalid; reading it as zeroes");
                $crate::received::ZERO_SERVER_IO.$block().expect("a zeroed daemon block satisfies its schema")
            }
        }
    };
}
pub(crate) use received_io;
