//! The owned copy of a controller's `ClientData` block (`spec/client/core.md` §5.2).
//!
//! Facade calls write into the controller's own copy, never straight into the live `ClientData`: the daemon's
//! hello snapshot overwrites the live image on every (re)connection. Before each exchange the controller copies
//! its block back into the live image, so nothing a caller asked for is lost to a reconnection.

use amdaemon_proto::schema::image::ClientImage;
use zerocopy::IntoBytes;

/// An 8-byte-aligned copy of `len` bytes of `ClientData` at `offset`.
#[derive(Debug)]
pub(crate) struct BlockSnapshot {
    offset: usize,
    len: usize,
    // `u64` storage gives the alignment every client block schema needs without `unsafe`.
    words: Box<[u64]>,
}

impl BlockSnapshot {
    /// A zeroed copy of the block at `offset` of `len` bytes.
    pub fn new(offset: usize, len: usize) -> Self {
        Self { offset, len, words: vec![0; len.div_ceil(8)].into_boxed_slice() }
    }

    /// The block bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.words.as_bytes()[..self.len]
    }

    /// The block bytes, for the controller's checked block view.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.words.as_mut_bytes()[..self.len]
    }

    /// Copies the owned block into the live image (before an exchange).
    pub fn restore(&self, client: &mut ClientImage) {
        client.bytes_mut()[self.offset..self.offset + self.len].copy_from_slice(self.bytes());
    }

    /// Takes the live image's block as the owned copy (first activation, restart).
    pub fn refresh(&mut self, client: &ClientImage) {
        let (offset, len) = (self.offset, self.len);
        self.bytes_mut().copy_from_slice(&client.bytes()[offset..offset + len]);
    }
}

/// Declares a typed snapshot of a client block schema: `snapshot!(ClientProcess @ 0x1A28)` yields a
/// [`BlockSnapshot`] sized for the schema, and `view_mut!` gives its checked write view.
macro_rules! client_snapshot {
    ($schema:ident @ $offset:expr) => {
        $crate::snapshot::BlockSnapshot::new($offset, $schema::SCHEMA_SIZE)
    };
}
pub(crate) use client_snapshot;

/// The checked write view of a snapshot created by [`client_snapshot!`]; client block schemas accept every bit
/// pattern, so the proof cannot fail.
macro_rules! snapshot_mut {
    ($schema:ident, $snapshot:expr) => {
        $schema::access_mut($snapshot.bytes_mut()).expect("client block schemas accept every bit pattern")
    };
}
pub(crate) use snapshot_mut;

/// The checked read view of a snapshot created by [`client_snapshot!`].
macro_rules! snapshot_ref {
    ($schema:ident, $snapshot:expr) => {
        $schema::access($snapshot.bytes()).expect("client block schemas accept every bit pattern")
    };
}
pub(crate) use snapshot_ref;
