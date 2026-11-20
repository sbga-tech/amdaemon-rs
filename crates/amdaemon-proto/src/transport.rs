//! The exchange between the daemon and the game: the three roots each end's controllers work on, and what moves
//! them between the ends, as a [`ServerTransport`] and a [`ClientTransport`]. The daemon's App and the game-side
//! controllers see only these traits. [`amdipc`] is the original's: the Messenger relation over named pipes plus the
//! ServerIO and Backup sections, on backend's IPC objects.

pub mod amdipc;

use std::fmt;

use crate::schema::backup::Record;
use crate::schema::image::{ClientImage, ServerImage, ServerIoImage, ServerIoMirror, ServerMirror};

/// Mutable view of the three images handed to the daemon's controllers each tick.
#[derive(Debug)]
pub struct RootsMut<'a> {
    /// Live `ServerData`.
    pub server: &'a mut ServerImage,
    /// Live `ClientData` (written only by what the game sends).
    pub client: &'a ClientImage,
    /// ServerIO body.
    pub server_io: &'a mut ServerIoImage,
}

/// The daemon's end (`ipc::Server`, `App+0x480`): the images the controllers work on between transactions.
pub trait ServerExchange: fmt::Debug {
    /// `Server::execute` (`0x14006BD20`): one transaction with the connected game: publish the changed images,
    /// merge what the game sent.
    fn execute(&mut self);

    /// The three data roots handed to the controllers.
    fn roots_mut(&mut self) -> RootsMut<'_>;

    /// The claimed relation index (`0..32`); `None` when no slot was claimed.
    fn relation_index(&self) -> Option<u32>;
}

/// A failure the game's end found while exchanging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientFault {
    /// The daemon speaks another protocol version (its hello token).
    VersionMismatch(u64),
}

/// The game's end (`ipc::Client`): the received `ServerData` and ServerIO, the live `ClientData`.
pub trait ClientExchange: fmt::Debug {
    /// The claimed relation index; `None` when every index was taken.
    fn relation_index(&self) -> Option<u32>;

    /// The exchange streams `ServerData` and accepts `ClientData` (`0x5E9B20`).
    fn primary_ready(&self) -> bool;

    /// Received `ServerData`.
    fn server(&self) -> &ServerMirror;

    /// Live outgoing `ClientData` bytes.
    fn client_bytes(&self) -> &[u8];

    /// Last accepted ServerIO body.
    fn server_io(&self) -> &ServerIoMirror;

    /// ServerIO bodies accepted since the connection last changed.
    fn server_io_generation(&self) -> u64;

    /// The three roots at once, for a controller stage.
    fn roots_mut(&mut self) -> (&ServerMirror, &mut ClientImage, &ServerIoMirror);

    /// One exchange (`Client::execute`, `0x5D6090`); the faults it found, in order.
    fn exchange(&mut self) -> Vec<ClientFault>;
}

/// `amdaemon::ipc::Backup` (`spec/controllers/backup_appimage.md` §3): the protected records both ends share. The
/// daemon creates it and sets up its layout; the game opens it; both read and write records.
pub trait BackupMemory: fmt::Debug {
    /// `ipc::Backup::create` (`0x14006DD00`): create or attach the memory for `relation_index` with `size` bytes
    /// of record body. `false` on failure.
    fn create(&mut self, relation_index: i32, size: u32) -> bool;

    /// `ipc::Backup::open` (`0x14006E580`, the game's entry point): attach to the existing memory. `false` when it
    /// does not exist or its header does not verify.
    fn open(&mut self, relation_index: i32) -> bool;

    /// `ipc::Backup::setupRecords` (`0x14006E0A0`): publishes the record sizes into the protected header.
    /// `false` when `records.len() > 0x40`, nothing is attached, the slots do not fit, or the header cannot be
    /// protected.
    fn setup_records(&mut self, records: &[Record]) -> bool;

    /// `ipc::Backup::recordCount` (`0x14006E720`): record count of the current header.
    fn record_count(&self) -> u32;

    /// `ipc::Backup::bodyCapacity` (`0x14006E6D0`): `0` while nothing is attached.
    fn body_capacity(&self) -> u32;

    /// `ipc::Backup::getRecordSize` (`0x14006E730`): `None` when `index >= record count`.
    fn record_size(&self, index: u32) -> Option<u32>;

    /// `ipc::Backup::getRecord` (`0x14006E7C0`): reads record `index` into `out[..size]`. `false` on a bad
    /// index, when `out` is shorter than the record, or on an unprotect/CRC failure.
    fn get_record(&self, index: u32, out: &mut [u8]) -> bool;

    /// `ipc::Backup::setRecord` (`0x14006E8D0`): writes `data[..size]` into slot `index`. `false` on a bad
    /// index, when `data` is shorter than the record, or when protection fails.
    fn set_record(&mut self, index: u32, data: &[u8]) -> bool;
}

/// Everything the daemon exchanges with the game.
#[derive(Debug)]
pub struct ServerTransport {
    /// The images and their transactions.
    pub exchange: Box<dyn ServerExchange>,
    /// The Backup controller's records.
    pub backup: Box<dyn BackupMemory>,
}

/// Everything the game exchanges with the daemon.
#[derive(Debug)]
pub struct ClientTransport {
    /// The images and their exchange.
    pub exchange: Box<dyn ClientExchange>,
    /// The Backup facade's records.
    pub backup: Box<dyn BackupMemory>,
}
