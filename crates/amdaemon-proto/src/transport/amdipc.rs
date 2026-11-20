//! The original's exchange (`amdipc`, `spec/ipc/server.md`, `spec/client/core.md` §1.2–§3.1): a relation index in
//! the shared relation table, the primary and browser Messengers over named pipes, the ServerIO section and the
//! protected Backup section, all on backend's IPC objects. [`Server`] is the daemon's end, [`Client`] the game's.

pub mod client;
pub mod server;

use std::rc::Rc;

use backend::ipc::IpcPlatform;

pub use client::Client;
pub use server::Server;

use crate::backup::Backup;
use crate::schema::backup::Record;
use crate::transport::{BackupMemory, ClientTransport, ServerTransport};

/// The daemon's end on `ipc`: its relation, Messengers and ServerIO sender, and the Backup object.
pub fn server(ipc: Rc<dyn IpcPlatform>) -> ServerTransport {
    ServerTransport { exchange: Box::new(Server::new(ipc.as_ref())), backup: Box::new(Backup::new(ipc)) }
}

/// The game's end on `ipc`: its relation, Messengers and ServerIO receiver, and the Backup object.
pub fn client(ipc: Rc<dyn IpcPlatform>) -> ClientTransport {
    ClientTransport { exchange: Box::new(Client::new(&ipc)), backup: Box::new(Backup::new(ipc)) }
}

impl BackupMemory for Backup {
    fn create(&mut self, relation_index: i32, size: u32) -> bool {
        Backup::create(self, relation_index, size)
    }

    fn open(&mut self, relation_index: i32) -> bool {
        Backup::open(self, relation_index)
    }

    fn setup_records(&mut self, records: &[Record]) -> bool {
        Backup::setup_records(self, records)
    }

    fn record_count(&self) -> u32 {
        Backup::record_count(self)
    }

    fn body_capacity(&self) -> u32 {
        Backup::body_capacity(self)
    }

    fn record_size(&self, index: u32) -> Option<u32> {
        Backup::record_size(self, index)
    }

    fn get_record(&self, index: u32, out: &mut [u8]) -> bool {
        Backup::get_record(self, index, out)
    }

    fn set_record(&mut self, index: u32, data: &[u8]) -> bool {
        Backup::set_record(self, index, data)
    }
}
