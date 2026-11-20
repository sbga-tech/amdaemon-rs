//! ServerIO (SVIO): the daemon publishes the USB-IO / JVS body to the game through shared memory
//! (`amdaemon::ipc::serverIO::{Sender, Receiver}`, `spec/ipc/transport.md` §6, `spec/client/core.md` §3.1).
//!
//! Kernel objects for relation index `k`: section `amdipc_shm_daemon_svio_shm_<k>` (payload `0x1670` bytes) and
//! mutex `daemon_svio_mtx_<k>`. The payload is the packet
//!
//! ```text
//! 0x0000  u32 crc32      CRC-32/ISO-HDLC over body[0 .. 0x1668)
//! 0x0004  [u8; 0x1668]   ServerIO body, verbatim
//! 0x166C  [u8; 4]        tail: never written after construction (stale protected bytes once published)
//! ```
//!
//! protected in place with the same-logon memory protector. There is no change detection: every tick
//! republishes the whole body. A reader locks the mutex, copies the payload, unprotects it and checks the CRC.

use std::rc::Rc;

use backend::ipc::{IpcPlatform, Services};

use crate::mutex::MutexHolder;
use crate::relation::RELATION_COUNT;
use crate::schema::image::{SERVER_IO_BODY_SIZE, ServerIoImage, ServerIoMirror};
use crate::shared_memory::SharedMemory;

/// Payload size of the SVIO section: CRC + body + 4 tail bytes (`0x1670`).
pub const SERVER_IO_PACKET_LEN: usize = 4 + SERVER_IO_BODY_SIZE + 4;
/// Section name prefix (`0x1405F21C0`).
const SECTION_PREFIX: &str = "daemon_svio_shm_";
/// Mutex name prefix (`0x1405F73A8`).
const MUTEX_PREFIX: &str = "daemon_svio_mtx_";

/// Section name (without the `amdipc_shm_` prefix) of relation index `index`.
pub fn section_name(index: u32) -> String {
    format!("{SECTION_PREFIX}{index}")
}

/// Mutex name of relation index `index`.
pub fn mutex_name(index: u32) -> String {
    format!("{MUTEX_PREFIX}{index}")
}

/// `serverIO::Sender::Impl`: owns the live ServerIO body the JVS/USBIO controllers write into.
///
/// Without a valid relation index (or when the section cannot be mapped) the sender is inert: ticks and
/// resets do nothing, but the body stays usable.
#[derive(Debug)]
pub struct Sender {
    shm: Option<SharedMemory>,
    body: ServerIoImage,
    publish_count: u64,
    staging: Box<[u8; SERVER_IO_PACKET_LEN]>,
    mutex: Option<MutexHolder>,
    services: Services,
}

impl Sender {
    /// Creates the sender for `relation_index` (`0x140075DB0`): maps the section (zero-filled even when it
    /// already exists) and opens the publication mutex.
    pub fn new(platform: &dyn IpcPlatform, relation_index: Option<u32>) -> Self {
        let body = ServerIoImage::new();
        let mut sender = Self {
            shm: None,
            body,
            publish_count: 0,
            staging: Box::new([0; SERVER_IO_PACKET_LEN]),
            mutex: None,
            services: platform.services(),
        };
        if let Some(index) = relation_index.filter(|&index| index < RELATION_COUNT) {
            sender.shm = SharedMemory::create(platform, SERVER_IO_PACKET_LEN as u32, &section_name(index), true).ok();
            sender.mutex = MutexHolder::open(platform, Some(&mutex_name(index)));
        }
        sender
    }

    /// The section is mapped (`0x140075CB0`).
    pub fn is_valid(&self) -> bool {
        self.shm.is_some()
    }

    /// The live ServerIO body.
    pub fn body(&self) -> &ServerIoImage {
        &self.body
    }

    /// The live ServerIO body, for the controllers (`Server accessor 0x14006BD70`).
    pub fn body_mut(&mut self) -> &mut ServerIoImage {
        &mut self.body
    }

    /// Number of packets published since construction or the last reset (process-local, `0x140076190`).
    pub fn publish_count(&self) -> u64 {
        self.publish_count
    }

    /// Per-tick publication (`0x140075CF0`): republishes the whole body when the section is mapped.
    pub fn tick(&mut self) {
        if self.shm.is_some() {
            self.write_server_io_data_to_shm();
        }
    }

    /// `writeServerIODataToShm` (`0x1400762D0`).
    fn write_server_io_data_to_shm(&mut self) {
        let body = self.body.bytes();
        let crc = crc32fast::hash(body);
        self.staging[..4].copy_from_slice(&crc.to_le_bytes());
        self.staging[4..4 + SERVER_IO_BODY_SIZE].copy_from_slice(body);
        if !self.services.protect(&mut self.staging[..]) {
            tracing::error!("encrypting the serverio image failed");
            return;
        }
        let Some(shm) = self.shm.as_mut() else { return };
        if let Some(mutex) = self.mutex.as_mut() {
            mutex.lock();
        }
        // The payload is exactly the packet size, so the write cannot be out of range.
        let _ = shm.write(0, &self.staging[..]);
        if let Some(mutex) = self.mutex.as_mut() {
            mutex.unlock();
        }
        self.publish_count += 1;
    }

    /// Blanks the published region (`0x140076230`): the session restarted, so the previous packet is stale.
    /// The local body and staging packet are untouched.
    pub fn reset(&mut self) {
        let Some(shm) = self.shm.as_mut() else { return };
        self.publish_count = 0;
        if let Some(mutex) = self.mutex.as_mut() {
            mutex.lock();
        }
        let _ = shm.fill_zero(0, SERVER_IO_PACKET_LEN);
        if let Some(mutex) = self.mutex.as_mut() {
            mutex.unlock();
        }
    }
}

impl Drop for Sender {
    /// `0x140075C50`: blank the region before the mapping goes away.
    fn drop(&mut self) {
        self.reset();
    }
}

/// `serverIO::Receiver::Impl` (`0x5E9360` in the game): attaches to the daemon's SVIO section and accepts a packet
/// only when it unprotects and its CRC matches.
///
/// Every accepted packet advances [`Receiver::generation`], including a repeat of the same bytes: the game's
/// readiness rule counts accepted reads, not changes. A rejected packet keeps the previous body and generation.
#[derive(Debug)]
pub struct Receiver {
    platform: Rc<dyn IpcPlatform>,
    index: Option<u32>,
    shm: Option<SharedMemory>,
    mutex: Option<MutexHolder>,
    body: ServerIoMirror,
    scratch: Box<[u8; SERVER_IO_PACKET_LEN]>,
    generation: u64,
    services: Services,
}

impl Receiver {
    /// Creates the receiver for `relation_index` (`0x5E9360`); an index of 32 or more (or none) leaves it inert.
    /// Nothing is attached yet: [`Receiver::read`] attaches on demand.
    pub fn new(platform: Rc<dyn IpcPlatform>, relation_index: Option<u32>) -> Self {
        let index = relation_index.filter(|&index| index < RELATION_COUNT);
        let mutex = index.and_then(|index| MutexHolder::open(platform.as_ref(), Some(&mutex_name(index))));
        let services = platform.services();
        Self {
            platform,
            index,
            shm: None,
            mutex,
            body: ServerIoMirror::new(),
            scratch: Box::new([0; SERVER_IO_PACKET_LEN]),
            generation: 0,
            services,
        }
    }

    /// The last accepted ServerIO body.
    pub fn body(&self) -> &ServerIoMirror {
        &self.body
    }

    /// Number of packets accepted since construction or the last [`Receiver::reset`].
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// One read (`0x5E97D0`): attach when detached (`0x5E9600`), copy the packet under the mutex, unprotect it,
    /// check the CRC and accept it. Returns whether a packet was accepted.
    pub fn read(&mut self) -> bool {
        let Some(index) = self.index else { return false };
        if self.shm.is_none() {
            let name = section_name(index);
            // Probe first: a section that does not exist yet is the normal state before the daemon publishes.
            if self.platform.open_section(&crate::shared_memory::section_name(&name)).is_none() {
                return false;
            }
            self.shm = SharedMemory::open(self.platform.as_ref(), &name).ok();
        }
        let Some(shm) = self.shm.as_ref() else { return false };
        if let Some(mutex) = self.mutex.as_mut() {
            mutex.lock();
        }
        let copied = shm.read(0, &mut self.scratch[..]);
        if let Some(mutex) = self.mutex.as_mut() {
            mutex.unlock();
        }
        if !copied || !self.services.unprotect(&mut self.scratch[..]) {
            return false;
        }
        let stored = u32::from_le_bytes([self.scratch[0], self.scratch[1], self.scratch[2], self.scratch[3]]);
        let body = &self.scratch[4..4 + SERVER_IO_BODY_SIZE];
        if crc32fast::hash(body) != stored {
            return false;
        }
        self.body.bytes_mut().copy_from_slice(body);
        self.generation += 1;
        true
    }

    /// The session restarted (`0x5E92D0`): detach and clear the accepted generation. The last body stays.
    pub fn reset(&mut self) {
        self.shm = None;
        self.generation = 0;
    }
}
