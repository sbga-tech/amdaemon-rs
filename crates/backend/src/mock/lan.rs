//! In-memory LAN sockets: datagrams queued with [`SimLan::push_datagram`], everything sent recorded. The adapter
//! LAN install binds to comes from the backend's adapter enumeration (`SimAdapters`).

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::lan::{Datagram, LanNet, SyncListener};

#[derive(Debug, Default)]
struct SimLanState {
    sent: Vec<Vec<u8>>,
    inbox: VecDeque<Vec<u8>>,
    sync_inbox: VecDeque<[u8; 4]>,
    sync_sent: Vec<(Ipv4Addr, Ipv4Addr)>,
    fail_open: bool,
}

/// In-memory LAN sockets: datagrams queued with [`SimLan::push_datagram`], everything sent recorded.
#[derive(Debug, Clone, Default)]
pub struct SimLan {
    state: Arc<Mutex<SimLanState>>,
}

fn lock(state: &Mutex<SimLanState>) -> MutexGuard<'_, SimLanState> {
    state.lock().unwrap_or_else(|error| error.into_inner())
}

impl SimLan {
    /// A LAN whose sockets open and stay silent.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues a datagram for the next receive.
    pub fn push_datagram(&self, bytes: &[u8]) {
        lock(&self.state).inbox.push_back(bytes.to_vec());
    }

    /// Queues a client's sync payload for the server listener.
    pub fn push_sync(&self, payload: [u8; 4]) {
        lock(&self.state).sync_inbox.push_back(payload);
    }

    /// Every datagram sent so far.
    pub fn sent(&self) -> Vec<Vec<u8>> {
        lock(&self.state).sent.clone()
    }

    /// Every `(server, own)` sync connection made so far.
    pub fn sync_sent(&self) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        lock(&self.state).sync_sent.clone()
    }

    /// Makes socket creation fail.
    pub fn fail_open(&self, fail: bool) {
        lock(&self.state).fail_open = fail;
    }
}

impl Datagram for SimLan {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        lock(&self.state).sent.push(bytes.to_vec());
        Ok(())
    }

    fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(lock(&self.state).inbox.pop_front())
    }
}

impl SyncListener for SimLan {
    fn accept(&mut self) -> io::Result<Option<[u8; 4]>> {
        Ok(lock(&self.state).sync_inbox.pop_front())
    }
}

impl LanNet for SimLan {
    fn open_udp(&self, _local: Ipv4Addr, _broadcast: bool) -> io::Result<Box<dyn Datagram>> {
        if lock(&self.state).fail_open {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        Ok(Box::new(self.clone()))
    }

    fn listen_sync(&self, _local: Ipv4Addr) -> io::Result<Box<dyn SyncListener>> {
        if lock(&self.state).fail_open {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        Ok(Box::new(self.clone()))
    }

    fn send_sync(&self, server: Ipv4Addr, own: Ipv4Addr) -> io::Result<()> {
        lock(&self.state).sync_sent.push((server, own));
        Ok(())
    }
}
