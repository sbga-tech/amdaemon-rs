//! The LAN interface of LAN install: the beacon UDP socket and the sync channel (`spec/libam/network.md` L.9).
//! The adapter LAN install binds to is the Eth0 choice over [`Adapters`](crate::Adapters).
//!
//! [`StdLanNet`] uses `socket2` for pre-bind options and backlog one, then standard-library I/O.
//! UDP roles share a local port; sync listeners are recreated after every bounded receive cycle.

use std::fmt;
use std::io;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
use std::net::Ipv4Addr;
#[cfg(not(target_arch = "wasm32"))]
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
#[cfg(not(target_arch = "wasm32"))]
use std::thread;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

#[cfg(not(target_arch = "wasm32"))]
use socket2::{Domain, Protocol, Socket, Type};

use crate::Unsupported;

/// UDP port of the beacon (`0x9CB0`).
pub const BEACON_PORT: u16 = 40112;
/// TCP port of the sync channel.
pub const SYNC_PORT: u16 = 40110;
/// Largest beacon datagram (`1020` bytes of payload).
pub const MAX_DATAGRAM: usize = 1020;

/// The beacon UDP socket (non-blocking).
pub trait Datagram: Send + fmt::Debug {
    /// Sends one datagram to the beacon destination.
    fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// The next received datagram, `None` when nothing is waiting.
    fn recv(&mut self) -> io::Result<Option<Vec<u8>>>;
}

/// The TCP sync listener of a server, driven only by its independent role worker.
pub trait SyncListener: Send + fmt::Debug {
    /// One accept/receive cycle, bounded by 1000 ms, followed by unconditional socket recreation.
    fn accept(&mut self) -> io::Result<Option<[u8; 4]>>;
}

/// The sockets LAN install opens.
pub trait LanNet: Send + Sync + fmt::Debug {
    /// Opens the beacon socket bound to `<local>:40112`; both roles enable reuse before binding.
    fn open_udp(&self, local: Ipv4Addr, broadcast: bool) -> io::Result<Box<dyn Datagram>>;
    /// Listens on `<local>:40110` with backlog one.
    fn listen_sync(&self, local: Ipv4Addr) -> io::Result<Box<dyn SyncListener>>;
    /// Connects to `<server>:40110` and sends the 4 bytes of `own` on the catcher worker.
    fn send_sync(&self, server: Ipv4Addr, own: Ipv4Addr) -> io::Result<()>;
}

/// Sockets from `std::net`. The datagram goes to `target`, the sockets bind `bind_port` / `sync_port`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct StdLanNet {
    bind_port: u16,
    sync_port: u16,
    target: SocketAddrV4,
}

#[cfg(not(target_arch = "wasm32"))]
impl StdLanNet {
    /// The production ports: bind 40112, broadcast to `255.255.255.255:40112`, sync on 40110.
    pub fn real() -> Self {
        Self::new(BEACON_PORT, SocketAddrV4::new(Ipv4Addr::BROADCAST, BEACON_PORT), SYNC_PORT)
    }

    /// Custom ports (tests on `127.0.0.1`).
    pub fn new(bind_port: u16, target: SocketAddrV4, sync_port: u16) -> Self {
        Self { bind_port, sync_port, target }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct StdDatagram {
    socket: UdpSocket,
    target: SocketAddrV4,
}

#[cfg(not(target_arch = "wasm32"))]
impl Datagram for StdDatagram {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.socket.send_to(bytes, self.target).map(drop)
    }

    fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        // The extra byte detects successful Unix truncation; Windows truncation errors remain errors.
        let mut buffer = [0u8; MAX_DATAGRAM + 1];
        match self.socket.recv_from(&mut buffer) {
            Ok((len, _)) if len <= MAX_DATAGRAM => Ok(Some(buffer[..len].to_vec())),
            Ok(_) => Err(io::ErrorKind::InvalidData.into()),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct StdSyncListener {
    listener: Option<TcpListener>,
    address: SocketAddr,
}

#[cfg(not(target_arch = "wasm32"))]
fn sync_listener(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    // Unix needs address reuse to reproduce Windows' immediate listener recreation after an accepted peer closes.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

#[cfg(not(target_arch = "wasm32"))]
impl StdSyncListener {
    fn receive(&self, listener: &TcpListener) -> io::Result<Option<[u8; 4]>> {
        let deadline = Instant::now() + Duration::from_millis(1000);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        return Ok(None);
                    };
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(remaining))?;
                    let mut payload = [0u8; 4];
                    return match stream.read(&mut payload) {
                        Ok(0) => Ok(None),
                        Ok(_) => Ok(Some(payload)),
                        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                            Ok(None)
                        }
                        Err(error) => Err(error),
                    };
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl SyncListener for StdSyncListener {
    fn accept(&mut self) -> io::Result<Option<[u8; 4]>> {
        let result = match self.listener.take() {
            Some(listener) => self.receive(&listener),
            None => Err(io::ErrorKind::NotConnected.into()),
        };
        // Drop the old listener before reopening, including after timeout/error. Reopen failure is retried next tick.
        self.listener = sync_listener(self.address).ok();
        result
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl LanNet for StdLanNet {
    fn open_udp(&self, local: Ipv4Addr, broadcast: bool) -> io::Result<Box<dyn Datagram>> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.set_broadcast(broadcast)?;
        socket.bind(&SocketAddr::from((local, self.bind_port)).into())?;
        socket.set_nonblocking(true)?;
        let socket: UdpSocket = socket.into();
        Ok(Box::new(StdDatagram { socket, target: self.target }))
    }

    fn listen_sync(&self, local: Ipv4Addr) -> io::Result<Box<dyn SyncListener>> {
        let listener = sync_listener(SocketAddr::from((local, self.sync_port)))?;
        let address = listener.local_addr()?;
        Ok(Box::new(StdSyncListener { listener: Some(listener), address }))
    }

    fn send_sync(&self, server: Ipv4Addr, own: Ipv4Addr) -> io::Result<()> {
        let mut stream =
            TcpStream::connect_timeout(&SocketAddr::from((server, self.sync_port)), Duration::from_millis(1000))?;
        stream.set_write_timeout(Some(Duration::from_millis(1000)))?;
        stream.write_all(&own.octets())
    }
}

/// A cabinet without LAN sockets: nothing opens, listens or connects.
impl LanNet for Unsupported {
    fn open_udp(&self, _local: Ipv4Addr, _broadcast: bool) -> io::Result<Box<dyn Datagram>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn listen_sync(&self, _local: Ipv4Addr) -> io::Result<Box<dyn SyncListener>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn send_sync(&self, _server: Ipv4Addr, _own: Ipv4Addr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
