//! The Aime DB transport: name resolution and one TCP connection per request
//! (`spec/libam/aime.md` B.1).
//!
//! [`TcpTransport`] is the default implementation, real TCP: [`TcpTransport::new`] resolves the name libam asks
//! for, [`TcpTransport::fixed`] answers one fixed address (a server on another host or a local test server).

use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::net::{SocketAddr, TcpStream};
use std::net::SocketAddrV4;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use dns_lookup::{AddrFamily, AddrInfoHints, SockType};

use crate::Unsupported;

/// A resolved server address (the 16-byte record of B.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerAddr {
    /// IPv4 address and port.
    pub addr: SocketAddrV4,
}

/// One TCP connection to the Aime DB (B.1: one connection per request).
pub trait AimeDbStream: Send {
    /// Sends the bytes.
    fn send(&mut self, data: &[u8]) -> std::io::Result<()>;
    /// Receives up to `buf.len()` bytes, waiting at most `timeout`. `Ok(0)` = the peer closed; a timeout is
    /// `Err(WouldBlock/TimedOut)`.
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize>;
}

/// The Aime DB transport: name resolution and connections.
pub trait AimeDbTransport: Send + Sync + fmt::Debug {
    /// `getaddrinfo(host, port, {AF_INET, SOCK_STREAM})` as at `0x1403543D0` (B.1; libam asks for
    /// `aime.naominet.jp:22345`). Blocking.
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<ServerAddr>;
    /// Opens one socket and waits through pending connection up to `timeout`; returns hard failures without
    /// reconnecting. The caller owns the independent hard-connect and request-level retry allowances.
    fn connect(&self, addr: ServerAddr, timeout: Duration) -> std::io::Result<Box<dyn AimeDbStream>>;
}

/// Real TCP: connects to the resolved address, or to a fixed one.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Default)]
pub struct TcpTransport {
    fixed: Option<SocketAddrV4>,
}

#[cfg(not(target_arch = "wasm32"))]
impl TcpTransport {
    /// Resolves the requested name like `0x1403543D0` (`getaddrinfo`, `AF_INET`, `SOCK_STREAM`).
    pub fn new() -> Self {
        Self::default()
    }

    /// A transport whose [`AimeDbTransport::resolve`] answers `server` without DNS.
    pub fn fixed(server: SocketAddrV4) -> Self {
        Self { fixed: Some(server) }
    }
}

/// A cabinet without a network: no name resolves.
impl AimeDbTransport for Unsupported {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<ServerAddr> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn connect(&self, _addr: ServerAddr, _timeout: Duration) -> std::io::Result<Box<dyn AimeDbStream>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct TcpIo(TcpStream);

#[cfg(not(target_arch = "wasm32"))]
impl AimeDbStream for TcpIo {
    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.0.write_all(data)
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<usize> {
        self.0.set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        self.0.read(buf)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl AimeDbTransport for TcpTransport {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<ServerAddr> {
        if let Some(addr) = self.fixed {
            return Ok(ServerAddr { addr });
        }
        let hints = AddrInfoHints {
            address: AddrFamily::Inet.into(),
            socktype: SockType::Stream.into(),
            ..AddrInfoHints::default()
        };
        dns_lookup::getaddrinfo(Some(host), Some(&port.to_string()), Some(hints))?
            .find_map(|info| match info.ok()?.sockaddr {
                SocketAddr::V4(addr) => Some(ServerAddr { addr }),
                SocketAddr::V6(_) => None,
            })
            .ok_or_else(|| std::io::Error::other("no IPv4 address"))
    }

    fn connect(&self, addr: ServerAddr, timeout: Duration) -> std::io::Result<Box<dyn AimeDbStream>> {
        let stream = TcpStream::connect_timeout(&SocketAddr::V4(addr.addr), timeout.max(Duration::from_millis(1)))?;
        stream.set_nodelay(true)?;
        Ok(Box::new(TcpIo(stream)))
    }
}
