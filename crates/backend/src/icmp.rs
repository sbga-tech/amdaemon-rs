//! One ICMP echo, the probe the altr traceroute sends (`allnet.md` part 5 section 7.3, `network.md` P.11).
//!
//! [`SurgePing`] is the portable default: one `surge-ping` socket per probe, a raw ICMP socket when the process
//! may open one (root or `CAP_NET_RAW`), otherwise the unprivileged datagram ICMP socket. Routers' "time exceeded"
//! replies reach raw sockets; Linux does not deliver them to a datagram socket, so there an intermediate hop is
//! silent. Windows cabinets use `windows::icmp::WindowsIcmp` (`IcmpSendEcho2`).

use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use std::io::ErrorKind;
#[cfg(not(target_arch = "wasm32"))]
use std::net::IpAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU16, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

#[cfg(not(target_arch = "wasm32"))]
use surge_ping::{Client, Config, IcmpPacket, PingIdentifier, PingSequence, SurgeError};

use crate::Unsupported;

/// What one echo was answered with: the four reply classes of `0x1403F08D0`. libam's traceroute reply
/// (`libam::allnet::trace::Reply`) is these same outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchoStatus {
    /// Echo reply: the destination was reached (class 0).
    Reached,
    /// Net, host, protocol or port unreachable, also a local "network unreachable" (class 1).
    Unreachable,
    /// TTL expired in transit: an intermediate hop answered (class 2).
    Expired,
    /// No answer within the probe timeout, or any other status (classes 3 and 4).
    Silent,
}

/// One echo's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoReply {
    /// Which of the four reply classes came back.
    pub status: EchoStatus,
    /// The address that answered, when the probe reported one.
    pub from: Option<Ipv4Addr>,
    /// Time from send to the classified answer.
    pub rtt: Duration,
}

/// No ICMP handle or socket could be created, or the send failed in a way that is not one of the four reply
/// classes. A traceroute aborts on this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IcmpError {
    /// No ICMP handle or socket.
    #[error("icmp handle could not be created")]
    Unavailable,
    /// An OS error code outside the reply classes.
    #[error("icmp echo failed ({0:#x})")]
    Send(u32),
}

/// ICMP echo with a TTL and a timeout. Blocking; one call is one probe. Shared by the worker threads of a
/// traceroute, so it is [`Sync`].
pub trait Icmp: Send + Sync + fmt::Debug {
    /// Sends one echo to `target` with `ttl`, waiting at most `timeout`.
    ///
    /// `Err` aborts the trace (no handle, or a send failure that is not a reply class). Every reply class,
    /// including a timeout, is [`Ok`].
    fn echo(&self, target: Ipv4Addr, ttl: u8, timeout: Duration) -> Result<EchoReply, IcmpError>;
}

/// ICMP echo through the operating system's ICMP sockets (`surge-ping`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct SurgePing;

#[cfg(not(target_arch = "wasm32"))]
impl Icmp for SurgePing {
    fn echo(&self, target: Ipv4Addr, ttl: u8, timeout: Duration) -> Result<EchoReply, IcmpError> {
        // A raw socket sees every probe's replies, so concurrent probes need distinct sequence numbers.
        static SEQUENCE: AtomicU16 = AtomicU16::new(0);
        let sequence = PingSequence(SEQUENCE.fetch_add(1, Ordering::Relaxed));
        let config = Config::builder().sock_type_hint(socket2::Type::RAW).ttl(u32::from(ttl)).build();
        let runtime =
            tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| IcmpError::Unavailable)?;
        let start = Instant::now();
        let reply = |status, from| EchoReply { status, from, rtt: start.elapsed() };
        runtime.block_on(async {
            let client = Client::new(&config).map_err(|_| IcmpError::Unavailable)?;
            let mut pinger = client.pinger(IpAddr::V4(target), PingIdentifier(std::process::id() as u16)).await;
            pinger.timeout(timeout);
            match pinger.ping(sequence, &[]).await {
                Ok((IcmpPacket::V4(packet), rtt)) => Ok(EchoReply {
                    status: status_of(packet.get_icmp_type().0, packet.get_icmp_code().0),
                    from: Some(packet.get_source()),
                    rtt,
                }),
                Err(SurgeError::IOError(error))
                    if matches!(error.kind(), ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable) =>
                {
                    Ok(reply(EchoStatus::Unreachable, None))
                }
                Err(SurgeError::IOError(error)) => Err(IcmpError::Send(error.raw_os_error().unwrap_or(0) as u32)),
                // A timeout, or anything else that is not an IPv4 answer.
                Ok((IcmpPacket::V6(_), _)) | Err(_) => Ok(reply(EchoStatus::Silent, None)),
            }
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// The reply class of an ICMPv4 type and code, the same table as the Windows ICMP helper's IP statuses: echo
/// reply; net, host, protocol and port unreachable; time exceeded in transit or in reassembly.
fn status_of(kind: u8, code: u8) -> EchoStatus {
    match (kind, code) {
        (0, _) => EchoStatus::Reached,
        (3, 0..=3) => EchoStatus::Unreachable,
        (11, 0 | 1) => EchoStatus::Expired,
        _ => EchoStatus::Silent,
    }
}

/// A cabinet without ICMP sockets: no echo handle can be created.
impl Icmp for Unsupported {
    fn echo(&self, _target: Ipv4Addr, _ttl: u8, _timeout: Duration) -> Result<EchoReply, IcmpError> {
        Err(IcmpError::Unavailable)
    }
}
