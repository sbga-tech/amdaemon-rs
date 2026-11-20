//! Passive cleartext TLS handshake observation. OpenSSL's safe API does not expose whether a server
//! acknowledged status_request but omitted CertificateStatus. Observe that extension without changing
//! transcript bytes; OpenSSL alone parses and authenticates TLS. Certificate bodies are not buffered.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub(super) struct ObservedTcp {
    pub socket: TcpStream,
    pub status_ack: bool,
    pub status_seen: bool,
    record: [u8; 5],
    record_used: usize,
    record_left: usize,
    handshake: [u8; 4],
    handshake_used: usize,
    handshake_left: usize,
    hello: Vec<u8>,
    encrypted: bool,
    deadline: Option<Instant>,
}

impl ObservedTcp {
    pub fn new(socket: TcpStream, timeout: Duration) -> Self {
        Self {
            socket,
            status_ack: false,
            status_seen: false,
            record: [0; 5],
            record_used: 0,
            record_left: 0,
            handshake: [0; 4],
            handshake_used: 0,
            handshake_left: 0,
            hello: Vec::new(),
            encrypted: false,
            deadline: Some(Instant::now() + timeout),
        }
    }

    pub fn finish_handshake(&mut self, timeout: Duration) -> io::Result<()> {
        self.deadline = None;
        self.socket.set_read_timeout(Some(timeout))?;
        self.socket.set_write_timeout(Some(timeout))
    }

    fn remaining(&self) -> io::Result<Option<Duration>> {
        self.deadline
            .map(|deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(left) }
            })
            .transpose()
    }

    fn observe(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && !self.encrypted {
            if self.record_used < 5 {
                let count = (5 - self.record_used).min(bytes.len());
                self.record[self.record_used..self.record_used + count].copy_from_slice(&bytes[..count]);
                self.record_used += count;
                bytes = &bytes[count..];
                if self.record_used < 5 {
                    continue;
                }
                self.record_left = usize::from(u16::from_be_bytes([self.record[3], self.record[4]]));
                if self.record[0] == 20 {
                    self.encrypted = true;
                    return;
                }
            }
            let count = self.record_left.min(bytes.len());
            if self.record[0] == 22 {
                self.observe_handshake(&bytes[..count]);
            }
            self.record_left -= count;
            bytes = &bytes[count..];
            if self.record_left == 0 {
                self.record_used = 0;
            }
        }
    }

    fn observe_handshake(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.handshake_used < 4 {
                let count = (4 - self.handshake_used).min(bytes.len());
                self.handshake[self.handshake_used..self.handshake_used + count].copy_from_slice(&bytes[..count]);
                self.handshake_used += count;
                bytes = &bytes[count..];
                if self.handshake_used < 4 {
                    continue;
                }
                self.handshake_left = (usize::from(self.handshake[1]) << 16)
                    | (usize::from(self.handshake[2]) << 8)
                    | usize::from(self.handshake[3]);
                if self.handshake[0] == 22 {
                    self.status_seen = true;
                }
            }
            let count = self.handshake_left.min(bytes.len());
            if self.handshake[0] == 2 && self.hello.len() + count <= 65_535 {
                self.hello.extend_from_slice(&bytes[..count]);
            }
            self.handshake_left -= count;
            bytes = &bytes[count..];
            if self.handshake_left == 0 {
                if self.handshake[0] == 2 {
                    self.status_ack = status_requested(&self.hello);
                    self.hello.clear();
                }
                self.handshake_used = 0;
            }
        }
    }
}

fn status_requested(hello: &[u8]) -> bool {
    let Some(&session_len) = hello.get(34) else { return false };
    let start = 35 + usize::from(session_len) + 3;
    let Some(extensions) = hello.get(start + 2..) else { return false };
    let mut offset = 0;
    while let Some(header) = extensions.get(offset..offset + 4) {
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if kind == 5 {
            return true;
        }
        offset += 4 + length;
    }
    false
}

impl Read for ObservedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(timeout) = self.remaining()? {
            self.socket.set_read_timeout(Some(timeout))?;
        }
        let count = self.socket.read(buf)?;
        self.observe(&buf[..count]);
        Ok(count)
    }
}

impl Write for ObservedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(timeout) = self.remaining()? {
            self.socket.set_write_timeout(Some(timeout))?;
        }
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
