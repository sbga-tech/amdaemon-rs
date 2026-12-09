//! One HTTP exchange over an [`AllnetTls`] session. Blocking backend operations run on a dedicated worker;
//! frame calls only submit one operation or consume its completion. Each connect/send/receive stage retains
//! its original start deadline, and native body framing can complete before EOF unless Connection: close requires it.
//! Native framing deliberately reuses ntHttp's recovered parser: generic HTTP parsers (for example httparse)
//! do not implement its atoi lengths, close-only Connection rule or chunk terminator substring check.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::Duration;

use backend::{Step, Task, Turn, Workers};
use backend::tls::{AllnetTls, TlsError, TlsOptions, TlsTrust, TrustStore};

/// Connect, send and receive timeout of both clients.
pub const TIMEOUT: Duration = Duration::from_millis(60_000);
/// Capacity of both the aggregate native receive buffer and decoded body object.
pub const BODY_LIMIT: usize = 4096;
/// ntHttp's protocol errors: syntax (`-300`) and header (`-301`).
pub const SYNTAX: i32 = -300;
/// Header too long or too many headers.
pub const HEADER: i32 = -301;
const BLOCKING_RETRY: Duration = Duration::from_millis(10);

/// Where an exchange goes.
#[derive(Debug, Clone)]
pub struct Target {
    /// The server address.
    pub addr: Ipv4Addr,
    /// The port (443 for TLS, 80 otherwise).
    pub port: u16,
    /// TLS or plain.
    pub tls: bool,
    /// Optional certificate CN pattern; empty also skips the check for title TLS.
    pub server_name: String,
    /// The exclusive CA of a title connection, read through the cabinet file system when the exchange is created
    /// (the original's OpenSSL loads the file at connect, a moment later): `None` selects Windows ROOT, and an
    /// unreadable file fails the connection setup.
    pub ca: Option<Result<Vec<u8>, TlsError>>,
    /// Validate optional supplied OCSP staples.
    pub ocsp: bool,
}

/// Progress of an exchange.
#[derive(Debug)]
pub enum Poll {
    /// Call again next frame.
    Pending,
    /// The stage completed; the next stage starts on a later frame.
    Advanced,
    /// The complete framed answer, or the answer ending at EOF when required.
    Done(Vec<u8>),
    /// The exchange failed.
    Failed(TlsError),
}

/// One request/answer exchange; the session belongs exclusively to the worker, never the frame thread.
pub struct Exchange {
    worker: Option<Worker>,
    stage: u8,
    started: Option<u64>,
    awaiting: bool,
    response: Vec<u8>,
    framing: Option<Framing>,
    chain: Vec<Vec<u8>>,
    store: Option<Arc<TrustStore>>,
}

struct Worker {
    commands: Sender<Command>,
    replies: Receiver<Reply>,
}

#[derive(Clone, Copy)]
struct Command {
    stage: u8,
    timeout: Duration,
}

struct Reply {
    result: Result<usize, TlsError>,
    bytes: [u8; 1024],
    chain: Vec<Vec<u8>>,
    store: Option<Arc<TrustStore>>,
}

struct Transport {
    session: Box<dyn AllnetTls>,
    target: Target,
    request: Arc<[u8]>,
    commands: Receiver<Command>,
    replies: Sender<Reply>,
    retry: Option<Command>,
}

impl Task for Transport {
    fn step(&mut self, turn: Turn) -> Step {
        let command = match self.retry.take() {
            Some(command) => match self.commands.try_recv() {
                Err(TryRecvError::Disconnected) => Err(TryRecvError::Disconnected),
                Ok(_) | Err(TryRecvError::Empty) => Ok(command),
            },
            None if turn.blocking => self.commands.recv().map_err(|_| TryRecvError::Disconnected),
            None => self.commands.try_recv(),
        };
        let command = match command {
            Ok(command) => command,
            Err(TryRecvError::Empty) => return Step::Wait(Duration::ZERO),
            Err(TryRecvError::Disconnected) => {
                self.session.close();
                return Step::Done;
            }
        };
        let session = self.session.as_mut();
        let mut reply = Reply { result: Ok(0), bytes: [0; 1024], chain: Vec::new(), store: None };
        let result = match command.stage {
            0 => connect(session, &self.target, command.timeout).map(|()| {
                reply.chain = session.peer_chain();
                reply.store = session.trust_store();
                0
            }),
            1 => session.set_io_timeout(command.timeout).and_then(|()| session.write(&self.request)).map(|()| 0),
            _ => session.set_io_timeout(command.timeout).and_then(|()| session.read(&mut reply.bytes)),
        };
        if result == Err(TlsError::WouldBlock) {
            self.retry = Some(command);
            return Step::Wait(if turn.blocking { BLOCKING_RETRY } else { Duration::ZERO });
        }
        reply.result = result;
        if self.replies.send(reply).is_err() {
            self.session.close();
            return Step::Done;
        }
        Step::Wait(Duration::ZERO)
    }
}

fn connect(session: &mut dyn AllnetTls, target: &Target, timeout: Duration) -> Result<(), TlsError> {
    if !target.tls {
        return session.connect_plain(target.addr, target.port, timeout);
    }
    let trust = match &target.ca {
        None => TlsTrust::WindowsRoot,
        Some(Ok(pem)) => TlsTrust::Pem(pem),
        Some(Err(error)) => return Err(*error),
    };
    session.connect(
        target.addr,
        target.port,
        TlsOptions { server_name: &target.server_name, trust, ocsp: target.ocsp },
        timeout,
    )
}

impl Exchange {
    /// Moves an unconnected session into its worker; no transport operation runs on this thread.
    pub fn new(
        workers: &dyn Workers,
        session: Box<dyn AllnetTls>,
        target: Target,
        request: impl Into<Arc<[u8]>>,
    ) -> Self {
        let (commands, command_rx) = mpsc::channel();
        let (reply_tx, replies) = mpsc::channel();
        let request = request.into();
        let worker = workers
            .start(
                "allnet-http",
                Box::new(Transport { session, target, request, commands: command_rx, replies: reply_tx, retry: None }),
            )
            .ok()
            .map(|worker| {
                worker.detach();
                Worker { commands, replies }
            });
        Self {
            worker,
            stage: 0,
            started: None,
            awaiting: false,
            response: Vec::new(),
            framing: None,
            chain: Vec::new(),
            store: None,
        }
    }

    /// Polls once without waiting. Receive-stage progress never resets the absolute stage-start deadline.
    pub fn step(&mut self, tick: u64) -> Poll {
        let started = *self.started.get_or_insert(tick);
        let elapsed = Duration::from_millis(tick.wrapping_sub(started));
        if elapsed > TIMEOUT {
            self.close();
            return Poll::Failed(if self.stage == 0 { TlsError::ConnectTimeout } else { TlsError::Timeout });
        }
        let Some(worker) = self.worker.as_ref() else { return Poll::Failed(TlsError::Io) };
        if !self.awaiting {
            let timeout = TIMEOUT.saturating_sub(elapsed).max(Duration::from_millis(1));
            if worker.commands.send(Command { stage: self.stage, timeout }).is_err() {
                return Poll::Failed(TlsError::Io);
            }
            self.awaiting = true;
            return Poll::Pending;
        }
        let reply = match worker.replies.try_recv() {
            Ok(reply) => reply,
            Err(TryRecvError::Empty) => return Poll::Pending,
            Err(TryRecvError::Disconnected) => return Poll::Failed(TlsError::Io),
        };
        self.awaiting = false;
        let count = match reply.result {
            Ok(count) => count,
            Err(error) => return Poll::Failed(error),
        };
        if self.stage < 2 {
            if self.stage == 0 {
                self.chain = reply.chain;
                self.store = reply.store;
            }
            self.stage += 1;
            self.started = None;
            return Poll::Advanced;
        }
        if count > reply.bytes.len() || self.response.len() + count > BODY_LIMIT {
            return Poll::Failed(TlsError::Io);
        }
        self.response.extend_from_slice(&reply.bytes[..count]);
        if self.framing.is_none() {
            match Framing::read(&self.response) {
                Ok(framing) => self.framing = framing,
                // Pass protocol errors to the caller's existing HTTP parser and error mapping.
                Err(_) => return Poll::Done(std::mem::take(&mut self.response)),
            }
        }
        if count == 0 || self.framing.as_ref().is_some_and(|framing| framing.complete(&self.response)) {
            Poll::Done(std::mem::take(&mut self.response))
        } else {
            Poll::Pending
        }
    }

    /// Moves the connected session's peer chain and exact OpenSSL trust store to its CMS consumer.
    pub fn take_certificate_evidence(&mut self) -> (Vec<Vec<u8>>, Option<Arc<TrustStore>>) {
        (std::mem::take(&mut self.chain), self.store.take())
    }

    /// Releases the worker without waiting for a pending backend operation or joining its thread.
    pub fn close(&mut self) {
        self.worker = None;
    }
}

/// Native ntHttp framing, not generic HTTP keep-alive policy. A non-close Connection value is an error.
struct Framing {
    body: usize,
    length: Option<usize>,
    chunked: bool,
    close: bool,
}

impl Framing {
    fn read(raw: &[u8]) -> Result<Option<Self>, i32> {
        let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else { return Ok(None) };
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| SYNTAX)?;
        let mut framing = Self { body: split + 4, length: None, chunked: false, close: false };
        let mut encoding = None;
        for line in head.split("\r\n").skip(1) {
            let (name, value) = line.split_once(':').ok_or(SYNTAX)?;
            let value = value.trim_start();
            if name.eq_ignore_ascii_case("Connection") {
                if !value.eq_ignore_ascii_case("close") {
                    return Err(SYNTAX);
                }
                framing.close = true;
            } else if name.eq_ignore_ascii_case("Content-Length") && framing.length.is_none() {
                let length = content_length(value) as usize;
                if length != 0 {
                    if length > BODY_LIMIT {
                        return Err(HEADER);
                    }
                    framing.length = Some(length);
                }
            } else if name.eq_ignore_ascii_case("Transfer-Encoding") && encoding.is_none() {
                encoding = Some(value);
            }
        }
        if framing.length.is_none()
            && let Some(encoding) = encoding
        {
            if !encoding.eq_ignore_ascii_case("chunked") {
                return Err(SYNTAX);
            }
            framing.chunked = true;
        }
        Ok(Some(framing))
    }

    fn complete(&self, raw: &[u8]) -> bool {
        if self.close {
            return false;
        }
        if let Some(length) = self.length {
            let rest = &raw[self.body..];
            rest.iter().position(|&byte| byte == 0).unwrap_or(rest.len()) >= length
        } else {
            self.chunked && raw.windows(3).any(|window| window == b"0\r\n")
        }
    }
}

/// A parsed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Status code.
    pub status: u32,
    /// Header `(name, value)` pairs in order.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Answer {
    /// The first header named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Parses a native ntHttp answer bounded to the 4096-byte aggregate receive buffer. The first nonzero
/// `atoi` Content-Length takes precedence over chunked framing and must be present in full.
pub fn parse_http(raw: &[u8]) -> Result<Answer, i32> {
    if raw.len() > BODY_LIMIT {
        return Err(SYNTAX);
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(SYNTAX)?;
    let (head, rest) = (&raw[..split], &raw[split + 4..]);
    let head = std::str::from_utf8(head).map_err(|_| SYNTAX)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(SYNTAX)?;
    let mut parts = status_line.splitn(3, ' ');
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(SYNTAX);
    }
    let status: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or(SYNTAX)?;
    if parts.next().is_some_and(|r| r.len() > 255) {
        return Err(HEADER);
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(SYNTAX)?;
        let value = value.trim_start();
        if headers.len() >= 15 || name.len() > 255 || value.len() > 255 {
            return Err(HEADER);
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    let answer = Answer { status, headers, body: Vec::new() };
    if answer
        .headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("Connection") && !value.eq_ignore_ascii_case("close"))
    {
        return Err(SYNTAX);
    }
    let length =
        answer.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Content-Length")).find_map(|(_, value)| {
            let length = content_length(value);
            (length != 0).then_some(length as usize)
        });
    let body = if let Some(length) = length {
        if length > BODY_LIMIT || rest.iter().position(|&byte| byte == 0).unwrap_or(rest.len()) < length {
            return Err(HEADER);
        }
        rest[..length].to_vec()
    } else if let Some(encoding) = answer.header("Transfer-Encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(SYNTAX);
        }
        dechunk(rest)?
    } else {
        rest.to_vec()
    };
    if body.len() > BODY_LIMIT {
        return Err(SYNTAX);
    }
    Ok(Answer { body, ..answer })
}

/// ntHttp stores the C runtime's `atoi` of the value in an unsigned length field.
fn content_length(text: &str) -> u32 {
    crate::util::atoi(text.as_bytes()) as u32
}

fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, i32> {
    let mut body = Vec::new();
    loop {
        let eol = rest.windows(2).position(|w| w == b"\r\n").ok_or(SYNTAX)?;
        let size = std::str::from_utf8(&rest[..eol])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok());
        let size = size.ok_or(SYNTAX)?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok(body);
        }
        if size > BODY_LIMIT - body.len() || size > rest.len().saturating_sub(2) || &rest[size..size + 2] != b"\r\n" {
            return Err(SYNTAX);
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}
