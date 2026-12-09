//! The Aime DB client (`spec/libam/aime.md` B.1 to B.5): one TCP connection per request with a 5 s deadline,
//! three immediate hard-connect reconnects (10 ms before and after reopening), then a separate request retry
//! after 500 ms. Requests run as [`Workers`] tasks ([`start`]), keeping socket waits and pauses off the frame loop.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::time::Duration;

use super::proto::{self, AimeReply, DbParams, cmd};
use super::{InternalCode, LogEntry, RawCampaignClear, RawCampaignInfo, SingleLog, flags};
use backend::aime_db::{AimeDbStream, AimeDbTransport, ServerAddr};
use backend::{Step, Task, Turn, Worker, Workers};

/// Overall deadline of one request (B.5, `client+32`).
pub(super) const DEADLINE: Duration = Duration::from_millis(5000);
/// Pause before the single retry (B.5).
const RETRY_PAUSE: Duration = Duration::from_millis(500);
/// Each side of reopening a socket after a hard connect failure (`0x14035ECB0`).
const RECONNECT_PAUSE: Duration = Duration::from_millis(10);
/// Receive slice: how often the abort flag and the deadline are looked at.
const RECV_SLICE: Duration = Duration::from_millis(20);
const RECONNECTS: u8 = 3;
const RECONNECT_PAUSES: u8 = 2;
const JOB_NAME: &str = "aime-db";
const RESOLVE_NAME: &str = "aime-resolve";

/// A request failed: `9` for a response with an unexpected command, `10` for everything else (B.5).
type Failure = InternalCode;

/// The response command that answers `request`.
const fn reply_of(request: u16) -> u16 {
    match request {
        cmd::FELICA_LOOKUP | cmd::FELICA_REGISTER => cmd::FELICA_REPLY,
        cmd::AIME_LOOKUP | cmd::AIME_REGISTER => cmd::AIME_REPLY,
        cmd::LOG_STATUS => cmd::LOG_STATUS_REPLY,
        cmd::SINGLE_LOG => cmd::SINGLE_LOG_REPLY,
        cmd::CAMPAIGN_INFO => cmd::CAMPAIGN_INFO_REPLY,
        cmd::CAMPAIGN_CLEAR => cmd::CAMPAIGN_CLEAR_REPLY,
        cmd::AIME_LOOKUP2 => cmd::AIME_LOOKUP2_REPLY,
        cmd::LITE_S_LOOKUP => cmd::LITE_S_REPLY,
        cmd::MULTI_LOG => cmd::MULTI_LOG_REPLY,
        cmd::ALIVE => cmd::ALIVE_REPLY,
        _ => 0,
    }
}

#[derive(Default)]
struct Shared {
    abort: AtomicBool,
    inline: AtomicBool,
}

/// A finished or running background job.
pub(super) struct Pending<T> {
    rx: Receiver<T>,
    shared: Arc<Shared>,
    done: Option<T>,
}

impl<T> Pending<T> {
    /// `true` once the job produced its result.
    pub(super) fn is_done(&mut self) -> bool {
        if self.done.is_none() {
            match self.rx.try_recv() {
                Ok(value) => self.done = Some(value),
                Err(TryRecvError::Empty) => {}
                // The worker died without a result: abandon it as failed by never completing is wrong, so the
                // job reports done with no value; callers treat `take` = None as a failure.
                Err(TryRecvError::Disconnected) => return true,
            }
        }
        self.done.is_some()
    }

    /// The result, once.
    pub(super) fn take(&mut self) -> Option<T> {
        self.is_done();
        self.done.take()
    }

    /// Asks the worker to give up (`db+976`, `0x14034F6B0`).
    pub(super) fn abort(&self) {
        self.shared.abort.store(true, Ordering::Relaxed);
    }

    /// Waits for the result up to `timeout` (terminate, `0x140353440`).
    pub(super) fn wait(&mut self, timeout: Duration) -> bool {
        if self.done.is_some() {
            return true;
        }
        if self.shared.inline.load(Ordering::Relaxed) {
            return self.is_done();
        }
        match self.rx.recv_timeout(timeout) {
            Ok(value) => {
                self.done = Some(value);
                true
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        }
    }
}

fn channel<T>() -> (Sender<T>, Pending<T>) {
    let (tx, rx) = mpsc::channel();
    (tx, Pending { rx, shared: Arc::default(), done: None })
}

/// Name resolution of `aime.naominet.jp:22345` as a job (state 13, the worker threads' resolve step).
pub(super) fn resolve(
    workers: &dyn Workers,
    transport: &Arc<dyn AimeDbTransport>,
) -> Pending<Result<ServerAddr, InternalCode>> {
    let (tx, pending) = channel();
    let transport = Arc::clone(transport);
    let _ = backend::workers::once(workers, RESOLVE_NAME, move || {
        let _ = tx.send(transport.resolve(super::DB_HOST, super::DB_PORT).map_err(|_| InternalCode::RESOLVE_FAILED));
    });
    pending
}

struct Call {
    command: u16,
    request: Vec<u8>,
}

impl Call {
    fn new(params: &DbParams, command: u16, payload: &[u8]) -> Self {
        Self { command, request: proto::encrypt(&proto::build_frame(params, command, 0, payload)) }
    }
}

struct Link {
    stream: Box<dyn AimeDbStream>,
    data: Vec<u8>,
    size: Option<usize>,
}

enum Received {
    More,
    Failed,
    Complete,
}

impl Link {
    fn receive(&mut self, slice: Duration) -> Received {
        let mut chunk = [0u8; proto::RECV_BUFFER - 1];
        let room = chunk.len() - self.data.len();
        if room == 0 {
            return Received::Failed;
        }
        match self.stream.recv(&mut chunk[..room], slice) {
            Ok(0) => return Received::Failed,
            Ok(count) => self.data.extend_from_slice(&chunk[..count]),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return Received::Failed,
        }
        if self.size.is_none() && self.data.len() >= 16 {
            let mut first = [0u8; 16];
            first.copy_from_slice(&self.data[..16]);
            proto::decrypt(&mut first);
            self.size = Some(proto::frame_size(u16::from_le_bytes([first[4], first[5]])));
        }
        // A parsed unknown command has size zero and completes with the bytes received, unlike an
        // unparsed first block. The operation then retains its unexpected-command result (usually 9).
        if self.size.is_some_and(|size| self.data.len() >= size) {
            proto::decrypt(&mut self.data);
            Received::Complete
        } else {
            Received::More
        }
    }

    fn goodbye(&mut self) {
        let _ = self.stream.send(&proto::encrypt(&proto::goodbye()));
    }
}

#[derive(Default)]
enum Stage {
    #[default]
    Begin,
    Open {
        reconnect: u8,
    },
    Settle {
        reconnect: u8,
        pauses: u8,
    },
    Receive(Link),
    Decide,
}

enum Flow {
    Go(Stage),
    Yield(Stage),
    Pause(Stage, Duration),
    Finish(DbOutput),
}

struct Job {
    transport: Arc<dyn AimeDbTransport>,
    params: DbParams,
    op: DbOp,
    server: Option<ServerAddr>,
    resolved: Option<ServerAddr>,
    shared: Arc<Shared>,
    result: Sender<DbOutput>,
    call: Call,
    deadline: Duration,
    attempt: u8,
    wake: Duration,
    stage: Stage,
}

/// A worker job: resolve when `server` is `None`, then run `op`.
pub(super) fn start(
    workers: &dyn Workers,
    transport: Arc<dyn AimeDbTransport>,
    server: Option<ServerAddr>,
    params: DbParams,
    op: DbOp,
) -> Pending<DbOutput> {
    let (result, pending) = channel();
    let call = first(&op, &params);
    let job = Job {
        transport,
        params,
        op,
        server,
        resolved: None,
        shared: Arc::clone(&pending.shared),
        result,
        call,
        deadline: Duration::ZERO,
        attempt: 0,
        wake: Duration::ZERO,
        stage: Stage::default(),
    };
    let _ = workers.start(JOB_NAME, Box::new(job)).map(Worker::detach);
    pending
}

impl Task for Job {
    fn step(&mut self, turn: Turn) -> Step {
        self.shared.inline.store(!turn.blocking, Ordering::Relaxed);
        if turn.now < self.wake {
            return Step::Wait(self.wake - turn.now);
        }
        let Some(server) = self.server else { return self.resolve() };
        let mut stage = std::mem::take(&mut self.stage);
        loop {
            match self.advance(stage, server, turn) {
                Flow::Go(next) => stage = next,
                Flow::Yield(next) => {
                    self.stage = next;
                    return Step::Wait(Duration::ZERO);
                }
                Flow::Pause(next, pause) => {
                    self.stage = next;
                    self.wake = turn.now + pause;
                    return Step::Wait(pause);
                }
                Flow::Finish(output) => return self.finish(output),
            }
        }
    }
}

impl Job {
    fn aborted(&self) -> bool {
        self.shared.abort.load(Ordering::Relaxed)
    }

    fn finish(&mut self, mut output: DbOutput) -> Step {
        output.resolved = self.resolved;
        let _ = self.result.send(output);
        Step::Done
    }

    fn resolve(&mut self) -> Step {
        match self.transport.resolve(super::DB_HOST, super::DB_PORT) {
            Ok(addr) => {
                self.server = Some(addr);
                self.resolved = Some(addr);
                Step::Wait(Duration::ZERO)
            }
            Err(_) => self.finish(DbOutput::failed(InternalCode::RESOLVE_FAILED)),
        }
    }

    fn advance(&mut self, stage: Stage, server: ServerAddr, turn: Turn) -> Flow {
        match stage {
            Stage::Begin => {
                self.deadline = turn.now + DEADLINE;
                self.attempt = 0;
                Flow::Go(Stage::Open { reconnect: 0 })
            }
            Stage::Open { reconnect } => self.open(server, turn.now, reconnect),
            Stage::Settle { reconnect, pauses } => {
                let next = if pauses > 1 {
                    Stage::Settle { reconnect, pauses: pauses - 1 }
                } else {
                    Stage::Open { reconnect }
                };
                Flow::Pause(next, RECONNECT_PAUSE)
            }
            Stage::Receive(link) => self.receive(link, turn),
            Stage::Decide => self.decide(turn.now),
        }
    }

    /// Each transport connect waits through pending-connect handling on one socket. Only hard failures consume
    /// the three immediate reconnects; a pending-connect timeout belongs to the overall request deadline.
    fn open(&mut self, server: ServerAddr, now: Duration, reconnect: u8) -> Flow {
        if self.aborted() || now >= self.deadline {
            return Flow::Go(Stage::Decide);
        }
        match self.transport.connect(server, self.deadline.saturating_sub(now)) {
            Ok(mut stream) => match stream.send(&self.call.request) {
                Ok(()) => Flow::Yield(Stage::Receive(Link {
                    stream,
                    data: Vec::with_capacity(proto::RECV_BUFFER),
                    size: None,
                })),
                Err(_) => Flow::Yield(Stage::Decide),
            },
            // The failed socket is closed by the transport before returning. Keep both native pauses
            // distinct from the 500 ms request retry, even though socket creation is transport-owned.
            Err(error)
                if reconnect < RECONNECTS
                    && !matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) =>
            {
                Flow::Yield(Stage::Settle { reconnect: reconnect + 1, pauses: RECONNECT_PAUSES })
            }
            Err(_) => Flow::Yield(Stage::Decide),
        }
    }

    fn receive(&mut self, mut link: Link, turn: Turn) -> Flow {
        let slice = if turn.blocking { RECV_SLICE } else { Duration::ZERO };
        let received = if self.aborted() || turn.now >= self.deadline { Received::Failed } else { link.receive(slice) };
        match received {
            Received::More => Flow::Yield(Stage::Receive(link)),
            Received::Failed => {
                link.goodbye();
                Flow::Yield(Stage::Decide)
            }
            Received::Complete => {
                link.goodbye();
                let reply = check(self.call.command, link.data);
                self.conclude(reply)
            }
        }
    }

    fn decide(&mut self, now: Duration) -> Flow {
        if self.attempt == 0 && !self.aborted() && now + RETRY_PAUSE < self.deadline {
            self.attempt = 1;
            Flow::Pause(Stage::Open { reconnect: 0 }, RETRY_PAUSE)
        } else {
            self.conclude(Err(InternalCode::SERVER_ERROR))
        }
    }

    fn conclude(&mut self, reply: Result<Vec<u8>, Failure>) -> Flow {
        match then(&self.op, &self.params, self.call.command, reply) {
            Next::Done(output) => Flow::Finish(output),
            Next::Call(call) => {
                self.call = call;
                Flow::Yield(Stage::Begin)
            }
        }
    }
}

fn check(command: u16, frame: Vec<u8>) -> Result<Vec<u8>, Failure> {
    let header = proto::Header::parse(&frame).ok_or(InternalCode::SERVER_ERROR)?;
    if header.status == 0 {
        return Err(InternalCode::SERVER_ERROR);
    }
    if header.cmd != reply_of(command) {
        return Err(InternalCode::SERVER_TIMEOUT);
    }
    Ok(frame)
}

/// What an operation brings back; the core applies it to `R` (C 6.4).
#[derive(Debug, Clone, Default)]
pub(super) struct DbOutput {
    /// The DB error code (`db+960`).
    pub code: InternalCode,
    /// The access code of a FeliCa reply or Lite-S reply (`db+68`).
    pub access_code: Option<[u8; 10]>,
    /// The Aime reply fields.
    pub reply: Option<AimeReply>,
    /// `R.flags` bits the operation sets (auto-registration).
    pub flags: u32,
    /// The campaign entries (`db+120`).
    pub campaign_info: Option<[RawCampaignInfo; 3]>,
    /// The campaign-clear entries (`db+600`).
    pub campaign_clear: Option<[RawCampaignClear; 3]>,
    /// The per-entry results of a multi log (`db+1944`).
    pub log_bytes: Vec<u8>,
    /// The record resolved inside the job, when it had none.
    pub resolved: Option<ServerAddr>,
}

impl DbOutput {
    fn failed(code: InternalCode) -> Self {
        Self { code, ..Self::default() }
    }
}

/// The Aime-card request fields (cmds 4, 5, 15).
#[derive(Debug, Clone, Copy)]
pub(super) struct AimeReq {
    pub access_code: [u8; 10],
    pub aux: u8,
    pub card_code: [u8; 4],
}

/// One DB operation.
#[derive(Debug, Clone)]
pub(super) enum DbOp {
    Alive,
    CampaignInfo,
    CampaignClear(u32),
    LogStatus(u32, u32),
    SingleLog(SingleLog),
    MultiLog(Vec<LogEntry>),
    /// State 14: FeliCa lookup (cmd 1); with `register_missing` an unknown card is registered (cmd 2).
    FelicaCheck {
        idm: [u8; 8],
        pmm: [u8; 8],
        register_missing: bool,
    },
    /// State 16: FeliCa lookup only.
    FelicaGet {
        idm: [u8; 8],
        pmm: [u8; 8],
    },
    /// State 17: FeliCa register.
    FelicaRegist {
        idm: [u8; 8],
        pmm: [u8; 8],
    },
    /// State 15: Aime lookup (cmd 4); with `register_missing` an unknown id is registered (cmd 5).
    AimeCheck {
        req: AimeReq,
        register_missing: bool,
    },
    /// State 18: Aime lookup (cmd 4).
    AimeGetex(AimeReq),
    /// State 19: Aime register (cmd 5).
    AimeRegist(AimeReq),
    /// State 21: lookup 2 (cmd 15).
    AimeGet(AimeReq),
    /// State 22: Lite-S lookup (cmd 17).
    AimeGetS {
        extra: [u8; 75],
        aux: u8,
    },
}

fn aime_output((code, reply): (InternalCode, AimeReply), flags_set: u32) -> DbOutput {
    let access_code = reply.access_code;
    let bits = reply.flag_bits;
    DbOutput { code, access_code, reply: Some(reply), flags: bits | flags_set, ..DbOutput::default() }
}

fn felica_output((code, access): (InternalCode, Option<[u8; 10]>), flags_set: u32) -> DbOutput {
    DbOutput { code, access_code: access, flags: flags_set, ..DbOutput::default() }
}

enum Next {
    Call(Call),
    Done(DbOutput),
}

fn first(op: &DbOp, params: &DbParams) -> Call {
    let fw_kind = params.fw_kind;
    match op {
        DbOp::Alive => Call::new(params, cmd::ALIVE, &[]),
        DbOp::CampaignInfo => Call::new(params, cmd::CAMPAIGN_INFO, &[]),
        DbOp::CampaignClear(id) => Call::new(params, cmd::CAMPAIGN_CLEAR, &id.to_le_bytes()),
        DbOp::LogStatus(a, b) => {
            let mut payload = [0u8; 8];
            payload[..4].copy_from_slice(&a.to_le_bytes());
            payload[4..].copy_from_slice(&b.to_le_bytes());
            Call::new(params, cmd::LOG_STATUS, &payload)
        }
        DbOp::SingleLog(log) => {
            let (a, b, c, d, e, f) = log.fields;
            let mut payload = [0u8; 28];
            payload[0..4].copy_from_slice(&a.to_le_bytes());
            payload[4..8].copy_from_slice(&b.to_le_bytes());
            payload[8..16].copy_from_slice(&c.to_le_bytes());
            payload[16..20].copy_from_slice(&d.to_le_bytes());
            payload[20..24].copy_from_slice(&e.to_le_bytes());
            payload[24..28].copy_from_slice(&f.to_le_bytes());
            Call::new(params, cmd::SINGLE_LOG, &payload)
        }
        DbOp::MultiLog(entries) => {
            let encoded: Vec<[u8; 48]> = entries.iter().take(20).map(LogEntry::encode).collect();
            Call::new(params, cmd::MULTI_LOG, &proto::multi_log_payload(&encoded))
        }
        DbOp::FelicaCheck { idm, pmm, .. } | DbOp::FelicaGet { idm, pmm } => {
            Call::new(params, cmd::FELICA_LOOKUP, &proto::felica_payload(idm, pmm))
        }
        DbOp::FelicaRegist { idm, pmm } => Call::new(params, cmd::FELICA_REGISTER, &proto::felica_payload(idm, pmm)),
        DbOp::AimeCheck { req, .. } | DbOp::AimeGetex(req) => {
            Call::new(params, cmd::AIME_LOOKUP, &aime_request(req, fw_kind))
        }
        DbOp::AimeRegist(req) => Call::new(params, cmd::AIME_REGISTER, &aime_request(req, fw_kind)),
        DbOp::AimeGet(req) => Call::new(params, cmd::AIME_LOOKUP2, &aime_request(req, fw_kind)),
        DbOp::AimeGetS { extra, aux } => {
            Call::new(params, cmd::LITE_S_LOOKUP, &proto::lite_s_payload(extra, *aux, fw_kind))
        }
    }
}

/// What follows the answer to `answered`. A transport failure is code 10 (9 for a wrong response command),
/// except the alive check which maps both to 10.
fn then(op: &DbOp, params: &DbParams, answered: u16, reply: Result<Vec<u8>, Failure>) -> Next {
    let frame = match reply {
        Ok(frame) => frame,
        Err(code) => {
            let code = if matches!(op, DbOp::Alive) { InternalCode::SERVER_ERROR } else { code };
            return Next::Done(DbOutput::failed(code));
        }
    };
    let fw_kind = params.fw_kind;
    let done = match op {
        DbOp::Alive => DbOutput::failed(proto::parse_alive(&frame)),
        DbOp::CampaignInfo => {
            let (code, entries) = proto::parse_campaign_info(&frame);
            DbOutput { code, campaign_info: Some(entries), ..DbOutput::default() }
        }
        DbOp::CampaignClear(_) => {
            let (code, entries) = proto::parse_campaign_clear(&frame);
            DbOutput { code, campaign_clear: Some(entries), ..DbOutput::default() }
        }
        DbOp::LogStatus(..) | DbOp::SingleLog(_) => DbOutput::failed(proto::parse_log_ack(&frame)),
        DbOp::MultiLog(entries) => {
            let (code, bytes) = proto::parse_multi_log(&frame, entries.len().min(20));
            DbOutput { code, log_bytes: bytes, ..DbOutput::default() }
        }
        DbOp::FelicaCheck { idm, pmm, register_missing } if answered == cmd::FELICA_LOOKUP => {
            let lookup = proto::parse_felica_lookup(&frame);
            if lookup.0 == InternalCode::FELICA_ID_NOT_FOUND && *register_missing {
                let payload = proto::felica_payload(idm, pmm);
                return Next::Call(Call::new(params, cmd::FELICA_REGISTER, &payload));
            }
            felica_output(lookup, 0)
        }
        DbOp::FelicaCheck { .. } | DbOp::FelicaRegist { .. } => felica_registered(&frame),
        DbOp::FelicaGet { .. } => felica_output(proto::parse_felica_lookup(&frame), 0),
        DbOp::AimeCheck { req, register_missing } if answered == cmd::AIME_LOOKUP => {
            let lookup = proto::parse_aime_lookup(&frame);
            if lookup.0 == InternalCode::AIME_ID_NOT_FOUND && *register_missing {
                return Next::Call(Call::new(params, cmd::AIME_REGISTER, &aime_request(req, fw_kind)));
            }
            aime_output(lookup, 0)
        }
        DbOp::AimeCheck { .. } => aime_registered(&frame, flags::AIME_REGISTERED),
        DbOp::AimeRegist(_) => aime_registered(&frame, 0),
        DbOp::AimeGetex(_) => aime_output(proto::parse_aime_lookup(&frame), 0),
        DbOp::AimeGet(_) => aime_output(proto::parse_aime_lookup2(&frame), 0),
        DbOp::AimeGetS { .. } => aime_output(proto::parse_lite_s(&frame), 0),
    };
    Next::Done(done)
}

fn aime_request(req: &AimeReq, fw_kind: u8) -> [u8; 16] {
    proto::aime_payload(&req.access_code, req.aux, fw_kind, req.card_code)
}

fn felica_registered(frame: &[u8]) -> DbOutput {
    let result = proto::parse_felica_register(frame);
    let registered = if result.0.is_ok() { flags::FELICA_REGISTERED } else { 0 };
    felica_output(result, registered)
}

fn aime_registered(frame: &[u8], registered: u32) -> DbOutput {
    let result = proto::parse_aime_register(frame);
    let bits = if result.0.is_ok() { registered } else { 0 };
    aime_output(result, bits)
}
