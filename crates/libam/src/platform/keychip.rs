//! The keychip device protocol (`spec/libam/platform.md` part B 5, the `amDongle*` C layer).
//!
//! Two OS interfaces carry the keychip: the kernel device `\??\FddDriver` (overlapped IOCTLs) and the registry
//! store `HKLM\System\Sega\SystemProperty\keychip` (game id, keychip id, model, region, system flag, server
//! address). Both sit behind the backend interface [`KeychipDriver`]. Everything above it, the request frame rules,
//! the completion rules, the setup state machine, the health poll and the API checks, is in [`Link`] and runs the
//! same way on a simulated and on a real keychip.
//!
//! Frame callers use [`Link::issue`], [`Link::update`] and [`Link::poll_request`]: one request is retained until its
//! completion is consumed. The blocking convenience calls remain for synchronous callers. Fixed-width replies
//! consume retained output buffers even when the driver reports a short successful transfer; only the certificate,
//! public-key, trace and NVRAM reads use the reported byte count.

use backend::keychip::{Failure, KeychipDriver, OpenError, Poll, Property, PropertyError, Reply, Request, SubmitError};

/// `CTL_CODE(FILE_DEVICE_UNKNOWN 0x22, function, METHOD_BUFFERED, access)`: `FILE_WRITE_ACCESS` (2) for the
/// functions `0x843..=0x845`, read and write (3) for every other one.
const fn ctl_code(function: u32) -> u32 {
    let access = if matches!(function, 0x843..=0x845) { 2 } else { 3 };
    (0x22 << 16) | (access << 14) | (function << 2)
}

/// The IOCTL codes of the table in part B 5.3.
pub mod ioctl {
    use super::ctl_code;

    /// `amyDongleIsAvailable`.
    pub const IS_AVAILABLE: u32 = ctl_code(0x845);
    /// `amyDongleGetGeometryNvram`.
    pub const GEOMETRY_NVRAM: u32 = ctl_code(0x893);
    /// `amyDongleGetBillingMode` and `amDongleBillingGetNearfull`.
    pub const BILLING_MODE: u32 = ctl_code(0x883);
    /// `amyDongleReadNvram`.
    pub const READ_NVRAM: u32 = ctl_code(0x891);
    /// `amyDongleWriteNvram`.
    pub const WRITE_NVRAM: u32 = ctl_code(0x892);
    /// `amyDongleSetIv`.
    pub const SET_IV: u32 = ctl_code(0x856);
    /// `amyDongleEncrypt`.
    pub const ENCRYPT: u32 = ctl_code(0x857);
    /// `amyDongleDecrypt`.
    pub const DECRYPT: u32 = ctl_code(0x858);
    /// `amyDongleBillingGetPlayCount`.
    pub const GET_PLAY_COUNT: u32 = ctl_code(0x854);
    /// `amyDongleBillingAddPlayCount`.
    pub const ADD_PLAY_COUNT: u32 = ctl_code(0x855);
    /// `amyDongleBillingGetPlaylimit`.
    pub const GET_PLAYLIMIT: u32 = ctl_code(0x881);
    /// `amyDongleBillingUpdatePlaylimit`.
    pub const UPDATE_PLAYLIMIT: u32 = ctl_code(0x882);
    /// `amyDongleBillingUpdateNearfull`.
    pub const UPDATE_NEARFULL: u32 = ctl_code(0x884);
    /// `amyDongleBillingGetCaCertification`.
    pub const GET_CA_CERTIFICATION: u32 = ctl_code(0x871);
    /// `amyDongleBillingGetSignaturePubKey`.
    pub const GET_SIGNATURE_PUB_KEY: u32 = ctl_code(0x872);
    /// `amyDongleBillingGetTraceData`.
    pub const GET_TRACE_DATA: u32 = ctl_code(0x865);
    /// `amyDongleBillingPutTraceData`.
    pub const PUT_TRACE_DATA: u32 = ctl_code(0x864);
    /// `amyDongleBillingTdRestore`.
    pub const TD_RESTORE: u32 = ctl_code(0x861);
    /// `amyDongleBillingTdLogicalErase`.
    pub const TD_LOGICAL_ERASE: u32 = ctl_code(0x862);
    /// `amyDongleBillingTdEraseUsedSector`.
    pub const TD_ERASE_USED_SECTOR: u32 = ctl_code(0x863);
    /// `amyDongleBillingTdEraseAll`.
    pub const TD_ERASE_ALL: u32 = ctl_code(0x869);
    /// `amyDongleBillingTdGetFreeLogNum`.
    pub const TD_GET_FREE_LOG_NUM: u32 = ctl_code(0x867);
    /// `amyDongleBillingTdGetLogNum`.
    pub const TD_GET_LOG_NUM: u32 = ctl_code(0x866);
    /// `amyDongleAlAuthStart`.
    pub const AUTH_START: u32 = ctl_code(0x8B0);
    /// `amyDongleAlAuthPacket`.
    pub const AUTH_PACKET: u32 = ctl_code(0x8B2);
}

/// `GetLastError` values the completion rules look at.
pub mod last_error {
    /// `ERROR_NOT_READY`: the keychip is not available (still a successful availability check).
    pub const NOT_READY: u32 = 21;
    /// A billing reply failed signature verification.
    pub const BILLING_SIGNATURE: u32 = 23;
    /// `NTE_BAD_SIGNATURE` (`0x80090006`).
    pub const BAD_SIGNATURE: u32 = 0x8009_0006;
    /// No trace record at that index.
    pub const NO_TRACE: u32 = 1106;
}

/// What the `amDongle*` calls can answer besides success; [`KeychipError::code`] is the original's return value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeychipError {
    /// `-3`: the C layer is not initialised.
    #[error("the keychip layer is not initialised")]
    NotInitialised,
    /// `-4`: initialised twice.
    #[error("the keychip layer is already initialised")]
    AlreadyInitialised,
    /// `-1`: setup has not finished, or it failed.
    #[error("the keychip is not ready")]
    NotReady,
    /// `-12`: the health poll found the keychip gone.
    #[error("the keychip was lost")]
    Lost,
    /// `1`: an asynchronous request is pending, the call did nothing.
    #[error("a request is pending")]
    Busy,
    /// `-2`: an argument is out of range.
    #[error("invalid argument")]
    InvalidArgument,
    /// `-7`: the keychip rejected the signature.
    #[error("signature rejected")]
    Signature,
    /// `-8`: the trace record could not be written.
    #[error("trace record rejected")]
    TraceWrite,
    /// `-9`: there is no trace record at the index.
    #[error("no trace record")]
    NoTraceData,
    /// `-16`: the device could not be opened.
    #[error("the keychip device cannot be opened")]
    Open,
    /// `-16`: an ordinary billing/Auth driver request failure (`amy 0x81000002`).
    #[error("the keychip driver request failed")]
    RequestFailed,
    /// `-1`: an unsupported function or a failure of the simple NVRAM/crypto API.
    #[error("the keychip request failed")]
    Failed,
}

impl KeychipError {
    /// The return value of the original API.
    pub const fn code(self) -> i32 {
        match self {
            Self::NotInitialised => -3,
            Self::AlreadyInitialised => -4,
            Self::NotReady | Self::Failed => -1,
            Self::Lost => -12,
            Self::Busy => 1,
            Self::InvalidArgument => -2,
            Self::Signature => -7,
            Self::TraceWrite => -8,
            Self::NoTraceData => -9,
            Self::Open | Self::RequestFailed => -16,
        }
    }
}

/// How long the setup may take before it is given up (`amDongleSetupKeychip`).
const SETUP_TIMEOUT_MS: u64 = 45_000;
/// Interval of the health poll (`amDongleUpdate`).
const HEALTH_INTERVAL_MS: u64 = 10_000;

/// Result of one `amDongleSetupKeychip` poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupPoll {
    /// Finished (the original's return 0).
    Done,
    /// Needs more polls (return 2).
    InProgress,
    /// Failed for good (return -1).
    Failed,
}

/// The values of the registry store the setup caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Properties {
    /// `systemFlag & 1`.
    pub develop: bool,
    /// `gameId`, four raw bytes.
    pub game_id: [u8; 4],
    /// `systemFlag`, low byte.
    pub system_flag: u8,
    /// `modelType`, low byte.
    pub model: u8,
    /// `region`, low byte.
    pub region: u8,
    /// `serverIpIpv4`, the raw dword.
    pub server_ip: u32,
    /// `keychipId`, sixteen raw bytes.
    pub keychip_id: [u8; 16],
}

/// The request in flight and what to do with its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// The availability check of setup state 0/1.
    SetupAvailability,
    /// Geometry of the NVRAM, setup state 2.
    SetupGeometry,
    /// Billing mode, setup state 3.
    SetupBillingMode,
    /// The health poll (`op` 64).
    Health,
    /// A billing/Auth (or raw device) request whose completion is consumed by the issuing caller.
    Request(u32),
    /// Cached systemFlag getter with ack=1: completes locally on the next manager update.
    CachedSystemFlag(u8),
}

/// The sources of the property loader, in the order of the original's sub-states (4.2).
#[derive(Debug, Clone, Copy)]
enum Source {
    Develop,
    GameId,
    SystemFlag,
    ModelType,
    Region,
    ServerIp,
    KeychipId,
}

const SOURCES: [Source; 7] = [
    Source::Develop,
    Source::GameId,
    Source::SystemFlag,
    Source::ModelType,
    Source::Region,
    Source::ServerIp,
    Source::KeychipId,
];

/// The C layer state (`off_1408ADBB0`, 2.3).
#[derive(Debug)]
pub struct Link {
    initialised: bool,
    ready: bool,
    in_flight: Option<Op>,
    completion: Option<Result<Vec<u8>, KeychipError>>,
    /// The original's retained 258-byte IO slots (geometry/availability/TD log/AuthStart and AuthPacket).
    scratch_a: [u8; AUTH_BUFFER],
    scratch_b: [u8; AUTH_BUFFER],
    setup_state: u8,
    property_step: usize,
    setup_started_ms: u64,
    last_check_ms: u64,
    billing_mode: bool,
    properties: Properties,
    /// NVRAM geometry: `(area count, area size)`.
    nvram: (u32, u32),
}

impl Default for Link {
    fn default() -> Self {
        Self {
            initialised: false,
            ready: false,
            in_flight: None,
            completion: None,
            scratch_a: [0; AUTH_BUFFER],
            scratch_b: [0; AUTH_BUFFER],
            setup_state: 0,
            property_step: 0,
            setup_started_ms: 0,
            last_check_ms: 0,
            billing_mode: false,
            properties: Properties::default(),
            nvram: (0, 0),
        }
    }
}

impl Link {
    /// `amDongleInit`: opens the device. The state is cleared first.
    pub fn init(&mut self, keychip: &mut dyn KeychipDriver) -> Result<(), KeychipError> {
        if self.initialised {
            return Err(KeychipError::AlreadyInitialised);
        }
        *self = Self::default();
        keychip.open().map_err(|OpenError| KeychipError::Open)?;
        self.initialised = true;
        Ok(())
    }

    /// `amDongleExit`.
    pub fn exit(&mut self, keychip: &mut dyn KeychipDriver) -> Result<(), KeychipError> {
        if !self.initialised {
            return Err(KeychipError::NotInitialised);
        }
        keychip.close();
        *self = Self::default();
        Ok(())
    }

    /// `initialised && ready`.
    pub fn is_ready(&self) -> bool {
        self.initialised && self.ready
    }

    /// The API checks of the cached getters: initialised, ready, nothing pending.
    fn check(&self) -> Result<(), KeychipError> {
        if !self.initialised {
            Err(KeychipError::NotInitialised)
        } else if !self.ready {
            Err(KeychipError::NotReady)
        } else if self.in_flight.is_some() {
            Err(KeychipError::Busy)
        } else {
            Ok(())
        }
    }

    /// The cached values of the registry store (`amDongleGetGameId` and its siblings).
    pub fn properties(&self) -> Result<Properties, KeychipError> {
        self.check()?;
        Ok(self.properties)
    }

    /// `amDongleIsDevelop`: false while not ready.
    pub fn is_develop(&self) -> bool {
        self.is_ready() && self.properties.develop
    }

    /// `amDongleGetBillingMode`: no pending check, the keychip need only be ready.
    pub fn billing_mode(&self) -> Result<bool, KeychipError> {
        if !self.initialised {
            Err(KeychipError::NotInitialised)
        } else if !self.ready {
            Err(KeychipError::NotReady)
        } else {
            Ok(self.billing_mode)
        }
    }

    /// The NVRAM geometry read at setup: `(area count, area size)`.
    pub fn nvram_geometry(&self) -> (u32, u32) {
        self.nvram
    }

    /// One `amDongleSetupKeychip` poll (4.2). `now_ms` is the monotonic clock.
    pub fn setup_keychip(&mut self, keychip: &mut dyn KeychipDriver, now_ms: u64) -> Result<SetupPoll, KeychipError> {
        if !self.initialised {
            return Err(KeychipError::NotInitialised);
        }
        if (1..=4).contains(&self.setup_state) && now_ms.saturating_sub(self.setup_started_ms) >= SETUP_TIMEOUT_MS {
            self.setup_state = 6;
        }
        match self.setup_state {
            0 | 1 => self.poll_availability(keychip, now_ms),
            2 => self.poll_geometry(keychip),
            3 => self.poll_billing_mode(keychip),
            4 => self.load_properties(keychip, now_ms),
            5 => return Ok(SetupPoll::Done),
            _ => return Ok(SetupPoll::Failed),
        }
        Ok(SetupPoll::InProgress)
    }

    /// Issues `request` for `op`, or polls it when `op` is already in flight. `None` while it is not finished.
    fn step(
        &mut self,
        keychip: &mut dyn KeychipDriver,
        op: Op,
        request: impl FnOnce() -> Request,
    ) -> Option<Result<Vec<u8>, Fail>> {
        if self.in_flight == Some(op) {
            let Poll::Done(result) = keychip.poll() else {
                return None;
            };
            self.in_flight = None;
            let code = match op {
                Op::SetupAvailability => ioctl::IS_AVAILABLE,
                Op::SetupGeometry => ioctl::GEOMETRY_NVRAM,
                Op::SetupBillingMode => ioctl::BILLING_MODE,
                Op::Health | Op::Request(_) | Op::CachedSystemFlag(_) => return Some(Err(Fail::Failed)),
            };
            return Some(self.finish(code, result));
        }
        let mut request = request();
        if matches!(op, Op::SetupGeometry | Op::SetupBillingMode) {
            let len = request.output.len();
            request.output.copy_from_slice(&self.scratch_a[..len]);
        }
        match keychip.submit(request) {
            Ok(()) => self.in_flight = Some(op),
            Err(_) => return Some(Err(Fail::Failed)),
        }
        None
    }

    fn poll_availability(&mut self, keychip: &mut dyn KeychipDriver, now_ms: u64) {
        let issued = self.in_flight.is_some();
        let outcome = self.step(keychip, Op::SetupAvailability, availability_request);
        if !issued && self.in_flight.is_some() {
            self.setup_started_ms = now_ms;
            self.setup_state = 1;
            return;
        }
        match outcome {
            Some(Ok(reply)) if reply.first() == Some(&1) => self.setup_state = 2,
            Some(_) => self.setup_state = 6,
            None => {}
        }
    }

    fn poll_geometry(&mut self, keychip: &mut dyn KeychipDriver) {
        match self.step(keychip, Op::SetupGeometry, || Request {
            code: ioctl::GEOMETRY_NVRAM,
            input: Vec::new(),
            output: vec![0; 8],
        }) {
            Some(Ok(reply)) if reply.len() >= 8 => {
                self.nvram = (le32(&reply, 0), le32(&reply, 4));
                self.setup_state = 3;
            }
            Some(_) => self.setup_state = 6,
            None => {}
        }
    }

    fn poll_billing_mode(&mut self, keychip: &mut dyn KeychipDriver) {
        match self.step(keychip, Op::SetupBillingMode, billing_mode_request) {
            Some(Ok(reply)) => {
                self.billing_mode = reply.len() >= 4 && u16::from_le_bytes([reply[2], reply[3]]) & 1 != 0;
                self.scratch_a[..4].copy_from_slice(&u32::from(self.billing_mode).to_le_bytes());
                self.setup_state = 4;
                self.property_step = 0;
            }
            Some(Err(_)) => self.setup_state = 6,
            None => {}
        }
    }

    /// The registry property loader (`0x1402D7450`): several sources per poll until one is busy.
    fn load_properties(&mut self, keychip: &mut dyn KeychipDriver, now_ms: u64) {
        while let Some(&source) = SOURCES.get(self.property_step) {
            match self.load(keychip, source) {
                Ok(()) => self.property_step += 1,
                Err(PropertyError::Busy) => return,
                Err(PropertyError::Failed) => {
                    self.setup_state = 6;
                    return;
                }
            }
        }
        self.ready = true;
        self.setup_state = 5;
        self.last_check_ms = now_ms;
    }

    fn load(&mut self, keychip: &mut dyn KeychipDriver, source: Source) -> Result<(), PropertyError> {
        match source {
            Source::Develop => self.properties.develop = dword(keychip, "systemFlag")? & 1 != 0,
            Source::GameId => self.properties.game_id = binary(keychip, "gameId")?,
            Source::SystemFlag => self.properties.system_flag = dword(keychip, "systemFlag")? as u8,
            Source::ModelType => self.properties.model = dword(keychip, "modelType")? as u8,
            Source::Region => self.properties.region = dword(keychip, "region")? as u8,
            Source::ServerIp => self.properties.server_ip = u32::from_le_bytes(binary(keychip, "serverIpIpv4")?),
            Source::KeychipId => self.properties.keychip_id = binary(keychip, "keychipId")?,
        }
        Ok(())
    }

    /// `amDongleUpdate` (4.3), once per frame while the manager is in state 2 or 3.
    pub fn update(&mut self, keychip: &mut dyn KeychipDriver, now_ms: u64) -> Result<(), KeychipError> {
        if !self.initialised {
            return Err(KeychipError::NotInitialised);
        }
        if !self.ready {
            return Err(KeychipError::Lost);
        }
        match self.in_flight {
            None => {
                if now_ms.saturating_sub(self.last_check_ms) >= HEALTH_INTERVAL_MS {
                    match keychip.submit(availability_request()) {
                        Ok(()) => self.in_flight = Some(Op::Health),
                        Err(_) => self.ready = false,
                    }
                }
            }
            Some(Op::Health) => {
                if let Poll::Done(result) = keychip.poll() {
                    self.in_flight = None;
                    match self.finish(ioctl::IS_AVAILABLE, result) {
                        Ok(reply) if reply.first() == Some(&1) => self.last_check_ms = now_ms,
                        _ => self.ready = false,
                    }
                }
            }
            Some(Op::Request(_)) => self.progress_request(keychip),
            Some(Op::CachedSystemFlag(flag)) => {
                if self.completion.is_none() {
                    self.completion = Some(Ok(vec![flag]));
                }
            }
            Some(_) => {}
        }
        Ok(())
    }

    /// Starts `amDongleGetSystemFlag(ack=1)`: snapshots the cached byte, then acknowledges it on the
    /// next [`Self::update`]. This getter is not a driver IOCTL; it shares the request/health Busy gate
    /// and leaves its completion owned by the caller until [`Self::poll_request`] consumes it.
    pub fn request_system_flag(&mut self) -> Result<(), KeychipError> {
        self.check()?;
        self.in_flight = Some(Op::CachedSystemFlag(self.properties.system_flag));
        Ok(())
    }

    /// Starts one request without waiting or polling it, even if the driver completes immediately.
    ///
    /// Returns [`KeychipError::Busy`] without submitting anything while a health check, another request or its
    /// unconsumed completion occupies the shared lifecycle. Setup must already have made the link ready.
    /// Call [`Self::update`] once per frame, then [`Self::poll_request`] to consume the result. Output length is
    /// driver capacity; global geometry/TD/Auth slots start from retained scratch, other buffers use caller bytes.
    pub fn issue(&mut self, keychip: &mut dyn KeychipDriver, mut request: Request) -> Result<(), KeychipError> {
        self.check()?;
        let scratch = match request.code {
            ioctl::GEOMETRY_NVRAM | ioctl::TD_GET_LOG_NUM | ioctl::AUTH_START => Some(&self.scratch_a),
            ioctl::AUTH_PACKET => Some(&self.scratch_b),
            _ => None,
        };
        if let Some(scratch) = scratch {
            let len = request.output.len().min(scratch.len());
            request.output[..len].copy_from_slice(&scratch[..len]);
        }
        let code = request.code;
        keychip.submit(request).map_err(|error| match error {
            SubmitError::InvalidFunction => KeychipError::Failed,
            SubmitError::Failed(_) => request_failure(code),
        })?;
        self.in_flight = Some(Op::Request(code));
        Ok(())
    }

    /// Takes a request completion produced by [`Self::update`], without touching or waiting for the driver.
    ///
    /// `Pending` is a normal unfinished request, not a failure. A ready result (including a device failure) is
    /// consumed exactly once, releasing the slot. Setup/health owns the slot: returns `Ready(Err(Busy))`;
    /// no issued request: `Ready(Err(Failed))`. The issuing caller must retain its phase until this is ready.
    pub fn poll_request(&mut self) -> std::task::Poll<Result<Vec<u8>, KeychipError>> {
        if !self.initialised {
            return std::task::Poll::Ready(Err(KeychipError::NotInitialised));
        }
        match self.in_flight {
            Some(Op::Request(_) | Op::CachedSystemFlag(_)) => match self.completion.take() {
                Some(result) => {
                    self.in_flight = None;
                    std::task::Poll::Ready(result)
                }
                None => std::task::Poll::Pending,
            },
            Some(_) => std::task::Poll::Ready(Err(KeychipError::Busy)),
            None => std::task::Poll::Ready(Err(KeychipError::Failed)),
        }
    }

    /// One nonblocking driver poll; an unconsumed completion must never be overwritten or polled again.
    fn progress_request(&mut self, keychip: &mut dyn KeychipDriver) {
        let Some(Op::Request(code)) = self.in_flight else { return };
        if self.completion.is_none()
            && let Poll::Done(result) = keychip.poll()
        {
            self.completion = Some(self.finish(code, result).map_err(|failure| failure.error(code)));
        }
    }

    /// Applies completion rules while retaining the original's shared scratch slots independently of byte count.
    fn finish(&mut self, code: u32, result: Result<Reply, Failure>) -> Result<Vec<u8>, Fail> {
        if let Ok(reply) = &result {
            let scratch = match code {
                ioctl::GEOMETRY_NVRAM | ioctl::AUTH_START | ioctl::TD_GET_LOG_NUM => Some(&mut self.scratch_a),
                ioctl::AUTH_PACKET => Some(&mut self.scratch_b),
                _ => None,
            };
            if let Some(scratch) = scratch {
                let len = reply.output.len().min(scratch.len());
                scratch[..len].copy_from_slice(&reply.output[..len]);
            }
        }
        let reply = complete(code, result)?;
        if code == ioctl::IS_AVAILABLE {
            self.scratch_a[..4].copy_from_slice(&u32::from(reply[0]).to_le_bytes());
        }
        Ok(reply)
    }

    /// Issues `amDongleAuthStart` without polling; its reply updates the persistent shared input scratch.
    pub fn issue_auth_start(&mut self, keychip: &mut dyn KeychipDriver) -> Result<(), KeychipError> {
        self.check()?;
        self.issue(keychip, Request { code: ioctl::AUTH_START, input: Vec::new(), output: vec![0; AUTH_BUFFER] })
    }

    /// Issues `amDongleAuthPacket`, retaining all input bytes beyond the new length and payload.
    ///
    /// AuthStart output and packet input share scratch A; packet replies use scratch B and must not replace A.
    /// Busy leaves both buffers untouched. Completion is consumed with [`Self::poll_auth`].
    pub fn issue_auth_packet(&mut self, keychip: &mut dyn KeychipDriver, packet: &[u8]) -> Result<(), KeychipError> {
        if packet.len() > 256 {
            return Err(KeychipError::InvalidArgument);
        }
        self.check()?;
        self.scratch_a[..2].copy_from_slice(&(packet.len() as u16).to_le_bytes());
        self.scratch_a[2..2 + packet.len()].copy_from_slice(packet);
        let input = self.scratch_a.to_vec();
        self.issue(keychip, Request { code: ioctl::AUTH_PACKET, input, output: vec![0; AUTH_BUFFER] })
    }

    /// Consumes an AuthStart/Packet completion without driver I/O, extracting its embedded payload length.
    pub fn poll_auth(&mut self) -> std::task::Poll<Result<Vec<u8>, KeychipError>> {
        self.poll_request().map(|result| result.and_then(|reply| auth_payload(&reply)))
    }
}

/// Records the keychip trace log holds (`datamax=7154` of the accounting request).
pub const TRACE_CAPACITY: usize = 7154;
/// `{u16 len; u8 data[256]}`.
const AUTH_BUFFER: usize = 258;

fn auth_payload(reply: &[u8]) -> Result<Vec<u8>, KeychipError> {
    let len = usize::from(u16::from_le_bytes([
        *reply.first().ok_or(KeychipError::Failed)?,
        *reply.get(1).ok_or(KeychipError::Failed)?,
    ]));
    reply.get(2..2 + len).map(<[u8]>::to_vec).ok_or(KeychipError::Failed)
}

fn availability_request() -> Request {
    Request { code: ioctl::IS_AVAILABLE, input: Vec::new(), output: Vec::new() }
}

/// The billing-mode request of setup (the `+0x28 == 1` marker): its reply is reduced by [`complete`].
fn billing_mode_request() -> Request {
    Request { code: ioctl::BILLING_MODE, input: Vec::new(), output: vec![0; 4] }
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    bytes.get(at..at + 4).and_then(|chunk| <[u8; 4]>::try_from(chunk).ok()).map_or(0, u32::from_le_bytes)
}

fn dword(keychip: &mut dyn KeychipDriver, name: &str) -> Result<u32, PropertyError> {
    match keychip.property(name)? {
        Property::Dword(value) => Ok(value),
        Property::Binary(_) => Err(PropertyError::Failed),
    }
}

fn binary<const N: usize>(keychip: &mut dyn KeychipDriver, name: &str) -> Result<[u8; N], PropertyError> {
    match keychip.property(name)? {
        Property::Binary(bytes) => <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| PropertyError::Failed),
        Property::Dword(_) => Err(PropertyError::Failed),
    }
}

/// The amy status of a failed request (`0x8100000x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    /// `0x81000002`.
    Failed,
    /// `0x8100000C`.
    Signature,
    /// `0x8100000D`.
    TraceWrite,
    /// `0x81000007`.
    NoTraceData,
}

impl Fail {
    fn error(self, code: u32) -> KeychipError {
        match self {
            Self::Failed => request_failure(code),
            Self::Signature => KeychipError::Signature,
            Self::TraceWrite => KeychipError::TraceWrite,
            Self::NoTraceData => KeychipError::NoTraceData,
        }
    }
}

/// NVRAM and crypto use the original's simpler nonzero-to-`-1` status mapper.
fn request_failure(code: u32) -> KeychipError {
    match code {
        ioctl::READ_NVRAM | ioctl::WRITE_NVRAM | ioctl::SET_IV | ioctl::ENCRYPT | ioctl::DECRYPT => {
            KeychipError::Failed
        }
        _ => KeychipError::RequestFailed,
    }
}

/// The completion rules of `amyDongleDriverEnd` (5.3): what a finished request means for each IOCTL.
fn complete(code: u32, result: Result<Reply, Failure>) -> Result<Vec<u8>, Fail> {
    match (code, result) {
        (ioctl::IS_AVAILABLE, Ok(_)) => Ok(vec![1]),
        (ioctl::IS_AVAILABLE, Err(Failure { last_error: last_error::NOT_READY })) => Ok(vec![0]),
        (ioctl::TD_LOGICAL_ERASE, Err(Failure { last_error: last_error::NO_TRACE })) => Ok(Vec::new()),
        (ioctl::PUT_TRACE_DATA, Err(Failure { last_error: last_error::NO_TRACE })) => Err(Fail::TraceWrite),
        (ioctl::GET_TRACE_DATA, Err(Failure { last_error: last_error::NO_TRACE })) => Err(Fail::NoTraceData),
        (
            ioctl::GET_PLAYLIMIT | ioctl::BILLING_MODE,
            Err(Failure { last_error: last_error::BILLING_SIGNATURE | last_error::BAD_SIGNATURE }),
        )
        | (ioctl::UPDATE_PLAYLIMIT | ioctl::UPDATE_NEARFULL, Err(Failure { last_error: last_error::BAD_SIGNATURE })) => {
            Err(Fail::Signature)
        }
        (_, Ok(mut reply)) => {
            if matches!(
                code,
                ioctl::GET_SIGNATURE_PUB_KEY | ioctl::GET_CA_CERTIFICATION | ioctl::GET_TRACE_DATA | ioctl::READ_NVRAM
            ) {
                reply.output.truncate(reply.transferred);
            }
            Ok(reply.output)
        }
        (_, Err(_)) => Err(Fail::Failed),
    }
}
