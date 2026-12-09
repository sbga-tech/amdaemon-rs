//! The amsGfetcher engine (`spec/libam/network.md` D.9, Appendix F): the download client behind the NetDeliver
//! manager.
//!
//! The frame loop services the mailbox and polls worker-backed delivery HTTP. No DNS, connection or response
//! wait runs on the libam frame thread; completed results are applied only by [`Fetcher::step`]. Image handles
//! retain the original read-sharing/write-through contract until download completion.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use crate::appimage::icf::{self, IcfSet, LoadMode};
use crate::time::DateTime;

use super::deliver_dli::{Dli, DliImage, DliKind};
use super::deliver_icf::{Icf, IcfError, IcfRecord, STATUS_INSTALLED, STATUS_PENDING, STATUS_WAITING};
use super::deliver_image::{
    BOOTID_SIZE, BootId, ImageType, SIGNED_SEGMENTS, segment_crc, stored_segment_crc, verify_signature,
};
use crate::platform::dongle::{read_catalogue_identity, read_game_id, read_platform_id};
use backend::fs::{File, FileAccess, FileDisposition, FileOpen, ShareMode};
use backend::http::DeliveryOptions;
use backend::{Fs, HttpClient, HttpRequest, HttpTransfer, Method, Registry};
use std::cell::RefCell;

#[path = "deliver_report.rs"]
mod report;

pub use report::{Report, parse_signed_url, signed_url_request};

/// Index of the application set / record.
pub const APP: usize = 0;
/// Index of the option set / record.
pub const OPT: usize = 1;

/// Engine status values of a record (D.9.7).
pub mod status {
    /// Initialised / DLI fetched.
    pub const INITIALISED: u32 = 1;
    /// Downloads pending.
    pub const PENDING: u32 = 2;
    /// An item is downloading.
    pub const DOWNLOADING: u32 = 3;
    /// No instruction URL for the kind.
    pub const NO_URL: u32 = 100;
    /// Nothing to install for the application set.
    pub const NOTHING_LISTED: u32 = 101;
    /// Something was queued or released (option).
    pub const OPTION_QUEUED: u32 = 102;
    /// Something was queued or released (application).
    pub const APP_QUEUED: u32 = 103;
    /// All queued images of the kind are downloaded.
    pub const DOWNLOADED: u32 = 110;
    /// Release time not reached.
    pub const NOT_RELEASED: u32 = 120;
    /// Server time not synchronised.
    pub const TIME_UNSYNCED: u32 = 121;
    /// Release due, engine paused.
    pub const PAUSED: u32 = 122;
    /// Release due, waiting for the loader.
    pub const WAIT_LOADER: u32 = 123;
    /// Release due, immediate.
    pub const IMMEDIATE: u32 = 124;
    /// Everything is present.
    pub const UP_TO_DATE: u32 = 130;
    /// No valid last-auth time.
    pub const NO_AUTH: u32 = 200;
    /// Signed URL or DLI GET failed.
    pub const HTTP_FAILED: u32 = 300;
    /// DLI parse failed.
    pub const DLI_FORMAT: u32 = 302;
    /// DLI game id mismatch.
    pub const DLI_GAME_ID: u32 = 303;
    /// Local EXIST image unreadable, ICF out of space.
    pub const PARTS: u32 = 304;
    /// BootId errors.
    pub const BOOTID_OTHER: u32 = 400;
    /// BootId HTTP failure.
    pub const BOOTID_HTTP: u32 = 401;
    /// BootId 404.
    pub const BOOTID_404: u32 = 402;
    /// BootId wrong length.
    pub const BOOTID_LENGTH: u32 = 403;
    /// Download in its retry state (application).
    pub const APP_RETRY: u32 = 500;
    /// Download in its retry state (option).
    pub const OPTION_RETRY: u32 = 501;
    /// Verification or install failure (application).
    pub const APP_INSTALL: u32 = 602;
    /// Verification or install failure (option).
    pub const OPTION_INSTALL: u32 = 603;
    /// DLI temp file write failed.
    pub const DLI_WRITE: u32 = 900;
    /// ICF create/merge/commit failed.
    pub const ICF_FAILED: u32 = 901;
    /// ICF image info missing.
    pub const ICF_MISSING: u32 = 902;
}

/// Engine result codes (the internal ones, before the wrapper remap).
pub mod code {
    /// Busy: the previous request is not finished.
    pub const BUSY: i32 = 1;
    /// Not inited or not running.
    pub const NOT_RUNNING: i32 = -4;
    /// Already paused.
    pub const ALREADY: i32 = -23;
    /// Not ready.
    pub const NOT_READY: i32 = -24;
    /// No data.
    pub const NO_DATA: i32 = -25;
}

/// The 1816-byte auth block of `ReqSetAuthParams` as the manager builds it (D.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthParams {
    /// Seconds since 1970 of the last auth, `-1` when none.
    pub auth_time: i64,
    /// Line type 0..=2.
    pub line_type: u32,
    /// Raw ANSI `app|option` instruction URI bytes, split before the Windows ACP conversion.
    pub uri: Vec<u8>,
    /// ALL.Net `auth_data`.
    pub auth_data: String,
    /// `use_aws_signature`.
    pub aws: bool,
}

impl AuthParams {
    /// Native authentication image, including alignment gaps and terminal NULs, consumed by DownloadUi.
    pub fn image(&self) -> [u8; 1816] {
        let mut image = [0; 1816];
        image[..8].copy_from_slice(&self.auth_time.to_le_bytes());
        image[8..12].copy_from_slice(&self.line_type.to_le_bytes());
        fill(&mut image[16..273], &self.uri);
        fill(&mut image[276..1811], self.auth_data.as_bytes());
        image[1812..].copy_from_slice(&u32::from(self.aws).to_le_bytes());
        image
    }
}

/// One 36-byte image item (D.6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Item {
    /// State mask: 1 code 1, 2/4 code 2, 8 code 3, 16 unknown.
    pub state: u32,
    /// 0 application image, 1 option image.
    pub kind: u32,
    /// Image timestamp.
    pub timestamp: [u8; 8],
    /// Application version or the raw little-endian option-id word.
    pub version: u32,
    /// Option id characters of an option image.
    pub option_id: [u8; 4],
    /// `image+8` flag of the DLI entry.
    pub flag: u32,
    /// Total segments, `u32::MAX` when unknown.
    pub total: u32,
    /// Segments on disk.
    pub done: u32,
}

/// The status record of one kind (`rec[0..30]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// `rec[0]`.
    pub status: u32,
    /// `rec[5..14]`: the image being worked on.
    pub item: Item,
    /// `rec[14..26]`: pair A (three pairs) and pair B (three pairs), `u32::MAX` = unset.
    pub pairs: [(u32, u32); 6],
    /// `rec[26..28]`: DLI `ORDER_TIME`.
    pub order_time: [u8; 8],
    /// `rec[28..30]`: DLI `RELEASE_TIME`.
    pub release_time: [u8; 8],
}

impl Default for Record {
    fn default() -> Self {
        Self {
            status: 0,
            item: Item::default(),
            pairs: [(u32::MAX, u32::MAX); 6],
            order_time: [0; 8],
            release_time: [0; 8],
        }
    }
}

/// What the engine needs from the outside for one step.
pub struct Io<'a> {
    /// The HTTP client.
    pub http: &'a mut dyn HttpClient,
    /// The cabinet path mapping.
    pub paths: &'a dyn Fs,
    /// Cached construction-time native AMFS root, including the D-drive fallback.
    pub base: &'a str,
    /// Fresh normal/backup ICF paths; unavailable mounts fail ICF operations, not unrelated HTTP work.
    pub icf_paths: Option<&'a [[PathBuf; 3]; 2]>,
    /// Monotonic milliseconds.
    pub now_ms: u64,
    /// Cabinet-local report clock, independent of release/order and cloud scheduling.
    pub now: DateTime,
    /// Direct UTC clock for release/order checks and DLI refresh.
    pub utc_now: DateTime,
    /// RTC location bias used only when the DLI date has no suffix.
    pub location_bias: i32,
    /// RTC server-notation calendar used only for CLOUD/INTERVAL selection.
    pub server_now: DateTime,
    /// Keychip serial (user agent, report `serial`).
    pub serial: &'a str,
    /// Native operation identity queries and the DownloadUi mailbox share this registry without simultaneous
    /// borrows. IDs are acquired at their own operation boundaries, not from normalized facade snapshots.
    pub registry: &'a RefCell<&'a mut (dyn Registry + 'static)>,
    /// The server-time flag of the RTC module.
    pub server_time_synced: bool,
    /// The DownloadUi registry mailbox.
    pub download_ui: &'a mut dyn DownloadUi,
}

/// The DownloadUi parameter record the engine hands to the external download UI (`amsDownloadUi*`).
pub trait DownloadUi {
    /// Writes the record; `false` when the registry refuses.
    fn write(&mut self, params: &DownloadUiParams) -> bool;

    /// Fallible AppLoaderCount read, performed only after ICF setup at the release-check boundary.
    fn app_loader_count(&mut self) -> Result<u32, backend::RegistryError>;
}

/// The DownloadUi parameters (D.9.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadUiParams {
    /// 0/1/2 for the decision 2/3/4.
    pub initial_state: u32,
    /// Highest application image version.
    pub download_version: u32,
    /// The same version once released, else 0.
    pub update_version: u32,
    /// Always 1.
    pub is_server: u32,
    /// Active app-first FOREGROUND interval is zero; defaults to 1 when neither set has the block.
    pub show_warning: u32,
    /// Exact native 0x718-byte authentication image.
    pub auth_param: [u8; 1816],
}

impl Default for DownloadUiParams {
    fn default() -> Self {
        Self {
            initial_state: 0,
            download_version: 0,
            update_version: 0,
            is_server: 0,
            show_warning: 0,
            auth_param: [0; 1816],
        }
    }
}

/// The worker states (D.9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Worker {
    Paused,
    FetchDli,
    ReleaseCheck,
    Download,
    UiHandoff,
    ConfirmRelease,
    Idle,
    Exit,
}

/// Why a GET failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    NotFound,
    Failed,
    Length,
    Setup,
}

enum Poll<T> {
    Wait,
    Ready(T),
}

#[derive(Debug)]
struct Job {
    url: String,
    range: Option<(u64, u64)>,
    expect: Option<usize>,
    attempts: u8,
    tried: u8,
    ready_ms: u64,
    transfer: Option<Box<dyn HttpTransfer>>,
}

/// One image of a DLI with what is known about it.
#[derive(Debug, Clone)]
struct Entry {
    image: DliImage,
    file: String,
    boot: Option<BootId>,
    /// ICF code: 0 unknown, 1 to download, 2 downloaded, 3 released.
    code: u32,
    /// Only this entry belongs to the prospective release subset.
    releasable: bool,
    done: u32,
}

#[derive(Debug, Default)]
struct Set {
    url: String,
    dli: Option<Dli>,
    entries: Vec<Entry>,
    queue: Vec<usize>,
    release_flag: bool,
}

#[derive(Debug)]
struct Download {
    set: usize,
    entry: usize,
    path: PathBuf,
    segment_size: usize,
    segments: u32,
    done: u32,
    head: Vec<u8>,
    retry_index: usize,
    wait_until: u64,
    /// When the request of the current chunk started (`Downloader` state 0 stamp), kept while it is in flight.
    request_started_ms: Option<u64>,
    /// Actual receive cursor includes the not-yet-complete segment held in `carry`.
    received: u64,
    carry: Vec<u8>,
    file: Option<File>,
    pending_write: Option<Vec<u8>>,
    write_retries: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyFailure {
    Crc,
    Signature,
}

/// Back-off between failed segment requests (D.10.1).
const RETRY_WAIT_MS: [u64; 5] = [60_000, 120_000, 240_000, 480_000, 960_000];
/// Wait between download passes (state 3).
const PASS_WAIT_MS: u64 = 3_000;
/// Re-fetch interval of the DLIs, seconds (`UTC now + 1 h`).
const REFRESH_SECONDS: i64 = 3_600;
/// Largest chunk of one request.
const MAX_CHUNK: u64 = 32 * 1024 * 1024;

#[derive(Debug)]
struct UiHandoff {
    params: DownloadUiParams,
    attempts: u8,
    next_ms: u64,
}

/// The engine.
#[derive(Debug)]
pub struct Fetcher {
    worker: Worker,
    request: Option<u8>,
    request_done: bool,
    result: i32,
    paused_flag: bool,
    params: AuthParams,
    records: [Record; 2],
    sets: [Set; 2],
    descriptions: [Vec<u8>; 2],
    phase: u8,
    release_flags: [bool; 2],
    exit_reason: u32,
    is_done: u32,
    next_refresh: i64,
    job: Option<Job>,
    signing: Option<Box<dyn HttpTransfer>>,
    reports: [Option<Box<dyn HttpTransfer>>; 2],
    cursor: usize,
    refresh: bool,
    any_changed: bool,
    /// Candidate DLIs stay temporary while asynchronous BootId collection is in flight.
    candidates: [bool; 2],
    download: Option<Download>,
    wait_until: u64,
    last_report: [i64; 2],
    entry_cursor: [usize; 2],
    boot_identity: [Option<BootIdentity>; 2],
    now: DateTime,
    location_bias: i32,
    handoff: Option<UiHandoff>,
    /// Nonzero modes retain the released catalogue until the separate confirmation request.
    mode: u32,
    released_snapshot: Option<Icf>,
    release_requested: bool,
}

/// Identity acquired once per DLI BootId collection; fresh acquisition precedes HTTP/file header work.
#[derive(Debug, Clone, Copy)]
struct BootIdentity {
    game: [u8; 4],
    platform: [u8; 3],
}

impl BootIdentity {
    fn acquire(io: &Io<'_>) -> Result<Self, i32> {
        let mut registry = io.registry.borrow_mut();
        let platform = read_platform_id(&mut **registry, 10)?;
        let game = read_game_id(&mut **registry, 5).map_err(|_| -1)?;
        let mut platform_bytes = [0; 5];
        let mut game_bytes = [0; 5];
        let platform_units: Vec<_> = platform.encode_utf16().chain([0]).collect();
        let game_units: Vec<_> = game.encode_utf16().chain([0]).collect();
        crate::util::wide_to_cp932(&platform_units, &mut platform_bytes).ok_or(-1)?;
        crate::util::wide_to_cp932(&game_units, &mut game_bytes).ok_or(-1)?;
        Ok(Self {
            game: [game_bytes[0], game_bytes[1], game_bytes[2], game_bytes[3]],
            platform: [platform_bytes[0], platform_bytes[1], platform_bytes[2]],
        })
    }
}

const REQ_EXIT: u8 = 1;
const REQ_PAUSE: u8 = 2;
const REQ_RESUME: u8 = 3;

impl Fetcher {
    /// Initialization recovers the normal triple twice in mode1; libam uses engine mode0.
    pub fn new(is_done: u32, backend: &mut backend::Backend) -> Result<Self, i32> {
        Self::new_with_mode(is_done, 0, backend)
    }

    /// Alternate engine mode retains a released snapshot for explicit later confirmation.
    pub fn new_with_mode(is_done: u32, mode: u32, backend: &mut backend::Backend) -> Result<Self, i32> {
        for _ in 0..2 {
            if let Err(error) = icf::load_triple(backend, LoadMode::ReadWrite, IcfSet::Normal)
                && error < 0
            {
                return Err(error);
            }
        }
        Ok(Self {
            worker: Worker::Paused,
            request: None,
            request_done: false,
            result: 0,
            paused_flag: true,
            params: AuthParams { auth_time: -1, ..AuthParams::default() },
            records: [Record::default(); 2],
            sets: [Set::default(), Set::default()],
            descriptions: [Vec::new(), Vec::new()],
            phase: 0,
            release_flags: [false; 2],
            exit_reason: 0,
            is_done,
            next_refresh: 0,
            job: None,
            signing: None,
            reports: [None, None],
            cursor: 0,
            refresh: false,
            any_changed: false,
            candidates: [false; 2],
            download: None,
            wait_until: 0,
            last_report: [0; 2],
            entry_cursor: [0; 2],
            boot_identity: [None; 2],
            now: DateTime::default(),
            location_bias: 0,
            handoff: None,
            mode,
            released_snapshot: None,
            release_requested: false,
        })
    }

    /// `IsReleasable` is unavailable before the nonzero-mode confirmation phase.
    pub fn is_releasable(&self) -> Result<bool, i32> {
        if !self.is_running() {
            return Err(code::NOT_RUNNING);
        }
        if self.request.is_some() {
            Err(code::BUSY)
        } else if self.worker == Worker::ConfirmRelease {
            Ok(self.released_snapshot.is_some())
        } else {
            Err(-26)
        }
    }

    /// Posts confirmation; a later iteration commits the retained B snapshot.
    pub fn confirm_release(&mut self) -> i32 {
        match self.is_releasable() {
            Ok(true) => {
                self.release_requested = true;
                0
            }
            Ok(false) => -26,
            Err(error) => error,
        }
    }

    /// The worker loop has not ended.
    pub fn is_running(&self) -> bool {
        self.worker != Worker::Exit
    }

    /// `ReqSetAuthParams`: `1` while a request is pending.
    pub fn set_auth_params(&mut self, params: AuthParams) -> i32 {
        if self.request.is_some() {
            return code::BUSY;
        }
        self.params = params;
        0
    }

    fn post(&mut self, kind: u8) -> i32 {
        if !self.is_running() {
            return code::NOT_RUNNING;
        }
        if self.request.is_some() {
            return code::BUSY;
        }
        self.request = Some(kind);
        self.request_done = false;
        0
    }

    /// `ReqResume` (asynchronous).
    pub fn request_resume(&mut self) -> i32 {
        self.post(REQ_RESUME)
    }

    /// `ReqPause` (asynchronous).
    pub fn request_pause(&mut self) -> i32 {
        self.post(REQ_PAUSE)
    }

    /// `ReqExit`: the synchronous exit of `amsGfetcherExit`.
    pub fn exit(&mut self) {
        self.request = Some(REQ_EXIT);
        self.service_request();
        self.request = None;
        self.request_done = false;
    }

    /// `amsGfetcherPump`: latches a completed request.
    pub fn pump(&mut self) -> i32 {
        if !self.is_running() {
            return code::NOT_RUNNING;
        }
        if self.request.is_some() && self.request_done {
            self.request = None;
            self.request_done = false;
        }
        0
    }

    /// `GetResult`: `1` while the request is unanswered or unlatched.
    pub fn result(&self) -> i32 {
        if !self.is_running() {
            code::NOT_RUNNING
        } else if self.request.is_some() {
            code::BUSY
        } else {
            self.result
        }
    }

    /// The status record of `kind`.
    pub fn record(&self, kind: usize) -> &Record {
        &self.records[kind]
    }

    /// `ReqGetExitReason`.
    pub fn exit_reason(&self) -> Result<u32, i32> {
        if self.phase == 2 {
            Ok(self.exit_reason)
        } else if self.phase == 1 {
            let idle = |kind: usize| matches!(self.records[kind].status, 100 | 101);
            if idle(APP) && idle(OPT) { Ok(0) } else { Err(code::NOT_READY) }
        } else {
            Err(code::NO_DATA)
        }
    }

    /// `ReqGetImageInfo`: the items of `kind`.
    pub fn items(&self, kind: usize) -> Vec<Item> {
        let dli = self.sets[kind].dli.as_ref();
        self.sets[kind].entries.iter().map(|entry| item_of(kind, entry, dli, self.now, self.location_bias)).collect()
    }

    /// Services the mailbox: the interruptible sleep of the original (F.3).
    fn service_request(&mut self) {
        let Some(kind) = self.request else { return };
        if self.request_done {
            return;
        }
        match kind {
            REQ_EXIT => {
                self.stop_work();
                self.worker = Worker::Exit;
                self.result = 0;
                self.finish_request();
            }
            REQ_PAUSE if self.worker != Worker::Paused => {
                self.stop_work();
                self.worker = Worker::Paused;
                self.result = 0;
                self.finish_request();
            }
            REQ_RESUME if self.worker == Worker::Paused => {
                self.paused_flag = false;
                self.reset();
                self.worker = Worker::FetchDli;
                self.result = 0;
                self.finish_request();
            }
            _ => {
                self.result = code::ALREADY;
                self.request_done = true;
            }
        }
    }

    fn finish_request(&mut self) {
        self.request_done = true;
    }

    /// The field clears of a pause / exit.
    fn stop_work(&mut self) {
        self.paused_flag = true;
        self.phase = 0;
        self.job = None;
        self.download = None;
        self.signing = None;
        self.reports = [None, None];
        self.sets = [Set::default(), Set::default()];
        self.release_flags = [false; 2];
        self.records = [Record::default(); 2];
        self.descriptions = [Vec::new(), Vec::new()];
        self.candidates = [false; 2];
        self.handoff = None;
        self.released_snapshot = None;
        self.release_requested = false;
    }

    /// `0x1402F18C0`: both records `status = 1`, everything else cleared.
    fn reset(&mut self) {
        self.stop_work();
        self.paused_flag = false;
        for record in &mut self.records {
            record.status = status::INITIALISED;
        }
        self.entry_cursor = [0; 2];
        self.boot_identity = [None; 2];
        self.cursor = 0;
        self.refresh = false;
        self.any_changed = false;
        self.exit_reason = 0;
        self.last_report = [0; 2];
    }

    /// Sets a status unless the current one is sticky (`>= 100`).
    fn set_status(&mut self, kind: usize, value: u32) {
        if self.records[kind].status < 100 {
            self.records[kind].status = value;
        }
    }

    fn set_status_both(&mut self, value: u32) {
        self.set_status(APP, value);
        self.set_status(OPT, value);
    }

    /// One worker iteration: the mailbox, the state handler, the periodic report.
    pub fn step(&mut self, io: &mut Io<'_>) {
        self.now = io.utc_now;
        self.location_bias = io.location_bias;
        self.service_request();
        if io.now_ms < self.wait_until {
            return;
        }
        match self.worker {
            Worker::Paused | Worker::Exit => {}
            Worker::FetchDli => self.fetch_dli(io),
            Worker::ReleaseCheck => self.release_check(io),
            Worker::Download => self.download_step(io),
            Worker::UiHandoff => self.write_handoff(io),
            Worker::ConfirmRelease => self.confirm_release_step(io),
            Worker::Idle => self.idle(io),
        }
        self.periodic_report(io);
    }

    // ----- HTTP -----

    fn http_get(
        &mut self,
        io: &mut Io<'_>,
        url: &str,
        range: Option<(u64, u64)>,
        expect: Option<usize>,
        attempts: u8,
    ) -> Poll<Result<Vec<u8>, Fail>> {
        let job = self.job.get_or_insert_with(|| Job {
            url: url.to_owned(),
            range,
            expect,
            attempts,
            tried: 0,
            ready_ms: 0,
            transfer: None,
        });
        if io.now_ms < job.ready_ms {
            return Poll::Wait;
        }
        if job.transfer.is_none() {
            let mut headers = vec![("User-Agent".to_owned(), io.serial.to_owned())];
            if let Some((from, to)) = job.range {
                headers.push(("Range".to_owned(), format!("bytes={from}-{to}")));
            }
            let request = HttpRequest {
                method: Method::Get,
                url: job.url.clone(),
                headers,
                body: Vec::new(),
                timeout: report::REQUEST_TIMEOUT,
            };
            match io.http.start(request, DeliveryOptions::default()) {
                Ok(transfer) => job.transfer = Some(transfer),
                Err(_) => {
                    self.job = None;
                    return Poll::Ready(Err(Fail::Setup));
                }
            }
            return Poll::Wait;
        }
        let Some(response) = job.transfer.as_mut().and_then(|transfer| transfer.poll()) else { return Poll::Wait };
        job.transfer = None;
        let outcome = match response {
            Ok(response) if (200..300).contains(&response.status) => match job.expect {
                Some(length) if response.body.len() != length => Err(Fail::Length),
                _ => Ok(response.body),
            },
            Ok(response) if response.status == 404 => Err(Fail::NotFound),
            _ => Err(Fail::Failed),
        };
        if outcome.is_err() {
            job.tried += 1;
            if job.tried < job.attempts {
                job.ready_ms = io.now_ms + 60_000;
                return Poll::Wait;
            }
        }
        self.job = None;
        Poll::Ready(outcome)
    }

    /// Signed URL completion is consumed at a frame boundary, before starting the associated GET.
    fn signed(&mut self, io: &mut Io<'_>, url: &str) -> Poll<Result<String, ()>> {
        if self.job.is_some() {
            return Poll::Ready(Ok(String::new()));
        }
        if !self.params.aws || self.params.auth_data.is_empty() {
            return Poll::Ready(Ok(url.to_owned()));
        }
        if self.signing.is_none() {
            let mut request = signed_url_request(&self.params.auth_data, url);
            request.headers.push(("User-Agent".to_owned(), io.serial.to_owned()));
            match io.http.start(request, DeliveryOptions { verify_auth_server: true }) {
                Ok(transfer) => self.signing = Some(transfer),
                Err(_) => return Poll::Ready(Err(())),
            }
            return Poll::Wait;
        }
        let Some(response) = self.signing.as_mut().and_then(|transfer| transfer.poll()) else { return Poll::Wait };
        self.signing = None;
        Poll::Ready(match response {
            Ok(response) if (200..300).contains(&response.status) => parse_signed_url(&response.body).ok_or(()),
            _ => Err(()),
        })
    }

    fn path(io: &Io<'_>, name: &str) -> PathBuf {
        io.paths.map(&format!("{}{name}", io.base))
    }

    // ----- state 1: fetch the DLIs -----

    fn fetch_dli(&mut self, io: &mut Io<'_>) {
        if self.cursor == 0 {
            let uri =
                &self.params.uri[..self.params.uri.iter().position(|byte| *byte == 0).unwrap_or(self.params.uri.len())];
            let (left, right) = match uri.iter().position(|byte| *byte == b'|') {
                Some(index) => (&uri[..index], &uri[index + 1..]),
                None => (uri, &[][..]),
            };
            for (kind, raw) in [(APP, left), (OPT, right)] {
                self.sets[kind].url = instruction_url(raw);
            }
        }
        if self.cursor < 2 {
            let kind = self.cursor;
            match self.get_dli(io, kind) {
                Poll::Wait => {}
                Poll::Ready(changed) => {
                    self.any_changed |= changed;
                    self.cursor += 1;
                }
            }
            return;
        }
        // Delete the temporary files, arm the re-fetch.
        for name in ["tmpDliApp.ini", "tmpDliOpt.ini"] {
            let _ = io.paths.remove_file(&Self::path(io, name));
        }
        self.next_refresh = utc_seconds(io.utc_now) + REFRESH_SECONDS;
        let have = self.sets.iter().any(|set| set.dli.is_some());
        self.cursor = 0;
        let was_refresh = std::mem::take(&mut self.refresh);
        if have && (!was_refresh || self.any_changed) {
            self.any_changed = false;
            self.worker = Worker::ReleaseCheck;
            self.cursor = 0;
        } else {
            self.any_changed = false;
            self.worker = Worker::Idle;
            if !have {
                self.phase = 0;
            }
        }
    }

    fn dli_file(kind: usize) -> (&'static str, &'static str) {
        if kind == APP { ("dliApp.ini", "tmpDliApp.ini") } else { ("dliOpt.ini", "tmpDliOpt.ini") }
    }

    /// `getDliFromHttp` followed by the backup fallback: `Ready(changed)` when the kind is settled.
    fn get_dli(&mut self, io: &mut Io<'_>, kind: usize) -> Poll<bool> {
        let (saved, temp) = Self::dli_file(kind);
        if self.candidates[kind] {
            return match self.collect_boot_ids(io, kind) {
                Poll::Wait => Poll::Wait,
                Poll::Ready(valid) => {
                    self.candidates[kind] = false;
                    if valid {
                        let _ = io.paths.rename(&Self::path(io, temp), &Self::path(io, saved));
                        Poll::Ready(true)
                    } else {
                        self.sets[kind].dli = None;
                        self.sets[kind].entries.clear();
                        self.descriptions[kind].clear();
                        Poll::Ready(self.load_backup(io, kind))
                    }
                }
            };
        }
        if self.params.auth_time <= 0 {
            self.set_status_both(status::NO_AUTH);
            return Poll::Ready(self.load_backup(io, kind));
        }
        let url = self.sets[kind].url.clone();
        if url.is_empty() {
            self.set_status(kind, status::NO_URL);
            return Poll::Ready(self.load_backup(io, kind));
        }
        let url = match self.signed(io, &url) {
            Poll::Wait => return Poll::Wait,
            Poll::Ready(Ok(url)) => url,
            Poll::Ready(Err(())) => {
                self.set_status(kind, status::HTTP_FAILED);
                return Poll::Ready(self.load_backup(io, kind));
            }
        };
        let body = match self.http_get(io, &url, None, None, 3) {
            Poll::Wait => return Poll::Wait,
            Poll::Ready(Ok(body)) => body,
            Poll::Ready(Err(_)) => {
                self.set_status(kind, status::HTTP_FAILED);
                return Poll::Ready(self.load_backup(io, kind));
            }
        };
        let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(&body);
        let written = io.paths.create_exclusive(&Self::path(io, temp)).and_then(|mut file| {
            file.write_all(body)?;
            io.paths.flush(&file)
        });
        if written.is_err() {
            self.set_status(kind, status::DLI_WRITE);
            return Poll::Ready(self.load_backup(io, kind));
        }
        if self.sets[kind].dli.is_some() && io.paths.read(&Self::path(io, saved)).is_ok_and(|old| old == body) {
            return Poll::Ready(false);
        }
        let Ok(game_id) = read_game_id(&mut **io.registry.borrow_mut(), 5) else {
            return Poll::Ready(self.load_backup(io, kind));
        };
        match Dli::parse(body, &game_id, if kind == APP { DliKind::App } else { DliKind::Option }) {
            Ok(dli) => {
                self.install_dli(io, kind, dli);
                self.candidates[kind] = true;
                self.records[kind].status = status::INITIALISED;
                Poll::Wait
            }
            Err(super::deliver_dli::DliError::GameId) => {
                self.set_status(kind, status::DLI_GAME_ID);
                Poll::Ready(self.load_backup(io, kind))
            }
            Err(super::deliver_dli::DliError::Format(_)) => {
                self.set_status(kind, status::DLI_FORMAT);
                Poll::Ready(self.load_backup(io, kind))
            }
        }
    }

    /// `getBackupedDli`: the DLI saved by an earlier run.
    fn load_backup(&mut self, io: &mut Io<'_>, kind: usize) -> bool {
        let (saved, _) = Self::dli_file(kind);
        let Ok(bytes) = io.paths.read(&Self::path(io, saved)) else { return false };
        let Ok(game_id) = read_game_id(&mut **io.registry.borrow_mut(), 5) else { return false };
        match Dli::parse(&bytes, &game_id, if kind == APP { DliKind::App } else { DliKind::Option }) {
            Ok(dli) => {
                self.install_dli(io, kind, dli);
                true
            }
            Err(_) => false,
        }
    }

    fn install_dli(&mut self, io: &mut Io<'_>, kind: usize, dli: Dli) {
        let _ = io;
        self.boot_identity[kind] = None;
        self.descriptions[kind] = dli.game_desc.clone();
        self.records[kind].order_time = timestamp_of(dli.order_time);
        self.records[kind].release_time = timestamp_of(dli.release_time);
        let entries = dli
            .images
            .iter()
            .map(|image| Entry {
                file: file_name(&image.location),
                image: image.clone(),
                boot: None,
                code: 0,
                done: 0,
                releasable: false,
            })
            .collect();
        let set = &mut self.sets[kind];
        set.entries = entries;
        set.dli = Some(dli);
        set.queue.clear();
        set.release_flag = false;
    }

    // ----- state 2: release check -----

    fn release_check(&mut self, io: &mut Io<'_>) {
        // BootIds of the INSTALL images first, one request per frame.
        if self.cursor < 2 {
            let kind = self.cursor;
            match self.collect_boot_ids(io, kind) {
                Poll::Wait => {}
                Poll::Ready(true) => self.cursor += 1,
                Poll::Ready(false) => {
                    self.worker = Worker::Idle;
                    self.cursor = 0;
                    self.phase = 1;
                }
            }
            return;
        }
        self.cursor = 0;
        let temporary = Self::path(io, "tmpIcf.icf");
        let outcome = (|| {
            let mut icf = self.load_icf(io)?;
            self.merge_icf(io, &mut icf)?;
            if let Err(error) = Self::store_icf(io, &icf, IcfSet::Normal)
                && error < 0
            {
                return Err(error);
            }
            self.invalidate_latest(io, &mut icf)?;
            Ok(())
        })();
        let _ = io.paths.remove_file(&temporary);
        if let Err(error) = outcome {
            self.set_status_both(Self::icf_status(error));
            self.worker = Worker::Idle;
            return;
        }
        self.decide(io);
    }

    /// `getBootId` for every entry of `kind`: `Ready(true)` when done, `Ready(false)` when an error settled the
    /// record.
    fn collect_boot_ids(&mut self, io: &mut Io<'_>, kind: usize) -> Poll<bool> {
        let identity = match self.boot_identity[kind] {
            Some(identity) => identity,
            None => match BootIdentity::acquire(io) {
                Ok(identity) => {
                    self.boot_identity[kind] = Some(identity);
                    identity
                }
                Err(_) => {
                    self.set_status(kind, status::BOOTID_OTHER);
                    self.reset_entry_cursor(kind);
                    return Poll::Ready(false);
                }
            },
        };
        let total = self.sets[kind].entries.len();
        while self.sets[kind].entries.get(self.cursor_entry(kind)).is_some_and(|entry| entry.boot.is_some()) {
            self.bump_entry(kind);
        }
        let index = self.cursor_entry(kind);
        if index >= total {
            self.reset_entry_cursor(kind);
            return Poll::Ready(true);
        }
        let entry = self.sets[kind].entries[index].clone();
        let outcome: Result<BootId, u32> = if entry.image.exist_only {
            Self::local_boot_id(io, &entry.file).ok_or(status::PARTS)
        } else {
            let url = if self.job.is_some() {
                String::new()
            } else {
                match self.signed(io, &entry.image.location) {
                    Poll::Wait => return Poll::Wait,
                    Poll::Ready(Ok(url)) => url,
                    Poll::Ready(Err(())) => {
                        self.set_status(kind, status::HTTP_FAILED);
                        self.reset_entry_cursor(kind);
                        return Poll::Ready(false);
                    }
                }
            };
            match self.http_get(io, &url, Some((0, BOOTID_SIZE as u64 - 1)), Some(BOOTID_SIZE), 4) {
                Poll::Wait => return Poll::Wait,
                Poll::Ready(Ok(bytes)) => BootId::decode(&bytes).map_err(|_| status::BOOTID_OTHER),
                Poll::Ready(Err(Fail::NotFound)) => Err(status::BOOTID_404),
                Poll::Ready(Err(Fail::Failed | Fail::Setup)) => Err(status::BOOTID_HTTP),
                Poll::Ready(Err(Fail::Length)) => Err(status::BOOTID_LENGTH),
            }
        };
        let valid = outcome.and_then(|boot| {
            if Self::boot_matches(identity, &entry, &boot) { Ok(boot) } else { Err(status::BOOTID_OTHER) }
        });
        match valid {
            Ok(boot) => {
                self.sets[kind].entries[index].boot = Some(boot);
                self.bump_entry(kind);
                Poll::Wait
            }
            Err(code) => {
                self.set_status(kind, code);
                self.reset_entry_cursor(kind);
                Poll::Ready(false)
            }
        }
    }

    fn cursor_entry(&self, kind: usize) -> usize {
        self.entry_cursor[kind]
    }

    fn bump_entry(&mut self, kind: usize) {
        self.entry_cursor[kind] += 1;
    }

    fn reset_entry_cursor(&mut self, kind: usize) {
        self.entry_cursor[kind] = 0;
        self.boot_identity[kind] = None;
    }

    /// The BootId of a local image file (`0x1402EF530`).
    fn local_boot_id(io: &Io<'_>, file: &str) -> Option<BootId> {
        let mut file = io
            .paths
            .open(
                &Self::path(io, file),
                FileOpen {
                    access: FileAccess::Read,
                    share: ShareMode::ALL,
                    disposition: FileDisposition::OpenExisting,
                    write_through: false,
                },
            )
            .ok()?;
        let mut block = vec![0u8; BOOTID_SIZE];
        file.read_exact(&mut block).ok()?;
        BootId::decode(&block).ok()
    }

    /// `isValidBootId` (`0x1402F0F00`): compare the complete filename identity before accepting the header.
    /// Kind and patch generation are independent; option IDs are raw little-endian ASCII words. The system
    /// identity is the raw per-collection registry snapshot, not the boot-time facade identity.
    fn boot_matches(identity: BootIdentity, entry: &Entry, boot: &BootId) -> bool {
        let name = &entry.image.name;
        identity.platform == boot.platform_id
            && (boot.image_type == 0 || identity.game == boot.game_id)
            && ImageType::from_byte(boot.image_type) == Some(name.kind)
            && (name.kind == ImageType::Os || name.id.as_bytes() == boot.game_id)
            && boot.generation == name.generation
            && boot.version == name.version
            && boot.base_version == name.base_version
            && boot.timestamp[..7] == name.timestamp[..7]
    }

    // ----- the ICF -----

    /// Native checked-catalogue acquisition obtains a fresh raw header identity; mismatch/missing/corruption
    /// rebuilds using another fresh creation identity, while access/lock errors abort without a fallback.
    fn load_icf(&self, io: &Io<'_>) -> Result<Icf, i32> {
        Self::checked_icf(io, IcfSet::Normal)
    }

    fn checked_icf(io: &Io<'_>, set: IcfSet) -> Result<Icf, i32> {
        let (game_id, hardware) = read_catalogue_identity(&mut **io.registry.borrow_mut(), 16)?;
        let paths = &io.icf_paths.ok_or(-1)?[usize::from(set == IcfSet::Backup)];
        match icf::recover(io.paths, paths, LoadMode::ReadWrite) {
            Ok(icf) if icf.game_id == game_id && icf.hardware == hardware => Ok(icf),
            Ok(_) | Err(-5 | -6) => {
                for path in paths {
                    let _ = io.paths.remove_file(path);
                }
                let (game_id, hardware) = read_catalogue_identity(&mut **io.registry.borrow_mut(), 10)?;
                let empty = Icf { game_id, hardware, ..Icf::default() };
                let mut file = io
                    .paths
                    .open(
                        &paths[0],
                        FileOpen {
                            access: FileAccess::ReadWrite,
                            share: ShareMode::NONE,
                            disposition: FileDisposition::CreateNew,
                            write_through: false,
                        },
                    )
                    .map_err(|_| -1)?;
                file.write_all(&empty.encode()).map_err(|_| -1)?;
                io.paths.flush(&file).map_err(|_| -1)?;
                drop(file);
                io.paths.copy(&paths[0], &paths[1]).map_err(|_| -1)?;
                io.paths.copy(&paths[0], &paths[2]).map_err(|_| -1)?;
                Ok(empty)
            }
            Err(error) => Err(error),
        }
    }

    fn icf_status(error: i32) -> u32 {
        if error == -6 { status::PARTS } else { status::ICF_FAILED }
    }

    /// Creates the real staging file through the active VFS; a disabled AMFS-download hook vetoes this open.
    fn stage_icf(io: &Io<'_>, name: &str, catalogue: &Icf) -> Result<PathBuf, i32> {
        let path = Self::path(io, name);
        let _ = io.paths.remove_file(&path);
        let mut file = io
            .paths
            .open(
                &path,
                FileOpen {
                    access: FileAccess::ReadWrite,
                    share: ShareMode::NONE,
                    disposition: FileDisposition::CreateNew,
                    write_through: false,
                },
            )
            .map_err(|_| -1)?;
        file.write_all(&catalogue.encode()).map_err(|_| -1)?;
        io.paths.flush(&file).map_err(|_| -1)?;
        Ok(path)
    }

    /// Replaces records in the selected primary, retaining its matching header, then overwrites copy 2 and copy 3.
    fn store_icf(io: &Io<'_>, catalogue: &Icf, set: IcfSet) -> Result<(), i32> {
        let paths = &io.icf_paths.ok_or(-1)?[usize::from(set == IcfSet::Backup)];
        let mut target = Self::checked_icf(io, set)?;
        target.records.clear();
        for record in &catalogue.records {
            if !target.add(*record) {
                return Err(-6);
            }
        }
        target.recalculate().map_err(|error| if error == IcfError::Full { -1 } else { -6 })?;
        let mut primary = io
            .paths
            .open(
                &paths[0],
                FileOpen {
                    access: FileAccess::ReadWrite,
                    share: ShareMode::NONE,
                    disposition: FileDisposition::OpenExisting,
                    write_through: false,
                },
            )
            .map_err(|error| if error.raw_os_error() == Some(32) { 1 } else { -1 })?;
        let encoded = target.encode();
        primary.set_len(encoded.len() as u64).map_err(|_| -1)?;
        primary.write_all(&encoded).map_err(|_| -1)?;
        io.paths.flush(&primary).map_err(|_| -1)?;
        drop(primary);
        io.paths.copy(&paths[0], &paths[1]).map_err(|_| -1)?;
        io.paths.copy(&paths[0], &paths[2]).map_err(|_| -1)?;
        Ok(())
    }

    /// Constructs the DLI source, validates it, prunes withdrawn background records and imports complete BootIds.
    fn merge_icf(&mut self, io: &Io<'_>, target: &mut Icf) -> Result<(), i32> {
        let (game_id, hardware) = read_catalogue_identity(&mut **io.registry.borrow_mut(), 10)?;
        let mut source = Icf { game_id, hardware, ..Icf::default() };
        Self::stage_icf(io, "tmpIcf.icf", &source)?;
        for (kind, set) in self.sets.iter().enumerate() {
            if set.dli.is_none() {
                for record in &target.records {
                    if (record.kind() == 2) == (kind == OPT) && !source.add(*record) {
                        return Err(-6);
                    }
                }
                continue;
            }
            for entry in &set.entries {
                let boot = entry.boot.as_ref().ok_or(-1)?;
                let (status, slot) = if entry.image.exist_only { (STATUS_WAITING, 1) } else { (STATUS_INSTALLED, 2) };
                let record = IcfRecord::from_boot_id(boot, status, slot);
                if !(source.add(record)
                    || entry.image.private && source.records.iter().any(|known| known.same_image(&record)))
                {
                    return Err(-6);
                }
            }
        }
        source.recalculate().map_err(|error| if error == IcfError::Full { -1 } else { -6 })?;
        // Validate the prospective foreground replacement before any normal commit (`0x14030D1F0`).
        let mut prospective = source.clone();
        prospective.records.retain(|record| {
            record.slot() != 1
                || !source.records.iter().any(|new| {
                    new.slot() == 2
                        && record.kind() == new.kind()
                        && if new.kind() == 2 {
                            record.version() == new.version()
                        } else {
                            record.generation() == new.generation()
                        }
                })
        });
        for record in &mut prospective.records {
            if record.slot() == 2 {
                record.0[1] = 1;
                record.set_status(STATUS_INSTALLED);
            }
        }
        prospective.recalculate().map_err(|_| -6)?;
        target.merge(&source).map_err(|error| if error == IcfError::Full { -1 } else { -6 })?;
        for set in &mut self.sets {
            for entry in &mut set.entries {
                let boot = entry.boot.as_ref().ok_or(-1)?;
                let probe = IcfRecord::from_boot_id(boot, STATUS_PENDING, 2);
                let known = target.records.iter().find(|known| known.matches_descriptor(&probe)).ok_or(-6)?;
                entry.code = if known.status() == STATUS_INSTALLED { if known.slot() == 1 { 3 } else { 2 } } else { 1 };
                let size = boot.segment_size.max(1);
                let on_disk = io.paths.metadata(&Self::path(io, &entry.file)).map_or(0, |meta| meta.len);
                entry.done = if entry.code == 1 {
                    (on_disk / size).min(boot.segment_count) as u32
                } else {
                    boot.segment_count as u32
                };
            }
        }
        Ok(())
    }

    /// Publishes each invalidation and commits the normal triple before deleting its installed image.
    fn invalidate_latest(&mut self, io: &Io<'_>, catalogue: &mut Icf) -> Result<(), i32> {
        for kind in [APP, OPT] {
            for index in 0..self.sets[kind].entries.len() {
                let entry = &self.sets[kind].entries[index];
                if entry.code != 2 {
                    continue;
                }
                let boot = entry.boot.as_ref().ok_or(-1)?;
                if Self::local_boot_id(io, &entry.file).is_some_and(|local| local.crc == boot.crc) {
                    continue;
                }
                let probe = IcfRecord::from_boot_id(boot, STATUS_PENDING, 2);
                catalogue
                    .records
                    .iter_mut()
                    .find(|record| record.matches_descriptor(&probe))
                    .ok_or(-6)?
                    .set_status(STATUS_PENDING);
                let file = entry.file.clone();
                self.sets[kind].entries[index].code = 1;
                self.sets[kind].entries[index].done = 0;
                self.refresh_records();
                if let Err(error) = Self::store_icf(io, catalogue, IcfSet::Normal)
                    && error < 0
                {
                    return Err(error);
                }
                let _ = io.paths.remove_file(&Self::path(io, &file));
            }
        }
        Ok(())
    }

    /// Stages the prospective release catalogue; publication and the selected-triple commit are separate decisions.
    fn prepare_release(&self, io: &Io<'_>) -> Result<Icf, i32> {
        let mut catalogue = self.load_icf(io)?;
        let empty = Icf { game_id: catalogue.game_id, hardware: catalogue.hardware, ..Icf::default() };
        let temporary = Self::stage_icf(io, "tmpMergeIcf.icf", &empty)?;
        let result = (|| {
            let promoted: Vec<IcfRecord> = catalogue
                .records
                .iter()
                .filter(|record| {
                    record.slot() == 2
                        && record.status() == STATUS_INSTALLED
                        && self.release_flags[usize::from(record.kind() == 2)]
                        && self.sets[usize::from(record.kind() == 2)].entries.iter().any(|entry| {
                            entry.releasable
                                && entry.boot.as_ref().is_some_and(|boot| {
                                    record.matches_descriptor(&IcfRecord::from_boot_id(boot, STATUS_INSTALLED, 2))
                                })
                        })
                })
                .map(|record| {
                    let mut record = *record;
                    record.0[1] = 1;
                    record
                })
                .collect();
            catalogue.records.retain(|record| {
                !promoted.iter().any(|new| {
                    record.matches_descriptor(new)
                        || (record.slot() == 1
                            && record.kind() == new.kind()
                            && if record.kind() == 2 {
                                record.version() == new.version()
                            } else {
                                record.generation() == new.generation()
                            })
                })
            });
            for record in promoted {
                if !catalogue.add(record) {
                    return Err(-6);
                }
            }
            catalogue.recalculate().map_err(|_| -6)?;
            Ok(catalogue)
        })();
        let _ = io.paths.remove_file(&temporary);
        result
    }

    /// The end of state 2: the per-set release checks, the download queues, the exit reason (`0x14030F1D0`).
    fn decide(&mut self, io: &mut Io<'_>) {
        let Ok(app_loader_count) = io.download_ui.app_loader_count() else {
            self.set_status_both(status::ICF_MISSING);
            self.worker = Worker::Idle;
            return;
        };
        let paused = self.paused_flag;
        let mut immediate = false;
        for kind in [APP, OPT] {
            let (listed, waiting, release, force) = {
                let set = &mut self.sets[kind];
                set.release_flag = false;
                let Some(dli) = set.dli.as_ref() else {
                    set.queue.clear();
                    continue;
                };
                let (release, force) = (dli.release_utc(io.location_bias), dli.immediate_release);
                let mut queue: Vec<usize> =
                    (0..set.entries.len()).filter(|&index| set.entries[index].code == 1).collect();
                queue.sort_by_key(|&index| {
                    let image = &set.entries[index].image;
                    (image.optional, image.private)
                });
                let waiting = set.entries.iter().any(|entry| entry.code == 2 && (kind == APP || !entry.image.private));
                let listed = !set.entries.is_empty();
                set.queue = queue;
                (listed, waiting, release, force)
            };
            let queued = !self.sets[kind].queue.is_empty();
            let release_ready = self.sets[kind].entries.iter().any(|entry| {
                entry.code == 2
                    && (kind == APP || !entry.image.private)
                    && (io.utc_now >= release || (kind == OPT && entry.image.optional))
            });
            let joint = self.sets[kind].dli.as_ref().is_some_and(|dli| dli.release_with_option);
            // Native one-by-one first tries ordinary entries, then includes private entries only if none released.
            let private_pass = kind == OPT
                && !joint
                && !release_ready
                && self.sets[kind].entries.iter().any(|entry| {
                    entry.code == 2 && entry.image.private && (io.utc_now >= release || entry.image.optional)
                });
            let release_ready = release_ready || private_pass;
            let waiting = waiting || private_pass;
            let due = if !listed {
                Some(if kind == APP { status::NOTHING_LISTED } else { status::UP_TO_DATE })
            } else if queued
                && (kind == APP
                    || !release_ready
                    || (joint
                        && self.sets[kind]
                            .entries
                            .iter()
                            .any(|entry| entry.code == 1 && (io.utc_now >= release || entry.image.optional))))
            {
                None
            } else if !waiting {
                Some(status::UP_TO_DATE)
            } else if !release_ready {
                Some(status::NOT_RELEASED)
            } else if !io.server_time_synced {
                Some(status::TIME_UNSYNCED)
            } else if self.mode != 0 {
                self.sets[kind].release_flag = true;
                immediate = true;
                Some(status::IMMEDIATE)
            } else if paused {
                Some(status::PAUSED)
            } else if force || app_loader_count == 1 {
                self.sets[kind].release_flag = true;
                immediate = true;
                Some(status::IMMEDIATE)
            } else {
                self.sets[kind].release_flag = true;
                Some(status::WAIT_LOADER)
            };
            if let Some(value) = due {
                self.set_status(kind, value);
            }
            let release_flag = self.sets[kind].release_flag;
            for entry in &mut self.sets[kind].entries {
                entry.releasable = release_flag
                    && entry.code == 2
                    && (kind == APP || !entry.image.private || private_pass)
                    && (io.utc_now >= release || (kind == OPT && entry.image.optional));
            }
        }
        self.release_flags = [self.sets[APP].release_flag, self.sets[OPT].release_flag];
        let second_group = self.sets.iter().any(|set| set.queue.iter().any(|&index| set.entries[index].image.optional));
        let decision = if immediate {
            1
        } else if self.is_done != 0 {
            0
        } else if second_group {
            2
        } else if self.release_flags[APP] {
            4
        } else if self.release_flags[OPT] {
            3
        } else {
            0
        };
        if self.release_flags.iter().any(|&flag| flag) {
            let result = self.prepare_release(io).and_then(|catalogue| {
                if self.mode != 0 {
                    self.released_snapshot = Some(catalogue);
                    Ok(())
                } else if decision < 2 && self.is_done == 0 {
                    Self::store_icf(io, &catalogue, IcfSet::Backup)
                } else {
                    Ok(())
                }
            });
            if let Err(error) = result {
                self.set_status_both(Self::icf_status(error));
                self.worker = Worker::Idle;
                return;
            }
        }
        self.exit_reason = match decision {
            0 => 0,
            1 => 1,
            _ => 2,
        };
        self.phase = 2;
        self.refresh_records();
        if (2..=4).contains(&decision) {
            self.handoff =
                Some(UiHandoff { params: self.download_ui_params(io, decision), attempts: 0, next_ms: io.now_ms });
            self.worker = Worker::UiHandoff;
            self.write_handoff(io);
        } else if self.mode != 0 {
            self.worker = Worker::ConfirmRelease;
        } else if decision == 1 {
            self.set_status(APP, status::APP_QUEUED);
            self.set_status(OPT, status::OPTION_QUEUED);
            self.worker = Worker::Idle;
        } else if self.sets.iter().any(|set| !set.queue.is_empty()) {
            self.worker = Worker::Download;
        } else {
            self.worker = Worker::Idle;
        }
    }

    /// Initial mailbox write plus five whole-record retries spaced16ms apart.
    fn write_handoff(&mut self, io: &mut Io<'_>) {
        let Some(handoff) = self.handoff.as_mut() else { return };
        if io.now_ms < handoff.next_ms {
            return;
        }
        handoff.attempts += 1;
        if io.download_ui.write(&handoff.params) {
            self.handoff = None;
            if self.mode == 0 {
                self.set_status(APP, status::APP_QUEUED);
                self.set_status(OPT, status::OPTION_QUEUED);
                self.worker = Worker::Idle;
            } else {
                // Confirmation must retain active statuses so its later commit failure remains publishable.
                self.worker = Worker::ConfirmRelease;
            }
        } else if handoff.attempts == 6 {
            self.handoff = None;
            self.set_status_both(status::ICF_MISSING);
            self.worker = Worker::Idle;
        } else {
            handoff.next_ms = io.now_ms.saturating_add(16);
        }
    }

    /// Confirmation reads the request flag and commits the retained catalogue, never a rebuilt one.
    fn confirm_release_step(&mut self, io: &Io<'_>) {
        if !self.release_requested {
            return;
        }
        if let Some(catalogue) = self.released_snapshot.take()
            && let Err(error) = Self::store_icf(io, &catalogue, IcfSet::Backup)
        {
            self.set_status_both(Self::icf_status(error));
        }
        self.release_requested = false;
        self.worker = Worker::Idle;
    }

    fn download_ui_params(&self, io: &Io<'_>, decision: u32) -> DownloadUiParams {
        let app = &self.sets[APP];
        let version = app
            .entries
            .iter()
            .filter(|entry| entry.image.name.kind == ImageType::App)
            .map(|entry| entry.image.name.version)
            .max()
            .unwrap_or(0);
        let released = app.dli.as_ref().is_some_and(|dli| io.utc_now >= dli.release_utc(io.location_bias));
        DownloadUiParams {
            initial_state: decision.saturating_sub(2),
            download_version: version,
            update_version: if io.server_time_synced && released { version } else { 0 },
            is_server: 1,
            show_warning: self
                .sets
                .iter()
                .filter_map(|set| set.dli.as_ref()?.foreground_interval)
                .next()
                .map_or(1, |interval| u32::from(interval == 0)),
            auth_param: self.params.image(),
        }
    }

    /// `0x1402F2280` / `0x1402F2510`: the working item and the six progress pairs of both records (D.6.2).
    fn refresh_records(&mut self) {
        for kind in [APP, OPT] {
            let items = self.items(kind);
            let mut pairs = [(u32::MAX, u32::MAX); 6];
            if self.sets[kind].dli.is_some() {
                let sums = |keep: &dyn Fn(&Item) -> bool| {
                    let mut total = 0u32;
                    let mut done = 0u32;
                    let mut complete = 0u32;
                    for item in items.iter().filter(|item| keep(item)) {
                        let size = if item.total == u32::MAX { 0 } else { item.total };
                        total += size;
                        done += item.done;
                        if size > 0 && item.done == size {
                            complete += 1;
                        }
                    }
                    (total, done, complete)
                };
                let unstarted = |item: &Item| item.state == 1 || item.state == 2;
                let (total, done, complete) = sums(&|_| true);
                pairs[0] = (total, done);
                let (total, done, _) = sums(&unstarted);
                pairs[1] = (total, done);
                pairs[2] = (u32::MAX, complete);
                if kind == OPT {
                    let (total, done, complete) = sums(&|item| item.flag != 0);
                    pairs[3] = (total, done);
                    let (total, done, _) = sums(&|item| item.flag != 0 && unstarted(item));
                    pairs[4] = (total, done);
                    pairs[5] = (u32::MAX, complete);
                }
            }
            let working = match &self.download {
                Some(download) if download.set == kind => Some(download.entry),
                _ => self.sets[kind].queue.first().copied(),
            };
            let record = &mut self.records[kind];
            record.pairs = pairs;
            record.item = working.and_then(|index| items.get(index)).or(items.first()).copied().unwrap_or_default();
        }
    }

    // ----- state 3: the download loop -----

    /// Sets a record to a download status (`< 100`, or the transient 500/501).
    fn set_download_status(&mut self, kind: usize, value: u32) {
        let current = self.records[kind].status;
        if current < 100 || current == status::APP_RETRY || current == status::OPTION_RETRY {
            self.records[kind].status = value;
        }
    }

    /// Ends the download pass with `value` on every record that is still below 100 (state 5, `0x1402EDDC0`).
    fn abandon(&mut self, value: u32) {
        self.download = None;
        self.job = None;
        for record in &mut self.records {
            if record.status < 100 || record.status == status::APP_RETRY || record.status == status::OPTION_RETRY {
                record.status = value;
            }
        }
        self.refresh_records();
        self.worker = Worker::Idle;
    }

    fn download_step(&mut self, io: &mut Io<'_>) {
        if self.download.is_none() && !self.start_download(io) {
            return;
        }
        let Some(dl) = self.download.as_ref() else { return };
        if io.now_ms < dl.wait_until {
            return;
        }
        let (kind, index, segment, from, segments) =
            (dl.set, dl.entry, dl.segment_size as u64, dl.received, dl.segments);
        let failure = if kind == APP { status::APP_INSTALL } else { status::OPTION_INSTALL };
        let transient = if kind == APP { status::APP_RETRY } else { status::OPTION_RETRY };
        if dl.pending_write.is_some() {
            let Some(dl) = self.download.take() else { return };
            self.install_received(io, dl, failure);
            return;
        }
        let Some(dli) = self.sets[kind].dli.as_ref() else {
            self.abandon(failure);
            return;
        };
        let line = (self.params.line_type as usize).min(2);
        let civil = io.server_now.civil();
        let interval = dli.interval_ms(line, civil.hour, civil.minute);
        let chunk = u64::from(dli.part_size[line]);
        if interval < 0 {
            self.set_download_status(kind, status::PENDING);
            self.wait_until = io.now_ms + PASS_WAIT_MS;
            return;
        }
        let length = chunk.min(segment * u64::from(segments) - from);
        if length == 0 {
            self.abandon(failure);
            return;
        }
        let url = if self.job.is_some() {
            String::new()
        } else {
            let location = self.sets[kind].entries[index].image.location.clone();
            match self.signed(io, &location) {
                Poll::Wait => return,
                Poll::Ready(Ok(url)) => url,
                Poll::Ready(Err(())) => {
                    self.abandon(transient);
                    return;
                }
            }
        };
        if let Some(dl) = self.download.as_mut() {
            dl.request_started_ms.get_or_insert(io.now_ms);
        }
        let outcome = match self.http_get(io, &url, Some((from, from + length - 1)), None, 1) {
            Poll::Wait => return,
            Poll::Ready(outcome) => outcome,
        };
        let Some(mut dl) = self.download.take() else { return };
        let started_ms = dl.request_started_ms.take().unwrap_or(io.now_ms);
        let data = match outcome {
            Ok(data) if !data.is_empty() && data.len() as u64 <= length => data,
            Err(Fail::Setup) => {
                self.abandon(transient);
                return;
            }
            _ => {
                self.retry_segment(io, dl, transient);
                return;
            }
        };
        match Self::verify_chunk(&mut dl, &data) {
            Err(VerifyFailure::Signature) => {
                self.failed_install(io, dl, failure);
                return;
            }
            Err(VerifyFailure::Crc) => {
                dl.received = u64::from(dl.done) * segment;
                dl.carry.clear();
                dl.head.truncate((dl.done as usize).min(SIGNED_SEGMENTS) * dl.segment_size);
                self.retry_segment(io, dl, transient);
                return;
            }
            Ok(()) => {}
        }
        dl.received += data.len() as u64;
        dl.retry_index = 0;
        if interval > 0 {
            let elapsed = i64::try_from(io.now_ms.saturating_sub(started_ms)).unwrap_or(i64::MAX);
            let wait = (i64::from(interval) - elapsed).max(i64::from(interval / 4));
            dl.wait_until = io.now_ms + wait.unsigned_abs();
        }
        dl.carry.extend_from_slice(&data);
        let full = dl.carry.len() / dl.segment_size * dl.segment_size;
        if full == 0 {
            self.download = Some(dl);
            return;
        }
        let tail = dl.carry.split_off(full);
        dl.pending_write = Some(std::mem::replace(&mut dl.carry, tail));
        self.install_received(io, dl, failure);
    }

    /// HTTP completion and CRC failures retry indefinitely; only the five-entry delay index saturates.
    fn retry_segment(&mut self, io: &Io<'_>, mut dl: Download, transient: u32) {
        dl.retry_index = (dl.retry_index + 1).min(RETRY_WAIT_MS.len());
        dl.wait_until = io.now_ms + RETRY_WAIT_MS[dl.retry_index - 1];
        self.set_download_status(dl.set, transient);
        self.download = Some(dl);
    }

    /// Preserve the downloader's two validation branches: whole received segments, or a response smaller than
    /// one segment that completes the buffered segment exactly. HMAC failure is never a CRC retry.
    fn verify_chunk(dl: &mut Download, data: &[u8]) -> Result<(), VerifyFailure> {
        let size = dl.segment_size;
        let kept = dl.head.len();
        let first = (dl.received / size as u64) as usize;
        let mut check = |index: usize, piece: &[u8]| {
            if index < SIGNED_SEGMENTS {
                dl.head.resize((index + 1) * size, 0);
                dl.head[index * size..(index + 1) * size].copy_from_slice(piece);
            }
            if stored_segment_crc(&dl.head, index) != Some(segment_crc(index, piece)) {
                return Err(VerifyFailure::Crc);
            }
            if index == SIGNED_SEGMENTS - 1 && !verify_signature(&dl.head, size) {
                return Err(VerifyFailure::Signature);
            }
            Ok(())
        };
        let result = if data.len() >= size {
            data.chunks_exact(size).enumerate().try_for_each(|(offset, piece)| check(first + offset, piece))
        } else if dl.carry.len() + data.len() == size {
            let mut piece = std::mem::take(&mut dl.carry);
            piece.extend_from_slice(data);
            let result = check(first, &piece);
            piece.truncate(piece.len() - data.len());
            dl.carry = piece;
            result
        } else {
            Ok(())
        };
        if result.is_err() {
            dl.head.truncate(kept);
        }
        result
    }

    /// Terminal pipeline installation errors delete only after closing the held write-through handle.
    fn failed_install(&mut self, io: &Io<'_>, mut dl: Download, value: u32) {
        drop(dl.file.take());
        let _ = io.paths.remove_file(&dl.path);
        self.abandon(value);
    }
    /// Installer writes retain their buffer and handle across bounded disk retries, independently of HTTP.
    fn install_received(&mut self, io: &mut Io<'_>, mut dl: Download, failure: u32) {
        if dl.file.is_none() {
            match open_image(io.paths, &dl.path) {
                Ok(file) => dl.file = Some(file),
                Err(_) => {
                    self.failed_install(io, dl, failure);
                    return;
                }
            }
        }
        let outcome = match (dl.file.as_mut(), dl.pending_write.as_ref()) {
            (Some(file), Some(data)) => {
                write_segments(io.paths, file, u64::from(dl.done) * dl.segment_size as u64, data).and_then(|()| {
                    verify_written(file, dl.done, data.len() / dl.segment_size, dl.segment_size, &dl.head)
                })
            }
            _ => return,
        };
        if let Err(error) = outcome {
            if error.kind() == std::io::ErrorKind::InvalidData {
                self.failed_install(io, dl, failure);
            } else if dl.write_retries <= 2 {
                dl.write_retries += 1;
                dl.wait_until = io.now_ms + 60_000;
                self.download = Some(dl);
            } else {
                let value = if error.kind() == std::io::ErrorKind::StorageFull || error.raw_os_error() == Some(112) {
                    600
                } else {
                    failure
                };
                self.failed_install(io, dl, value);
            }
            return;
        }
        dl.done += dl.pending_write.take().map_or(0, |data| (data.len() / dl.segment_size) as u32);
        dl.write_retries = 0;
        self.sets[dl.set].entries[dl.entry].done = dl.done;
        self.set_download_status(dl.set, status::DOWNLOADING);
        if dl.done < dl.segments {
            self.download = Some(dl);
            self.refresh_records();
        } else {
            self.finish_image(io, dl);
        }
    }

    /// `downloadOne` returned 0: the ICF entry is installed, the queue pops.
    fn finish_image(&mut self, io: &mut Io<'_>, mut dl: Download) {
        let kind = dl.set;
        drop(dl.file.take());
        if !verify_final(io.paths, &dl.path, dl.segment_size, dl.segments) {
            self.abandon(if kind == APP { status::APP_INSTALL } else { status::OPTION_INSTALL });
            return;
        }
        let boot = {
            let entry = &mut self.sets[kind].entries[dl.entry];
            entry.code = 2;
            entry.done = dl.segments;
            entry.boot.clone()
        };
        let committed = boot.is_some_and(|boot| {
            self.load_icf(io).is_ok_and(|mut icf| {
                let probe = IcfRecord::from_boot_id(&boot, STATUS_PENDING, 2);
                if let Some(known) =
                    icf.records.iter_mut().find(|known| known.slot() == 2 && known.matches_descriptor(&probe))
                {
                    known.set_status(STATUS_INSTALLED);
                }
                Self::store_icf(io, &icf, IcfSet::Normal).is_ok()
            })
        });
        if !committed {
            self.abandon(status::ICF_FAILED);
            return;
        }
        self.sets[kind].queue.retain(|&index| index != dl.entry);
        if self.sets[kind].queue.is_empty() {
            self.records[kind].status = status::DOWNLOADED;
        }
        self.refresh_records();
        self.wait_until = io.now_ms + PASS_WAIT_MS;
        if self.sets.iter().all(|set| set.queue.is_empty()) {
            self.worker = Worker::ReleaseCheck;
            self.cursor = 0;
        }
    }

    /// Picks the next queue entry and verifies what is already on disk; `false` when there is nothing to request
    /// in this step.
    fn start_download(&mut self, io: &mut Io<'_>) -> bool {
        if self.sets.iter().all(|set| set.queue.is_empty()) {
            self.worker = Worker::ReleaseCheck;
            self.cursor = 0;
            return false;
        }
        for kind in [APP, OPT] {
            if !self.sets[kind].queue.is_empty() {
                self.set_download_status(kind, status::PENDING);
            }
        }
        // Only ordinary common options bypass ORDER_TIME; private and secondary queues wait.
        let ready = [APP, OPT].into_iter().find(|&kind| {
            let set = &self.sets[kind];
            let Some(&first) = set.queue.first() else { return false };
            (kind == OPT && !set.entries[first].image.optional && !set.entries[first].image.private)
                || set.dli.as_ref().is_some_and(|dli| io.utc_now >= dli.order_utc(io.location_bias))
        });
        let Some(kind) = ready else {
            self.wait_until = io.now_ms + PASS_WAIT_MS;
            return false;
        };
        let index = self.sets[kind].queue[0];
        let entry = &self.sets[kind].entries[index];
        let failure = if kind == APP { status::APP_INSTALL } else { status::OPTION_INSTALL };
        let Some(boot) = entry.boot.as_ref() else {
            self.abandon(failure);
            return false;
        };
        let path = Self::path(io, &entry.file);
        let (segment_size, segments) = (boot.segment_size, boot.segment_count);
        if segment_size < BOOTID_SIZE as u64
            || segment_size > MAX_CHUNK
            || segments == 0
            || segments > u64::from(u32::MAX)
        {
            self.abandon(failure);
            return false;
        }
        let existing = io.paths.metadata(&path).map_or(0, |metadata| metadata.len);
        let expected = segment_size * segments;
        let free = match io.paths.available_space(&io.paths.map(io.base)) {
            Ok(free) => free,
            Err(_) => {
                self.abandon(if kind == APP { status::APP_RETRY } else { status::OPTION_RETRY });
                return false;
            }
        };
        if free < expected.wrapping_sub(existing) || existing > expected {
            let _ = io.paths.remove_file(&path);
            self.abandon(600);
            return false;
        }
        let (segment_size, segments) = (segment_size as usize, segments as u32);
        let (done, head) = verify_existing(io.paths, &path, segment_size, segments, boot.crc);
        self.set_download_status(kind, status::DOWNLOADING);
        self.sets[kind].entries[index].done = done;
        let download = Download {
            set: kind,
            entry: index,
            path,
            segment_size,
            segments,
            done,
            head,
            retry_index: 0,
            wait_until: 0,
            request_started_ms: None,
            received: u64::from(done) * segment_size as u64,
            carry: Vec::new(),
            file: None,
            pending_write: None,
            write_retries: 0,
        };
        self.refresh_records();
        if done >= segments {
            self.finish_image(io, download);
            return false;
        }
        self.download = Some(download);
        true
    }

    // ----- state 5 and the report -----

    /// The periodic DLI re-fetch (`UTC now + 1 h`).
    fn idle(&mut self, io: &mut Io<'_>) {
        if self.next_refresh > 0 && utc_seconds(io.utc_now) >= self.next_refresh {
            self.refresh = true;
            self.cursor = 0;
            self.worker = Worker::FetchDli;
        }
    }

    /// The four version texts of a report: newest application and OS image waiting for release / otherwise.
    fn versions(&self, kind: usize) -> [String; 4] {
        let newest = |waiting: bool, image: ImageType| {
            let version = self.sets[kind]
                .entries
                .iter()
                .filter(|entry| entry.image.name.kind == image && (entry.code == 2) == waiting)
                .map(|entry| entry.image.name.version)
                .max();
            version.map_or_else(
                || "0".to_owned(),
                |version| format!("{}.{:02}.{:02}", version >> 16, (version >> 8) & 0xFF, version & 0xFF),
            )
        };
        [
            newest(true, ImageType::App),
            newest(false, ImageType::App),
            newest(true, ImageType::Os),
            newest(false, ImageType::Os),
        ]
    }

    /// `deliverReportSend` every `REPORT_INTERVAL` seconds per set, once authenticated and past status 1.
    fn periodic_report(&mut self, io: &mut Io<'_>) {
        if self.params.auth_time <= 0 {
            return;
        }
        let now = utc_seconds(io.now);
        for kind in [APP, OPT] {
            if let Some(transfer) = self.reports[kind].as_mut() {
                if transfer.poll().is_some() {
                    self.reports[kind] = None;
                } else {
                    continue;
                }
            }
            let Some(dli) = self.sets[kind].dli.as_ref() else { continue };
            if dli.report_interval == 0
                || dli.report_url.is_empty()
                || self.records[kind].status == status::INITIALISED
                || now - self.last_report[kind] < i64::from(dli.report_interval)
            {
                continue;
            }
            let [dav, wdav, dov, wdov] = self.versions(kind);
            let files = |waiting: bool| -> Vec<String> {
                self.sets[kind]
                    .entries
                    .iter()
                    .filter(|entry| (entry.code == 2) == waiting)
                    .map(|entry| entry.file.clone())
                    .collect()
            };
            let record = &self.records[kind];
            let report = Report {
                option: kind == OPT,
                serial: io.serial.to_owned(),
                rf_state: record.status,
                auth_time: self.params.auth_time,
                order_time: utc_seconds(dli.order_utc(io.location_bias)),
                release_time: utc_seconds(dli.release_utc(io.location_bias)),
                segments: record.pairs[1],
                dav,
                wdav,
                dov,
                wdov,
                game_desc: self.descriptions[kind].clone(),
                waiting_release: files(true),
                others: files(false),
                auth_data: self.params.auth_data.clone(),
            };
            let request = report.request(&dli.report_url);
            let verify_auth_server =
                dli.report_url.find('.').is_some_and(|dot| &dli.report_url[dot..] == ".auth.sys-all.net/net/report");
            self.reports[kind] = io.http.start(request, DeliveryOptions { verify_auth_server }).ok();
            self.last_report[kind] = now;
        }
    }
}

/// The item the engine publishes for one image (`updateImageInfoListByDli`, D.6.3).
fn item_of(kind: usize, entry: &Entry, dli: Option<&Dli>, now: DateTime, location_bias: i32) -> Item {
    let name = &entry.image.name;
    let state = match (dli, entry.code) {
        (None, _) => 16,
        (Some(_), 1) => 1,
        (Some(dli), 2) => {
            if now >= dli.release_utc(location_bias) {
                4
            } else {
                2
            }
        }
        (Some(_), 3) => 8,
        (Some(_), _) => 16,
    };
    let option = kind == OPT;
    Item {
        state,
        kind: u32::from(option),
        timestamp: name.timestamp,
        version: name.version,
        option_id: if option { name.version.to_le_bytes() } else { [0; 4] },
        flag: u32::from(entry.image.optional),
        total: entry.boot.as_ref().map_or(u32::MAX, |boot| boot.segment_count as u32),
        done: entry.done,
    }
}

/// Seconds since 1970 of a [`DateTime`]; the cabinet clock is taken as UTC.
pub fn utc_seconds(time: DateTime) -> i64 {
    const EPOCH_1970: i64 = 719_162 * 86_400_000_000;
    (time.0 - EPOCH_1970).div_euclid(1_000_000)
}

/// Auth URI splitting/copying precedes ACP conversion (`0x1402E3280`, code page 932), not UTF-8 replacement.
fn instruction_url(bytes: &[u8]) -> String {
    if bytes.len() >= 1024 {
        return String::new();
    }
    encoding_rs::SHIFT_JIS.decode_without_bom_handling(bytes).0.into_owned()
}

/// `{u16 year, month, day, hour, minute, second, 0}` of a [`DateTime`].
fn timestamp_of(time: DateTime) -> [u8; 8] {
    let civil = time.civil();
    let year = (civil.year as u16).to_le_bytes();
    [year[0], year[1], civil.month as u8, civil.day as u8, civil.hour as u8, civil.minute as u8, civil.second as u8, 0]
}

/// The last path component of a URL without its query.
fn file_name(location: &str) -> String {
    let path = location.split(['?', '#']).next().unwrap_or(location);
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned()
}

fn fill(target: &mut [u8], source: &[u8]) {
    let length = target.len().min(source.len());
    target[..length].copy_from_slice(&source[..length]);
}

/// Mode 3 creates an absent target with CREATE_NEW/SHARE_READ. Existing targets retain that sharing; only
/// unreadable/invalid headers are recreated with CREATE_ALWAYS/share-none. All writable handles are durable.
fn open_image(paths: &dyn Fs, path: &std::path::Path) -> std::io::Result<File> {
    let exists = paths.metadata(path).is_ok();
    let options = FileOpen {
        access: FileAccess::ReadWrite,
        share: ShareMode::READ,
        disposition: if exists { FileDisposition::OpenExisting } else { FileDisposition::CreateNew },
        write_through: true,
    };
    let mut file = paths.open(path, options)?;
    if exists {
        let mut header = [0; BOOTID_SIZE];
        if file.read_exact(&mut header).is_err() || BootId::decode(&header).is_err() {
            drop(file);
            return paths.open(
                path,
                FileOpen { share: ShareMode::NONE, disposition: FileDisposition::CreateAlways, ..options },
            );
        }
    }
    Ok(file)
}

/// Writes through the lifetime-held image handle in the original 256-KiB pieces. Flush-only failure is not
/// an installer failure: successful writes still proceed to disk readback.
fn write_segments(paths: &dyn Fs, file: &mut File, offset: u64, data: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    for piece in data.chunks(256 * 1024) {
        file.write_all(piece)?;
    }
    let _ = paths.flush(file);
    Ok(())
}

/// Read/CRC errors use the installer's bounded retry loop; signature failure is immediately terminal.
fn verify_written(file: &mut File, first: u32, count: usize, size: usize, head: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(u64::from(first) * size as u64))?;
    let mut piece = vec![0; size];
    for index in first as usize..first as usize + count {
        file.read_exact(&mut piece)?;
        if stored_segment_crc(head, index) != Some(segment_crc(index, &piece)) {
            return Err(std::io::Error::other("image CRC readback failed"));
        }
        if index == SIGNED_SEGMENTS - 1 {
            let mut disk_head = vec![0; SIGNED_SEGMENTS * size];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut disk_head)?;
            if !verify_signature(&disk_head, size) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "image signature readback failed"));
            }
            file.seek(SeekFrom::Start((index as u64 + 1) * size as u64))?;
        }
    }
    Ok(())
}

/// Final verifier closes the installer first. Initial open/header failure preserves the target; failures
/// after a successful image open close/delete it before installed state can be committed.
fn verify_final(paths: &dyn Fs, path: &std::path::Path, size: usize, segments: u32) -> bool {
    let Ok(mut file) = paths.open(
        path,
        FileOpen {
            access: FileAccess::Read,
            share: ShareMode::READ,
            disposition: FileDisposition::OpenExisting,
            write_through: false,
        },
    ) else {
        return false;
    };
    let mut header = [0; BOOTID_SIZE];
    if file.read_exact(&mut header).is_err() || BootId::decode(&header).is_err() {
        return false;
    }
    let mut head = vec![0; (segments as usize).min(SIGNED_SEGMENTS) * size];
    let valid = file
        .seek(SeekFrom::Start(0))
        .and_then(|_| file.read_exact(&mut head))
        .and_then(|()| verify_written(&mut file, 0, segments as usize, size, &head))
        .is_ok();
    drop(file);
    if !valid {
        let _ = paths.remove_file(path);
    }
    valid
}

/// `0x1402ECE60`: how many leading segments of an existing partial file are intact, and the head bytes read.
/// Non-segment lengths and invalid headers restart. CRC/read failures retain the good prefix, but an eighth
/// segment HMAC failure poisons the whole head and forces close/delete/restart from segment zero.
fn verify_existing(
    paths: &dyn Fs,
    path: &std::path::Path,
    size: usize,
    segments: u32,
    expected_crc: u32,
) -> (u32, Vec<u8>) {
    let Ok(mut file) = paths.open(
        path,
        FileOpen {
            access: FileAccess::Read,
            share: ShareMode::READ,
            disposition: FileDisposition::OpenExisting,
            write_through: false,
        },
    ) else {
        return (0, Vec::new());
    };
    let length = file.metadata().map_or(0, |meta| meta.len);
    let present = (length / size as u64) as usize;
    let mut head = Vec::new();
    let mut piece = vec![0u8; size];
    let mut good = 0;
    let mut signature_failed = false;
    let mut header = [0; BOOTID_SIZE];
    let header_valid =
        file.read_exact(&mut header).is_ok() && BootId::decode(&header).is_ok_and(|boot| boot.crc == expected_crc);
    let _ = file.seek(SeekFrom::Start(0));
    if header_valid && length <= size as u64 * u64::from(segments) && length % size as u64 == 0 {
        for index in 0..present {
            if file.read_exact(&mut piece).is_err() {
                break;
            }
            if index < SIGNED_SEGMENTS {
                head.extend_from_slice(&piece);
            }
            if stored_segment_crc(&head, index) != Some(segment_crc(index, &piece)) {
                break;
            }
            if index == SIGNED_SEGMENTS - 1 && !verify_signature(&head, size) {
                signature_failed = true;
                break;
            }
            good = index + 1;
        }
    }
    drop(file);
    if good == 0 || signature_failed {
        let _ = paths.remove_file(path);
        return (0, Vec::new());
    }
    head.truncate(good.min(SIGNED_SEGMENTS) * size);
    (good as u32, head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use backend::HttpResponse;
    use backend::mock::{SimFs, SimHttp};

    struct NoUi;
    impl DownloadUi for NoUi {
        fn write(&mut self, _: &DownloadUiParams) -> bool {
            false
        }
        fn app_loader_count(&mut self) -> Result<u32, backend::RegistryError> {
            Ok(0)
        }
    }

    #[test]
    fn delivery_completion_waits_for_frames_and_retries_completion_failures() {
        let root = tempfile::tempdir().unwrap();
        let paths = SimFs::new(root.path());
        let (mut backend, sim) = crate::mock::SimBackend::new(root.path());
        fs::create_dir_all(paths.map(r"Y:\AMFS\")).unwrap();
        fs::create_dir_all(paths.map(r"Z:\")).unwrap();
        fs::write(paths.map(r"Y:\AMFS\ICF1"), icf::build(&[])).unwrap();
        sim.registry.set(crate::registry_keys::MOUNT_KEY, "AMFS", backend::RegValue::Text(r"Y:\AMFS\".into()));
        sim.registry.set(crate::registry_keys::MOUNT_KEY, "APPDATA", backend::RegValue::Text(r"Z:\".into()));
        let mut fetcher = Fetcher::new(0, &mut backend).unwrap();
        let http = SimHttp::new();
        http.push_answer(Ok(HttpResponse { status: 404, headers: Vec::new(), body: Vec::new() }));
        http.push_answer(Ok(HttpResponse { status: 200, headers: Vec::new(), body: vec![1] }));
        http.push_answer(Ok(HttpResponse { status: 206, headers: Vec::new(), body: vec![1, 2] }));
        http.pause_delivery(true);
        let mut client = http.clone();
        let mut ui = NoUi;
        let icf_paths = std::array::from_fn(|_| std::array::from_fn(|_| PathBuf::new()));
        let registry = RefCell::new(&mut *backend.registry);
        let mut io = Io {
            http: &mut client,
            paths: &paths,
            base: r"Y:\AMFS\",
            icf_paths: Some(&icf_paths),
            now_ms: 0,
            now: DateTime::make(2024, 1, 1, 0, 0, 0, 0).unwrap(),
            utc_now: DateTime::make(2024, 1, 1, 0, 0, 0, 0).unwrap(),
            server_now: DateTime::make(2024, 1, 1, 9, 0, 0, 0).unwrap(),
            location_bias: -540,
            serial: "A63E01A1234",
            registry: &registry,
            server_time_synced: true,
            download_ui: &mut ui,
        };
        let poll =
            |fetcher: &mut Fetcher, io: &mut Io<'_>| fetcher.http_get(io, "http://x/image", Some((0, 1)), Some(2), 3);
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait));
        io.now_ms = 120_000;
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait));
        http.pause_delivery(false);
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait), "404 must wait before retry");
        io.now_ms += 59_999;
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait));
        io.now_ms += 1;
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait));
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait), "wrong length must also retry");
        io.now_ms += 60_000;
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Wait));
        assert!(matches!(poll(&mut fetcher, &mut io), Poll::Ready(Ok(data)) if data == [1, 2]));
        for request in http.requests() {
            assert!(request.headers.contains(&("User-Agent".into(), "A63E01A1234".into())));
            assert!(request.headers.contains(&("Range".into(), "bytes=0-1".into())));
        }
    }

    #[test]
    fn disk_verification_restarts_poisoned_signature_but_retains_crc_prefix() {
        use super::super::deliver_image::{CRC_TABLE_OFFSET, SIGNATURE_OFFSET, sign_head};
        let root = tempfile::tempdir().unwrap();
        let paths = SimFs::new(root.path());
        let path = root.path().join("image.app");
        let size = 16384;
        let boot = BootId {
            crc: 0,
            image_type: 1,
            generation: 0,
            game_id: *b"SDEZ",
            timestamp: [0xE8, 0x07, 1, 2, 3, 4, 5, 0],
            version: 0x01_02_03,
            segment_count: SIGNED_SEGMENTS as u64,
            segment_size: size as u64,
            platform_id: *b"AAV",
            base_timestamp: [0; 8],
            base_version: 0,
            word80: 0,
        };
        let header = boot.encode();
        let expected_crc = BootId::decode(&header).unwrap().crc;
        let mut image = vec![3; SIGNED_SEGMENTS * size];
        image[..header.len()].copy_from_slice(&header);
        for index in (0..SIGNED_SEGMENTS).rev() {
            let crc = segment_crc(index, &image[index * size..(index + 1) * size]);
            let offset = CRC_TABLE_OFFSET + 4 * index;
            image[offset..offset + 4].copy_from_slice(&crc.to_le_bytes());
        }
        sign_head(&mut image, size);
        fs::write(&path, &image).unwrap();
        assert_eq!(
            verify_existing(&paths, &path, size, SIGNED_SEGMENTS as u32, expected_crc).0,
            SIGNED_SEGMENTS as u32
        );
        assert!(verify_final(&paths, &path, size, SIGNED_SEGMENTS as u32));
        let mut crc_bad = image.clone();
        crc_bad[4 * size + 32] ^= 1;
        fs::write(&path, &crc_bad).unwrap();
        let (done, head) = verify_existing(&paths, &path, size, SIGNED_SEGMENTS as u32, expected_crc);
        assert_eq!((done, head.len()), (4, 4 * size));
        assert!(path.exists(), "CRC failure must preserve the good prefix");
        let mut signature_bad = image.clone();
        signature_bad[SIGNATURE_OFFSET] ^= 1;
        fs::write(&path, &signature_bad).unwrap();
        assert_eq!(verify_existing(&paths, &path, size, SIGNED_SEGMENTS as u32, expected_crc), (0, Vec::new()));
        assert!(!path.exists(), "HMAC failure must delete the poisoned image");
        fs::write(&path, crc_bad).unwrap();
        assert!(!verify_final(&paths, &path, size, SIGNED_SEGMENTS as u32));
        assert!(!path.exists(), "final disk failure must prevent installed commit and delete the target");
    }

    #[test]
    fn candidate_bootid_identity_guards_the_saved_instruction() {
        let app = "SDEZ_1.02.03_20240102030405_0.app";
        let good = BootId {
            crc: 0,
            image_type: 1,
            generation: 0,
            game_id: *b"SDEZ",
            timestamp: [0xE8, 0x07, 1, 2, 3, 4, 5, 0],
            version: 0x01_02_03,
            segment_count: 1,
            segment_size: 65536,
            platform_id: *b"AAV",
            base_timestamp: [0; 8],
            base_version: 0,
            word80: 0,
        };
        let mut cases = vec![(app, APP, good.clone(), true)];
        for field in 0..7 {
            let mut bad = good.clone();
            match field {
                0 => bad.image_type = 2,
                1 => bad.generation = 1,
                2 => bad.game_id = *b"SDXX",
                3 => bad.version ^= 1,
                4 => bad.base_version = 1,
                5 => bad.timestamp[6] ^= 1,
                _ => bad.platform_id = *b"BAD",
            }
            cases.push((app, APP, bad, false));
        }
        let patch = "SDEZ_1.02.04_20240102030405_1_1.02.03.app";
        let mut patch_boot = good.clone();
        patch_boot.generation = 1;
        patch_boot.version = 0x01_02_04;
        patch_boot.base_version = 0x01_02_03;
        cases.push((patch, APP, patch_boot.clone(), true));
        patch_boot.base_version = 0;
        cases.push((patch, APP, patch_boot, false));
        let option = "SDEZ_ABCD_20240102030405_0.opt";
        let mut option_boot = good;
        option_boot.image_type = 2;
        option_boot.version = u32::from_le_bytes(*b"ABCD");
        cases.push((option, OPT, option_boot.clone(), true));
        option_boot.version = u32::from_be_bytes(*b"ABCD");
        cases.push((option, OPT, option_boot, false));

        for (filename, kind, boot, accepted) in cases {
            let root = tempfile::tempdir().unwrap();
            let paths = SimFs::new(root.path());
            let base = r"Y:\AMFS\";
            fs::create_dir_all(paths.map(base)).unwrap();
            fs::create_dir_all(paths.map(r"Z:\")).unwrap();
            fs::write(paths.map(&format!("{base}ICF1")), icf::build(&[])).unwrap();
            let (mut backend, sim) = crate::mock::SimBackend::new(root.path());
            sim.registry.set(crate::registry_keys::MOUNT_KEY, "AMFS", backend::RegValue::Text(base.to_owned()));
            sim.registry.set(crate::registry_keys::MOUNT_KEY, "APPDATA", backend::RegValue::Text(r"Z:\".to_owned()));
            sim.registry.set(
                r"System\Sega\SystemProperty\keychip",
                "gameId",
                backend::RegValue::Binary(b"SDEZ".to_vec()),
            );
            sim.registry.set(crate::registry_keys::STATIC_KEY, "PlatformId", backend::RegValue::Text("AAV1".into()));
            let icf_paths =
                [icf::paths(&mut backend, IcfSet::Normal).unwrap(), icf::paths(&mut backend, IcfSet::Backup).unwrap()];
            let mut fetcher = Fetcher::new(0, &mut backend).unwrap();
            let release_type = if kind == OPT { "RELEASE_TYPE=0\n" } else { "" };
            let backup = format!(
                "[COMMON]\nDLFORMAT=4.00\nGAME_ID=SDEZ\nORDER_TIME=2024-01-01T00:00:00Z\nRELEASE_TIME=2024-01-01T00:00:00Z\nPART_SIZE=1048576,1048576,1048576\nINTERVAL=1000\nDSL_INTERVAL=1000\nBB_INTERVAL=1000\nCLOUD={}\nGAME_DESC=usable backup\n{release_type}",
                "0".repeat(48)
            );
            let candidate = format!("{}INSTALL1=http://x/{filename}\n", backup.replace("usable backup", "candidate"));
            let (saved, temporary) =
                if kind == APP { ("dliApp.ini", "tmpDliApp.ini") } else { ("dliOpt.ini", "tmpDliOpt.ini") };
            let saved_path = paths.map(&format!("{base}{saved}"));
            fs::write(&saved_path, backup.as_bytes()).unwrap();
            let http = SimHttp::new();
            http.push_answer(Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: candidate.as_bytes().to_vec(),
            }));
            http.push_answer(Ok(HttpResponse { status: 200, headers: Vec::new(), body: boot.encode() }));
            let mut client = http.clone();
            let mut ui = NoUi;
            let registry = RefCell::new(&mut *backend.registry);
            let mut io = Io {
                http: &mut client,
                paths: &paths,
                base,
                now_ms: 0,
                now: DateTime::make(2024, 1, 1, 0, 0, 0, 0).unwrap(),
                utc_now: DateTime::make(2024, 1, 1, 0, 0, 0, 0).unwrap(),
                server_now: DateTime::make(2024, 1, 1, 9, 0, 0, 0).unwrap(),
                location_bias: -540,
                serial: "A63E01A1234",
                registry: &registry,
                server_time_synced: true,
                icf_paths: Some(&icf_paths),
                download_ui: &mut ui,
            };
            let uri = if kind == APP { b"http://x/app".as_slice() } else { b"|http://x/option".as_slice() };
            assert_eq!(
                fetcher.set_auth_params(AuthParams { auth_time: 1, uri: uri.to_vec(), ..Default::default() }),
                0
            );
            assert_eq!(fetcher.request_resume(), 0);
            let temporary_path = paths.map(&format!("{base}{temporary}"));
            http.pause_delivery(true);
            for _ in 0..4 {
                fetcher.step(&mut io);
            }
            assert!(!temporary_path.exists(), "pending HTTP completion was applied before a frame");
            http.pause_delivery(false);
            for _ in 0..8 {
                fetcher.step(&mut io);
                if temporary_path.exists() {
                    break;
                }
            }
            assert_eq!(
                fs::read(&saved_path).unwrap(),
                backup.as_bytes(),
                "candidate promoted before BootId: {filename}"
            );
            assert_eq!(fs::read(paths.map(&format!("{base}{temporary}"))).unwrap(), candidate.as_bytes());
            for _ in 0..4 {
                fetcher.step(&mut io);
            }
            let expected = if accepted { candidate.as_bytes() } else { backup.as_bytes() };
            assert_eq!(fs::read(&saved_path).unwrap(), expected, "BootId validation: {filename}, {boot:?}");
            if !accepted {
                assert_eq!(fetcher.record(kind).status, status::BOOTID_OTHER);
            }
        }
    }

    #[test]
    fn release_policy_confirmation_and_ui_retries_preserve_external_results() {
        use std::cell::RefCell;
        use std::rc::Rc;

        struct Ui {
            loader: Result<u32, backend::RegistryError>,
            failures: usize,
            writes: Rc<RefCell<Vec<DownloadUiParams>>>,
        }
        impl DownloadUi for Ui {
            fn app_loader_count(&mut self) -> Result<u32, backend::RegistryError> {
                self.loader
            }
            fn write(&mut self, params: &DownloadUiParams) -> bool {
                self.writes.borrow_mut().push(params.clone());
                self.writes.borrow().len() > self.failures
            }
        }

        for (joint, loader, mode, failures) in [
            (false, Ok(1), 0, 0),
            (true, Ok(1), 0, 0),
            (false, Ok(0), 0, 2),
            (false, Ok(0), 0, 6),
            (false, Err(backend::RegistryError::NotFound), 0, 0),
            (false, Ok(1), 1, 0),
            (false, Ok(1), 2, 0),
        ] {
            let root = tempfile::tempdir().unwrap();
            let (mut backend, sim) = crate::mock::SimBackend::new(root.path());
            let paths = SimFs::new(root.path());
            let base = r"E:\";
            fs::create_dir_all(paths.map(base)).unwrap();
            sim.registry.set(crate::registry_keys::MOUNT_KEY, "AMFS", backend::RegValue::Text(base.into()));
            sim.registry.set(
                r"System\Sega\SystemProperty\keychip",
                "gameId",
                backend::RegValue::Binary(b"SDEZ".to_vec()),
            );
            sim.registry.set(crate::registry_keys::STATIC_KEY, "PlatformId", backend::RegValue::Text("AAV1".into()));
            let icf_paths =
                [icf::paths(&mut backend, IcfSet::Normal).unwrap(), icf::paths(&mut backend, IcfSet::Backup).unwrap()];
            let first = "SDEZ_ABCD_20240102030405_0.opt";
            let second = "SDEZ_EFGH_20240102030405_0.opt";
            let boot = BootId {
                crc: 0,
                image_type: 2,
                generation: 0,
                game_id: *b"SDEZ",
                timestamp: [0xE8, 0x07, 1, 2, 3, 4, 5, 0],
                version: u32::from_le_bytes(*b"ABCD"),
                segment_count: 1,
                segment_size: 65536,
                platform_id: *b"AAV",
                base_timestamp: [0; 8],
                base_version: 0,
                word80: 0,
            };
            let second_boot = BootId { version: u32::from_le_bytes(*b"EFGH"), ..boot.clone() };
            fs::write(paths.map(&format!("{base}{first}")), boot.encode()).unwrap();
            let catalogue = Icf {
                game_id: *b"SDEZ",
                hardware: *b"AAV",
                records: vec![
                    IcfRecord::from_boot_id(
                        &BootId { image_type: 1, version: 0x01_02_03, ..boot.clone() },
                        STATUS_INSTALLED,
                        1,
                    ),
                    IcfRecord::from_boot_id(&boot, STATUS_INSTALLED, 2),
                ],
                ..Icf::default()
            };
            fs::write(&icf_paths[0][0], catalogue.encode()).unwrap();
            let mut fetcher = Fetcher::new_with_mode(0, mode, &mut backend).unwrap();
            let mut http = SimHttp::new();
            let cloud = format!("{}1{}", "0".repeat(18), "0".repeat(29));
            let dli = format!(
                "[COMMON]\nDLFORMAT=5.00\nGAME_ID=SDEZ\nRELEASE_TYPE=0\nRELEASE_WITH_OPTION={}\nORDER_TIME=2024-01-01T00:00:00Z\nRELEASE_TIME=2024-01-01T00:00:00Z\nPART_SIZE=1048576,1048576,1048576\nINTERVAL=0,-1,0,0\nDSL_INTERVAL=0,-1,0,0\nBB_INTERVAL=0,-1,0,0\nCLOUD={cloud}\nINSTALL1=http://x/{first}\nINSTALL2=http://x/{second}\n[FOREGROUND]\nPART_SIZE=1048576\nINTERVAL=16\nORDER_TIME=2024-01-01T00:00:00Z\nRELEASE_CONFIRM=0\n",
                u32::from(joint)
            );
            assert!(Dli::parse(dli.as_bytes(), "SDEZ", DliKind::Option).is_ok());
            http.push_answer(Ok(HttpResponse { status: 200, body: dli.into_bytes(), headers: vec![] }));
            http.push_answer(Ok(HttpResponse { status: 200, body: boot.encode(), headers: vec![] }));
            http.push_answer(Ok(HttpResponse { status: 200, body: second_boot.encode(), headers: vec![] }));
            let writes = Rc::new(RefCell::new(Vec::new()));
            let failed_loader = loader.is_err();
            let count = loader.as_ref().copied().unwrap_or(0);
            let mut ui = Ui { loader, failures, writes: writes.clone() };
            let registry = RefCell::new(&mut *backend.registry);
            let mut io = Io {
                http: &mut http,
                paths: &paths,
                base,
                icf_paths: Some(&icf_paths),
                now_ms: 0,
                now: DateTime::make(2024, 1, 3, 0, 0, 0, 0).unwrap(),
                utc_now: DateTime::make(2024, 1, 3, 0, 0, 0, 0).unwrap(),
                server_now: DateTime::make(2024, 1, 3, 9, 0, 0, 0).unwrap(),
                location_bias: -540,
                serial: "A63E12345678",
                registry: &registry,
                server_time_synced: true,
                download_ui: &mut ui,
            };
            let params =
                AuthParams { auth_time: 1, uri: b"|http://x/options".to_vec(), line_type: 2, ..Default::default() };
            let image = params.image();
            assert_eq!(fetcher.set_auth_params(params), 0);
            assert_eq!(fetcher.request_resume(), 0);
            for _ in 0..30 {
                fetcher.step(&mut io);
                assert_eq!(fetcher.pump(), 0);
                if fetcher.exit_reason().is_ok() || fetcher.record(OPT).status == status::ICF_MISSING {
                    break;
                }
            }
            assert!(
                failed_loader || fetcher.exit_reason().is_ok(),
                "release did not settle: {:?}/{:?}",
                fetcher.record(APP),
                fetcher.record(OPT)
            );
            if failed_loader {
                assert_eq!(fetcher.record(OPT).status, status::ICF_MISSING);
                assert!(writes.borrow().is_empty());
                continue;
            }
            if joint {
                assert_eq!(fetcher.exit_reason(), Ok(0));
                assert!(!icf_paths[1][0].exists());
                fetcher.step(&mut io);
                assert_eq!(http.requests().len(), 3, "RTC server slot suppresses the pending download");
                continue;
            }
            if count == 0 {
                assert_eq!(fetcher.exit_reason(), Ok(2));
                assert_eq!(writes.borrow().len(), 1);
                for attempt in 1..=failures.min(5) {
                    io.now_ms = attempt as u64 * 16 - 1;
                    fetcher.step(&mut io);
                    assert_eq!(writes.borrow().len(), attempt);
                    io.now_ms += 1;
                    fetcher.step(&mut io);
                    assert_eq!(writes.borrow().len(), attempt + 1);
                }
                let written = writes.borrow();
                assert!(
                    written.iter().all(|params| params.auth_param == image
                        && params.show_warning == 0
                        && params.initial_state == 1)
                );
                assert!(!icf_paths[1][0].exists());
                continue;
            }
            if mode == 0 {
                assert_eq!(fetcher.exit_reason(), Ok(1));
                assert!(writes.borrow().is_empty(), "immediate releases never touch the UI mailbox");
            } else {
                assert_eq!(fetcher.exit_reason(), Ok(1));
                assert!(writes.borrow().is_empty(), "deferred immediate release does not write the mailbox");
                assert_eq!(fetcher.is_releasable(), Ok(true));
                if mode == 2 {
                    io.icf_paths = None;
                    assert_eq!(fetcher.confirm_release(), 0);
                    fetcher.step(&mut io);
                    assert_eq!(fetcher.record(OPT).status, status::IMMEDIATE, "native124 is sticky on commit failure");
                    assert_eq!(fetcher.is_releasable(), Err(-26));
                    continue;
                }
                assert!(!icf_paths[1][0].exists());
                // A later normal-catalogue mutation must not replace the retained release snapshot.
                fs::write(&icf_paths[0][0], Icf::default().encode()).unwrap();
                assert_eq!(fetcher.confirm_release(), 0);
                fetcher.step(&mut io);
                assert_eq!(fetcher.is_releasable(), Err(-26));
            }
            let released = Icf::decode(&fs::read(&icf_paths[1][0]).unwrap()).unwrap();
            assert!(released.records.iter().any(|record| record.version() == boot.version && record.slot() == 1));
            assert!(
                released.records.iter().any(|record| record.version() == second_boot.version && record.slot() == 2)
            );
            assert_eq!(fs::read(&icf_paths[1][0]).unwrap(), fs::read(&icf_paths[1][1]).unwrap());
            assert_eq!(fs::read(&icf_paths[1][0]).unwrap(), fs::read(&icf_paths[1][2]).unwrap());
        }
    }
}
