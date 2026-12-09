//! Independent foreground daily and background interval accounting reporters (`allnet.md` part 9).
//! A shared coordination state prevents simultaneous report IO and carries protocol limits, serials,
//! repair state and first-report flags between the two lifecycles.
//! Per-batch state requests sample live RTC UTC time, validity and server bias; local time remains
//! the scheduling/persistence clock, and sync transitions replan deadlines before due-time evaluation.
//! Trace appends admit only success or the explicit trace-full completion; erase failures stop before
//! completion bookkeeping. The last-report file is committed before the final Auth OK append.
//! Stream opens and CRT-style existence checks use backend Fs so EWF filters only those operations; parent
//! directory creation remains on the plain mapped cabinet path.
//! Retained issue/poll phases preserve IO pacing. The network worker's RTC retry wait is released
//! by the frame clock without blocking publication or reissuing completed device effects.

use backend::fs::{FileAccess, FileDisposition, FileOpen, ShareMode};
use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use crate::time::{CivilTime, Tm};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::AuthLink;
use super::driver::DriverDongle;
use super::link::ReportLink;
use super::properties;
use super::records::{Record, Stamp, credit_config_record, message_record};
use super::report::{DEFAULT_LINE_LIMIT, ReportJob, ReportOutcome, ReportState, Role, run_report};
use super::sama;
use super::schedule;
use crate::module::Cx;
use crate::platform::keychip::KeychipError;

/// The ALPB temp directory every stream file lives in (cabinet path).
const TEMP_DIR: &str = r"C:\Users\AppUser\temp\";
/// Default `accounting-report.host`.
const DEFAULT_HOST: &str = "ib.naominet.jp";

/// Status codes of `ARGetStatus` the reporter itself sets (the negative ones are `run_report`'s).
pub mod ar_status {
    /// Initialising.
    pub const INITIALIZING: i32 = 5;
    /// Waiting for the daily time.
    pub const WAIT_TIMING: i32 = 4;
    /// Waiting for the start request.
    pub const WAIT_START: i32 = 1;
    /// A report is running.
    pub const BUSY: i32 = 2;
    /// A report finished.
    pub const FINISHED: i32 = 3;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Stage {
    #[default]
    Uninitialized,
    WaitTiming,
    WaitStart,
    Skipped,
    CheckLogCount,
    Running,
    Preparing,
    Applying,
    Stopped,
}

/// One accounting reporter; foreground and background share [`Coordination`].
#[derive(Debug, Default)]
pub struct Reporter {
    role: Option<Role>,
    previous_time: i64,
    previous_sync: bool,
    stage: Stage,
    status: i32,
    enabled: bool,
    start_requested: bool,
    /// Next daily report, local-clock seconds (`AR+544`).
    next: i64,
    /// When the current or last report started (`AR+560`).
    last_report: i64,
    /// `accounting-report.start-time`; zero until the settings are re-applied (the `ARInitialize` quirk).
    start_hour: u32,
    start_minute: u32,
    host: String,
    settings: properties::Settings,
    receiver: Option<Receiver<ReportEvent>>,
    retry_wait: Option<RetryWait>,
    report_clock: Option<Arc<AtomicI64>>,
    /// Retained device phases keep pending operations from repeating earlier effects.
    init_step: u8,
    prepare_step: u8,
    apply_step: u8,
    apply_signature: Option<Vec<u8>>,
    message_index: usize,
    report_counters: Option<super::driver::Counters>,
    report_ca: Option<Vec<u8>>,
    outcome: Option<ReportOutcome>,
    /// `accounting-report.near-full` is not `0`.
    pub near_full_enabled: bool,
}

#[derive(Debug)]
enum ReportEvent {
    Complete(ReportOutcome),
    ReadState(Sender<Result<ReportState, i32>>),
    Wait { started: i64, seconds: u32, resume: Sender<()> },
}

#[derive(Debug)]
struct RetryWait {
    started: i64,
    seconds: u32,
    resume: Sender<()>,
}

/// ALPB report-wide state shared by foreground and background, never by independent uploads.
#[derive(Debug)]
pub struct Coordination {
    pub first_done: bool,
    pub first_skipped: bool,
    first_already_done: bool,
    pub term_date_error: bool,
    serial: u32,
    mem_repair: u32,
    line_limits: (usize, usize),
    interval: u32,
    log_count: u32,
    background_reset: Option<(i64, u32)>,
}

impl Default for Coordination {
    fn default() -> Self {
        Self {
            first_done: false,
            first_skipped: false,
            first_already_done: false,
            term_date_error: false,
            serial: 0,
            mem_repair: 0,
            line_limits: (DEFAULT_LINE_LIMIT, DEFAULT_LINE_LIMIT),
            interval: 120,
            log_count: 1,
            background_reset: None,
        }
    }
}
/// Local clock seconds ("fields read as UTC") and the calendar stamp of this frame.
pub fn now_of(cx: &Cx<'_>) -> (i64, CivilTime, Stamp) {
    let civil = crate::time::DateTime::from(cx.clock.local_now()).civil();
    (schedule::seconds_of(civil), civil, schedule::stamp_of_civil(civil))
}

fn file(cx: &Cx<'_>, name: &str) -> PathBuf {
    cx.backend.fs.map(&format!("{TEMP_DIR}{name}"))
}

fn open_file(cx: &Cx<'_>, name: &str, disposition: FileDisposition) -> io::Result<backend::fs::File> {
    cx.backend.fs.open(
        &file(cx, name),
        FileOpen { access: FileAccess::Write, share: ShareMode::READ_WRITE, disposition, write_through: false },
    )
}

/// Required stream creation is distinct from ignored fwrite/fclose failures.
fn try_write_file(cx: &Cx<'_>, name: &str, content: &[u8]) -> io::Result<()> {
    let mut stream = open_file(cx, name, FileDisposition::CreateAlways)?;
    let _ = stream.write_all(content);
    let _ = cx.backend.fs.flush(&stream);
    Ok(())
}

fn write_file(cx: &Cx<'_>, name: &str, content: &[u8]) {
    let _ = try_write_file(cx, name, content);
}

/// Startup requires directory creation, both opens and the two InitTmpDir stat checks.
fn initialize_temp(cx: &Cx<'_>) -> io::Result<()> {
    cx.backend.fs.create_dir_all(&cx.backend.fs.map(TEMP_DIR))?;
    let mut seed = [0u8; 2048];
    seed[2047] = b'\n';
    try_write_file(cx, "cacert.pem", &seed)?;
    let history = open_file(cx, "play_history.csv", FileDisposition::OpenAlways)?;
    drop(history);
    if cx.backend.fs.metadata(&file(cx, "cacert.pem"))?.len != 2048 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "billing CA placeholder size"));
    }
    cx.backend.fs.metadata(&file(cx, "play_history.csv"))?;
    Ok(())
}

fn pem(der: &[u8]) -> Vec<u8> {
    let encoded = STANDARD.encode(der);
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).unwrap_or_default());
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE-----");
    text.into_bytes()
}

/// Required text-mode CA open failure is -17/status -802; later writes are ignored, TLS loads staged bytes.
fn stage_ca(cx: &Cx<'_>, der: &[u8]) -> io::Result<Option<Vec<u8>>> {
    try_write_file(cx, "cacert.pem", &properties::text_bytes(&pem(der)))?;
    Ok(cx.backend.fs.read(&file(cx, "cacert.pem")).ok())
}

fn write_restore_marker(cx: &Cx<'_>) -> io::Result<()> {
    let mut stream = open_file(cx, "is_restored.conf", FileDisposition::CreateAlways)?;
    stream.write_all(b"is_restored=1\r\n")?;
    let _ = cx.backend.fs.flush(&stream);
    Ok(())
}

/// `ARLoadPlayHistory`: the three `{year, month, count}` triples of `play_history.csv`, `None` when the file is
/// missing or still invalidated.
pub fn load_play_history_from(paths: &dyn backend::Fs) -> Option<[(i32, i32, i32); 3]> {
    let stream = read_stream(paths, "play_history.csv").ok()?;
    let mut scan = Scan::new(properties::TextReader::new(stream));
    let mut out = [(-1, -1, -1); 3];
    for slot in &mut out {
        let year = scan.number(4)?;
        let month = scan.number(2)?;
        scan.literal(b'/')?;
        let count = scan.number(usize::MAX)?;
        scan.space();
        *slot = (year, month, count);
    }
    if out.iter().all(|&triple| triple == (-1, -1, -1)) { None } else { Some(out) }
}

fn read_stream(paths: &dyn backend::Fs, name: &str) -> io::Result<backend::fs::File> {
    paths.open(
        &paths.map(&format!("{TEMP_DIR}{name}")),
        FileOpen {
            access: FileAccess::Read,
            share: ShareMode::READ_WRITE,
            disposition: FileDisposition::OpenExisting,
            write_through: false,
        },
    )
}

/// Only the two recovered decimal scanf formats are needed; widths count signs but not skipped whitespace.
struct Scan<R: io::BufRead> {
    reader: R,
}

impl<R: io::BufRead> Scan<R> {
    fn new(reader: R) -> Self {
        Self { reader }
    }

    fn peek(&mut self) -> Option<u8> {
        self.reader.fill_buf().ok()?.first().copied()
    }

    fn space(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.reader.consume(1);
        }
    }

    fn literal(&mut self, byte: u8) -> Option<()> {
        let matches = self.peek()? == byte;
        self.reader.consume(1);
        matches.then_some(())
    }

    fn number(&mut self, width: usize) -> Option<i32> {
        self.space();
        let mut remaining = width;
        let negative = match self.peek() {
            Some(b'-') => {
                self.reader.consume(1);
                remaining -= 1;
                true
            }
            Some(b'+') => {
                self.reader.consume(1);
                remaining -= 1;
                false
            }
            _ => false,
        };
        let mut value = 0u32;
        let mut digits = 0;
        while remaining != 0 {
            let Some(byte) = self.peek().filter(u8::is_ascii_digit) else {
                break;
            };
            self.reader.consume(1);
            value = value.wrapping_mul(10).wrapping_add(u32::from(byte - b'0'));
            digits += 1;
            remaining -= 1;
        }
        (digits != 0).then(|| if negative { value.wrapping_neg() as i32 } else { value as i32 })
    }
}

fn history_text(history: &[(i32, i32, i32); 3]) -> String {
    let mut text = String::new();
    for &(year, month, count) in history {
        let _ = write!(text, "{year:04}{month:02}/{count}\r\n");
    }
    text
}

/// Read exactly 19 translated text bytes, then scan `%d/%d/%d %d:%d:%d`; unused suffix bytes are not validated.
pub fn load_report_time_from(paths: &dyn backend::Fs) -> Option<Tm> {
    let stream = read_stream(paths, "last_pras.log").ok()?;
    let mut text = [0u8; 19];
    properties::TextReader::new(stream).read_exact(&mut text).ok()?;
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    let mut scan = Scan::new(&text[..end]);
    let year = scan.number(usize::MAX)?;
    scan.literal(b'/')?;
    let month = scan.number(usize::MAX)?;
    scan.literal(b'/')?;
    let day = scan.number(usize::MAX)?;
    scan.space();
    let hour = scan.number(usize::MAX)?;
    scan.literal(b':')?;
    let minute = scan.number(usize::MAX)?;
    scan.literal(b':')?;
    let second = scan.number(usize::MAX)?;
    Some(Tm {
        sec: second,
        min: minute,
        hour,
        mday: day,
        mon: month.wrapping_sub(1),
        year: year.wrapping_sub(1900),
        ..Tm::default()
    })
}

impl Reporter {
    /// Background initialization omits the foreground SAMA/counter/boot-record chain.
    pub fn initialize_background(&mut self, foreground: &Self) {
        self.role = Some(Role::Background);
        self.stage = Stage::WaitTiming;
        self.status = ar_status::WAIT_TIMING;
        self.next = -1;
        self.enabled = foreground.enabled;
        self.copy_settings(foreground);
    }

    /// Property application affects both reporters without repeating filesystem initialization.
    pub fn copy_settings(&mut self, foreground: &Self) {
        self.settings = foreground.settings.clone();
        self.host.clone_from(&foreground.host);
        self.start_hour = foreground.start_hour;
        self.start_minute = foreground.start_minute;
        self.near_full_enabled = foreground.near_full_enabled;
    }

    /// A foreground completion resets the background slot; normal BG completion uses its own interval.
    pub fn reset_background(&mut self, shared: &mut Coordination) {
        if let Some((last, delay)) = shared.background_reset.take() {
            self.last_report = last;
            self.next = if shared.first_skipped {
                last + if shared.first_already_done { 10 } else { 120 }
            } else {
                last + 60 * i64::from(shared.interval)
                    + i64::from(60u32.wrapping_mul(delay).wrapping_mul(shared.interval) / 3600)
            };
        }
    }

    /// Polls foreground initialization: flag/version/key gate, counters, optional restore, and
    /// boot/config appends. Pending leaves AR at 5; flag absence maps to -7/8113, other IO to -2/949.
    pub fn initialize(
        &mut self,
        cx: &mut Cx<'_>,
        link: &AuthLink,
        dongle: &mut DriverDongle,
        config: &[u8; 15],
        shared: &mut Coordination,
    ) -> Result<bool, u32> {
        let Some(clock) = link.accounting_clock else {
            self.stage = Stage::Stopped;
            self.status = if link.accounting_clock_error == -9 { -9 } else { -801 };
            return Err(if self.status == -9 { 84 } else { 801 });
        };
        let stamp = clock.stamp;
        match self.init_step {
            0 => {
                self.status = ar_status::INITIALIZING;
                self.host = DEFAULT_HOST.to_owned();
                self.near_full_enabled = true;
                self.enabled = true;
                self.start_requested = false;
                self.start_hour = 0;
                self.start_minute = 0;
                self.receiver = None;
                self.retry_wait = None;
                self.report_clock = None;
                if initialize_temp(cx).is_err() {
                    self.stage = Stage::Stopped;
                    self.status = -800;
                    return Err(800);
                }
                self.load_settings(cx, link);
                self.init_step = 1;
            }
            1 => match dongle.initialize_handshake() {
                Ok(()) => self.init_step = 2,
                Err(1) => {}
                Err(status) => {
                    self.stage = Stage::Stopped;
                    self.status = status;
                    return Err(if status == -7 { 8113 } else { 949 });
                }
            },
            2 => {
                if dongle.initialize_counters() {
                    self.init_step = 3;
                } else if dongle.failed() {
                    self.stop_keychip();
                    return Err(949);
                }
            }
            3 => {
                if !self.settings.restore_requested() {
                    self.init_step = 4;
                } else {
                    match dongle.restore_trace() {
                        Ok(()) => {
                            shared.mem_repair = 1;
                            if write_restore_marker(cx).is_err() {
                                self.stage = Stage::Stopped;
                                self.status = -800;
                                return Err(800);
                            }
                            self.init_step = 4;
                        }
                        Err(KeychipError::Busy) => {}
                        Err(_) => {
                            self.stop_keychip();
                            return Err(949);
                        }
                    }
                }
            }
            4 => {
                let mode = if link.test_mode { "Test in" } else { "Power on" };
                let text = format!(
                    "{mode} {} {} {}",
                    link.identity.keychip, link.identity.game_id, link.identity.game_version
                );
                match dongle.put_report_trace(message_record(&link.identity, stamp, clock.synced, &text)) {
                    Ok(()) => self.init_step = 5,
                    Err(KeychipError::TraceWrite) => self.init_step = 6,
                    Err(KeychipError::Busy) => {}
                    Err(_) => {
                        self.stop_keychip();
                        return Err(949);
                    }
                }
            }
            5 => {
                let record = credit_config_record(&link.identity, stamp, clock.synced, config);
                if self.append_checked(dongle, record)? {
                    self.init_step = 6;
                }
            }
            _ => {
                self.next = now_of(cx).0;
                self.role = Some(Role::Foreground);
                self.stage = Stage::WaitTiming;
                self.status = ar_status::WAIT_TIMING;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Load overrides over seeded slots; any load/application failure forces near-full on and attempts a save.
    /// Startup ignores the save error, while an explicit near-full setter reports it.
    fn load_settings(&mut self, cx: &Cx<'_>, link: &AuthLink) {
        self.settings = properties::Settings::default();
        if let Some(tenpo) = link.tenpo {
            self.settings.set_delay(schedule::default_delay_s(tenpo, &link.identity.game_id));
        }
        let loaded =
            read_stream(cx.backend.fs.as_ref(), "alib.conf").and_then(|stream| self.settings.load(stream)).is_ok();
        if !loaded || !self.apply_settings() {
            self.settings.set_near_full(true);
            self.apply_settings();
            let _ = self.save_settings(cx.backend.fs.as_ref());
        }
        self.near_full_enabled = self.settings.near_full();
    }

    fn apply_settings(&mut self) -> bool {
        self.near_full_enabled = self.settings.near_full();
        let Some((hour, minute)) = self.settings.start_time() else {
            return false;
        };
        self.start_hour = hour;
        self.start_minute = minute;
        self.host = self.settings.host();
        true
    }

    fn save_settings(&self, paths: &dyn backend::Fs) -> io::Result<()> {
        let mut stream = paths.open(
            &paths.map(&format!("{TEMP_DIR}alib.conf")),
            FileOpen {
                access: FileAccess::Write,
                share: ShareMode::READ_WRITE,
                disposition: FileDisposition::CreateAlways,
                write_through: false,
            },
        )?;
        stream.write_all(&self.settings.bytes())?;
        let _ = paths.flush(&stream);
        Ok(())
    }

    /// The caller enforces billing-type/mode eligibility; a save failure does not roll the property back.
    pub fn set_near_full(&mut self, paths: &dyn backend::Fs, enabled: bool) -> io::Result<()> {
        self.settings.set_near_full(enabled);
        self.apply_settings();
        self.save_settings(paths)
    }

    fn stop_keychip(&mut self) {
        self.stage = Stage::Stopped;
        self.status = -2;
    }

    /// Trace-full is the sole completed append failure tolerated by AR; busy is unfinished.
    fn append_checked(&mut self, dongle: &mut DriverDongle, record: Record) -> Result<bool, u32> {
        match dongle.put_report_trace(record) {
            Ok(()) | Err(KeychipError::TraceWrite) => Ok(true),
            Err(KeychipError::Busy) => Ok(false),
            Err(_) => {
                self.stop_keychip();
                Err(949)
            }
        }
    }

    /// `ARGetStatus`.
    pub fn status(&self) -> i32 {
        self.status
    }

    /// Operation enable (`AR+580`), switched by the app status.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// `alpbStartAccountingReport`: accepted only while the status is 1.
    pub fn start_request(&mut self) -> bool {
        if self.stage == Stage::WaitStart && self.status == ar_status::WAIT_START {
            self.start_requested = true;
            true
        } else {
            false
        }
    }

    /// Seconds until the next daily report (`0` when due or unknown).
    pub fn seconds_until(&self, now: i64) -> u32 {
        u32::try_from((self.next - now).max(0)).unwrap_or(u32::MAX)
    }

    /// `ARUpdateState` for one frame.
    pub fn execute(
        &mut self,
        cx: &mut Cx<'_>,
        link: &AuthLink,
        dongle: &mut DriverDongle,
        shared: &mut Coordination,
        other_busy: bool,
    ) {
        if let Some(clock) = &self.report_clock {
            clock.store(link.continuous_seconds.unwrap_or(-1), Ordering::Relaxed);
        }
        if !self.enabled {
            return;
        }
        if self.status != ar_status::BUSY && self.status != ar_status::INITIALIZING {
            let (now, civil, _) = now_of(cx);
            let synced = link.rtc_synced;
            if self.previous_time != 0 && synced != self.previous_sync {
                let delta = now - self.previous_time;
                if self.role == Some(Role::Background) {
                    if self.next != -1 && delta >= 60 * i64::from(shared.interval) {
                        self.next = now + 60 * i64::from(shared.interval);
                    }
                } else if self.next != 0 && (delta >= 86_400 || (delta <= -3600 && now < self.next - 86_400)) {
                    let delay = self.delay_s(link);
                    if let Some(next) = schedule::next_fg_time(civil, self.start_hour, self.start_minute, delay) {
                        self.next = next;
                    }
                }
            }
            self.previous_time = now;
            self.previous_sync = synced;
        }
        match self.stage {
            Stage::CheckLogCount => match dongle.log_count() {
                Ok(count) => {
                    if count != 0 && count >= shared.log_count {
                        self.stage = Stage::WaitStart;
                        self.status = ar_status::WAIT_START;
                        self.start_requested = false;
                    } else {
                        self.stage = Stage::WaitTiming;
                        self.status = ar_status::WAIT_TIMING;
                    }
                }
                Err(KeychipError::Busy) => {}
                Err(_) => self.stop_keychip(),
            },
            Stage::Uninitialized | Stage::Stopped => {}
            Stage::WaitTiming => {
                self.status = ar_status::WAIT_TIMING;
                let (now, ..) = now_of(cx);
                if self.next > now || self.next == -1 || other_busy {
                    return;
                }
                if self.role == Some(Role::Background) {
                    let unavailable = link.server.is_none()
                        || (link.tenpo.is_none() && dongle.system_flag().is_some_and(|flag| flag & 0x10 != 0));
                    if shared.first_skipped && unavailable {
                        return;
                    }
                    self.next = now + 60 * i64::from(shared.interval);
                    if unavailable {
                        return;
                    }
                    if !shared.first_skipped {
                        self.status = 6;
                        self.stage = Stage::CheckLogCount;
                        return;
                    }
                }
                self.status = ar_status::WAIT_START;
                self.start_requested = false;
                self.stage = Stage::WaitStart;
            }
            Stage::WaitStart if !other_busy => self.wait_start(cx, link, dongle, shared),
            Stage::WaitStart => {
                if self.role == Some(Role::Background) && self.start_requested {
                    self.stage = Stage::WaitTiming;
                }
            }
            Stage::Skipped => self.finish(cx, shared, true),
            Stage::Running => self.running(cx, link, dongle, shared),
            Stage::Preparing => self.prepare(cx, link, dongle, shared),
            Stage::Applying => self.apply(cx, link, dongle, shared),
        }
    }

    fn delay_s(&mut self, link: &AuthLink) -> u32 {
        if let Some(delay) = self.settings.delay() {
            return delay;
        }
        let delay = link.tenpo.map_or(0, |tenpo| schedule::default_delay_s(tenpo, &link.identity.game_id));
        self.settings.set_delay(delay);
        delay
    }

    fn wait_start(&mut self, cx: &mut Cx<'_>, link: &AuthLink, dongle: &mut DriverDongle, shared: &mut Coordination) {
        if !self.start_requested {
            return;
        }
        let (now, civil, _) = now_of(cx);
        let delay = self.delay_s(link);
        if self.role != Some(Role::Background) {
            let Some(next) = schedule::next_fg_time(civil, self.start_hour, self.start_minute, delay) else {
                self.status = -800;
                return;
            };
            self.next = next;
        }
        self.last_report = now;
        let marker_exists = cx
            .backend
            .fs
            .open(
                &file(cx, "first_ar.conf"),
                backend::fs::FileOpen {
                    access: backend::fs::FileAccess::Read,
                    share: backend::fs::ShareMode::ALL,
                    disposition: backend::fs::FileDisposition::OpenExisting,
                    write_through: false,
                },
            )
            .is_ok();
        let skip = self.role != Some(Role::Background)
            && (link.server.is_none()
                || (link.tenpo.is_none() && dongle.system_flag().is_some_and(|flag| flag & 0x10 != 0))
                || (!shared.first_done && marker_exists));
        if !shared.first_done {
            shared.first_already_done = marker_exists;
            shared.first_skipped = skip;
        }
        self.status = ar_status::BUSY;
        if skip {
            // The skipped path still exposes BUSY for one frame before CompleteFinish.
            self.stage = Stage::Skipped;
            return;
        }
        self.stage = Stage::Preparing;
        self.prepare_step = if self.role == Some(Role::Background) && !shared.first_skipped { 1 } else { 0 };
        self.report_counters = None;
        self.report_ca = None;
        write_file(cx, "play_history.csv", history_text(&[(-1, -1, -1); 3]).as_bytes());
        let _ = dongle;
    }

    /// Each device completion advances one preparation phase before TLS can start.
    fn prepare(&mut self, cx: &mut Cx<'_>, link: &AuthLink, dongle: &mut DriverDongle, shared: &mut Coordination) {
        let Some(clock) = link.accounting_clock else {
            self.stage = Stage::Stopped;
            self.status = if link.accounting_clock_error == -9 { -9 } else { -801 };
            return;
        };
        let stamp = clock.stamp;
        let result = match self.prepare_step {
            0 => match self.append_checked(
                dongle,
                message_record(
                    &link.identity,
                    stamp,
                    clock.synced,
                    if self.role == Some(Role::Background) { "Auth retry" } else { "Auth start" },
                ),
            ) {
                Ok(true) => {
                    self.prepare_step = 1;
                    Ok(())
                }
                Ok(false) => Err(KeychipError::Busy),
                Err(_) => Err(KeychipError::Failed),
            },
            1 => dongle.refresh_report_counters().map(|counters| {
                self.report_counters = Some(counters);
                self.prepare_step = 2;
            }),
            2 => match dongle.ca_certificate() {
                Ok(ca) => {
                    let Ok(ca_pem) = stage_ca(cx, &ca) else {
                        self.status = -802;
                        self.stage = Stage::Stopped;
                        return;
                    };
                    self.report_ca = ca_pem;
                    self.prepare_step = 3;
                    Ok(())
                }
                Err(error) => Err(error),
            },
            _ => {
                match dongle.trace_records() {
                    Ok(records) => self.start_worker(cx, link, records, shared),
                    Err(KeychipError::Busy) => {}
                    Err(_) => self.stop_keychip(),
                }
                return;
            }
        };
        if matches!(result, Err(error) if error != KeychipError::Busy) {
            self.stop_keychip();
        }
    }

    fn start_worker(&mut self, cx: &mut Cx<'_>, link: &AuthLink, records: Vec<Record>, shared: &Coordination) {
        let Some(counters) = self.report_counters.take() else {
            self.stop_keychip();
            return;
        };
        let ca_pem = self.report_ca.take();
        self.stage = Stage::Running;
        let job = ReportJob {
            role: self.role.unwrap_or(Role::Foreground),
            first_skipped: shared.first_skipped,
            identity: link.identity.clone(),
            server: link.server.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
            tenpo: link.tenpo,
            host: self.host.clone(),
            ca_pem,
            counters,
            records,
            line_limit: if self.role == Some(Role::Background) { shared.line_limits.1 } else { shared.line_limits.0 },
            mem_repair: shared.mem_repair,
            serial: shared.serial,
        };
        let report_link = ReportLink::new(cx.backend.tls.open());
        let (sender, receiver) = channel();
        self.receiver = Some(receiver);
        let clock = Arc::new(AtomicI64::new(link.continuous_seconds.unwrap_or(-1)));
        self.report_clock = Some(Arc::clone(&clock));
        let work = move || {
            let mut report_link = report_link;
            let outcome = run_report(
                &job,
                &mut report_link,
                || {
                    let (reply, response) = channel();
                    sender.send(ReportEvent::ReadState(reply)).map_err(|_| -801)?;
                    response.recv().unwrap_or(Err(-801))
                },
                |seconds, link| {
                    let (resume, permission) = channel();
                    let started = clock.load(Ordering::Relaxed);
                    let sent = sender.send(ReportEvent::Wait { started, seconds, resume }).is_ok();
                    link.close();
                    sent && permission.recv().is_ok()
                },
            );
            let _ = sender.send(ReportEvent::Complete(outcome));
        };
        #[cfg(not(target_arch = "wasm32"))]
        std::thread::spawn(work);
        #[cfg(target_arch = "wasm32")]
        let _ = std::thread::Builder::new().spawn(work);
    }

    /// RTC elapsed seconds release worker retries; server batch limits persist for subsequent reports.
    fn running(&mut self, cx: &mut Cx<'_>, link: &AuthLink, dongle: &mut DriverDongle, shared: &mut Coordination) {
        if let Some(wait) = &self.retry_wait {
            if link.continuous_seconds.unwrap_or(-1).wrapping_sub(wait.started) < i64::from(wait.seconds) {
                return;
            }
            if let Some(wait) = self.retry_wait.take() {
                let _ = wait.resume.send(());
            }
        }
        let event = if let Some(receiver) = &self.receiver {
            match receiver.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    ReportEvent::Complete(ReportOutcome { status: -800, result: -1, ..ReportOutcome::default() })
                }
            }
        } else {
            return;
        };
        match event {
            ReportEvent::ReadState(reply) => {
                let error = if link.accounting_clock_error == -9 { -9 } else { -801 };
                let state = link.accounting_clock.ok_or(error).map(|clock| ReportState {
                    clock,
                    term_valid: dongle.term_valid().unwrap_or(false),
                    operating_mode: link.operating_mode,
                });
                let _ = reply.send(state);
            }
            ReportEvent::Wait { started, seconds, resume } => {
                self.retry_wait = Some(RetryWait { started, seconds, resume });
            }
            ReportEvent::Complete(outcome) => {
                self.receiver = None;
                self.report_clock = None;
                shared.serial = outcome.serial;
                shared.term_date_error |= outcome.term_date_error;
                if let Some(limits) = outcome.line_limit {
                    shared.line_limits = limits;
                }
                shared.interval = outcome.fix_interval.unwrap_or(shared.interval);
                shared.log_count = outcome.fix_log_count.unwrap_or(shared.log_count);
                if outcome.status != ar_status::FINISHED {
                    self.status = outcome.status;
                    self.stage = Stage::Stopped;
                    return;
                }
                self.outcome = Some(outcome);
                self.apply_step = 0;
                self.apply_signature = None;
                self.message_index = 0;
                self.stage = Stage::Applying;
            }
        }
        let _ = (cx, dongle);
    }

    /// Applies each signed update, erase and append once, retaining the answer across pending IO.
    fn apply(&mut self, cx: &mut Cx<'_>, link: &AuthLink, dongle: &mut DriverDongle, shared: &mut Coordination) {
        let Some(clock) = link.accounting_clock else {
            self.stage = Stage::Stopped;
            self.status = if link.accounting_clock_error == -9 { -9 } else { -801 };
            return;
        };
        let stamp = clock.stamp;
        let Some(outcome) = self.outcome.as_ref() else { return };
        let result = match self.apply_step {
            0 | 1 => {
                let update = if self.apply_step == 0 { &outcome.play_limit } else { &outcome.near_full };
                if let Some((value, signature)) = update {
                    if self.apply_signature.is_none() {
                        if sama::verify_staged(
                            cx.backend.fs.as_ref(),
                            &file(cx, "public.pem"),
                            dongle.public_key(),
                            &link.identity.keychip,
                            *value,
                            signature,
                        )
                        .is_err()
                        {
                            self.stop_keychip();
                            return;
                        }
                        let Ok(bytes) = sama::decode_signature(signature) else {
                            self.stop_keychip();
                            return;
                        };
                        self.apply_signature = Some(bytes);
                    }
                    let Some(bytes) = self.apply_signature.as_deref() else { return };
                    if self.apply_step == 0 {
                        dongle.set_play_limit(*value, bytes)
                    } else {
                        dongle.set_near_full(*value, bytes)
                    }
                } else {
                    Ok(())
                }
            }
            2 => {
                if let Some(history) = outcome.history {
                    write_file(cx, "play_history.csv", history_text(&history).as_bytes());
                }
                Ok(())
            }
            3 => {
                if outcome.result == 0 {
                    dongle.erase_oldest(outcome.acknowledged)
                } else {
                    Ok(())
                }
            }
            4 => {
                if outcome.result == 0 {
                    shared.mem_repair = 0;
                    // BG ReserveErasableSector is a successful compatibility stub (0x1402D69B0),
                    // not EraseUsedSector or an EraseTD append.
                    if outcome.trace_erase && self.role != Some(Role::Background) {
                        dongle.erase_used_sectors()
                    } else {
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            }
            5 => {
                if outcome.result == 0 && outcome.trace_erase && self.role != Some(Role::Background) {
                    let text = format!(
                        "EraseTD {} {} {}",
                        link.identity.keychip, link.identity.game_id, link.identity.game_version
                    );
                    match self.append_checked(dongle, message_record(&link.identity, stamp, clock.synced, &text)) {
                        Ok(true) => Ok(()),
                        Ok(false) => Err(KeychipError::Busy),
                        Err(_) => Err(KeychipError::Failed),
                    }
                } else {
                    Ok(())
                }
            }
            6 => {
                if outcome.result == 0 {
                    let (_, _, stamp) = now_of(cx);
                    write_file(
                        cx,
                        if self.role == Some(Role::Background) { "last_shime.log" } else { "last_pras.log" },
                        format!(
                            "{:04}/{:02}/{:02} {:02}:{:02}:{:02}\r\n",
                            stamp.year, stamp.month, stamp.day, stamp.hour, stamp.minute, stamp.second
                        )
                        .as_bytes(),
                    );
                }
                Ok(())
            }
            _ => {
                if let Some(message) = outcome.messages.get(self.message_index) {
                    let record = message_record(&link.identity, stamp, clock.synced, message);
                    if let Ok(true) = self.append_checked(dongle, record) {
                        self.message_index += 1;
                    }
                } else {
                    self.outcome = None;
                    self.finish(cx, shared, false);
                }
                return;
            }
        };
        match result {
            Ok(()) => {
                self.apply_step += 1;
                self.apply_signature = None;
            }
            Err(KeychipError::Busy) => {}
            Err(_) => self.stop_keychip(),
        }
    }

    /// `CompleteFinish` sub-step 3: the first-report marker and status 3.
    fn finish(&mut self, cx: &mut Cx<'_>, shared: &mut Coordination, skipped: bool) {
        if self.role != Some(Role::Background) || shared.first_skipped {
            shared.background_reset = Some((self.last_report, self.settings.delay().unwrap_or(0)));
            if !skipped {
                shared.first_skipped = false;
                shared.first_already_done = false;
            }
        } else {
            self.next = now_of(cx).0 + 60 * i64::from(shared.interval);
        }
        if !shared.first_done {
            shared.first_done = true;
            write_file(cx, "first_ar.conf", b"");
        }
        self.stage = Stage::WaitTiming;
        self.status = ar_status::FINISHED;
    }
}
