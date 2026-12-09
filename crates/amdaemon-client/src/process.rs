//! `ctrl::ProcessCtrl`: readiness, daemon-restart detection, the inactivity watchdog and the Process requests
//! (kill, language, reboot, preload) (`spec/client/core.md` §4).
//!
//! Readiness needs more than a connection: the daemon's Manager must be running *and* a ServerIO packet must be
//! accepted after the running flag rose. The daemon's boot clock identifies its process; when it changes the
//! client resets every controller and waits for readiness again. The watchdog declares the daemon lost when the
//! primary connection has not been streaming for longer than a timeout (in both exchanges and wall time).

use std::rc::Rc;
use std::time::Duration;

use amdaemon_proto::schema::image::ClientImage;
use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::process::{ClientProcess, ProcessTask};

use amdaemon_proto::schema::process::PreloadInfo;
use backend::clock::Clock;

use crate::controller::{Controller, Io, Setup};
use crate::payload::{Info, payload_mut};
use crate::received::received;
use crate::request::{Executor, RequestState};
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};

/// A Process request's info union.
pub(crate) type ProcessInfo = Info<INFO_LEN>;

/// `ClientData` offset of the Process block.
const CLIENT_OFFSET: usize = 0x1A28;
/// Size of the request info union.
const INFO_LEN: usize = 32;

/// Watchdog timeout while a preload is on the wire (`0x1CAD3D0`).
const PRELOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// Watchdog timeout while ready outside a kill (`0x1CAD520`).
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Watchdog timeout otherwise (`0x1CAD3D8`).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// `util::Watchdog` (`0x5DBF10`): an alarm once the primary connection has not been streaming for more than
/// `3 * timeout / 100 ms` exchanges *and* more than `timeout` of monotonic time.
#[derive(Debug, Default)]
struct Watchdog {
    frame: u64,
    baseline_frame: u64,
    baseline: Option<u64>,
    alarm: bool,
}

impl Watchdog {
    fn update(&mut self, primary_ready: bool, timeout: Duration, now: u64) {
        self.frame += 1;
        if primary_ready || self.baseline_frame == 0 {
            self.alarm = false;
            self.baseline = Some(now);
            self.baseline_frame = self.frame;
            return;
        }
        let frame_budget = 3 * timeout.as_micros() / 100_000;
        if u128::from(self.frame - self.baseline_frame) > frame_budget
            && self.baseline.is_none_or(|baseline| Duration::from_millis(now.saturating_sub(baseline)) > timeout)
        {
            self.alarm = true;
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// `ctrl::ProcessCtrl`.
#[derive(Debug)]
pub(crate) struct ProcessCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<ProcessInfo>,
    /// ServerIO generation captured when the Manager-running flag rose.
    captured_server_io: u64,
    ready: bool,
    /// A kill is in progress (selects the watchdog timeout).
    kill_scope: bool,
    /// The kill request succeeded.
    killed: bool,
    previous_running: bool,
    /// Last observed daemon boot clock (0 before the first).
    boot_clock: i64,
    watchdog: Watchdog,
    clock: Rc<dyn Clock>,
    /// A preload succeeded; another one is refused.
    preloaded: bool,
}

/// Outcome of [`ProcessCtrl::check_ready_and_running_edge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadyEdge {
    /// Nothing changed.
    None,
    /// The client became ready: register the controllers.
    BecameReady,
}

impl ProcessCtrl {
    pub fn new(setup: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientProcess @ CLIENT_OFFSET),
            executor: Executor::default(),
            captured_server_io: 0,
            ready: false,
            kill_scope: false,
            killed: false,
            previous_running: false,
            boot_clock: 0,
            watchdog: Watchdog::default(),
            clock: Rc::clone(setup.clock),
            preloaded: false,
        }
    }

    /// The ready latch (`0x5646A0`).
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// The kill succeeded or the watchdog declared the daemon lost (`0x55F5D0`).
    pub fn is_exited(&self) -> bool {
        self.killed || self.watchdog.alarm
    }

    /// The watchdog declared the daemon lost.
    pub fn watchdog_alarm(&self) -> bool {
        self.watchdog.alarm
    }

    /// Start of `Core::execute` (`0x564AE0`): follow the Manager-running flag and become ready once a ServerIO
    /// packet was accepted after it rose.
    pub fn check_ready_and_running_edge(&mut self, server: &ServerMirror, server_io_generation: u64) -> ReadyEdge {
        let running = received!(server, process).manager_running();
        if running != self.previous_running {
            if running {
                self.captured_server_io = server_io_generation;
            } else {
                self.ready = false;
            }
            self.previous_running = running;
        }
        if !self.ready && running && server_io_generation > self.captured_server_io {
            self.ready = true;
            return ReadyEdge::BecameReady;
        }
        ReadyEdge::None
    }

    /// End of `Core::execute` and of a blocking request (`0x564BA0`): only a falling running flag counts here.
    pub fn check_running_falling_edge(&mut self, server: &ServerMirror) {
        let running = received!(server, process).manager_running();
        if self.previous_running && !running {
            self.previous_running = false;
            self.ready = false;
        }
    }

    /// Boot-clock watcher (`0x5DC620`): `true` when the daemon restarted (the clock changed from a known value).
    pub fn watch_boot_clock(&mut self, server: &ServerMirror) -> bool {
        let clock = received!(server, process).boot_clock();
        if clock == self.boot_clock {
            return false;
        }
        let restarted = self.boot_clock != 0;
        self.boot_clock = clock;
        restarted
    }

    /// Watchdog step of the Process update (`0x564BF0`), skipped once the kill succeeded.
    pub fn update_watchdog(&mut self, primary_ready: bool) {
        if self.killed {
            return;
        }
        let preload_in_flight =
            self.executor.in_flight().is_some_and(|request| request.task == ProcessTask::Preload as u32);
        let timeout = if preload_in_flight {
            PRELOAD_TIMEOUT
        } else if self.ready && !self.kill_scope {
            READY_TIMEOUT
        } else {
            DEFAULT_TIMEOUT
        };
        self.watchdog.update(primary_ready, timeout, self.clock.tick_ms());
    }

    /// Queues a Process request and returns its handle.
    pub fn enqueue(&mut self, task: ProcessTask, info: ProcessInfo) -> RequestState {
        self.executor.enqueue(task as u32, info)
    }

    /// The Process request queue, for withdrawing a refused blocking request.
    pub fn executor_mut(&mut self) -> &mut Executor<ProcessInfo> {
        &mut self.executor
    }

    /// `preloadDataSection` admission (`0x564A30`): refused once a preload succeeded or while one is on the wire.
    pub fn enqueue_preload(&mut self) -> RequestState {
        let in_flight = self.executor.in_flight().is_some_and(|request| request.task == ProcessTask::Preload as u32);
        if self.preloaded || in_flight {
            return RequestState::empty();
        }
        let mut info = ProcessInfo::default();
        payload_mut!(PreloadInfo, info)
            .process_id_mut()
            .set(std::process::id())
            .expect("an integer accepts every value");
        self.enqueue(ProcessTask::Preload, info)
    }

    pub fn set_kill_scope(&mut self, active: bool) {
        self.kill_scope = active;
    }

    pub fn set_killed(&mut self, killed: bool) {
        self.killed = killed;
    }

    fn request_generation(&self) -> u32 {
        snapshot_ref!(ClientProcess, self.snapshot).generation()
    }

    fn refresh(&mut self, client: &ClientImage) {
        self.snapshot.refresh(client);
    }
}

impl Controller for ProcessCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.refresh(io.client);
        }
    }

    /// `0x5645A0`.
    fn reset(&mut self, io: &mut Io<'_>) {
        self.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientProcess, self.snapshot);
        block.generation_mut().set(0).expect("an integer accepts every value");
        block.task_mut().set(0).expect("an integer accepts every value");
        self.captured_server_io = 0;
        self.ready = false;
        self.killed = false;
        self.previous_running = false;
        self.watchdog.reset();
    }

    /// `0x566E70` / `0x5645D0`: echo the boot clock, promote a queued request, restore the snapshot.
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, process);
        let response_generation = server.response().generation();
        let request_generation = self.request_generation();
        let mut block = snapshot_mut!(ClientProcess, self.snapshot);
        block.server_boot_clock_mut().set(server.boot_clock()).expect("an integer accepts every value");
        if let Some(sent) = self.executor.try_send(request_generation, response_generation) {
            block.generation_mut().set(sent.generation).expect("an integer accepts every value");
            block.task_mut().set(sent.request.task).expect("an integer accepts every value");
            block.info_mut().set(&sent.request.info.0).expect("the payload has the info length");
        }
        self.snapshot.restore(io.client);
    }

    /// `0x566E60` / `0x5672D0`, preload latch `0x564600`.
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, process).response();
        let request_generation = self.request_generation();
        if let Some(done) = self.executor.try_complete(request_generation, response.generation(), response.succeeded())
            && done.task == ProcessTask::Preload as u32
            && response.succeeded()
        {
            self.preloaded = true;
        }
    }

    /// `0x564640`: busy, except that a preload on the wire never holds the pump (even with requests queued behind
    /// it).
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        if self.executor.in_flight().is_some_and(|request| request.task == ProcessTask::Preload as u32) {
            return false;
        }
        let response_generation = received!(server, process).response().generation();
        self.executor.is_busy(self.request_generation(), response_generation)
    }
}
