//! [`Client`]: the library's single object (`amdaemon::Core` and `Manager::Impl`, `spec/client/core.md` §1, §3.2,
//! §4, §5.3).
//!
//! The game calls [`Client::execute`] once per frame. One call checks readiness, then pumps the registered
//! controllers: every controller prepares its requests, one IPC exchange runs, every controller collects results,
//! and controllers that still have work the caller waits for keep the pump going (waiting between exchanges)
//! until they are done or the daemon is lost. A blocking request pumps only its own controller the same way.
//!
//! Nothing is registered until the daemon is ready; requests queued earlier wait in their controller. When the
//! daemon restarts (its boot clock changes) every registered controller resets and the registry empties until
//! the daemon is ready again.

use std::cell::RefCell;
use std::rc::Rc;

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::process::{KillInfo, LanguageInfo, NextProcess, ProcessTask};
use amdaemon_proto::transport::{ClientExchange, ClientFault, ClientTransport, amdipc};
use backend::Backend;
use backend::clock::Clock;
use widestring::{U16CStr, U16Str};

use crate::backup::{BackupRecord, RecordBuffers};
use crate::controller::{ControllerId, Controllers, Io, REGISTRY_ORDER, Registry, Setup};
use crate::error::{Error, not_ready};
use crate::payload::{Terminated, payload_mut, until_nul};
use crate::process::{ProcessInfo, ReadyEdge};
use crate::received::received;
use crate::request::{Executor, RequestState};

/// The library's own version string (`Core::getLibraryVersion`).
pub const LIBRARY_VERSION: &str = "amdaemonLib Ver.91f83d14 Build:May 20 2024 11:25:02";

pub trait Peer: std::fmt::Debug {
    fn wait(&mut self);
}

/// The game's connection to amdaemon and every facade of the library.
///
/// The connection is driven only by [`Client::execute`] and by blocking requests, on the thread that created the
/// client.
#[derive(Debug)]
pub struct Client {
    exchange: Box<dyn ClientExchange>,
    /// The clocks the library reads: its time functions (the current time, the local-time conversions) and its
    /// timers (the network blink, the inactivity watchdog).
    clock: Rc<dyn Clock>,
    pub(crate) controllers: Controllers,
    registry: Registry,
    devices_changed: bool,
    peer: Option<Box<dyn Peer>>,
}

/// The roots for one controller stage of `$client` (a `Client`), borrowing only its exchange and outbox fields.
macro_rules! io {
    ($client:ident) => {
        stage(&mut *$client.exchange, &mut $client.devices_changed)
    };
}

/// The roots for one controller stage.
fn stage<'a>(exchange: &'a mut dyn ClientExchange, devices_changed: &'a mut bool) -> Io<'a> {
    let (server, client, server_io) = exchange.roots_mut();
    Io { server, client, server_io, devices_changed }
}

impl Client {
    /// A client exchanging with the daemon over `transport`; it keeps the interfaces of `backend` it reads (the
    /// clocks). Construction never waits for the daemon; [`Client::is_ready`] reports when it can be used.
    pub fn new(backend: &Backend, transport: ClientTransport) -> Self {
        Self::build(Rc::clone(&backend.clock), transport)
    }

    /// A client on the platform's clocks and the current user's IPC objects (the original's exchange,
    /// [`amdipc`], on [`backend::ipc::native`]). Where the platform has no IPC objects, it never claims a relation
    /// index and never becomes ready. Where it has no clock either (`wasm32-unknown-unknown`), the clock stands
    /// still: the timers never advance, so a host there builds the client with [`Client::new`] on its own clock.
    ///
    /// It takes the two interfaces' own `native()` selections rather than [`Backend::default`]: a build that unifies
    /// more backend features (a workspace or battery-included build) would otherwise construct, and on Windows link,
    /// interfaces the game process never uses (`ThincaPayment.dll`'s import among them).
    pub fn connect() -> Self {
        Self::build(backend::clock::native(), amdipc::client(backend::ipc::native()))
    }

    fn build(clock: Rc<dyn Clock>, transport: ClientTransport) -> Self {
        let ClientTransport { exchange, backup } = transport;
        let shared = crate::controller::Shared::default();
        let setup = Setup {
            backup: RefCell::new(Some(backup)),
            relation_index: exchange.relation_index(),
            shared: &shared,
            clock: &clock,
        };
        let controllers = Controllers::new(&setup);
        Self { exchange, clock, controllers, registry: Registry::new(), devices_changed: false, peer: None }
    }

    pub fn with_peer(mut self, peer: impl Peer + 'static) -> Self {
        self.peer = Some(Box::new(peer));
        self
    }

    fn wait(&mut self) {
        match &mut self.peer {
            Some(peer) => peer.wait(),
            None => std::thread::yield_now(),
        }
    }

    /// The clocks the library reads, for [`DateTime`](crate::DateTime)'s current time and local-time conversions and
    /// for its timers.
    pub fn clock(&self) -> &dyn Clock {
        &*self.clock
    }

    /// The claimed relation index, `None` when every index was taken.
    pub fn relation_index(&self) -> Option<u32> {
        self.exchange.relation_index()
    }

    /// Last received 2024 `ServerData` image, including inactive slots and padding.
    pub fn server_data_bytes(&self) -> &[u8] {
        self.exchange.server().bytes()
    }

    /// Live outgoing 2024 `ClientData` image; queued unsent requests remain in their controllers.
    pub fn client_data_bytes(&self) -> &[u8] {
        self.exchange.client_bytes()
    }

    /// Last accepted 2024 ServerIO body (JVS and USBIO diagnostic state).
    pub fn server_io_bytes(&self) -> &[u8] {
        self.exchange.server_io().bytes()
    }

    /// One frame (`Core::execute`): readiness, then the pump of every registered controller.
    pub fn execute(&mut self) {
        let edge = self
            .controllers
            .process
            .check_ready_and_running_edge(self.exchange.server(), self.exchange.server_io_generation());
        if edge == ReadyEdge::BecameReady {
            self.register();
        }
        let working = self.registry.clone();
        self.pump(working);
        self.controllers.process.check_running_falling_edge(self.exchange.server());
    }

    /// Registers `hook` for every exception the library raises (`Core::setExceptionHook`, `0x55F610`). The hook is
    /// process-wide in the original and reaches every controller and value type; here it is kept per thread, the
    /// thread that drives the library. A returning hook lets the facade that raised carry on with its fallback; a
    /// `Fatal` or `Unknown` error still ends the process. Without a hook every exception panics, as the original
    /// throws.
    pub fn set_exception_hook(hook: impl Fn(&Error) + 'static) {
        crate::error::set_hook(Some(Rc::new(hook)));
    }

    /// Removes the hook (`0x55F6C0`): exceptions panic again.
    pub fn reset_exception_hook() {
        crate::error::set_hook(None);
    }

    /// The daemon is ready: its Manager runs and ServerIO arrived since (`Core::isReady`).
    pub fn is_ready(&self) -> bool {
        self.controllers.process.is_ready()
    }

    /// The daemon was killed through [`Client::kill`] or lost (`Core::isExited`).
    pub fn is_exited(&self) -> bool {
        self.controllers.process.is_exited()
    }

    /// The library version string.
    pub fn library_version(&self) -> &'static str {
        LIBRARY_VERSION
    }

    /// Number of players of the cabinet (`Core::getPlayerCount`).
    pub fn player_count(&self) -> u32 {
        received!(self.exchange.server(), common).player_count()
    }

    /// The daemon's current language tag (`Core::getLanguage`).
    pub fn language(&self) -> &U16CStr {
        received!(self.exchange.server(), common).language()
    }

    /// Ends the daemon and selects what runs next (`Core::kill`). Waits until the daemon is ready (or lost) and
    /// then for the request; nothing happens once the client [`is_exited`](Self::is_exited).
    pub fn kill(&mut self, next: NextProcess) {
        crate::error::or(self.try_kill(next), ())
    }

    fn try_kill(&mut self, next: NextProcess) -> Result<(), Error> {
        if self.is_exited() {
            return Ok(());
        }
        self.controllers.process.set_kill_scope(true);
        let result = self.kill_in_scope(next);
        self.controllers.process.set_kill_scope(false);
        result
    }

    fn kill_in_scope(&mut self, next: NextProcess) -> Result<(), Error> {
        while !self.is_ready() && !self.is_exited() {
            self.execute();
            self.wait();
        }
        if self.is_exited() {
            return Ok(());
        }
        let mut info = ProcessInfo::default();
        payload_mut!(KillInfo, info).next_process_mut().set(next as u32).expect("an integer accepts every value");
        let state = self.controllers.process.enqueue(ProcessTask::Kill, info);
        let succeeded = self.execute_blocking(ControllerId::Process, state, |c| c.process.executor_mut())?;
        self.controllers.process.set_killed(succeeded);
        Ok(())
    }

    /// Asks the daemon to switch the language (`Core::changeLanguage`); `None` selects the default language.
    /// Waits for the daemon's answer. [`Client::language`] changes once the daemon publishes it.
    pub fn change_language(&mut self, language: Option<&U16Str>) -> bool {
        crate::error::or(self.try_change_language(language), false)
    }

    fn try_change_language(&mut self, language: Option<&U16Str>) -> Result<bool, Error> {
        let mut info = ProcessInfo::default();
        if let Some(language) = language.map(until_nul) {
            if language.is_empty() {
                return Err(Error::logic("the language is empty"));
            }
            if language.len() > 15 {
                return Err(Error::logic("the language is longer than 15 characters"));
            }
            let language = Terminated::<16>::new(language).expect("at most 15 units");
            payload_mut!(LanguageInfo, info)
                .language_mut()
                .set(language.as_ucstr())
                .expect("15 units fit the 16-unit field");
        }
        let state = self.controllers.process.enqueue(ProcessTask::Language, info);
        self.execute_blocking(ControllerId::Process, state, |c| c.process.executor_mut())
    }

    /// Reboots the cabinet (`Core::reboot`); waits for the daemon's answer.
    pub fn reboot(&mut self) {
        crate::error::or(self.try_reboot(), ())
    }

    fn try_reboot(&mut self) -> Result<(), Error> {
        let state = self.controllers.process.enqueue(ProcessTask::Reboot, ProcessInfo::default());
        self.execute_blocking(ControllerId::Process, state, |c| c.process.executor_mut()).map(drop)
    }

    /// Asks the daemon to page this process's data section in (`Core::preloadDataSection`). Does not wait; an
    /// empty handle means a preload already succeeded or is on the wire.
    pub fn preload_data_section(&mut self) -> RequestState {
        self.controllers.process.enqueue_preload()
    }

    /// The Backup facade.
    pub fn backup(&mut self) -> Backup<'_> {
        Backup { client: self }
    }

    /// Readiness: register every controller, or re-activate the registered ones (`0x563D00`).
    fn register(&mut self) {
        let first = self.registry.is_empty();
        if first {
            self.registry = REGISTRY_ORDER.iter().copied().collect();
        }
        for id in self.registry.clone() {
            self.controllers.get_mut(id).activate(&mut io!(self), first);
        }
    }

    /// The daemon restarted: reset and unregister every controller (`0x562540`).
    fn restart(&mut self) {
        for id in std::mem::take(&mut self.registry) {
            self.controllers.get_mut(id).reset(&mut io!(self));
        }
    }

    /// One exchange and the Process update (`0x563B40`).
    fn exchange(&mut self) {
        for fault in self.exchange.exchange() {
            match fault {
                ClientFault::VersionMismatch(token) => crate::error::raise(Error::fatal(format!(
                    "the daemon speaks another protocol version (hello {token:#018x})"
                ))),
            }
        }
        if self.controllers.process.watch_boot_clock(self.exchange.server()) {
            self.restart();
        }
        self.controllers.process.update_watchdog(self.exchange.primary_ready());
        self.controllers.error.set_watchdog_alarm(self.controllers.process.watchdog_alarm());
        if self.controllers.process.watchdog_alarm() && !self.controllers.error.has_error() {
            self.controllers.error.install_communication_error(crate::DateTime::now(&*self.clock, false));
        }
    }

    /// The pump (`0x5950E0`): exchange for the working controllers until none keeps pumping or the daemon is lost.
    /// An empty list still runs one exchange.
    fn pump(&mut self, mut working: Registry) {
        loop {
            for &id in &working {
                self.controllers.get_mut(id).before_exchange(&mut io!(self));
                if std::mem::take(&mut self.devices_changed) {
                    self.reset_input_output();
                }
            }
            self.exchange();
            for &id in &working {
                self.controllers.get_mut(id).after_exchange(&mut io!(self));
            }
            let server = self.exchange.server();
            working.retain(|id| self.controllers.get(*id).keeps_pumping(server));
            if working.is_empty() || self.is_exited() {
                return;
            }
            self.wait();
        }
    }

    /// The Manager callback of a JVS or USBIO device change (`0x563C90`): Input, then Output, reset and re-activate
    /// (`first == false`), whether or not they are registered.
    fn reset_input_output(&mut self) {
        for id in [ControllerId::Input, ControllerId::Output] {
            self.controllers.get_mut(id).reset(&mut io!(self));
            self.controllers.get_mut(id).activate(&mut io!(self), false);
        }
    }

    /// Pumps one controller until its work is done (`0x563A40`); `Err` when the daemon is not ready (nothing is
    /// registered yet).
    pub(crate) fn run_blocking(&mut self, id: ControllerId) -> Result<(), Error> {
        if self.registry.is_empty() {
            return Err(not_ready());
        }
        self.pump(std::iter::once(id).collect());
        self.controllers.process.check_running_falling_edge(self.exchange.server());
        Ok(())
    }

    /// `RequestableCtrlBase::executeBlockingRequest`: pumps controller `id` until the queued request `state`
    /// finishes and returns whether the daemon succeeded. When the daemon is not ready the request is withdrawn
    /// from `executor` (where it was queued) and the call fails.
    pub(crate) fn execute_blocking<T>(
        &mut self,
        id: ControllerId,
        state: RequestState,
        executor: impl FnOnce(&mut Controllers) -> &mut Executor<T>,
    ) -> Result<bool, Error> {
        if let Err(error) = self.run_blocking(id) {
            executor(&mut self.controllers).cancel(&state);
            return Err(error);
        }
        Ok(state.is_succeeded())
    }

    /// Received `ServerData`.
    pub(crate) fn server(&self) -> &ServerMirror {
        self.exchange.server()
    }

    /// Last accepted ServerIO body.
    pub(crate) fn server_io(&self) -> &amdaemon_proto::schema::image::ServerIoMirror {
        self.exchange.server_io()
    }
}

/// The Backup facade (`amdaemon::Backup`): records of the game kept in the daemon's NVRAM.
#[derive(Debug)]
pub struct Backup<'a> {
    client: &'a mut Client,
}

impl Backup<'_> {
    /// Most records a Setup can describe.
    pub const MAX_RECORD_COUNT: usize = amdaemon_proto::schema::backup::MAX_RECORDS;

    /// Describes the game's records and loads them (`setupRecords`). When the Setup completes the records are
    /// copied into `buffers`; until then [`Backup::is_setup_succeeded`] is false. An empty handle means a Write is
    /// queued or on the wire. `game_id`, when given, must have 4 characters.
    pub fn setup_records(
        &mut self,
        records: &[BackupRecord],
        buffers: Box<dyn RecordBuffers>,
        game_id: Option<&U16Str>,
    ) -> RequestState {
        crate::error::or(self.try_setup_records(records, buffers, game_id), RequestState::empty())
    }

    fn try_setup_records(
        &mut self,
        records: &[BackupRecord],
        buffers: Box<dyn RecordBuffers>,
        game_id: Option<&U16Str>,
    ) -> Result<RequestState, Error> {
        self.client.controllers.backup.setup_records(records, buffers, game_id)
    }

    /// Queues saving record `index` (`saveRecord`); merged into a queued save.
    pub fn save_record(&mut self, index: usize) -> RequestState {
        crate::error::or(self.try_save_record(index), RequestState::empty())
    }

    fn try_save_record(&mut self, index: usize) -> Result<RequestState, Error> {
        self.client.controllers.backup.save_records(&[index])
    }

    /// Queues saving every record in `indices`; merged into a queued save.
    pub fn save_records(&mut self, indices: &[usize]) -> RequestState {
        crate::error::or(self.try_save_records(indices), RequestState::empty())
    }

    fn try_save_records(&mut self, indices: &[usize]) -> Result<RequestState, Error> {
        self.client.controllers.backup.save_records(indices)
    }

    /// Queues saving every record (`saveAllRecords`).
    pub fn save_all_records(&mut self) -> RequestState {
        crate::error::or(self.try_save_all_records(), RequestState::empty())
    }

    fn try_save_all_records(&mut self) -> Result<RequestState, Error> {
        self.client.controllers.backup.save_all_records()
    }

    /// Pumps until the queued save is done (`executeSave`); `false` when no save is queued or it failed.
    pub fn execute_save(&mut self) -> bool {
        crate::error::or(self.try_execute_save(), false)
    }

    fn try_execute_save(&mut self) -> Result<bool, Error> {
        let state = self.client.controllers.backup.current_write();
        if !state.is_valid() {
            return Ok(false);
        }
        self.client.controllers.backup.set_execute_save_scope(true);
        let result = self.client.run_blocking(ControllerId::Backup);
        self.client.controllers.backup.set_execute_save_scope(false);
        result.map(|()| state.is_succeeded())
    }

    /// In async mode a frame does not wait for Backup work to finish.
    pub fn is_async(&self) -> bool {
        self.client.controllers.backup.is_async()
    }

    /// Selects async mode.
    pub fn set_async(&mut self, asynchronous: bool) {
        self.client.controllers.backup.set_async(asynchronous);
    }

    /// Backup requests are queued, on the wire or unanswered.
    pub fn is_busy(&self) -> bool {
        let generation = received!(self.client.server(), backup).response().generation();
        self.client.controllers.backup.is_busy(generation)
    }

    /// The latest Setup completed and its records were loaded.
    pub fn is_setup_succeeded(&self) -> bool {
        self.client.controllers.backup.is_setup_succeeded()
    }

    /// Records of the latest successful Setup.
    pub fn record_count(&self) -> usize {
        self.client.controllers.backup.record_count()
    }

    /// Load status of record `index` reported by the latest Setup.
    pub fn record_status(&self, index: usize) -> amdaemon_proto::schema::backup::BackupRecordStatus {
        crate::error::or(self.try_record_status(index), amdaemon_proto::schema::backup::BackupRecordStatus::InvalidCall)
    }

    fn try_record_status(&self, index: usize) -> Result<amdaemon_proto::schema::backup::BackupRecordStatus, Error> {
        self.client.controllers.backup.record_status(index)
    }
}
