//! LAN install (`am::laninstall::Manager`, `spec/libam/network.md` part L) inside the NetInstall composite
//! (`0x140243F00`), which also holds NetDeliver (part D).
//!
//! A server (mode 2) broadcasts the amsBeacon datagram every `interval` seconds and collects the TCP sync
//! payloads of clients that hold its image; a client (mode 1) listens for that beacon, and on a beacon of a
//! single server with a different foreground image writes the install request into the registry.
//! Independent 16-ms role workers own all beacon/sync I/O after frame-side adapter and identity setup.
//! Frames only consume snapshots and publish module state, so slow sync peers cannot stall other modules.
//! Environment checks settle once per initialize/restart even on errors 917/919: those errors suppress role
//! starts and exit publication, but failed prerequisites still count as settled for the composite boot gate.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::LanInstallConfig;
use crate::interface::LibamEvent;

use super::deliver_beacon::BeaconContext;
use super::netdeliver::{DeliverAuthParam, DeliverInputs, NetDeliver};
use crate::appimage::icf::{self, IcfSet, LoadMode};
use crate::module::{Cx, ErrorCell, Lifecycle, StateWord};
use crate::platform::dongle::{read_game_id, read_platform_id};
use backend::lan::{Datagram, LanNet, SyncListener};
use backend::{Backend, KeyMode, RegValue, RegistryOptions};

/// Registry key of the install request (`0x140303370`, L.12).
const INSTALL_KEY: &str = r"System\SEGA\SystemProperty\Install";
/// Registry key of the NIC selection (`0x1402F9350`).
const NIC_KEY: &str = r"System\Sega\SystemProperty\wirelessNetwork";
/// Milliseconds between two attempts to learn the adapter address (the 5 s IP poll).
const IP_POLL_MS: u64 = 5_000;
/// Whole seconds without a valid beacon after which `server_count` becomes 0.
const NO_SERVER_S: u64 = 420;
/// Failed registry writes after which the install request is reported anyway.
const INSTALL_RETRIES: u8 = 5;
/// Active role scheduling interval (`amsGcatcher` / `amsGdeliver` workers).
const ROLE_TICK: Duration = Duration::from_millis(16);
/// Error: the module context could not be acquired.
const ERROR_CONTEXT: u16 = 4105;
/// Error: several LAN-install servers, client mode.
const ERROR_MULTIPLE_CLIENT: u16 = 8405;
/// Error: several LAN-install servers, server mode.
const ERROR_MULTIPLE_SERVER: u16 = 8406;

/// What the composite reads from other modules every frame.
#[derive(Debug, Clone, Default)]
pub struct NetInputs {
    /// Values NetDeliver and the beacon identity need.
    pub deliver: DeliverInputs,
    /// The ALL.Net `Param` (NetDeliver, non-local mode).
    pub auth: DeliverAuthParam,
    /// `property available` of the active network manager (the latch of L.3.3).
    pub network_property: bool,
}

/// The client role (`amsGcatcher`).
#[derive(Debug)]
struct Catcher {
    worker: Option<RoleWorker>,
    snapshot: Arc<Mutex<Option<CatcherSnapshot>>>,
    ctx: Option<BeaconContext>,
    next_open_ms: u64,
    failed: bool,
    installing: bool,
    retries: u8,
    done: bool,
}

/// The server role (`amGdeliverSelf`).
#[derive(Debug)]
struct Server {
    worker: Option<RoleWorker>,
    ctx: Option<BeaconContext>,
    next_open_ms: u64,
    failed: bool,
}

#[derive(Debug)]
struct CatcherSnapshot {
    ctx: BeaconContext,
    multiple: bool,
}

/// Cancellation owns the role lifetime; the worker alone owns and closes its sockets.
#[derive(Debug)]
struct RoleWorker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RoleWorker {
    fn start(name: &str, work: impl FnOnce(Arc<AtomicBool>) + Send + 'static) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let handle = thread::Builder::new().name(name.into()).spawn(move || work(worker_stop))?;
        Ok(Self { stop, handle: Some(handle) })
    }
}

impl Drop for RoleWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

fn run_catcher(
    mut socket: Box<dyn Datagram>,
    lan: Arc<dyn LanNet>,
    mut ctx: BeaconContext,
    passive: bool,
    snapshot: Arc<Mutex<Option<CatcherSnapshot>>>,
    stop: Arc<AtomicBool>,
) {
    let mut previous_sender = None;
    let mut previous_list = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let deadline = Instant::now() + Duration::from_millis(1000);
        let data = loop {
            match socket.recv() {
                Ok(Some(data)) => break Some(data),
                Err(_) => break None,
                Ok(None) => {
                    if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                        break None;
                    }
                    thread::park_timeout(Duration::from_millis(1));
                }
            }
        };
        if stop.load(Ordering::Acquire) {
            return;
        }
        if let Some(data) = data {
            ctx.check_beacon(&data);
            let multiple = ctx.valid && Catcher::is_multiple(previous_sender, &previous_list, ctx.sender_ip);
            if ctx.valid {
                previous_sender = ctx.sender_ip;
                previous_list.clone_from(&ctx.ips);
            }
            let installing = !passive && ctx.valid && ctx.need_sync && ctx.server_state == 0;
            if !passive
                && !multiple
                && !installing
                && ctx.need_send_sync()
                && let (Some(server), Some(own)) = (ctx.sender_ip, ctx.own_ip)
            {
                let _ = lan.send_sync(server, own);
            }
            *snapshot.lock().unwrap_or_else(|error| error.into_inner()) =
                Some(CatcherSnapshot { ctx: ctx.clone(), multiple });
            if multiple || installing {
                return;
            }
        }
        thread::park_timeout(ROLE_TICK);
    }
}

fn run_server(
    mut socket: Box<dyn Datagram>,
    mut listener: Box<dyn SyncListener>,
    mut ctx: BeaconContext,
    ip: Ipv4Addr,
    interval: Duration,
    stop: Arc<AtomicBool>,
) {
    let mut last_send: Option<Instant> = None;
    while !stop.load(Ordering::Acquire) {
        if last_send.is_none_or(|last| last.elapsed() >= interval) {
            if let Some(bytes) = ctx.build_beacon(ip, 0) {
                let _ = socket.send(&bytes);
            }
            last_send = Some(Instant::now());
        }
        // Exactly one bounded cycle per active tick; the transport recreates its listener after every outcome.
        if let Ok(Some(payload)) = listener.accept() {
            ctx.add_server_ip(Ipv4Addr::from(payload));
        }
        thread::park_timeout(ROLE_TICK);
    }
}
/// Refresh the chosen NIC's IP/mask/link and independently enforce the keychip network at socket opening.
/// Link-down retries after the IP poll interval; failed property reads or subnet mismatch abort this setup.
fn adapter_ip(backend: &mut Backend, index: u32) -> Result<Option<Ipv4Addr>, ()> {
    let nic = backend.adapters.list().into_iter().find(|nic| nic.index == index).ok_or(())?;
    if !nic.up || nic.ip == Ipv4Addr::BROADCAST {
        return Ok(None);
    }
    let key = r"System\Sega\SystemProperty\keychip";
    let raw = backend
        .registry
        .query_raw(key, RegistryOptions::read(key, KeyMode::Open, "serverIpIpv4"), "serverIpIpv4", Some(3), 4)
        .map_err(|_| ())?;
    let address: [u8; 4] = raw.bytes.try_into().map_err(|_| ())?;
    if u32::from_le_bytes(address) != u32::from_le_bytes(nic.ip.octets()) & u32::from_le_bytes(nic.mask.octets()) {
        return Err(());
    }
    Ok(Some(nic.ip))
}

/// The NetInstall composite (`ctx+159376`): LAN install and NetDeliver.
#[derive(Debug, Default)]
pub struct NetInstall {
    life: Lifecycle,
    config: LanInstallConfig,
    /// The NetDeliver manager of the composite.
    pub deliver: NetDeliver,
    /// The LAN-install manager state (`LI+32`).
    lan_state: StateWord,
    lan_error: ErrorCell,
    nic: Option<u32>,
    latched: bool,
    permitted: bool,
    clock_start_ms: u64,
    environment_settled: bool,
    catcher: Option<Catcher>,
    server: Option<Server>,
    /// `IsUpdate.state` (0 unknown, 1 server known, 2 update available).
    is_update: u8,
    multiple: bool,
    server_count: i32,
    /// A server in the installing state (exit reason 2) was heard.
    lan_download_ui: bool,
}

impl Catcher {
    fn new() -> Self {
        Self {
            worker: None,
            snapshot: Arc::new(Mutex::new(None)),
            ctx: None,
            next_open_ms: 0,
            failed: false,
            installing: false,
            retries: 0,
            done: false,
        }
    }

    /// `0x1402E5AD0`: a second server is a sender outside the previous list that differs from the previous sender.
    fn is_multiple(previous: Option<Ipv4Addr>, list: &[Ipv4Addr], sender: Option<Ipv4Addr>) -> bool {
        let (Some(previous), Some(sender)) = (previous, sender) else { return false };
        !list.is_empty() && !list.contains(&sender) && sender != previous
    }
}

impl Server {
    fn new() -> Self {
        Self { worker: None, ctx: None, next_open_ms: 0, failed: false }
    }
}

impl NetInstall {
    /// The constructed composite.
    pub fn new() -> Self {
        Self { server_count: -1, ..Self::default() }
    }

    /// `OperatingState::enter`: takes `AppConfig.laninstall` and `netdeliver`, state 1.
    pub fn initialize(&mut self, cx: &mut Cx<'_>) {
        self.config = cx.config.laninstall;
        self.life.begin();
        self.reset_lan();
        self.deliver.initialize(cx);
    }

    /// The part of restart and initialize that returns the LAN manager to "initialised".
    fn reset_lan(&mut self) {
        self.server_count = -1;
        self.is_update = 0;
        self.multiple = false;
        self.lan_error.clear();
        self.latched = false;
        self.permitted = false;
        self.environment_settled = false;
        self.lan_download_ui = false;
        self.catcher = None;
        self.nic = None;
        self.server = None;
        self.lan_state = if self.config.mode == 0 { StateWord::READY } else { StateWord::INITIALIZED };
    }

    /// `0x140244130`, once per Operating frame; the NetDeliver manager runs inside it.
    pub fn update(&mut self, cx: &mut Cx<'_>, active_net_ready: bool, inputs: &NetInputs) {
        if !self.environment_settled {
            // Optical check runs first, so 919 wins when both disallowed media are present.
            let optical = (b'A'..=b'Z').any(|letter| {
                cx.backend.fs.dos_device(letter).is_ok_and(|target| {
                    const PREFIX: &[u8] = b"\\Device\\CdRom";
                    target.get(..PREFIX.len()).is_some_and(|first| {
                        first
                            .iter()
                            .zip(PREFIX)
                            .all(|(&unit, &byte)| u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte)))
                    })
                })
            });
            if optical {
                self.life.error.set(919, 0);
            }
            let install_medium = (b'A'..=b'Z').any(|letter| {
                cx.backend.fs.drive_type(letter) != backend::fs::DriveType::NoRootDirectory
                    && cx.backend.fs.volume_label(letter).is_ok_and(|label| label.eq_ignore_ascii_case("SEGA_INS"))
            });
            if install_medium {
                self.life.error.set(917, 0);
            }
            self.environment_settled = true;
        }
        if self.life.state == StateWord::INITIALIZED && active_net_ready {
            self.life.finish_setup();
        }
        if self.life.state.is_done() {
            let now_ms = cx.clock.tick_ms();
            if self.config.mode != 0 {
                self.execute(cx, now_ms, inputs);
            }
            self.emit_need_to_exit(cx);
        }
        let done = self.life.state.is_done();
        self.deliver.update(cx, done, &inputs.deliver, &inputs.auth);
        if self.life.error.is_empty() {
            let deliver_error = self.deliver.error_cell();
            if let Some((number, sub)) = deliver_error.get() {
                self.life.error.set(number, sub);
            }
        }
    }

    /// `0x140241410`: the LAN-install manager's execute.
    fn execute(&mut self, cx: &mut Cx<'_>, now_ms: u64, inputs: &NetInputs) {
        if !self.lan_state.is_done() {
            if self.acquire(cx.backend) {
                self.clock_start_ms = now_ms;
                self.lan_state = StateWord::READY;
            } else {
                self.lan_error.set(ERROR_CONTEXT, 0);
                self.lan_state = StateWord::FAILED;
            }
        } else if !self.latched && self.latch_possible() && inputs.network_property {
            self.permitted = inputs.deliver.lan_available;
            self.latched = true;
        }
        if self.lan_state == StateWord::READY || self.lan_state == StateWord::FAILED {
            self.worker_step(cx.backend, now_ms);
        }
        if self.multiple && self.lan_error.is_empty() {
            self.lan_error.set(if self.config.mode == 2 { ERROR_MULTIPLE_SERVER } else { ERROR_MULTIPLE_CLIENT }, 0);
        }
        if let Some((number, sub)) = self.lan_error.get() {
            self.life.error.set(number, sub);
        }
        self.kick();
    }

    /// Selects the first adapter of the requested type; unreadable `main_nic` means wired in both roles.
    fn acquire(&mut self, backend: &mut Backend) -> bool {
        let wireless = matches!(
            backend.registry.read(NIC_KEY, KeyMode::Open, "main_nic"),
            Ok(RegValue::Dword(value)) if value != 0
        );
        self.nic = super::engine::lan_adapter(&*backend.adapters, wireless).map(|(index, _, _, _)| index);
        self.nic.is_some()
    }

    /// L.3.3: the latch runs while the role is neither running nor requested.
    fn latch_possible(&self) -> bool {
        (self.config.mode == 2 && self.server.is_none()) || self.catcher.is_none()
    }

    /// L.3.4: starts the roles once permitted, unless an error is latched or NetDeliver has not settled.
    fn kick(&mut self) {
        let settled = !self.deliver_enabled() || self.deliver.settled();
        if self.config.mode == 0
            || !self.life.error.is_empty()
            || !self.life.state.is_done()
            || !self.permitted
            || self.running()
            || !settled
        {
            return;
        }
        if self.catcher.is_none() {
            self.catcher = Some(Catcher::new());
        }
        if self.config.mode == 2 && self.server.is_none() {
            self.server = Some(Server::new());
        }
    }

    fn deliver_enabled(&self) -> bool {
        self.deliver.is_available()
    }

    /// `0x140241570`: the roles run.
    fn running(&self) -> bool {
        self.lan_state.is_done()
            && self.life.error.is_empty()
            && self.permitted
            && self.catcher.is_some()
            && (self.config.mode != 2 || self.server.is_some())
    }

    /// `0x1402409A0` (L.4): both roles, then `server_count`.
    fn worker_step(&mut self, backend: &mut Backend, now_ms: u64) {
        self.catcher_step(backend, now_ms);
        if self.config.mode == 2 {
            self.server_step(backend, now_ms);
        }
        self.server_count = self.compute_server_count(now_ms);
    }

    /// `0x1402410C0` (L.3.5).
    fn compute_server_count(&self, now_ms: u64) -> i32 {
        if self.config.mode == 0 {
            return -1;
        }
        if self.multiple {
            return 2;
        }
        if self.config.mode == 2 || matches!(self.is_update, 1 | 2) {
            1
        } else if now_ms.saturating_sub(self.clock_start_ms) / 1000 > NO_SERVER_S {
            0
        } else {
            -1
        }
    }

    fn catcher_step(&mut self, backend: &mut Backend, now_ms: u64) {
        let Some(index) = self.nic else { return };
        let mode = self.config.mode;
        let Some(catcher) = self.catcher.as_mut() else { return };
        if !self.permitted || catcher.failed || catcher.done {
            return;
        }
        if catcher.worker.is_none() {
            if now_ms < catcher.next_open_ms {
                return;
            }
            match adapter_ip(backend, index) {
                Err(()) => catcher.failed = true,
                Ok(None) => catcher.next_open_ms = now_ms + IP_POLL_MS,
                Ok(Some(ip)) => {
                    let mut ctx = match prepare_beacon(backend, &mut catcher.ctx) {
                        Ok(ctx) => ctx,
                        Err(1) => return,
                        Err(_) => {
                            catcher.failed = true;
                            return;
                        }
                    };
                    let Ok(socket) = backend.lan.open_udp(ip, false) else {
                        catcher.failed = true;
                        return;
                    };
                    ctx.own_ip = Some(ip);
                    catcher.ctx = Some(ctx.clone());
                    let snapshot = Arc::clone(&catcher.snapshot);
                    let lan = Arc::clone(&backend.lan);
                    match RoleWorker::start("lan-catcher", move |stop| {
                        run_catcher(socket, lan, ctx, mode == 2, snapshot, stop)
                    }) {
                        Ok(worker) => catcher.worker = Some(worker),
                        Err(_) => catcher.failed = true,
                    }
                }
            }
            return;
        }
        if catcher.installing {
            let ips = catcher.ctx.as_ref().map(|ctx| ctx.ips.clone()).unwrap_or_default();
            if write_install(backend, &ips) || catcher.retries >= INSTALL_RETRIES {
                catcher.installing = false;
                catcher.done = true;
                self.is_update = 2;
            } else {
                catcher.retries += 1;
            }
            return;
        }
        let snapshot = catcher.snapshot.lock().unwrap_or_else(|error| error.into_inner()).take();
        let Some(snapshot) = snapshot else { return };
        catcher.ctx = Some(snapshot.ctx);
        let Some(ctx) = catcher.ctx.as_ref() else { return };
        if !ctx.valid {
            return;
        }
        if snapshot.multiple {
            self.multiple = true;
            catcher.worker = None;
            catcher.failed = true;
        } else if mode == 2 {
            self.is_update = 1;
        } else if ctx.need_sync && ctx.server_state == 0 {
            catcher.installing = true;
        } else if ctx.server_state >= 2 {
            self.is_update = 2;
            self.lan_download_ui = true;
        } else {
            self.is_update = 1;
        }
    }

    fn server_step(&mut self, backend: &mut Backend, now_ms: u64) {
        let Some(index) = self.nic else { return };
        let interval = Duration::from_secs(self.config.interval);
        let Some(server) = self.server.as_mut() else { return };
        if !self.permitted || server.failed {
            return;
        }
        if server.worker.is_none() {
            if now_ms < server.next_open_ms {
                return;
            }
            match adapter_ip(backend, index) {
                Err(()) => server.failed = true,
                Ok(None) => server.next_open_ms = now_ms + IP_POLL_MS,
                Ok(Some(ip)) => {
                    let mut ctx = match prepare_beacon(backend, &mut server.ctx) {
                        Ok(ctx) => ctx,
                        Err(1) => return,
                        Err(_) => {
                            server.failed = true;
                            return;
                        }
                    };
                    let socket = backend.lan.open_udp(ip, true);
                    let listener = backend.lan.listen_sync(ip);
                    match (socket, listener) {
                        (Ok(socket), Ok(listener)) => {
                            ctx.sender_ip = Some(ip);
                            ctx.add_server_ip(ip);
                            match RoleWorker::start("lan-server", move |stop| {
                                run_server(socket, listener, ctx, ip, interval, stop)
                            }) {
                                Ok(worker) => server.worker = Some(worker),
                                Err(_) => server.failed = true,
                            }
                        }
                        _ => server.failed = true,
                    }
                }
            }
        }
    }

    /// `0x140244780` (L.12): level-triggered, kind 2 (NetDeliver) before kind 1 (LAN install).
    fn emit_need_to_exit(&mut self, cx: &mut Cx<'_>) {
        if !self.life.error.is_empty() || !cx.config.sequence.need_to_exit_listener {
            return;
        }
        if self.deliver.needs_exit() {
            cx.events.push(LibamEvent::NeedToExit(2));
        }
        if self.running() && self.config.mode == 1 && self.is_update == 2 {
            cx.events.push(LibamEvent::NeedToExit(1));
        }
    }

    /// `0x1402440E0`.
    pub fn terminate(&mut self, cx: &mut Cx<'_>) {
        self.deliver.terminate(cx);
        self.reset_lan();
        self.lan_state = StateWord::UNINITIALIZED;
        self.life.end();
    }

    /// Module restart (`0x1402414D0`).
    pub fn restart(&mut self) {
        if self.life.state != StateWord::UNINITIALIZED {
            self.life.begin();
            self.reset_lan();
        }
        self.deliver.restart();
    }

    /// The download-UI flag (`0x1402442F0`, `core.md` A.6): an image was installed over LAN.
    pub fn download_ui(&self) -> bool {
        self.lan_download_ui || self.deliver.download_ui()
    }

    /// `laninstall.mode`.
    pub fn mode(&self) -> u32 {
        self.config.mode
    }

    /// `server_count()` (`0x1402416D0`): -1 when off or after error 4105.
    pub fn server_count(&self) -> i32 {
        if self.config.mode == 0 || self.lan_error.get().is_some_and(|(number, _)| number == ERROR_CONTEXT) {
            -1
        } else {
            self.server_count
        }
    }

    /// `allReady` term (`0x1402442C0`).
    pub fn is_ready(&self) -> bool {
        self.life.state.is_done()
    }

    /// The error cell (`0x1402442E0`).
    pub fn error_cell(&self) -> ErrorCell {
        self.life.error
    }
}

/// Beacon setup caches each successfully acquired identity field within its own context; +1 leaves that
/// partial acquisition intact for the next frame, while a negative load/read aborts before any worker spawn.
fn prepare_beacon(backend: &mut Backend, context: &mut Option<BeaconContext>) -> Result<BeaconContext, i32> {
    let ctx = context.get_or_insert_with(|| BeaconContext::new(String::new(), String::new(), 0));
    if ctx.id.is_empty() {
        ctx.id = read_game_id(&mut *backend.registry, 0)?;
    }
    if ctx.hw.is_empty() {
        ctx.hw = read_platform_id(&mut *backend.registry, 10)?;
    }
    if ctx.crc == 0 {
        ctx.crc = foreground_crc_of(backend)?;
    }
    Ok(ctx.clone())
}

/// Read-only normal-triple recovery: sharing-busy is retryable; no registry/file failure becomes CRC zero.
fn foreground_crc_of(backend: &mut Backend) -> Result<u32, i32> {
    icf::load_triple(backend, LoadMode::ReadOnly, IcfSet::Normal).map(|icf| icf.foreground_crc())
}

/// `Install\CMD := 2` and `Install\TARGET := the source addresses` (L.12).
fn write_install(backend: &mut Backend, ips: &[Ipv4Addr]) -> bool {
    if ips.is_empty() {
        return false;
    }
    let target = RegValue::MultiText(ips.iter().map(Ipv4Addr::to_string).collect());
    backend.registry.write(INSTALL_KEY, KeyMode::CreateVolatile, "CMD", &RegValue::Dword(2)).is_ok()
        && backend.registry.write(INSTALL_KEY, KeyMode::CreateVolatile, "TARGET", &target).is_ok()
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddrV4, UdpSocket};
    use std::time::Duration;

    use crate::config::AmConfig;

    use super::*;
    use crate::mock::SimBackend;
    use crate::module::EventQueue;
    use backend::lan::StdLanNet;
    use backend::{InterfaceKind, Nic};

    /// A server on 127.0.0.1 sends the amsBeacon datagram: three NUL-terminated records, state 0, itself first
    /// in the `iplist`, falling back to wired on an unreadable main_nic and sending autonomously after the interval.
    #[test]
    fn server_sends_the_beacon_bytes_over_loopback() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = receiver.local_addr().unwrap().port();
        receiver.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (mut backend, sim) = SimBackend::new(dir.path());
        sim.registry.set(NIC_KEY, "main_nic", RegValue::Text("not-a-DWORD".into()));
        let key = r"System\Sega\SystemProperty\keychip";
        sim.registry.set(key, "gameId", RegValue::Binary(b"sdez".to_vec()));
        sim.registry.set(key, "serverIpIpv4", RegValue::Binary(vec![127, 0, 0, 0]));
        sim.registry.set(crate::registry_keys::STATIC_KEY, "PlatformId", RegValue::Text("AAV1".into()));
        sim.registry.set(crate::registry_keys::MOUNT_KEY, "AMFS", RegValue::Text("E:\\".into()));
        sim.registry.set(crate::registry_keys::MOUNT_KEY, "APPDATA", RegValue::Text("Y:\\".into()));
        let icf_path = backend.fs.map(r"E:\ICF1");
        std::fs::create_dir_all(icf_path.parent().unwrap()).unwrap();
        std::fs::write(icf_path, crate::network::deliver_icf::Icf::default().encode()).unwrap();
        sim.adapters.set_adapters(vec![Nic {
            index: 1,
            name: "loopback".into(),
            mac: Some([0x00, 0xD0, 0xF1, 0, 0, 1]),
            kind: InterfaceKind::Other,
            ip: Ipv4Addr::LOCALHOST,
            mask: Ipv4Addr::new(255, 0, 0, 0),
            up: true,
        }]);
        let lan = StdLanNet::new(0, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), 0);
        backend.lan = Arc::new(lan);
        let config = AmConfig { laninstall: LanInstallConfig { mode: 2, interval: 1 }, ..AmConfig::default() };
        let mut events = EventQueue::default();
        let inputs = NetInputs {
            deliver: DeliverInputs { lan_available: true, ..DeliverInputs::default() },
            network_property: true,
            ..NetInputs::default()
        };
        let mut net = NetInstall::new();
        let nvram = crate::nvram::NvramContext::new();
        let mut cx =
            Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
        let mut buffer = [0u8; 1100];
        receiver.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        net.initialize(&mut cx);
        net.update(&mut cx, true, &inputs);
        net.update(&mut cx, true, &inputs);
        sim.registry.set(key, "serverIpIpv4", RegValue::Binary(vec![126, 0, 0, 0]));
        for _ in 0..4 {
            net.update(&mut cx, true, &inputs);
        }
        assert!(receiver.recv_from(&mut buffer).is_err(), "cached LAN permission cannot bypass a changed subnet");
        sim.registry.set(key, "serverIpIpv4", RegValue::Binary(vec![127, 0, 0, 0]));

        sim.registry.set(crate::registry_keys::STATIC_KEY, "PlatformId", RegValue::Text("AAV12".into()));
        net.initialize(&mut cx);
        for _ in 0..6 {
            net.update(&mut cx, true, &inputs);
        }
        assert!(receiver.recv_from(&mut buffer).is_err(), "new contexts enforce the raw ten-byte PlatformId bound");
        sim.registry.set(crate::registry_keys::STATIC_KEY, "PlatformId", RegValue::Text("AAV1".into()));

        let mut failed_fs = backend::mock::fs::SimFs::new(dir.path());
        failed_fs.set_open_error(cx.backend.fs.map(r"E:\ICF1"), 5);
        let clean_fs = std::mem::replace(&mut cx.backend.fs, Box::new(failed_fs));
        net.initialize(&mut cx);
        for _ in 0..6 {
            net.update(&mut cx, true, &inputs);
        }
        assert!(receiver.recv_from(&mut buffer).is_err(), "a negative ICF load must not advertise CRC zero");
        cx.backend.fs = clean_fs;
        for _ in 0..3 {
            net.update(&mut cx, true, &inputs);
        }
        assert!(receiver.recv_from(&mut buffer).is_err(), "negative setup failure waits for a restart");

        let mut busy_fs = backend::mock::fs::SimFs::new(dir.path());
        busy_fs.set_open_error(cx.backend.fs.map(r"E:\ICF1"), 32);
        let clean_fs = std::mem::replace(&mut cx.backend.fs, Box::new(busy_fs));
        net.initialize(&mut cx);
        for _ in 0..6 {
            net.update(&mut cx, true, &inputs);
        }
        assert!(receiver.recv_from(&mut buffer).is_err(), "busy ICF load defers both role sockets");
        // Successful partial context acquisition retains the raw lowercase ID across the busy retry.
        sim.registry.set(key, "gameId", RegValue::Binary(b"SDEZ".to_vec()));
        cx.backend.fs = clean_fs;
        for _ in 0..2 {
            net.update(&mut cx, true, &inputs);
        }
        receiver.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        assert_eq!(
            &buffer[..length],
            b"beacon=2&version=2&ip=127.0.0.1&hw=AAV1&id=sdez&state=0\r\n\0foregroundcrc=0\r\n\0iplist=127.0.0.1\r\n\0"
                .as_slice()
        );
        assert_eq!(net.server_count(), 1);
        receiver.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        net.update(&mut cx, true, &inputs);
        assert!(receiver.recv_from(&mut buffer).is_err(), "no second beacon before the interval");
        // No further frames: role transports still run and the next interval produces the same beacon.
        receiver.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        assert_eq!(
            &buffer[..length],
            b"beacon=2&version=2&ip=127.0.0.1&hw=AAV1&id=sdez&state=0\r\n\0foregroundcrc=0\r\n\0iplist=127.0.0.1\r\n\0"
                .as_slice()
        );
    }
}
