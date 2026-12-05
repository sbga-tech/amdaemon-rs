//! The client against the real daemon (the 27 controllers on libam's simulated healthy cabinet) on the in-process
//! IPC hub: readiness, the published common data, and a Backup record the daemon stores and a second Setup loads
//! back.

use std::cell::{Cell, RefCell};
use std::fs;
use std::rc::Rc;

use amdaemon_client::{BackupDevice, BackupRecord, Client, RecordBuffers, RequestState};
use amdaemon_proto::transport::amdipc;
use amdaemon_server::daemon::app::{App, AppServices, SystemServices};
use amdaemon_server::daemon::args::ArgumentsParser;
use amdaemon_server::daemon::clock::Clock;
use amdaemon_server::daemon::console::Console;
use amdaemon_server::daemon::log::LogPath;
use amdaemon_server::daemon::window::{MessagePump, MessageWindow};
use amdaemon_server::manager::StopDaemon;
use backend::ipc::IpcPlatform;
use backend::ipc::LoopbackPlatform;

/// A frame clock that never waits.
#[derive(Debug, Default)]
struct FrameClock(Cell<i64>);

impl Clock for FrameClock {
    fn frequency(&self) -> i64 {
        1_000
    }
    fn now(&self) -> i64 {
        self.0.set(self.0.get() + 16);
        self.0.get()
    }
    fn sleep(&self, _milliseconds: u32) {}
}

#[derive(Debug)]
struct NoConsole;

impl Console for NoConsole {
    fn allocate(&mut self, _title: &str) -> bool {
        true
    }
    fn free(&mut self) {}
}

/// The daemon's message window: every pump is one daemon frame in which the game runs `frame`; the window quits
/// once `frame` returns false or after a bound.
struct GameFrames {
    left: u32,
    libam_clock: backend::mock::SimClock,
    frame: Box<dyn FnMut() -> bool>,
}

impl std::fmt::Debug for GameFrames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GameFrames").field("left", &self.left).finish_non_exhaustive()
    }
}

impl MessageWindow for GameFrames {
    fn create_hidden(&mut self, _class_name: &str, _title: &str) -> bool {
        true
    }
    fn pump(&mut self) -> MessagePump {
        self.libam_clock.advance_ms(16);
        match self.left.checked_sub(1) {
            Some(left) if (self.frame)() => {
                self.left = left;
                MessagePump::Idle
            }
            _ => MessagePump::Quit,
        }
    }
}

/// The game's copy of its one record.
#[derive(Debug, Clone, Default)]
struct Store(Rc<RefCell<Vec<u8>>>);

impl RecordBuffers for Store {
    fn load(&mut self, _index: usize, data: &[u8]) {
        *self.0.borrow_mut() = data.to_vec();
    }
    fn save(&self, _index: usize, out: &mut [u8]) {
        out.copy_from_slice(&self.0.borrow());
    }
}

/// The game's steps, advanced once per daemon frame.
#[derive(Debug, Default)]
enum Step {
    #[default]
    Connect,
    Setup(RequestState),
    Save(RequestState),
    Reload(RequestState),
    Done,
}

const SAVED: [u8; 16] = [0x5A; 16];

fn setup(client: &mut Client, store: &Store) -> RequestState {
    let records = [BackupRecord { size: SAVED.len() as u32, device: BackupDevice::File }];
    client.backup().setup_records(&records, Box::new(store.clone()), None).expect("a valid setup")
}

#[test]
fn the_client_stores_and_reloads_a_backup_record_through_the_daemon() {
    let root = tempfile::tempdir().expect("temporary directory");
    let exe_dir = root.path().join("exe");
    let resources = exe_dir.join("am_resources");
    fs::create_dir_all(&resources).expect("resource directory");
    fs::write(exe_dir.join("config.json"), r#"{"common": {"max_player": 2}}"#).expect("config");
    fs::write(resources.join("error.japanese.json"), "[]").expect("error resource");
    fs::write(resources.join("warning.japanese.json"), "[]").expect("warning resource");
    let module_path = exe_dir.join("amdaemon.exe").display().to_string();
    let (backend, sim) = libam::mock::SimBackend::new(root.path().join("cabinet"));

    let step = Rc::new(RefCell::new(Step::Connect));
    let (first, second) = (Store::default(), Store::default());
    // The client reads the cabinet's clock and meets the daemon on one IPC hub.
    let ipc: Rc<dyn IpcPlatform> = Rc::new(LoopbackPlatform::new());
    let mut client = Client::new(&backend, amdipc::client(Rc::clone(&ipc)));
    let transport = amdipc::server(ipc);
    let libam = libam::Libam::new(backend);
    let game_step = Rc::clone(&step);
    let (game_first, game_second) = (first.clone(), second.clone());
    let frame = move || {
        client.execute();
        assert!(client.take_errors().is_empty(), "no library error");
        let mut step = game_step.borrow_mut();
        *step = match std::mem::take(&mut *step) {
            Step::Connect if client.is_ready() => {
                assert_eq!(client.player_count(), 2, "the daemon publishes the configured players");
                // In async mode a frame does not wait for Backup work, so the daemon keeps running its frames.
                client.backup().set_async(true);
                Step::Setup(setup(&mut client, &game_first))
            }
            Step::Setup(state) if state.is_done() => {
                assert!(state.is_succeeded() && client.backup().is_setup_succeeded());
                *game_first.0.borrow_mut() = SAVED.to_vec();
                Step::Save(client.backup().save_record(0).expect("record 0 is set up"))
            }
            Step::Save(state) if state.is_done() => {
                assert!(state.is_succeeded(), "the daemon stored the record");
                Step::Reload(setup(&mut client, &game_second))
            }
            Step::Reload(state) if state.is_done() => {
                assert!(state.is_succeeded());
                Step::Done
            }
            other => other,
        };
        !matches!(*step, Step::Done)
    };
    let services = AppServices::with_ports(
        SystemServices {
            clock: Box::new(FrameClock::default()),
            window: Box::new(GameFrames { left: 3_000, libam_clock: sim.clock.clone(), frame: Box::new(frame) }),
            console: Box::new(NoConsole),
            fatal: Box::new(StopDaemon),
        },
        transport,
        libam.ports(),
        LogPath::new(&module_path),
    );
    let mut app = App::new(services).expect("27 controllers in registry order");
    let mut arguments = ArgumentsParser::new();
    arguments.parse(["amdaemon.exe"], &module_path).expect("no options");
    assert_eq!(app.run(&arguments), 0);
    assert!(matches!(*step.borrow(), Step::Done), "every step ran, stopped at {:?}", step.borrow());
    assert_eq!(*second.0.borrow(), SAVED, "a new setup loads what the daemon stored");
}
