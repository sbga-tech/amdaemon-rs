use std::cell::RefCell;
use std::ffi::OsString;
use std::rc::Rc;

use amdaemon_bin::launch::LaunchChecker;
use amdaemon_client::{Client, Peer};
use amdaemon_proto::transport::amdipc;
use amdaemon_server::daemon::app::{App, AppServices, Step, SystemServices};
use amdaemon_server::daemon::arcade::InitializeFailed;
#[cfg(not(target_arch = "wasm32"))]
use amdaemon_server::daemon::clock::StdClock;
use amdaemon_server::daemon::console::NoConsole;
use amdaemon_server::daemon::log::{self, LogPath};
use amdaemon_server::daemon::window::{MessagePump, MessageWindow};
use amdaemon_server::daemon::{ComposeError, InstanceLock, MUTEX_NAME, compose};
use amdaemon_server::manager::StopDaemon;
use backend::Backend;
use backend::clock::Clock;
use backend::ipc::{IpcPlatform, LoopbackPlatform};
use tracing::Dispatch;
use tracing::dispatcher::with_default;

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the machine cannot be composed")]
    Machine(#[source] Box<dyn std::error::Error>),
    #[error(transparent)]
    Compose(#[from] ComposeError),
    #[error(transparent)]
    Initialize(#[from] InitializeFailed),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Running,
    Finished,
    Crashed,
    External,
}

#[derive(Debug)]
pub struct Embedded {
    pub daemon: Daemon,
    pub client: Client,
}

#[derive(Debug)]
pub struct Daemon {
    shared: Rc<RefCell<Shared>>,
}

#[derive(Debug)]
struct Shared {
    running: Option<Running>,
    status: Status,
}

#[derive(Debug)]
struct Running {
    app: App,
    log: Dispatch,
    lock: LaunchChecker,
}

#[derive(Debug)]
struct Hosted {
    shared: Rc<RefCell<Shared>>,
    clock: Rc<dyn Clock>,
}

#[derive(Debug)]
struct Windowless;

impl MessageWindow for Windowless {
    fn create_hidden(&mut self, _class_name: &str, _title: &str) -> bool {
        true
    }

    fn pump(&mut self) -> MessagePump {
        MessagePump::Idle
    }
}

pub fn start<A>(
    machine: impl FnOnce() -> Result<Backend, Box<dyn std::error::Error>>,
    module_path: &str,
    arguments: A,
) -> Result<Embedded, StartError>
where
    A: IntoIterator,
    A::Item: Into<OsString>,
{
    start_with_log(machine, LogPath::new(module_path), module_path, arguments)
}

pub fn start_with_log<A>(
    machine: impl FnOnce() -> Result<Backend, Box<dyn std::error::Error>>,
    path: LogPath,
    module_path: &str,
    arguments: A,
) -> Result<Embedded, StartError>
where
    A: IntoIterator,
    A::Item: Into<OsString>,
{
    let lock = LaunchChecker::new(MUTEX_NAME);
    if !lock.is_first() {
        let shared = Shared { running: None, status: Status::External };
        return Ok(Embedded { daemon: Daemon { shared: Rc::new(RefCell::new(shared)) }, client: Client::connect() });
    }
    let argv: Vec<OsString> =
        std::iter::once(OsString::from(module_path)).chain(arguments.into_iter().map(Into::into)).collect();
    let log = Dispatch::new(log::file_subscriber(path.clone()));
    let backend = with_default(&log, machine).map_err(StartError::Machine)?;
    calibrate_counter(&*backend.clock);
    let machine_clock = Rc::clone(&backend.clock);
    let wait_clock = Rc::clone(&backend.clock);
    let ipc: Rc<dyn IpcPlatform> = Rc::new(LoopbackPlatform::new().with_random(backend.random.clone()));
    let (app, client) = with_default(&log, || {
        let client = Client::new(&backend, amdipc::client(Rc::clone(&ipc)));
        let (mut app, arguments) = compose(&argv, module_path, move || {
            let transport = amdipc::server(ipc);
            let libam = libam::Libam::new(backend);
            let system = SystemServices {
                clock: main_loop_clock(machine_clock),
                window: Box::new(Windowless),
                console: Box::new(NoConsole),
                fatal: Box::new(StopDaemon),
            };
            Ok(AppServices::with_ports(system, transport, libam.ports(), path))
        })?;
        app.start(&arguments)?;
        Ok::<_, StartError>((app, client))
    })?;
    let shared = Rc::new(RefCell::new(Shared { running: Some(Running { app, log, lock }), status: Status::Running }));
    let client = client.with_peer(Hosted { shared: Rc::clone(&shared), clock: wait_clock });
    Ok(Embedded { daemon: Daemon { shared }, client })
}

#[cfg(not(target_arch = "wasm32"))]
fn main_loop_clock(_machine: Rc<dyn Clock>) -> Box<dyn amdaemon_server::daemon::clock::Clock> {
    Box::new(StdClock)
}

#[cfg(target_arch = "wasm32")]
fn main_loop_clock(machine: Rc<dyn Clock>) -> Box<dyn amdaemon_server::daemon::clock::Clock> {
    Box::new(MachineClock(machine))
}

#[cfg(target_arch = "wasm32")]
struct MachineClock(Rc<dyn Clock>);

#[cfg(target_arch = "wasm32")]
impl std::fmt::Debug for MachineClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MachineClock").field(&self.0).finish()
    }
}

#[cfg(target_arch = "wasm32")]
impl amdaemon_server::daemon::clock::Clock for MachineClock {
    fn frequency(&self) -> i64 {
        1000
    }

    fn now(&self) -> i64 {
        i64::try_from(self.0.tick_ms()).unwrap_or(i64::MAX)
    }

    fn sleep(&self, milliseconds: u32) {
        self.0.sleep_ms(u64::from(milliseconds));
    }
}

fn calibrate_counter(clock: &dyn Clock) {
    let _ = clock.performance_counter();
}

impl Shared {
    fn advance(&mut self, run: impl FnOnce(&mut App) -> Step) -> Status {
        let Some(Running { app, log, .. }) = &mut self.running else { return self.status };
        self.status = with_default(log, || match run(app) {
            Step::Running => Status::Running,
            Step::Finished => Status::Finished,
            Step::Crashed => Status::Crashed,
        });
        if self.status != Status::Running {
            self.end();
        }
        self.status
    }

    fn end(&mut self) {
        let Some(Running { mut app, log, lock }) = self.running.take() else { return };
        with_default(&log, || {
            if self.status != Status::Crashed {
                app.shutdown();
            }
            drop(app);
        });
        drop(lock);
    }
}

impl Daemon {
    pub fn status(&self) -> Status {
        self.shared.borrow().status
    }

    pub fn step(&mut self) -> Status {
        self.shared.borrow_mut().advance(App::step)
    }

    pub fn tick(&mut self) -> Status {
        self.shared.borrow_mut().advance(App::tick_now)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.shared.borrow_mut().end();
    }
}

impl Peer for Hosted {
    fn wait(&mut self) {
        let mut shared = self.shared.borrow_mut();
        if shared.running.is_some() {
            shared.advance(App::turn);
        } else {
            self.clock.sleep_ms(1);
        }
    }
}
