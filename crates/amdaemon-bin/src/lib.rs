//! The process host of the `amdaemon` executable: the platform implementations of the daemon's own services, which
//! the daemon library (`amdaemon-server`) only knows as seams, and [`run`], the daemon process on the machine its
//! caller composes.
//!
//! | seam | Windows | elsewhere |
//! |---|---|---|
//! | [`MessageWindow`](amdaemon_server::daemon::window::MessageWindow) | the Win32 hidden window and message pump | `NoWindow`: initialisation fails |
//! | [`Console`](amdaemon_server::daemon::console::Console) | `AllocConsole` and `CONOUT$` | `NoConsole` |
//! | [`FatalPolicy`](amdaemon_server::manager::FatalPolicy) | breakpoint, then abort | `StopDaemon` |
//! | [`InstanceLock`](amdaemon_server::daemon::InstanceLock) | [`launch::LaunchChecker`]: the session-local `AM Daemon` mutex | a `named-lock` lock |
//!
//! A host that embeds the daemon picks its own window, console and fatal policy but takes the same
//! [`launch::LaunchChecker`], so two daemons never drive one cabinet. Every `unsafe` block of the crate is in the
//! Win32 files, each with a `// SAFETY:` comment.
//!
//! wasm32-unknown-unknown has no process to host: only [`launch::LaunchChecker`] is built there.

#![deny(unsafe_code)]

#[cfg(windows)]
#[allow(unsafe_code)]
mod clock;
#[cfg(windows)]
#[allow(unsafe_code)]
mod console;
#[cfg(windows)]
#[allow(unsafe_code)]
mod fatal;
pub mod launch;
#[cfg(windows)]
#[allow(unsafe_code)]
mod window;

#[cfg(not(target_arch = "wasm32"))]
use amdaemon_proto::transport::{ServerTransport, amdipc};
#[cfg(not(target_arch = "wasm32"))]
use amdaemon_server::daemon::app::{AppServices, SystemServices};
#[cfg(not(target_arch = "wasm32"))]
use amdaemon_server::daemon::log::{self, LogPath};
#[cfg(not(target_arch = "wasm32"))]
use amdaemon_server::daemon::{ProcessEnvironment, run_process};
#[cfg(not(target_arch = "wasm32"))]
use backend::Backend;

#[cfg(not(target_arch = "wasm32"))]
use crate::launch::LaunchChecker;

/// The daemon's own services on the platform being compiled for: the Win32 hidden window, console and breakpoint
/// on Windows; elsewhere the platform has no window, so initialisation fails and `App::run` returns 1.
#[cfg(not(target_arch = "wasm32"))]
pub fn system_services() -> SystemServices {
    #[cfg(windows)]
    {
        SystemServices {
            clock: Box::new(clock::TimerClock::default()),
            window: Box::new(window::HiddenWindow::new()),
            console: Box::new(console::ProcessConsole::default()),
            fatal: Box::new(fatal::Breakpoint),
        }
    }
    #[cfg(not(windows))]
    {
        use amdaemon_server::daemon::clock::StdClock;
        use amdaemon_server::daemon::console::NoConsole;
        use amdaemon_server::daemon::window::NoWindow;
        use amdaemon_server::manager::StopDaemon;
        SystemServices {
            clock: Box::new(StdClock),
            window: Box::new(NoWindow),
            console: Box::new(NoConsole),
            fatal: Box::new(StopDaemon),
        }
    }
}

/// The original's exchange with the game, `amdipc`, on the platform's IPC objects for the current user: the
/// transport of the `amdaemon` executable, for [`run`].
#[cfg(not(target_arch = "wasm32"))]
pub fn amdipc() -> ServerTransport {
    amdipc::server(backend::ipc::native())
}

/// The daemon process (`wWinMain`) on the machine `machine` composes, exchanging with the game over what `transport`
/// builds; returns the exit status.
///
/// The `tracing` subscriber that writes the log is installed first. `machine` then runs, where an injected hook DLL
/// installs its hooks before the entry point; a failure ends the process with status 1 before the daemon starts.
/// `transport` runs behind the single-instance lock, where the daemon builds its IPC server and libam. On
/// [`Backend::default`] and with [`amdipc()`] this is the original's process.
#[cfg(not(target_arch = "wasm32"))]
pub fn run(
    machine: impl FnOnce() -> Result<Backend, Box<dyn std::error::Error>>,
    transport: impl FnOnce() -> ServerTransport,
) -> i32 {
    let environment = ProcessEnvironment::current();
    let log = LogPath::new(&environment.module_path);
    // The only subscriber of the process; installing it cannot fail.
    let _ = tracing::subscriber::set_global_default(log::subscriber(log.clone()));
    let backend = match machine() {
        Ok(backend) => backend,
        Err(error) => {
            tracing::error!(%error, "the machine cannot be composed");
            return 1;
        }
    };
    run_process(environment, LaunchChecker::new, move || {
        let transport = transport();
        let libam = libam::Libam::new(backend);
        Ok(AppServices::with_ports(system_services(), transport, libam.ports(), log))
    })
}
