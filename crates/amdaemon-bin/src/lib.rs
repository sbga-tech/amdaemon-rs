//! The process host of the `amdaemon` executable: the platform implementations of the daemon's own services, which
//! the daemon library (`amdaemon-server`) only knows as seams, and [`run`], the process.
//!
//! | seam | Windows | elsewhere |
//! |---|---|---|
//! | [`MessageWindow`](amdaemon_server::daemon::window::MessageWindow) | the Win32 hidden window and message pump | `NoWindow`: initialisation fails |
//! | [`Console`](amdaemon_server::daemon::console::Console) | `AllocConsole` and `CONOUT$` | `NoConsole` |
//! | [`FatalPolicy`](amdaemon_server::manager::FatalPolicy) | breakpoint, then abort | `StopDaemon` |
//! | [`InstanceLock`](amdaemon_server::daemon::InstanceLock) | [`launch::LaunchChecker`]: the session-local `AM Daemon` mutex | a `named-lock` lock |
//!
//! Another host of the daemon library picks its own window, console and fatal policy but takes the same
//! [`launch::LaunchChecker`], so two daemons never drive one cabinet. Every `unsafe` block of the crate is in the
//! Win32 files, each with a `// SAFETY:` comment.

#![deny(unsafe_code)]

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

use std::rc::Rc;

use amdaemon_proto::transport::{ServerTransport, amdipc};
use amdaemon_server::daemon::app::{AppServices, SystemServices};
use amdaemon_server::daemon::clock::StdClock;
use amdaemon_server::daemon::log::{self, LogPath};
use amdaemon_server::daemon::{ProcessEnvironment, run_process};
use backend::Backend;

use crate::launch::LaunchChecker;

/// The daemon's own services on the platform being compiled for: the Win32 hidden window, console and breakpoint
/// on Windows; elsewhere the platform has no window, so initialisation fails and `App::run` returns 1.
pub fn system_services() -> SystemServices {
    #[cfg(windows)]
    {
        SystemServices {
            clock: Box::new(StdClock),
            window: Box::new(window::HiddenWindow::new()),
            console: Box::new(console::ProcessConsole::default()),
            fatal: Box::new(fatal::Breakpoint),
        }
    }
    #[cfg(not(windows))]
    {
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

/// The original's exchange with the game, `amdipc`, on `backend`'s IPC objects, for [`run`].
pub fn amdipc(backend: &Backend) -> ServerTransport {
    amdipc::server(Rc::clone(&backend.ipc))
}

/// The daemon process (`wWinMain`) on the platform's backend, exchanging with the game over what `transport` builds
/// on that backend; returns the exit status.
///
/// The `tracing` subscriber that writes the log is installed first. `transport`, libam and the controllers are built
/// behind the single-instance lock, where the original builds its IPC server and libam. With [`amdipc`] this is the
/// original's process.
pub fn run(transport: impl FnOnce(&Backend) -> ServerTransport) -> i32 {
    let environment = ProcessEnvironment::current();
    let log = LogPath::new(&environment.module_path);
    // The only subscriber of the process; installing it cannot fail.
    let _ = tracing::subscriber::set_global_default(log::subscriber(log.clone()));
    // On Windows the default backend's normal PE imports are prerequisites even for a second process.
    let backend = Backend::default();
    run_process(environment, LaunchChecker::new, move || {
        let transport = transport(&backend);
        let libam = libam::Libam::new(backend);
        AppServices::with_ports(system_services(), transport, libam.ports(), log)
    })
}
