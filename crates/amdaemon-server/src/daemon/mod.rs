//! The amdaemon 2024 process: `wWinMain`, the `App` lifecycle, the `arcade::Manager` event hub, command-line
//! arguments and the log path.
//!
//! Spec: `spec/controllers/lifecycle.md` §1-§5, §7 and §9. libam ([`libam::interface`]) and the exchange with the
//! game ([`amdaemon_proto::transport::ServerExchange`]) are ports. The daemon's own clock, window, console and
//! fatal-condition policy are internal services gathered in [`app::SystemServices`], and its single-instance lock is
//! an [`InstanceLock`]; the process host (`amdaemon-bin`) supplies their platform implementations.

pub mod app;
pub mod arcade;
pub mod args;
pub mod clock;
pub mod console;
pub mod log;
pub mod registry;
pub mod window;

mod paths;
mod stdio;

use std::ffi::OsString;

use crate::daemon::app::{App, AppServices, RegistryError};
use crate::daemon::args::{ArgumentsParser, USAGE};

/// Session-local single-instance mutex name (`0x1405BCB70`), without a namespace prefix.
pub const MUTEX_NAME: &str = "AM Daemon";

/// `wWinMain` result when the single-instance lock cannot be acquired.
pub const EXIT_ALREADY_RUNNING: i32 = 10;

/// The single-instance lock `wWinMain` holds while the App runs (`spec/controllers/lifecycle.md` §1.4); dropping it
/// releases the lock.
pub trait InstanceLock {
    /// Whether this process acquired the lock.
    fn is_first(&self) -> bool;
}

/// What `wWinMain` obtains from the process: the command line (`__wargv`), the module path
/// (`GetModuleFileNameW(NULL)`) and the single-instance lock name.
pub struct ProcessEnvironment {
    /// The full command line, `argv[0]` included.
    pub argv: Vec<OsString>,
    /// Path of the running executable.
    pub module_path: String,
    /// Base name passed to the cross-platform single-instance guard.
    pub instance_name: String,
}

impl std::fmt::Debug for ProcessEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessEnvironment")
            .field("argv", &self.argv)
            .field("module_path", &self.module_path)
            .field("instance_name", &self.instance_name)
            .finish_non_exhaustive()
    }
}

impl ProcessEnvironment {
    /// The environment of the current process; the module path is empty when it cannot be determined.
    pub fn current() -> Self {
        let module_path = std::env::current_exe().map(|path| path.to_string_lossy().into_owned()).unwrap_or_default();
        Self { argv: std::env::args_os().collect(), module_path, instance_name: MUTEX_NAME.to_owned() }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ComposeError {
    #[error("the daemon cannot be composed")]
    Build(#[source] Box<dyn std::error::Error>),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

pub fn compose(
    argv: &[OsString],
    module_path: &str,
    build: impl FnOnce() -> Result<AppServices, Box<dyn std::error::Error>>,
) -> Result<(App, ArgumentsParser), ComposeError> {
    let mut parser = ArgumentsParser::new();
    if parser.parse(argv, module_path).is_err() {
        stdio::print_stderr(USAGE);
    }
    let app = App::new(build().map_err(ComposeError::Build)?)?;
    Ok((app, parser))
}

/// `wWinMain` (`0x140013360`).
///
/// 1. The launch guard: `lock` opens the lock named by the environment; when it is not acquired the result is
///    10 and nothing else is built (`build` is not called).
/// 2. The command line is parsed; a failure prints [`USAGE`] to stderr and **continues** with the default
///    parser.
/// 3. `build` supplies the OS, IPC and libam services and the controllers; the [`App`] is constructed, run and
///    destroyed (its shutdown sequence runs a second time here).
/// 4. The result is 0 whatever [`App::run`] returned.
///
/// The only other result, 1, is reported when `build` fails (the host's composition) or
/// returns controllers that are not the 27 of the registry in registry order (a construction bug that the original
/// cannot have).
pub fn run_process<L: InstanceLock>(
    env: ProcessEnvironment,
    lock: impl FnOnce(&str) -> L,
    build: impl FnOnce() -> Result<AppServices, Box<dyn std::error::Error>>,
) -> i32 {
    let ProcessEnvironment { argv, module_path, instance_name } = env;
    let guard = lock(&instance_name);
    if !guard.is_first() {
        return EXIT_ALREADY_RUNNING;
    }
    match compose(&argv, &module_path, build) {
        Ok((mut app, parser)) => {
            let _ = app.run(&parser);
            0
        }
        Err(ComposeError::Build(error)) => {
            tracing::error!(%error, "the daemon cannot be composed");
            1
        }
        Err(ComposeError::Registry(error)) => {
            stdio::print_stderr(&format!("{error}\n"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::mock::{self, Fixture};

    /// A lock whose acquisition the test decides.
    struct Lock(bool);

    impl InstanceLock for Lock {
        fn is_first(&self) -> bool {
            self.0
        }
    }

    fn environment(args: &[&str]) -> ProcessEnvironment {
        let mut argv: Vec<OsString> = vec!["amdaemon.exe".into()];
        argv.extend(args.iter().map(OsString::from));
        ProcessEnvironment { argv, module_path: mock::MODULE_PATH.to_owned(), instance_name: MUTEX_NAME.to_owned() }
    }

    #[test]
    fn second_instance_exits_with_10_before_anything_is_built() {
        let built = Rc::new(RefCell::new(false));
        let flag = Rc::clone(&built);
        let code = run_process(
            environment(&[]),
            |name| {
                assert_eq!(name, MUTEX_NAME);
                Lock(false)
            },
            move || {
                *flag.borrow_mut() = true;
                Ok(Fixture::new().into_services())
            },
        );
        assert_eq!(code, EXIT_ALREADY_RUNNING);
        assert!(!*built.borrow(), "no App, platform or controller is constructed behind a failed guard");
    }

    #[test]
    fn first_instance_runs_the_app_and_returns_zero_even_when_run_fails() {
        let mut fixture = Fixture::new();
        fixture.window.creatable = false;
        let trace = fixture.trace.clone();
        let code = run_process(environment(&[]), |_| Lock(true), move || Ok(fixture.into_services()));
        assert_eq!(code, 0, "App::run returned 1 (window creation failed) but wWinMain still returns 0");
        let lines = mock::lines(&trace);
        assert_eq!(lines.iter().filter(|line| *line == "window.create").count(), 1);
        assert_eq!(
            lines.iter().filter(|line| *line == "am.finalize").count(),
            1,
            "the destructor still runs the shutdown sequence once after a failed initialisation"
        );
    }

    #[test]
    fn rejected_command_line_continues_with_defaults() {
        use crate::daemon::window::MessagePump;
        use libam::interface::LibamEvent;
        use libam::sequence::ProcessState;

        // 1 MHz clock advancing 5000 per read: at 66 Hz only the first of three turns is due, at 120 Hz all three.
        let mut fixture = Fixture::new();
        fixture.clock.frequency = 1_000_000;
        fixture.clock.now.set(1_000_000);
        fixture.clock.step = 5_000;
        fixture.interface.init = Some(Ok(vec![LibamEvent::ChangeState(ProcessState(3))]));
        fixture.window.pump = [MessagePump::Idle, MessagePump::Idle, MessagePump::Quit].into();
        let trace = fixture.trace.clone();
        let code =
            run_process(environment(&["-w", "maybe", "-f"]), |_| Lock(true), move || Ok(fixture.into_services()));
        assert_eq!(code, 0);
        let ticks = mock::lines(&trace).iter().filter(|line| *line == "am.execute").count();
        assert_eq!(ticks, 1, "a failed parse assigns nothing, so -f is not applied and the loop runs at 66 Hz");
    }
}
