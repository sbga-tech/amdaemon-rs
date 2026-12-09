//! The daemon's log: the file every `tracing` event is appended to, and the subscriber that writes it.
//!
//! [`LogPath`] (`App+0x20`, ctor `0x140083F90`) chooses the file: the module path plus `.log` by default, then, in
//! rising priority, `<app root>/<module>.log` (libam's `FixAppRootFolderPath`), `<ABaaS log root>/<module>.log`
//! and the `-l` path (`spec/controllers/lifecycle.md` §3.13, §M8.5). The two roots are cabinet folders, so their
//! file lives where the cabinet's volumes map them on the host. The handle is shared by the App, the hub and the
//! subscriber, so it is a cheap clonable handle; every event goes to the file chosen at that moment.
//!
//! [`subscriber`] is the daemon's `tracing` subscriber (`tracing-subscriber`'s formatter with local timestamps
//! from chrono). The original's log format, exception kinds and debugger output are not reproduced.

use std::io::{self, Seek, SeekFrom, Stderr, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use backend::Fs;
use backend::fs::{File, FileAccess, FileDisposition, FileOpen, NativeFs, ShareMode};

use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
#[cfg(not(target_arch = "wasm32"))]
use tracing_subscriber::fmt::time::ChronoLocal;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::fmt::{self, MakeWriter};
use tracing_subscriber::layer::SubscriberExt;

use crate::daemon::paths;

/// Priority assigned by the `-l` command-line option (`0x140083FC0`).
const PRIORITY_COMMAND_LINE: i32 = 3;
/// Priority assigned by the ABaaS log root (`0x1400841C0`).
const PRIORITY_ABAAS_ROOT: i32 = 2;
/// Priority assigned by the application root folder (`0x140084060`).
const PRIORITY_APP_ROOT: i32 = 1;

/// Extension appended to the module name (`0x1405FF8E8`, `0x1405FF918`).
const LOG_EXTENSION: &str = ".log";
/// File name used when the module name is unavailable (`0x1405FF8F8`).
const FALLBACK_FILE_NAME: &str = "amdaemon.log";

static APPEND: Mutex<()> = Mutex::new(());

/// Filter applied when `RUST_LOG` is unset or invalid.
const DEFAULT_FILTER: &str = "info";

#[derive(Debug)]
struct State {
    priority: i32,
    path: String,
    module_path: String,
}

/// Shared handle to the log file path (`{i32 priority; wstring path}`).
#[derive(Clone)]
pub struct LogPath {
    state: Arc<Mutex<State>>,
    files: Arc<dyn Fs + Send + Sync>,
}

impl std::fmt::Debug for LogPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogPath").field("state", &self.state).finish_non_exhaustive()
    }
}

impl LogPath {
    /// Constructor `0x140083F90`: priority 0 and the default path, the module path plus `.log` (empty when the
    /// module path is empty, `0x1400847F0`).
    pub fn new(module_path: &str) -> Self {
        let path = if module_path.is_empty() { String::new() } else { format!("{module_path}{LOG_EXTENSION}") };
        Self {
            state: Arc::new(Mutex::new(State { priority: 0, path, module_path: module_path.to_owned() })),
            files: Arc::new(NativeFs),
        }
    }

    pub fn with_files(mut self, files: Arc<dyn Fs + Send + Sync>) -> Self {
        self.files = files;
        self
    }

    /// Current priority (0 default, 1 app root, 2 ABaaS root, 3 `-l`).
    pub fn priority(&self) -> i32 {
        self.state().priority
    }

    /// Current log file path; empty means "write to stderr".
    pub fn path(&self) -> String {
        self.state().path.clone()
    }

    /// `-l` (`0x140083FC0`): the full path of `path` replaces the current one if the current priority is at
    /// most 3. Empty input or a failed `GetFullPathNameW` changes nothing.
    pub fn set_path(&self, path: &str) {
        if path.is_empty() {
            return;
        }
        self.assign(self.full_path_name(path), PRIORITY_COMMAND_LINE);
    }

    /// ABaaS log root (`0x1400841C0`): the log file is `<dir>\<module name>.log` on the cabinet, priority 2. `host`
    /// maps that cabinet path to the host.
    pub fn set_abaas_root(&self, dir: &str, host: impl FnOnce(&str) -> PathBuf) {
        self.set_in_directory(dir, host, PRIORITY_ABAAS_ROOT);
    }

    /// Application root folder (`0x140084060`): the log file is `<dir>\<module name>.log` on the cabinet, priority 1.
    /// `host` maps that cabinet path to the host.
    pub fn set_app_root(&self, dir: &str, host: impl FnOnce(&str) -> PathBuf) {
        self.set_in_directory(dir, host, PRIORITY_APP_ROOT);
    }

    fn set_in_directory(&self, dir: &str, host: impl FnOnce(&str) -> PathBuf, priority: i32) {
        if dir.is_empty() {
            return;
        }
        let mut joined = dir.to_owned();
        let name = self.file_name();
        paths::join(&mut joined, &name);
        self.assign(self.full_path_name(&host(&joined).to_string_lossy()), priority);
    }

    fn full_path_name(&self, path: &str) -> String {
        match std::path::absolute(path) {
            Ok(full) => full.to_string_lossy().into_owned(),
            Err(_) => self.files.full_path(path),
        }
    }

    /// `basename(module) + ".log"`, or `amdaemon.log` without a module name (`0x1400846E0`).
    fn file_name(&self) -> String {
        match paths::file_name(&self.state().module_path) {
            "" => FALLBACK_FILE_NAME.to_owned(),
            base => format!("{base}{LOG_EXTENSION}"),
        }
    }

    /// Applies `full` if it is non-empty and the current priority does not exceed `priority`.
    fn assign(&self, full: String, priority: i32) {
        let mut state = self.state();
        if !full.is_empty() && state.priority <= priority {
            state.priority = priority;
            state.path = full;
        }
    }

    /// The state is plain data that every writer leaves consistent, so a panic elsewhere does not invalidate it.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Where one formatted event goes: the current log file, stderr while no path is known, or nowhere when the file
/// cannot be opened (the event is dropped, as the original's failed `wofstream` drops it).
#[derive(Debug)]
pub enum LogWriter {
    /// The log file, opened for appending.
    File(File),
    /// No log path is known.
    Stderr(Stderr),
    /// The log file could not be opened.
    Discard,
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::File(file) => {
                let _append = APPEND.lock().unwrap_or_else(PoisonError::into_inner);
                file.seek(SeekFrom::End(0))?;
                file.write(buf)
            }
            Self::Stderr(stderr) => stderr.write(buf),
            Self::Discard => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::File(file) => file.flush(),
            Self::Stderr(stderr) => stderr.flush(),
            Self::Discard => Ok(()),
        }
    }
}

/// The formatter asks for a writer once per event, so a path change takes effect with the next event.
impl<'a> MakeWriter<'a> for LogPath {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        let path = self.path();
        if path.is_empty() {
            return LogWriter::Stderr(io::stderr());
        }
        let options = FileOpen {
            access: FileAccess::Write,
            share: ShareMode::ALL,
            disposition: FileDisposition::OpenAlways,
            write_through: false,
        };
        self.files.open(Path::new(&path), options).map_or(LogWriter::Discard, LogWriter::File)
    }
}

/// The daemon's subscriber: every event the `RUST_LOG` filter lets through (default `info`) is appended to the
/// file `log` names and printed to stdout, which the console opened by `-w` or a developer dongle shows.
/// Timestamps are local time.
pub fn subscriber(log: LogPath) -> impl Subscriber + Send + Sync {
    layered(log, true)
}

pub fn file_subscriber(log: LogPath) -> impl Subscriber + Send + Sync {
    layered(log, false)
}

fn layered(log: LogPath, stdout: bool) -> impl Subscriber + Send + Sync {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER));
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_timer(timer()).with_writer(log))
        .with(stdout.then(|| fmt::layer().with_timer(timer()).with_writer(io::stdout)))
}

#[cfg(not(target_arch = "wasm32"))]
fn timer() -> impl FormatTime + Send + Sync + 'static {
    ChronoLocal::rfc_3339()
}

#[cfg(target_arch = "wasm32")]
fn timer() -> impl FormatTime + Send + Sync + 'static {}


#[cfg(test)]
mod tests {
    use super::*;

    /// Cabinet paths are host paths here.
    fn host(path: &str) -> PathBuf {
        PathBuf::from(path)
    }

    #[test]
    fn command_line_path_beats_abaas_root_beats_app_root() {
        let log = LogPath::new(r"C:\amd\amdaemon.exe");

        log.set_app_root("/tmp/app_root", host);
        assert_eq!(log.priority(), 1);
        assert!(log.path().ends_with("amdaemon.exe.log") && log.path().contains("app_root"));

        log.set_abaas_root("/tmp/abaas_root", host);
        assert_eq!(log.priority(), 2);
        assert!(log.path().contains("abaas_root"));

        log.set_app_root("/tmp/app_root_again", host);
        assert_eq!(log.priority(), 2, "a lower priority never replaces a higher one");
        assert!(log.path().contains("abaas_root"));

        log.set_path("/tmp/cli.log");
        assert_eq!(log.priority(), 3);
        assert!(log.path().ends_with("cli.log"));

        log.set_abaas_root("/tmp/abaas_root_again", host);
        log.set_app_root("/tmp/app_root_again", host);
        assert!(log.path().ends_with("cli.log"), "the -l path is final");
    }

    #[test]
    fn equal_priority_replaces() {
        let log = LogPath::new("amdaemon.exe");
        log.set_abaas_root("/tmp/first", host);
        log.set_abaas_root("/tmp/second", host);
        assert!(log.path().contains("second"));
        log.set_path("/tmp/a.log");
        log.set_path("/tmp/b.log");
        assert!(log.path().ends_with("b.log"));
    }
}
