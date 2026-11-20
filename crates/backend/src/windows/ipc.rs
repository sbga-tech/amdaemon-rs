//! The IPC objects on Win32: named mutexes ([`mutex`]), file mappings ([`section`]), overlapped named pipes
//! ([`pipe`]) and same-logon memory protection ([`protector`]).
//!
//! Thin, literal ports of the Win32 calls of `amdipc` (`spec/ipc/transport.md` §2, §4, §8); the raw `windows-sys`
//! calls have no equivalent crate.
//!
//! # Threading
//!
//! * **Single-threaded use.** A [`WindowsIpcPlatform`] and everything it creates (pipe endpoints, sections,
//!   mutexes) belongs to the thread that drives it; the concrete pipe endpoint type is `!Send`.
//! * **Mutex thread affinity.** A Win32 mutex is owned by the thread that acquired it, so `lock` / `try_lock` and the
//!   matching `unlock` must happen on the same thread.
//! * **Completion routines only run inside `PipeEndpoint::wait` / `PipeEndpoint::pump`.** `ReadFileEx` and
//!   `WriteFileEx` deliver their results as APCs, which Windows runs only during an alertable wait of the issuing
//!   thread. Nothing happens to an outstanding transfer between those calls. The disconnect that the original
//!   performs *inside* the completion routine is applied by the endpoint's next method call, before that method
//!   does anything else, so the observable sequence is the same.
//! * **Destroying an endpoint with a transfer in flight** cancels it and runs alertable waits (at most
//!   100 ms) until the completion routine has run. If it still has not run (the endpoint is dropped on another
//!   thread than the one that started the transfer), the transfer buffer and the request state are leaked
//!   instead of freed, because the kernel or a later APC may still reference them.
//!
//! The pipe and section code reports failures through return values; the IPC layer above logs them.

pub mod mutex;
pub mod pipe;
pub mod protector;
pub mod section;

mod security;
mod util;

use std::sync::Arc;

use crate::ipc::mutex::NamedMutex;
use crate::ipc::pipe::{PipeEndpoint, PipeRole};
use crate::ipc::section::Section;
use crate::ipc::{IpcPlatform, Services};
use crate::windows::ipc::mutex::WindowsMutex;
use crate::windows::ipc::pipe::WindowsPipe;
use crate::windows::ipc::protector::WindowsMemoryProtector;
use crate::windows::ipc::section::WindowsSection;

/// Win32 implementation of [`IpcPlatform`].
///
/// See the [module documentation](self) for the threading rules.
#[derive(Debug, Clone)]
pub struct WindowsIpcPlatform {
    protector: Arc<WindowsMemoryProtector>,
}

impl WindowsIpcPlatform {
    /// The current user's Win32 IPC objects.
    pub fn new() -> Self {
        Self { protector: Arc::new(WindowsMemoryProtector) }
    }
}

impl Default for WindowsIpcPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcPlatform for WindowsIpcPlatform {
    fn services(&self) -> Services {
        Services::new(self.protector.clone())
    }

    fn open_mutex(&self, name: Option<&str>) -> Option<Box<dyn NamedMutex>> {
        WindowsMutex::open(name).map(|mutex| Box::new(mutex) as Box<dyn NamedMutex>)
    }

    fn create_section(&self, name: &str, mapping_len: usize) -> Option<(Box<dyn Section>, bool)> {
        WindowsSection::create(name, mapping_len)
            .map(|(section, created)| (Box::new(section) as Box<dyn Section>, created))
    }

    fn open_section(&self, name: &str) -> Option<Box<dyn Section>> {
        WindowsSection::open(name).map(|section| Box::new(section) as Box<dyn Section>)
    }

    fn open_pipe(&self, resource_name: &str, role: PipeRole, is_reader: bool) -> Box<dyn PipeEndpoint> {
        WindowsPipe::open(resource_name, role, is_reader)
    }
}
