//! The shared in-process hub of named objects behind [`LoopbackPlatform`]: the IPC objects of a daemon and a game
//! that run in one process.
//!
//! Every clone shares one hub, so the two ends find each other's named objects. The hub models just enough of the
//! Win32 behaviour the IPC layer relies on:
//!
//! * **mutexes** — named, recursive for the owning handle, blocked for any other handle. The two ends take turns on
//!   one thread, so a blocking `lock` of a mutex the other end holds fails instead of waiting. Dropping the owner
//!   releases the mutex like the death of its process (`WAIT_ABANDONED` is treated as success anyway).
//! * **sections** — zero-initialised byte buffers that live while any handle exists.
//! * **pipes** — byte streams with the overlapped, completion-on-alertable-wait model of `NamedPipe`:
//!   a read completes when its full length is buffered, a write completes only after the reader consumed all
//!   of it (zero-sized pipe buffers), and a broken connection is only noticed by the next I/O. A wait never
//!   blocks: the other end runs when this one returns.
//! * **memory protection** — identity by default; a different transform can be injected with
//!   [`LoopbackPlatform::with_protector`].

mod hub;
mod mutex;
mod pipe;
mod section;

use std::rc::Rc;
use std::sync::{Arc, Mutex, Weak};

use crate::ipc::loopback::hub::{Hub, locked};
use crate::ipc::loopback::mutex::{LoopbackMutex, MutexState};
use crate::ipc::loopback::pipe::LoopbackPipe;
use crate::ipc::loopback::section::LoopbackSection;
use crate::ipc::mutex::NamedMutex;
use crate::ipc::pipe::{PipeEndpoint, PipeRole};
use crate::ipc::protector::MemoryProtector;
use crate::ipc::section::Section;
use crate::ipc::{AccountName, IpcPlatform, Services};
use crate::random::Random;

#[derive(Debug, Clone, Copy)]
struct IdentityProtector;

impl MemoryProtector for IdentityProtector {
    fn protect(&self, buf: &mut [u8]) -> bool {
        buf.len().is_multiple_of(16)
    }

    fn unprotect(&self, buf: &mut [u8]) -> bool {
        buf.len().is_multiple_of(16)
    }
}

/// The shared in-process platform. Cloning shares the hub and the protector.
#[derive(Debug, Clone)]
pub struct LoopbackPlatform {
    hub: Arc<Mutex<Hub>>,
    protector: Arc<dyn MemoryProtector>,
    random: Arc<dyn Random>,
}

impl Default for LoopbackPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopbackPlatform {
    /// A fresh hub with identity protection.
    pub fn new() -> Self {
        Self {
            hub: Arc::new(Mutex::new(Hub::default())),
            protector: Arc::new(IdentityProtector),
            random: crate::random::builtin(),
        }
    }

    /// Replaces the memory protector of this handle (and of clones made afterwards).
    #[must_use]
    pub fn with_protector(mut self, protector: Arc<dyn MemoryProtector>) -> Self {
        self.protector = protector;
        self
    }

    #[must_use]
    pub fn with_random(mut self, random: Arc<dyn Random>) -> Self {
        self.random = random;
        self
    }
}

impl IpcPlatform for LoopbackPlatform {
    fn services(&self) -> Services {
        Services::new(Arc::clone(&self.protector)).with_random(Arc::clone(&self.random))
    }

    /// The hub has no object security: every account shares it.
    fn with_account(&self, _account: AccountName) -> Rc<dyn IpcPlatform> {
        Rc::new(self.clone())
    }

    fn open_mutex(&self, name: Option<&str>) -> Option<Box<dyn NamedMutex>> {
        let mut hub = locked(&self.hub);
        let id = hub.fresh_id();
        let state = match name {
            Some(name) => match hub.mutexes.get(name).and_then(Weak::upgrade) {
                Some(state) => state,
                None => {
                    let state = Arc::new(Mutex::new(MutexState::default()));
                    hub.mutexes.insert(name.to_owned(), Arc::downgrade(&state));
                    state
                }
            },
            None => Arc::new(Mutex::new(MutexState::default())),
        };
        Some(Box::new(LoopbackMutex { id, state }))
    }

    fn create_section(&self, name: &str, mapping_len: usize) -> Option<(Box<dyn Section>, bool)> {
        let mut hub = locked(&self.hub);
        if let Some(bytes) = hub.sections.get(name).and_then(Weak::upgrade) {
            if locked(&bytes).len() < mapping_len {
                return None;
            }
            return Some((Box::new(LoopbackSection { bytes, view_len: mapping_len }), false));
        }
        let bytes = Arc::new(Mutex::new(vec![0; mapping_len]));
        hub.sections.insert(name.to_owned(), Arc::downgrade(&bytes));
        Some((Box::new(LoopbackSection { bytes, view_len: mapping_len }), true))
    }

    fn open_section(&self, name: &str) -> Option<Box<dyn Section>> {
        let hub = locked(&self.hub);
        let bytes = hub.sections.get(name).and_then(Weak::upgrade)?;
        let view_len = locked(&bytes).len();
        Some(Box::new(LoopbackSection { bytes, view_len }))
    }

    fn open_pipe(&self, resource_name: &str, role: PipeRole, is_reader: bool) -> Box<dyn PipeEndpoint> {
        Box::new(LoopbackPipe::open(Arc::clone(&self.hub), resource_name, role, is_reader))
    }
}
