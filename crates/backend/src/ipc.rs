//! The operating-system objects of the daemon ↔ game IPC (`amdipc`, `spec/ipc/transport.md` §2, §4, §8): named
//! pipes, sections and mutexes shared with the other process, and same-logon memory protection. The protocol that
//! runs on them is `amdaemon-proto`'s; both ends of the connection create their objects through [`IpcPlatform`].
//!
//! | file | interface | Win32 object |
//! |---|---|---|
//! | this module | [`IpcPlatform`], [`Services`] | factory of the objects below, account selection |
//! | [`pipe`] | [`PipeEndpoint`] | one overlapped named-pipe endpoint |
//! | [`section`] | [`Section`] | a mapped named section |
//! | [`mutex`] | [`NamedMutex`] | a named mutex |
//! | [`protector`] | [`MemoryProtector`] | `CryptProtectMemory` (same logon) |
//!
//! [`native`] selects the implementation: the Win32 objects on Windows; elsewhere [`Unsupported`], because the
//! objects are Win32 kernel objects shared with another process and there are none to share, so no object opens and
//! no peer is ever reached. [`LoopbackPlatform`] holds the same objects inside one process, for a daemon and a game
//! that share it.

mod loopback;
pub mod mutex;
pub mod pipe;
pub mod protector;
pub mod section;

use std::fmt::Debug;
use std::rc::Rc;
use std::sync::Arc;

pub use loopback::LoopbackPlatform;

use crate::Unsupported;
use crate::ipc::mutex::NamedMutex;
use crate::ipc::pipe::{PipeEndpoint, PipeRole, WaitResult};
use crate::ipc::protector::MemoryProtector;
use crate::ipc::section::Section;
use crate::random::Random;

/// Account-name selection for named-object SID lookup, scoped to one IPC factory.
/// Ordinary IPC uses the real user; an injected game hook can supply a fixed name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AccountName {
    /// Call the native `GetUserNameW` entry point.
    #[default]
    CurrentUser,
    /// Resolve this local account name instead; lookup failure remains a creation failure.
    Fixed(&'static str),
}

/// Process-wide memory protector and random source every IPC object needs after construction.
#[derive(Debug, Clone)]
pub struct Services {
    protector: Arc<dyn MemoryProtector>,
    random: Arc<dyn Random>,
}

impl Services {
    /// Bundles the memory protector with the target's built-in random source.
    pub fn new(protector: Arc<dyn MemoryProtector>) -> Self {
        Self { protector, random: crate::random::builtin() }
    }

    #[must_use]
    pub fn with_random(mut self, random: Arc<dyn Random>) -> Self {
        self.random = random;
        self
    }

    pub fn random(&self) -> Arc<dyn Random> {
        Arc::clone(&self.random)
    }

    /// See [`MemoryProtector::protect`].
    pub fn protect(&self, buf: &mut [u8]) -> bool {
        self.protector.protect(buf)
    }

    /// See [`MemoryProtector::unprotect`].
    pub fn unprotect(&self, buf: &mut [u8]) -> bool {
        self.protector.unprotect(buf)
    }
}

/// Factory for every OS object the IPC layer uses.
pub trait IpcPlatform: Debug {
    /// Process-wide memory protector.
    fn services(&self) -> Services;

    /// The same platform creating its objects for `account` (DACLs and SID lookups). No global state changes; an
    /// unresolved account makes object creation fail.
    fn with_account(&self, account: AccountName) -> Rc<dyn IpcPlatform>;

    /// `OpenMutexW(0x1F0001, FALSE, name)` falling back to `CreateMutexW(NULL, FALSE, name)`;
    /// `None` for the name creates an anonymous mutex. The mutex is not initially owned.
    fn open_mutex(&self, name: Option<&str>) -> Option<Box<dyn NamedMutex>>;

    /// `createMemoryMap` primitive (`0x140077440`): `OpenFileMappingW(FILE_MAP_WRITE)` of `name` (the full
    /// kernel name, e.g. `amdipc_shm_daemon_table_150805`), else `CreateFileMappingW(PAGE_READWRITE,
    /// mapping_len)` with a DACL granting only the selected account mask `0x80000002`; then maps `mapping_len`
    /// bytes. Returns the view and whether this call created the section (`GetLastError() !=
    /// ERROR_ALREADY_EXISTS`). The new section content is zero. `amdaemon_proto::shared_memory::SharedMemory`
    /// tries [`open_section`](Self::open_section) first, so this only runs when the section was absent a moment
    /// ago; an existing section must be returned with `created == false`, never replaced.
    fn create_section(&self, name: &str, mapping_len: usize) -> Option<(Box<dyn Section>, bool)>;

    /// `openCreatedMemoryMap` primitive (`0x1400779A0`): `OpenFileMappingW(FILE_MAP_WRITE)` of an existing
    /// section and maps all of it (the view may be rounded up to whole pages, so the header of the section,
    /// not [`Section::byte_len`], is authoritative for the payload size). `None` when it does not exist.
    fn open_section(&self, name: &str) -> Option<Box<dyn Section>>;

    /// Creates a pipe endpoint. `resource_name` is the name after `\\.\pipe\` (for example
    /// `SC0_amdmsg_CS`). A server endpoint creates the pipe instance (first instance, one instance
    /// maximum, inbound for a reader / outbound for a writer, selected-account DACL) and starts listening; a
    /// client endpoint tries to connect. An unusable endpoint (bad name, `CreateNamedPipeW` refused) is still
    /// returned and reports `is_valid() == false`.
    fn open_pipe(&self, resource_name: &str, role: PipeRole, is_reader: bool) -> Box<dyn PipeEndpoint>;
}

/// The IPC objects of the platform being compiled for, for the current user: the Win32 objects on Windows,
/// elsewhere [`Unsupported`].
pub fn native() -> Rc<dyn IpcPlatform> {
    #[cfg(windows)]
    {
        Rc::new(crate::windows::ipc::WindowsIpcPlatform::new())
    }
    #[cfg(not(windows))]
    {
        Rc::new(Unsupported)
    }
}

/// No object opens: every factory call fails the way Win32 refusing the object does. Every pipe endpoint is
/// invalid and the memory protector refuses, so a daemon or client on it never reaches a peer.
impl IpcPlatform for Unsupported {
    fn services(&self) -> Services {
        Services::new(Arc::new(Unsupported))
    }

    fn with_account(&self, _account: AccountName) -> Rc<dyn IpcPlatform> {
        Rc::new(Unsupported)
    }

    fn open_mutex(&self, _name: Option<&str>) -> Option<Box<dyn NamedMutex>> {
        None
    }

    fn create_section(&self, _name: &str, _mapping_len: usize) -> Option<(Box<dyn Section>, bool)> {
        None
    }

    fn open_section(&self, _name: &str) -> Option<Box<dyn Section>> {
        None
    }

    fn open_pipe(&self, _resource_name: &str, _role: PipeRole, _is_reader: bool) -> Box<dyn PipeEndpoint> {
        Box::new(Unsupported)
    }
}

/// A protector without the logon-bound transform.
impl MemoryProtector for Unsupported {
    fn protect(&self, _buf: &mut [u8]) -> bool {
        false
    }

    fn unprotect(&self, _buf: &mut [u8]) -> bool {
        false
    }
}

/// An endpoint whose pipe was never created: invalid, never connected, no transfer ever finished.
impl PipeEndpoint for Unsupported {
    fn is_valid(&self) -> bool {
        false
    }

    fn pump(&mut self) -> bool {
        false
    }

    fn is_connected(&mut self) -> bool {
        false
    }

    fn is_io_pending(&mut self) -> bool {
        false
    }

    fn last_io_ok(&mut self) -> bool {
        false
    }

    fn can_read(&mut self) -> bool {
        false
    }

    fn can_write(&mut self) -> bool {
        false
    }

    fn read(&mut self, _len: usize) -> bool {
        false
    }

    fn read_data(&self) -> &[u8] {
        &[]
    }

    fn write(&mut self, _data: &[u8]) -> bool {
        false
    }

    fn wait(&mut self, _timeout_ms: u32) -> WaitResult {
        WaitResult::Idle
    }
}
