//! ABaaS log publication and message requests (`spec/client/services.md` §11).
//!
//! The server's first UTF-16 root-path unit is the availability predicate; this block is not ErrorData.
//! Messages use the daemon request channel, never a client-side log file.

use amdaemon_proto::schema::abaas::{ClientAbaasLog, ErrorLogInfo};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::{U16CStr, U16Str};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, Terminated, payload_mut, until_nul};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, Error};

#[derive(Debug)]
pub(crate) struct AbaasLogCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<2050>>,
}
impl AbaasLogCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientAbaasLog @ 0xE10), executor: Executor::default() }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientAbaasLog, self.snapshot).generation()
    }
}
impl Controller for AbaasLogCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientAbaasLog, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        if let Some(sent) =
            self.executor.try_send(self.generation(), received!(io.server, abaas_log).response().generation())
        {
            let mut block = snapshot_mut!(ClientAbaasLog, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, abaas_log).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, abaas_log).response().generation())
    }
}

/// ABaaS log facade; public property spellings inferred from the 2026 exports.
#[derive(Debug)]
pub struct Log<'a> {
    client: &'a mut Client,
}
impl Client {
    /// ABaaS log state and explicit error-message submission.
    pub fn abaas_log(&mut self) -> Log<'_> {
        Log { client: self }
    }
}
impl Log<'_> {
    /// A nonempty published root path (`0x5AE020`/`0x5AE040`).
    pub fn is_available(&self) -> bool {
        !self.root_path().is_empty()
    }
    /// Daemon-owned log root (`0x5ADFF0`).
    pub fn root_path(&self) -> &U16CStr {
        received!(self.client.server(), abaas_log).root_path()
    }
    /// Server-alive flag (`0x5AE000`); name inferred from DLL `abaas_Log_isServerAlive`.
    pub fn is_server_alive(&self) -> bool {
        received!(self.client.server(), abaas_log).alive()
    }
    /// Upload-in-progress flag (`0x5AE010`); name inferred from DLL `abaas_Log_isUploading`.
    pub fn is_uploading(&self) -> bool {
        received!(self.client.server(), abaas_log).upload()
    }
    /// Upload count, UINT32_MAX when unavailable (`0x5AE020`); name inferred from the DLL export.
    pub fn uploading_file_count(&self) -> u32 {
        if self.is_available() { received!(self.client.server(), abaas_log).file_count() as u32 } else { u32::MAX }
    }
    /// Submit a nonempty message, truncating to 1024 UTF-16 units, and wait for the daemon response.
    /// Target thunk `0x443A6D` resolves to blocking wrapper `0x5AE420`.
    /// Empty/not-ready returning-hook fallback: false.
    pub fn put_error_message(&mut self, message: &U16Str) -> bool {
        crate::error::or(self.try_put_error_message(message), false)
    }

    pub fn try_put_error_message(&mut self, message: &U16Str) -> Result<bool, Error> {
        let message = until_nul(message);
        if message.is_empty() {
            return Err(Error::logic("ABaaS error message is empty"));
        }
        if !self.is_available() {
            return Ok(false);
        }
        let mut info = Info::default();
        let message = U16Str::from_slice(&message.as_slice()[..message.len().min(1024)]);
        let message = Terminated::<1025>::new(message).expect("message truncated to capacity");
        payload_mut!(ErrorLogInfo, info).message_mut().set(message.as_ucstr()).expect("bounded message");
        let state = self.client.controllers.abaas_log.executor.enqueue(0, info);
        self.client.execute_blocking(ControllerId::AbaasLog, state, |c| &mut c.abaas_log.executor)
    }
}
