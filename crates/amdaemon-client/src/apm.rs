//! APM start/exit requests (`spec/client/services.md` §10).
//!
//! The payload and task state machine are the recovered protocol; process creation belongs to the daemon.

use amdaemon_proto::schema::apm::{ClientApm, GameExitInfo, GameStartInfo};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::U16Str;

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, Terminated, payload_mut, until_nul};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, Error, Version};

pub use amdaemon_proto::schema::apm::ApmGameExitReason;

#[derive(Debug)]
pub(crate) struct ApmCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<16>>,
}
impl ApmCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientApm @ 0x1A6C), executor: Executor::default() }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientApm, self.snapshot).generation()
    }
}
impl Controller for ApmCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientApm, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        if let Some(sent) = self.executor.try_send(self.generation(), received!(io.server, apm).response().generation())
        {
            let mut block = snapshot_mut!(ClientApm, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, apm).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, apm).response().generation())
    }
}

/// Application manager facade.
#[derive(Debug)]
pub struct Apm<'a> {
    client: &'a mut Client,
}
impl Client {
    /// Start/exit a daemon-managed sub-application.
    pub fn apm(&mut self) -> Apm<'_> {
        Apm { client: self }
    }
}
impl Apm<'_> {
    /// Last published sub-application state; direct-read mapping inferred from DLL `Apm_getLastGameExitReason`.
    pub fn last_game_exit_reason(&self) -> ApmGameExitReason {
        received!(self.client.server(), apm).last_game_exit_reason()
    }
    /// Start a game with exactly four UTF-16 units, without ASCII/uppercase restrictions.
    /// The target `0x46040B` thunk resolves to blocking wrapper `0x5B6770`; success is the daemon's response,
    /// not a guarantee that the child process has finished starting. Returning-hook fallback: false.
    pub fn start_game(&mut self, version: Version, game_id: &U16Str, with_aime: bool) -> bool {
        crate::error::or(self.try_start_game(version, game_id, with_aime), false)
    }

    pub fn try_start_game(&mut self, version: Version, game_id: &U16Str, with_aime: bool) -> Result<bool, Error> {
        let id = until_nul(game_id);
        if id.len() != 4 {
            return Err(Error::logic("APM game id must contain four UTF-16 units"));
        }
        let mut info = Info::default();
        let id = Terminated::<5>::new(id).expect("validated four-unit id");
        let mut payload = payload_mut!(GameStartInfo, info);
        payload.app_version_mut().set(version.raw()).expect("integer field");
        payload.game_id_mut().set(id.as_ucstr()).expect("validated id capacity");
        payload.with_aime_mut().set(u8::from(with_aime)).expect("integer field");
        self.request(0, info)
    }
    /// Exit the game with the supplied test flag. Blocking task-1 inference from DLL `0x18007A010`.
    /// Original not-ready returning-hook fallback: false.
    pub fn exit_game(&mut self, test: bool) -> bool {
        crate::error::or(self.try_exit_game(test), false)
    }

    pub fn try_exit_game(&mut self, test: bool) -> Result<bool, Error> {
        let mut info = Info::default();
        payload_mut!(GameExitInfo, info).test_mut().set(u8::from(test)).expect("integer field");
        self.request(1, info)
    }
    fn request(&mut self, task: u32, info: Info<16>) -> Result<bool, Error> {
        let state = self.client.controllers.apm.executor.enqueue(task, info);
        self.client.execute_blocking(ControllerId::Apm, state, |c| &mut c.apm.executor)
    }
}
