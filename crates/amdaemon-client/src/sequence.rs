//! Play/test transitions and published bookkeeping (`spec/client/services.md` §2).
//!
//! Only the recovered protocol-specific parameter validation and accounting transformations live here; credit
//! payment, accounting effects and timers remain the daemon's responsibility.

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::sequence::{
    ClientSequence, PlayAccounting, PlayInfo, SequenceBookkeepingRef, SequenceTask,
};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, payload_mut};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, Error};

pub use amdaemon_proto::schema::sequence::PlayInfo as SequencePlayInfo;
pub use amdaemon_proto::schema::sequence::{PlayAccountingTiming, PlayErrorId, TimeHistogramItem};

/// Owned play parameters. Mutators do not publish until a play operation copies the payload.
#[derive(Debug, Clone)]
pub struct PlayParamHolder {
    info: PlayInfo,
}

impl Default for PlayParamHolder {
    /// Defaults recovered at target `0x1017690`: no cost, no accounting, no Aime, not canceled.
    fn default() -> Self {
        let absent = PlayAccounting { valid: false, kind_code: 0, status_code: 0, item_count: 0 };
        Self {
            info: PlayInfo {
                player_index: 0,
                game_cost_index: -1,
                game_cost_count: 0,
                accounting_begin: absent,
                accounting_end: absent,
                aime_id: u32::MAX,
                cancel: false,
            },
        }
    }
}

impl PlayParamHolder {
    /// Default parameters.
    pub fn new() -> Self {
        Self::default()
    }
    /// Cost index 0..7 and multiplier 1..99. Original invalid-argument category is **Fatal**;
    /// the returning-hook fallback leaves the parameters unchanged.
    pub fn set_game_cost(&mut self, index: u32, count: u32) -> () {
        crate::error::or(self.try_set_game_cost(index, count), ())
    }

    pub fn try_set_game_cost(&mut self, index: u32, count: u32) -> Result<(), Error> {
        if index >= 8 || !(1..=99).contains(&count) {
            return Err(Error::fatal("invalid game cost index or count"));
        }
        self.info.game_cost_index = index as i16;
        self.info.game_cost_count = count as u16;
        Ok(())
    }
    /// Begin-accounting codes (kind <=654, status <=99). Returning-hook fallback: no mutation.
    pub fn set_accounting_begin(&mut self, kind: u32, status: u32) -> () {
        crate::error::or(self.try_set_accounting_begin(kind, status), ())
    }

    pub fn try_set_accounting_begin(&mut self, kind: u32, status: u32) -> Result<(), Error> {
        validate_accounting(kind, status, 0)?;
        self.info.accounting_begin =
            PlayAccounting { valid: true, kind_code: kind, status_code: status, item_count: 0 };
        Ok(())
    }
    /// End-accounting codes and count (<=255). Returning-hook fallback: no mutation.
    pub fn set_accounting_end(&mut self, kind: u32, status: u32, item_count: u32) -> () {
        crate::error::or(self.try_set_accounting_end(kind, status, item_count), ())
    }

    pub fn try_set_accounting_end(&mut self, kind: u32, status: u32, item_count: u32) -> Result<(), Error> {
        validate_accounting(kind, status, item_count)?;
        self.info.accounting_end = PlayAccounting { valid: true, kind_code: kind, status_code: status, item_count };
        Ok(())
    }
    /// Aime identity; zero and UINT32_MAX are invalid. Returning-hook fallback: no mutation.
    pub fn set_aime_id(&mut self, id: u32) -> () {
        crate::error::or(self.try_set_aime_id(id), ())
    }

    pub fn try_set_aime_id(&mut self, id: u32) -> Result<(), Error> {
        if id == 0 || id == u32::MAX {
            return Err(Error::logic("invalid playing Aime id"));
        }
        self.info.aime_id = id;
        Ok(())
    }
    /// Whether an end operation cancels the play. This is a direct payload flag (inferred convenience API).
    pub fn set_cancel(&mut self, cancel: bool) {
        self.info.cancel = cancel;
    }
    /// Inspect the held wire parameters; the Sequence facade copies them before transformation.
    pub fn params(&self) -> &SequencePlayInfo {
        &self.info
    }
}

fn validate_accounting(kind: u32, status: u32, count: u32) -> Result<(), Error> {
    if kind > 654 {
        return Err(Error::logic("accounting kind code exceeds 654"));
    }
    if status > 99 {
        return Err(Error::logic("accounting status code exceeds 99"));
    }
    if count > 255 {
        return Err(Error::logic("accounting item count exceeds 255"));
    }
    Ok(())
}

fn encode(info: &PlayInfo) -> Info<48> {
    let mut bytes = Info::default();
    let mut payload = payload_mut!(PlayInfo, bytes);
    payload.player_index_mut().set(info.player_index).expect("integer field");
    payload.game_cost_index_mut().set(info.game_cost_index).expect("integer field");
    payload.game_cost_count_mut().set(info.game_cost_count).expect("integer field");
    {
        let mut target = payload.accounting_begin_mut();
        target.valid_mut().set(info.accounting_begin.valid).expect("boolean field");
        target.kind_code_mut().set(info.accounting_begin.kind_code).expect("integer field");
        target.status_code_mut().set(info.accounting_begin.status_code).expect("integer field");
        target.item_count_mut().set(info.accounting_begin.item_count).expect("integer field");
    }
    let mut target = payload.accounting_end_mut();
    target.valid_mut().set(info.accounting_end.valid).expect("boolean field");
    target.kind_code_mut().set(info.accounting_end.kind_code).expect("integer field");
    target.status_code_mut().set(info.accounting_end.status_code).expect("integer field");
    target.item_count_mut().set(info.accounting_end.item_count).expect("integer field");
    payload.aime_id_mut().set(info.aime_id).expect("integer field");
    payload.cancel_mut().set(info.cancel).expect("boolean field");
    bytes
}

#[derive(Debug)]
pub(crate) struct SequenceCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<48>>,
}
impl SequenceCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientSequence @ 0xBB8), executor: Executor::default() }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientSequence, self.snapshot).generation()
    }
}
impl Controller for SequenceCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientSequence, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        if let Some(sent) =
            self.executor.try_send(self.generation(), received!(io.server, sequence).response().generation())
        {
            let mut block = snapshot_mut!(ClientSequence, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, sequence).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, sequence).response().generation())
    }
}

/// The play and test-mode facade.
#[derive(Debug)]
pub struct Sequence<'a> {
    client: &'a mut Client,
}
impl Client {
    /// The daemon's play sequence and bookkeeping.
    pub fn sequence(&mut self) -> Sequence<'_> {
        Sequence { client: self }
    }
}
impl Sequence<'_> {
    /// Configured player count.
    pub fn player_count(&self) -> u32 {
        self.client.player_count()
    }
    /// Published accounting timing; direct-read inference confirmed by DLL `Sequence_getPlayAccountingTiming`.
    pub fn play_accounting_timing(&self) -> PlayAccountingTiming {
        received!(self.client.server(), sequence).play_accounting_timing()
    }
    /// Last published play error; it is not a request-completion indicator.
    pub fn play_error_id(&self) -> PlayErrorId {
        received!(self.client.server(), sequence).error_id()
    }
    /// The published statistics, with no client-side accumulation.
    pub fn bookkeeping(&self) -> SequenceBookkeeping<'_> {
        SequenceBookkeeping { data: received!(self.client.server(), sequence).bookkeeping() }
    }
    /// Whether `player` is playing outside test mode. Invalid-index returning-hook fallback: false.
    pub fn is_playing(&self, player: u32) -> bool {
        crate::error::or(self.try_is_playing(player), false)
    }

    pub fn try_is_playing(&self, player: u32) -> Result<bool, Error> {
        self.check_player(player)?;
        let server = received!(self.client.server(), sequence);
        Ok(!server.test() && server.players().get(player as usize).is_some_and(|p| p.playing()))
    }
    /// Any configured player is playing outside test mode; inferred from DLL `0x1800CB120`.
    pub fn is_playing_any(&self) -> bool {
        let server = received!(self.client.server(), sequence);
        !server.test() && server.players().iter().take(self.player_count() as usize).any(|player| player.playing())
    }
    /// Playing with a nonzero accounting handle. Invalid-index returning-hook fallback: false.
    pub fn is_accounting_playing(&self, player: u32) -> bool {
        crate::error::or(self.try_is_accounting_playing(player), false)
    }

    pub fn try_is_accounting_playing(&self, player: u32) -> Result<bool, Error> {
        self.check_player(player)?;
        let server = received!(self.client.server(), sequence);
        Ok(!server.test()
            && server.players().get(player as usize).is_some_and(|p| p.playing() && p.accounting_handle() != 0))
    }
    /// Aime id of a playing player, otherwise UINT32_MAX. Invalid-index returning-hook fallback: UINT32_MAX.
    pub fn playing_aime_id(&self, player: u32) -> u32 {
        crate::error::or(self.try_playing_aime_id(player), u32::MAX)
    }

    pub fn try_playing_aime_id(&self, player: u32) -> Result<u32, Error> {
        self.check_player(player)?;
        let server = received!(self.client.server(), sequence);
        Ok(server
            .players()
            .get(player as usize)
            .filter(|p| !server.test() && p.playing())
            .map_or(u32::MAX, |p| p.aime_id()))
    }
    /// Published test mode.
    pub fn is_test(&self) -> bool {
        received!(self.client.server(), sequence).test()
    }
    /// Begin play and wait for the daemon; `error_id` follows the original output-reference contract even on
    /// rejection. Returning-hook fallback: false, error InvalidArgument or InvalidState as appropriate.
    pub fn begin_play(&mut self, player: u32, param: &PlayParamHolder, error_id: &mut PlayErrorId) -> bool {
        crate::error::or(self.try_begin_play(player, param, error_id), false)
    }

    pub fn try_begin_play(
        &mut self,
        player: u32,
        param: &PlayParamHolder,
        error_id: &mut PlayErrorId,
    ) -> Result<bool, Error> {
        self.play(SequenceTask::PlayBegin, player, param, error_id)
    }
    /// Continue a playing player. Returning-hook fallback and output semantics match [`Self::begin_play`].
    pub fn continue_play(&mut self, player: u32, param: &PlayParamHolder, error_id: &mut PlayErrorId) -> bool {
        crate::error::or(self.try_continue_play(player, param, error_id), false)
    }

    pub fn try_continue_play(
        &mut self,
        player: u32,
        param: &PlayParamHolder,
        error_id: &mut PlayErrorId,
    ) -> Result<bool, Error> {
        self.play(SequenceTask::PlayContinue, player, param, error_id)
    }
    /// End (or cancel) a playing player. Returning-hook fallback and output semantics match [`Self::begin_play`].
    pub fn end_play(&mut self, player: u32, param: &PlayParamHolder, error_id: &mut PlayErrorId) -> bool {
        crate::error::or(self.try_end_play(player, param, error_id), false)
    }

    pub fn try_end_play(
        &mut self,
        player: u32,
        param: &PlayParamHolder,
        error_id: &mut PlayErrorId,
    ) -> Result<bool, Error> {
        self.play(SequenceTask::PlayEnd, player, param, error_id)
    }
    /// Enter test mode, waiting for completion. Already-test returning-hook fallback: false.
    pub fn begin_test(&mut self) -> bool {
        crate::error::or(self.try_begin_test(), false)
    }

    pub fn try_begin_test(&mut self) -> Result<bool, Error> {
        if self.is_test() {
            return Err(Error::logic("test mode has already begun"));
        }
        self.request(SequenceTask::TestBegin, Info::default())
    }
    /// Leave test mode, waiting for completion. Not-test returning-hook fallback: false.
    pub fn end_test(&mut self) -> bool {
        crate::error::or(self.try_end_test(), false)
    }

    pub fn try_end_test(&mut self) -> Result<bool, Error> {
        if !self.is_test() {
            return Err(Error::logic("test mode is not active"));
        }
        self.request(SequenceTask::TestEnd, Info::default())
    }
    /// Clear bookkeeping through task 0; blocking inference from DLL `0x1800CA330`.
    /// Not-ready returning-hook fallback: false.
    pub fn clear_backup(&mut self) -> bool {
        crate::error::or(self.try_clear_backup(), false)
    }

    pub fn try_clear_backup(&mut self) -> Result<bool, Error> {
        self.request(SequenceTask::Clear, Info::default())
    }
    fn check_player(&self, player: u32) -> Result<(), Error> {
        if player >= self.player_count() { Err(Error::logic("sequence player index is out of range")) } else { Ok(()) }
    }
    fn request(&mut self, task: SequenceTask, info: Info<48>) -> Result<bool, Error> {
        let state = self.client.controllers.sequence.executor.enqueue(task as u32, info);
        self.client.execute_blocking(ControllerId::Sequence, state, |c| &mut c.sequence.executor)
    }
    fn play(
        &mut self,
        task: SequenceTask,
        player: u32,
        param: &PlayParamHolder,
        error_id: &mut PlayErrorId,
    ) -> Result<bool, Error> {
        *error_id = PlayErrorId::InvalidArgument;
        self.check_player(player)?;
        let playing = self.try_is_playing(player)?;
        if playing == (task == SequenceTask::PlayBegin) {
            *error_id = PlayErrorId::InvalidState;
            return Err(if task == SequenceTask::PlayEnd {
                Error::operation("player is not playing")
            } else {
                Error::logic("player is in the wrong play state")
            });
        }
        if self.is_test() {
            *error_id = PlayErrorId::InvalidState;
            return Err(Error::operation("play is unavailable in test mode"));
        }
        let mut info = param.info;
        info.player_index = player;
        // Target validator 0x598660 only checks the signed cost index, then present accounting records.
        if info.game_cost_index >= 8 {
            return Err(Error::logic("game cost index exceeds 7"));
        }
        for record in [info.accounting_begin, info.accounting_end] {
            if record.valid {
                validate_accounting(record.kind_code, record.status_code, record.item_count)?;
            }
        }
        let timing = self.play_accounting_timing();
        let accounting = self.try_is_accounting_playing(player)?;
        let require_pair = match (timing, task) {
            (PlayAccountingTiming::Begin, SequenceTask::PlayBegin | SequenceTask::PlayContinue)
            | (PlayAccountingTiming::End, SequenceTask::PlayContinue) => true,
            (PlayAccountingTiming::End, SequenceTask::PlayEnd) if !info.cancel => true,
            _ => false,
        };
        if require_pair && info.accounting_begin.valid != info.accounting_end.valid {
            return Err(Error::logic("begin and end accounting presence must agree"));
        }
        match (timing, task) {
            (PlayAccountingTiming::Begin, SequenceTask::PlayEnd)
            | (PlayAccountingTiming::End, SequenceTask::PlayBegin) => {
                info.accounting_begin.valid = false;
                info.accounting_end.valid = false;
            }
            (PlayAccountingTiming::End, SequenceTask::PlayEnd) if info.cancel => {
                info.accounting_begin.valid = false;
                info.accounting_end.valid = false;
            }
            (PlayAccountingTiming::Normal, SequenceTask::PlayBegin) => info.accounting_end.valid = false,
            (PlayAccountingTiming::Normal, SequenceTask::PlayContinue | SequenceTask::PlayEnd) => {
                if accounting {
                    if !info.accounting_end.valid {
                        *error_id = PlayErrorId::InvalidState;
                        return Err(Error::operation("end accounting is required for the current play"));
                    }
                    if task == SequenceTask::PlayEnd {
                        info.accounting_begin.valid = false;
                        if info.cancel {
                            info.accounting_end.item_count = 0;
                        }
                    }
                } else {
                    info.accounting_end.valid = false;
                    if task == SequenceTask::PlayEnd {
                        info.accounting_begin.valid = false;
                    }
                }
            }
            _ => {}
        }
        // Manager lambda 0x562950 calls ErrorCtrl::getInfo()->isValid (0x56C820), after accounting transforms.
        if self.client.controllers.error.has_error() {
            *error_id = PlayErrorId::InvalidState;
            return Ok(false);
        }
        let result = self.request(task, encode(&info));
        *error_id = self.play_error_id();
        result
    }
}

/// Received bookkeeping. The convenience accessors are direct-read inferences from the DLL wrappers.
#[derive(Debug, Clone, Copy)]
pub struct SequenceBookkeeping<'a> {
    data: SequenceBookkeepingRef<'a>,
}
impl SequenceBookkeeping<'_> {
    /// Maximum histogram rows.
    pub const MAX_TIME_HISTOGRAM_COUNT: usize = 32;
    /// Counted plays.
    pub fn number_of_games(&self) -> u32 {
        self.data.number_of_games()
    }
    /// Total seconds.
    pub fn total_time(&self) -> u32 {
        self.data.total_time()
    }
    /// Current session seconds.
    pub fn play_time(&self) -> u32 {
        self.data.play_time()
    }
    /// Average play seconds.
    pub fn average_play_time(&self) -> u32 {
        self.data.average_play_time()
    }
    /// Longest play seconds.
    pub fn longest_play_time(&self) -> u32 {
        self.data.longest_play_time()
    }
    /// Shortest play seconds.
    pub fn shortest_play_time(&self) -> u32 {
        self.data.shortest_play_time()
    }
    /// Published histogram count.
    pub fn time_histogram_count(&self) -> u32 {
        self.data.time_histogram_count()
    }
    /// Histogram bucket. Invalid-index returning-hook fallback: zero bucket.
    pub fn time_histogram(&self, index: u32) -> TimeHistogramItem {
        crate::error::or(self.try_time_histogram(index), TimeHistogramItem { lower: 0, upper: 0, count: 0 })
    }

    pub fn try_time_histogram(&self, index: u32) -> Result<TimeHistogramItem, Error> {
        if index >= self.time_histogram_count() {
            return Err(Error::logic("time histogram index is out of range"));
        }
        self.data
            .time_histogram()
            .get(index as usize)
            .map(|row| row.copy_into())
            .ok_or_else(|| Error::logic("time histogram index exceeds wire storage"))
    }
    /// A physical histogram slot, independently of the published active count.
    /// The DLL fixed-array wrapper (`0x180012060`) permits every index below 32.
    /// Invalid-index returning-hook fallback: zero bucket.
    pub fn time_histogram_slot(&self, index: u32) -> TimeHistogramItem {
        crate::error::or(self.try_time_histogram_slot(index), TimeHistogramItem { lower: 0, upper: 0, count: 0 })
    }

    pub fn try_time_histogram_slot(&self, index: u32) -> Result<TimeHistogramItem, Error> {
        self.data
            .time_histogram()
            .get(index as usize)
            .map(|row| row.copy_into())
            .ok_or_else(|| Error::logic("time histogram slot is out of range"))
    }
}
