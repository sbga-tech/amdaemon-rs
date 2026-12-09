//! Game-side Aime controller, live indexed facades and campaign cache (`spec/client/aime.md`).
//!
//! The cache is eight fixed slots with successful-query stamps, not a general-purpose access LRU: reads and
//! invalidations must not promote entries. A generic LRU (such as `lru::LruCache`) would add allocations and
//! access-order behavior the binary does not have. Requests use the shared executor and owned wire snapshot.
//! Cross-version inferred value names (campaign notice/open/reward, entry/bits) follow the spec explicitly.

use std::ops::Range;

use amdaemon_proto::schema::aime::{
    self as wire, AimeTask, AimeUnitTask, CampaignProgressInfo, ClientAime, LedInfo, LedStatusInfo, LogInfo, StartInfo,
};
use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::shared::ErrorResetType;
use widestring::U16CStr;

use crate::aime_types::{AccessCode, AimeErrorCategory, AimeErrorId, AimeId, AimeOfflineId};
use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, payload_mut};
use crate::received::received;
use crate::request::{Executor, RequestState};
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, DateTime, Error};

#[derive(Debug, Clone, Copy)]
struct MainPayload {
    info: Info<12>,
    time: i64,
}

/// One cached campaign progress value. Terminology is inferred from the later named API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AimeCampaignProgress {
    campaign_id: u32,
    flag: bool,
    value: u32,
}
impl AimeCampaignProgress {
    /// Campaign identity.
    pub fn campaign_id(&self) -> u32 {
        self.campaign_id
    }
    /// Raw published entry flag.
    pub fn entry(&self) -> bool {
        self.flag
    }
    /// Raw published progress bits.
    pub fn bits(&self) -> u32 {
        self.value
    }
}

#[derive(Debug)]
struct CampaignEntry {
    id: AimeId,
    stamp: u64,
    count: u16,
    progresses: [AimeCampaignProgress; 3],
}

#[derive(Debug)]
pub(crate) struct AimeCtrl {
    snapshot: BlockSnapshot,
    main: Executor<MainPayload>,
    units: Vec<Executor<Info<4>>>,
    campaigns: [Option<CampaignEntry>; 8],
    campaign_stamp: u64,
}

impl AimeCtrl {
    pub fn new(_setup: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientAime @ 0xBF0),
            main: Executor::default(),
            units: Vec::new(),
            campaigns: std::array::from_fn(|_| None),
            campaign_stamp: 0,
        }
    }
    fn check_unit(&self, index: usize) -> Result<(), Error> {
        if index < self.units.len() { Ok(()) } else { Err(Error::logic("the Aime unit index is out of range")) }
    }
    fn campaign(&self, id: AimeId) -> Option<&CampaignEntry> {
        self.campaigns.iter().flatten().find(|entry| entry.id == id)
    }
    fn copy_campaign(&mut self, id: AimeId, campaign: wire::ServerCampaignRef<'_>) {
        if !id.valid() {
            return;
        }
        let index = self
            .campaigns
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.id == id))
            .or_else(|| self.campaigns.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                self.campaigns
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.as_ref().map(|entry| entry.stamp))
                    .map_or(0, |(index, _)| index)
            });
        self.campaign_stamp = self.campaign_stamp.wrapping_add(1);
        let entry = self.campaigns[index].get_or_insert_with(|| CampaignEntry {
            id,
            stamp: 0,
            count: 0,
            progresses: [AimeCampaignProgress::default(); 3],
        });
        entry.id = id;
        entry.stamp = self.campaign_stamp;
        entry.count = campaign.progress_count();
        for (target, source) in entry.progresses.iter_mut().zip(campaign.progresses().iter()).take(entry.count as usize)
        {
            *target =
                AimeCampaignProgress { campaign_id: source.campaign_id(), flag: source.flag(), value: source.value() };
        }
    }
}

impl Controller for AimeCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
        let server = received!(io.server, aime);
        self.units.resize_with((server.unit_count() as usize).min(server.units().iter().len()), Executor::default);
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.main.reset();
        for unit in &mut self.units {
            unit.reset();
        }
        let mut block = snapshot_mut!(ClientAime, self.snapshot);
        block.request_mut().generation_mut().set(0).expect("integer field");
        block.request_mut().task_mut().set(0).expect("integer field");
        let mut requests = block.units_mut();
        for index in 0..self.units.len() {
            let Some(mut unit) = requests.get_mut(index) else { break };
            unit.generation_mut().set(0).expect("integer field");
            unit.task_mut().set(0).expect("integer field");
        }
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, aime);
        let mut block = snapshot_mut!(ClientAime, self.snapshot);
        let mut request = block.request_mut();
        if let Some(sent) = self.main.try_send(request.generation(), server.response().generation()) {
            request.clear();
            request.generation_mut().set(sent.generation).expect("integer field");
            request.task_mut().set(sent.request.task).expect("integer field");
            request.info_mut().set(&sent.request.info.info.0).expect("fixed-size payload");
            request.time_mut().set(sent.request.info.time).expect("integer field");
        }
        let mut requests = block.units_mut();
        for (index, executor) in self.units.iter_mut().enumerate() {
            let Some(mut request) = requests.get_mut(index) else { break };
            let Some(unit) = server.units().get(index) else { break };
            if let Some(sent) = executor.try_send(request.generation(), unit.response().generation()) {
                request.generation_mut().set(sent.generation).expect("integer field");
                request.task_mut().set(sent.request.task).expect("integer field");
                request.info_mut().set(&sent.request.info.0).expect("fixed-size payload");
            }
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, aime);
        let generation = snapshot_ref!(ClientAime, self.snapshot).request().generation();
        let response = server.response();
        if let Some(done) = self.main.try_complete(generation, response.generation(), response.succeeded())
            && done.task == AimeTask::CampaignProgress as u32
            && response.succeeded()
        {
            let (info, _) = CampaignProgressInfo::access_prefix(&done.info.info.0).expect("integer payload");
            let id = AimeId(info.aime_id());
            self.copy_campaign(id, server.campaign());
        }
        let block = snapshot_ref!(ClientAime, self.snapshot);
        for ((executor, request), unit) in self.units.iter_mut().zip(block.units().iter()).zip(server.units().iter()) {
            let response = unit.response();
            executor.try_complete(request.generation(), response.generation(), response.succeeded());
        }
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        let server = received!(server, aime);
        let block = snapshot_ref!(ClientAime, self.snapshot);
        self.units
            .iter()
            .zip(block.units().iter())
            .zip(server.units().iter())
            .any(|((executor, request), unit)| executor.is_busy(request.generation(), unit.response().generation()))
    }
}

fn valid_id(id: AimeId) -> Result<(), Error> {
    if id.valid() { Ok(()) } else { Err(Error::logic("the Aime identity is invalid")) }
}
fn unit_view(client: &Client, index: usize) -> Result<wire::ServerAimeUnitRef<'_>, Error> {
    client.controllers.aime.check_unit(index)?;
    received!(client.server(), aime)
        .units()
        .get(index)
        .ok_or_else(|| Error::logic("the published Aime unit index exceeds the wire storage"))
}

impl Client {
    /// Aime card readers, campaign data and play logs.
    pub fn aime(&mut self) -> Aime<'_> {
        Aime { client: self }
    }
}

/// Aime facade. Returned unit/result/error handles are live indexed views, not copies of published data.
#[derive(Debug)]
pub struct Aime<'a> {
    client: &'a mut Client,
}

impl Aime<'_> {
    /// At least one unit executor exists; independent of firmware, DB state and daemon readiness.
    pub fn is_available(&self) -> bool {
        self.unit_count() != 0
    }
    /// Raw published firmware-update flag.
    pub fn is_firm_updating(&self) -> bool {
        received!(self.client.server(), aime).firm().updating()
    }
    /// Raw published firmware progress, without clamping or scaling.
    pub fn firm_update_progress(&self) -> f32 {
        received!(self.client.server(), aime).firm().update_progress()
    }
    /// Raw published database-alive flag.
    pub fn is_db_alive(&self) -> bool {
        received!(self.client.server(), aime).db_alive()
    }
    /// Executor count last refreshed on readiness, not a fresh read of the wire count.
    pub fn unit_count(&self) -> usize {
        self.client.controllers.aime.units.len()
    }
    /// Live mutable unit view. Invalid-index Logic fallback in native code is a handle indexed by FFFFFFFF.
    pub fn unit(&mut self, index: usize) -> AimeUnit<'_> {
        let index = crate::error::or(self.client.controllers.aime.check_unit(index).map(|()| index), usize::MAX);
        AimeUnit { client: self.client, index }
    }

    pub fn try_unit(&mut self, index: usize) -> Result<AimeUnit<'_>, Error> {
        self.client.controllers.aime.check_unit(index)?;
        Ok(AimeUnit { client: self.client, index })
    }
    /// Const/live result view for one unit. Invalid-index Logic fallback is the invalid indexed view.
    pub fn result(&self, index: usize) -> AimeResult<'_> {
        let index = crate::error::or(self.client.controllers.aime.check_unit(index).map(|()| index), usize::MAX);
        AimeResult { client: self.client, index }
    }

    pub fn try_result(&self, index: usize) -> Result<AimeResult<'_>, Error> {
        self.client.controllers.aime.check_unit(index)?;
        Ok(AimeResult { client: self.client, index })
    }
    /// Const/live error view for one unit. Invalid-index Logic fallback is the invalid indexed view.
    pub fn error_info(&self, index: usize) -> AimeErrorInfo<'_> {
        let index = crate::error::or(self.client.controllers.aime.check_unit(index).map(|()| index), usize::MAX);
        AimeErrorInfo { client: self.client, index }
    }

    pub fn try_error_info(&self, index: usize) -> Result<AimeErrorInfo<'_>, Error> {
        self.client.controllers.aime.check_unit(index)?;
        Ok(AimeErrorInfo { client: self.client, index })
    }
    /// Queues a play log using saturated published game-cost × count. Logic fallback is an empty state.
    /// Validation order: cost index, nonzero count, then the credit-based log validation.
    pub fn send_log(
        &mut self,
        id: AimeId,
        status: u32,
        cost_index: usize,
        cost_count: u32,
        time: DateTime,
        is_utc: bool,
    ) -> RequestState {
        crate::error::or(self.try_send_log(id, status, cost_index, cost_count, time, is_utc), RequestState::empty())
    }

    pub fn try_send_log(
        &mut self,
        id: AimeId,
        status: u32,
        cost_index: usize,
        cost_count: u32,
        time: DateTime,
        is_utc: bool,
    ) -> Result<RequestState, Error> {
        if cost_index >= 8 {
            return Err(Error::logic("the game-cost index is out of range"));
        }
        if cost_count == 0 {
            return Err(Error::logic("the game-cost count is zero"));
        }
        let cost = received!(self.client.server(), credit)
            .config()
            .game_cost()
            .get(cost_index)
            .expect("eight game-cost entries");
        let credit = if cost <= i32::MAX as u32 / cost_count { cost * cost_count } else { i32::MAX as u32 };
        self.try_send_log_with_credit(id, status, credit, time, is_utc)
    }
    /// Queues a play log. Validates id, status<=3, credit<=7FFFFFFF, then silently refuses with an empty
    /// state if no units exist. No firmware, DB, busy or queue-idle gate. Logic fallback is an empty state;
    /// a failed native local-to-UTC conversion instead falls back to the supplied time.
    pub fn send_log_with_credit(
        &mut self,
        id: AimeId,
        status: u32,
        credit: u32,
        time: DateTime,
        is_utc: bool,
    ) -> RequestState {
        crate::error::or(self.try_send_log_with_credit(id, status, credit, time, is_utc), RequestState::empty())
    }

    pub fn try_send_log_with_credit(
        &mut self,
        id: AimeId,
        status: u32,
        credit: u32,
        time: DateTime,
        is_utc: bool,
    ) -> Result<RequestState, Error> {
        valid_id(id)?;
        if status > 3 {
            return Err(Error::logic("the Aime log status is invalid"));
        }
        if credit > i32::MAX as u32 {
            return Err(Error::logic("the Aime log credit is out of range"));
        }
        if !self.is_available() {
            return Ok(RequestState::empty());
        }
        let time = if is_utc { time } else { time.local_to_utc(self.client.clock()) };
        let mut info = Info::default();
        let mut payload = payload_mut!(LogInfo, info);
        payload.aime_id_mut().set(id.0).expect("integer field");
        payload.status_mut().set(status).expect("integer field");
        payload.credit_mut().set(credit).expect("integer field");
        Ok(self
            .client
            .controllers
            .aime
            .main
            .enqueue(AimeTask::Log as u32, MainPayload { info, time: time.micros() as i64 }))
    }
    /// Raw published campaign info count, without an availability gate.
    pub fn campaign_info_count(&self) -> usize {
        received!(self.client.server(), aime).campaign().info_count() as usize
    }
    /// Live published campaign info. Out-of-range Logic fallback is an all-zero campaign info.
    pub fn campaign_info(&self, index: usize) -> AimeCampaignInfo<'_> {
        crate::error::or(
            self.try_campaign_info(index),
            AimeCampaignInfo {
                data: wire::AimeCampaignInfo::access_prefix(crate::zero::block()).expect("zero block").0,
            },
        )
    }

    pub fn try_campaign_info(&self, index: usize) -> Result<AimeCampaignInfo<'_>, Error> {
        let campaign = received!(self.client.server(), aime).campaign();
        if index >= campaign.info_count() as usize {
            return Err(Error::logic("the campaign info index is out of range"));
        }
        let data = campaign
            .infos()
            .get(index)
            .ok_or_else(|| Error::logic("the campaign info index exceeds the wire storage"))?;
        Ok(AimeCampaignInfo { data })
    }
    /// Queues a progress query and immediately clears an existing cached count without changing its age/data.
    /// Missing entries are inserted only on successful completion. Invalid-id Logic fallback is an empty state.
    pub fn request_campaign_progress(&mut self, id: AimeId) -> RequestState {
        crate::error::or(self.try_request_campaign_progress(id), RequestState::empty())
    }

    pub fn try_request_campaign_progress(&mut self, id: AimeId) -> Result<RequestState, Error> {
        valid_id(id)?;
        if !self.is_available() {
            return Ok(RequestState::empty());
        }
        let ctrl = &mut self.client.controllers.aime;
        let mut info = Info::default();
        payload_mut!(CampaignProgressInfo, info).aime_id_mut().set(id.0).expect("integer field");
        let state = ctrl.main.enqueue(AimeTask::CampaignProgress as u32, MainPayload { info, time: 0 });
        if let Some(entry) = ctrl.campaigns.iter_mut().flatten().find(|entry| entry.id == id) {
            entry.count = 0;
        }
        Ok(state)
    }
    /// Cached count for this identity (zero if absent); reads do not refresh eviction age. Logic fallback zero.
    pub fn campaign_progress_count(&self, id: AimeId) -> usize {
        crate::error::or(self.try_campaign_progress_count(id), 0)
    }

    pub fn try_campaign_progress_count(&self, id: AimeId) -> Result<usize, Error> {
        valid_id(id)?;
        Ok(self.client.controllers.aime.campaign(id).map_or(0, |entry| entry.count as usize))
    }
    /// Cached progress reference, never the shared last-query slot. Logic fallback is all-zero progress.
    pub fn campaign_progress(&self, id: AimeId, index: usize) -> &AimeCampaignProgress {
        crate::error::or(
            self.try_campaign_progress(id, index),
            &AimeCampaignProgress { campaign_id: 0, flag: false, value: 0 },
        )
    }

    pub fn try_campaign_progress(&self, id: AimeId, index: usize) -> Result<&AimeCampaignProgress, Error> {
        valid_id(id)?;
        self.client
            .controllers
            .aime
            .campaign(id)
            .filter(|entry| index < entry.count as usize)
            .and_then(|entry| entry.progresses.get(index))
            .ok_or_else(|| Error::logic("the campaign progress index is out of range"))
    }
}

/// Borrowed campaign info. Date/time and entry/bits terminology follows the later named facade (inference).
#[derive(Debug)]
pub struct AimeCampaignInfo<'a> {
    data: wire::AimeCampaignInfoRef<'a>,
}
impl AimeCampaignInfo<'_> {
    /// Campaign identity.
    pub fn campaign_id(&self) -> u32 {
        self.data.campaign_id()
    }
    /// Borrowed UTF-16 name in ServerData.
    pub fn name(&self) -> &U16CStr {
        self.data.name()
    }
    /// First raw timestamp interpreted as notice time.
    pub fn notice_time(&self) -> DateTime {
        DateTime::from_micros(self.data.times().get(0).expect("five timestamps") as u64)
    }
    /// Raw timestamps 1 and 2, interpreted as opening range, without normalization.
    pub fn open_time_range(&self) -> Range<DateTime> {
        DateTime::from_micros(self.data.times().get(1).expect("five timestamps") as u64)
            ..DateTime::from_micros(self.data.times().get(2).expect("five timestamps") as u64)
    }
    /// Raw timestamps 3 and 4, interpreted as reward range, without normalization.
    pub fn reward_time_range(&self) -> Range<DateTime> {
        DateTime::from_micros(self.data.times().get(3).expect("five timestamps") as u64)
            ..DateTime::from_micros(self.data.times().get(4).expect("five timestamps") as u64)
    }
}

/// Live unit view. Every fallible unit method checks the executor count, as the original does.
#[derive(Debug)]
pub struct AimeUnit<'a> {
    client: &'a mut Client,
    index: usize,
}
impl AimeUnit<'_> {
    /// Reader can start: firmware idle, not busy, not in use by an available busy e-money operation.
    /// Invalid-index Logic fallback is false; local queue/result/error/DB state are not gates.
    pub fn can_start(&self) -> bool {
        crate::error::or(self.try_can_start(), false)
    }

    pub fn try_can_start(&self) -> Result<bool, Error> {
        let unit = unit_view(self.client, self.index)?;
        if received!(self.client.server(), aime).firm().updating() || unit.busy() {
            return Ok(false);
        }
        let emoney = received!(self.client.server(), emoney);
        Ok(!(emoney.available() && emoney.aime_unit_index() as usize == self.index && emoney.operation().busy()))
    }
    fn execute(&mut self, task: AimeUnitTask, info: Info<4>) -> Result<bool, Error> {
        let unit = self.index;
        let state = self.client.controllers.aime.units[unit].enqueue(task as u32, info);
        self.client.execute_blocking(ControllerId::Aime, state, |controllers| &mut controllers.aime.units[unit])
    }
    /// Starts command 0/1 if can_start. Waits only for task acknowledgment, not a completed scan.
    /// Invalid index/command Logic or daemon-not-ready Operation fallback is false.
    pub fn start(&mut self, command: u32) -> bool {
        crate::error::or(self.try_start(command), false)
    }

    pub fn try_start(&mut self, command: u32) -> Result<bool, Error> {
        self.client.controllers.aime.check_unit(self.index)?;
        if command > 1 {
            return Err(Error::logic("the Aime scan command is invalid"));
        }
        if !self.try_can_start()? {
            return Ok(false);
        }
        let mut info = Info::default();
        payload_mut!(StartInfo, info).command_mut().set(command).expect("integer field");
        self.execute(AimeUnitTask::Start, info)
    }
    /// Cancels only when firmware idle and the published unit is busy. Waits for acknowledgment.
    /// Invalid-index Logic or daemon-not-ready Operation fallback is false.
    pub fn cancel(&mut self) -> bool {
        crate::error::or(self.try_cancel(), false)
    }

    pub fn try_cancel(&mut self) -> Result<bool, Error> {
        let busy = unit_view(self.client, self.index)?.busy();
        if received!(self.client.server(), aime).firm().updating() || !busy {
            return Ok(false);
        }
        self.execute(AimeUnitTask::Cancel, Info::default())
    }
    /// Raw unit busy flag, excluding local queued work. Invalid-index Logic fallback false.
    pub fn is_busy(&self) -> bool {
        crate::error::or(self.try_is_busy(), false)
    }

    pub fn try_is_busy(&self) -> Result<bool, Error> {
        Ok(unit_view(self.client, self.index)?.busy())
    }
    /// Raw last command, even when not busy. Invalid-index Logic fallback zero.
    pub fn busy_command(&self) -> u32 {
        crate::error::or(self.try_busy_command(), 0)
    }

    pub fn try_busy_command(&self) -> Result<u32, Error> {
        Ok(unit_view(self.client, self.index)?.busy_command())
    }
    /// Whether the raw confirmation value is nonzero. Invalid-index Logic fallback false.
    pub fn has_confirm(&self) -> bool {
        crate::error::or(self.try_has_confirm(), false)
    }

    pub fn try_has_confirm(&self) -> Result<bool, Error> {
        Ok(self.try_confirm()? != 0)
    }
    /// Raw confirmation value. Invalid-index Logic fallback zero.
    pub fn confirm(&self) -> u32 {
        crate::error::or(self.try_confirm(), 0)
    }

    pub fn try_confirm(&self) -> Result<u32, Error> {
        Ok(unit_view(self.client, self.index)?.confirm() as u32)
    }
    /// Accepts confirmation without any firmware/busy/question gate. Waits for task acknowledgment.
    /// Invalid-index Logic or daemon-not-ready Operation fallback is false.
    pub fn accept_confirm(&mut self) -> bool {
        crate::error::or(self.try_accept_confirm(), false)
    }

    pub fn try_accept_confirm(&mut self) -> Result<bool, Error> {
        self.client.controllers.aime.check_unit(self.index)?;
        self.execute(AimeUnitTask::Confirm, Info::default())
    }
    /// Result validity only. Invalid-index Logic fallback false.
    pub fn has_result(&self) -> bool {
        crate::error::or(self.try_has_result(), false)
    }

    pub fn try_has_result(&self) -> Result<bool, Error> {
        self.result().try_valid()
    }
    /// Live indexed result view, regardless of validity.
    pub fn result(&self) -> AimeResult<'_> {
        AimeResult { client: self.client, index: self.index }
    }
    /// Error-id presence only. Invalid-index Logic fallback false.
    pub fn has_error(&self) -> bool {
        crate::error::or(self.try_has_error(), false)
    }

    pub fn try_has_error(&self) -> Result<bool, Error> {
        self.error_info().try_has_error()
    }
    /// Live indexed error view, regardless of validity.
    pub fn error_info(&self) -> AimeErrorInfo<'_> {
        AimeErrorInfo { client: self.client, index: self.index }
    }
    /// Raw published LED pattern, independent of the most recent RGB command. Logic fallback zero.
    pub fn led_status(&self) -> u32 {
        crate::error::or(self.try_led_status(), 0)
    }

    pub fn try_led_status(&self) -> Result<u32, Error> {
        Ok(unit_view(self.client, self.index)?.led_status() as u32)
    }
    /// Selects status 0..4 while firmware idle; busy is not a gate. Waits for acknowledgment.
    /// Invalid index/status Logic or daemon-not-ready Operation fallback is false.
    pub fn set_led_status(&mut self, status: u32) -> bool {
        crate::error::or(self.try_set_led_status(status), false)
    }

    pub fn try_set_led_status(&mut self, status: u32) -> Result<bool, Error> {
        self.client.controllers.aime.check_unit(self.index)?;
        if status > 4 {
            return Err(Error::logic("the Aime LED status is invalid"));
        }
        if received!(self.client.server(), aime).firm().updating() {
            return Ok(false);
        }
        let mut info = Info::default();
        payload_mut!(LedStatusInfo, info).status_mut().set(status).expect("integer field");
        self.execute(AimeUnitTask::LedStatus, info)
    }
    /// Sends on/off RGB bytes while firmware idle. Waits for acknowledgment, not hardware delivery.
    /// Invalid-index Logic or daemon-not-ready Operation fallback is false.
    pub fn set_led(&mut self, red: bool, green: bool, blue: bool) -> bool {
        crate::error::or(self.try_set_led(red, green, blue), false)
    }

    pub fn try_set_led(&mut self, red: bool, green: bool, blue: bool) -> Result<bool, Error> {
        self.client.controllers.aime.check_unit(self.index)?;
        if received!(self.client.server(), aime).firm().updating() {
            return Ok(false);
        }
        let mut info = Info::default();
        let mut payload = payload_mut!(LedInfo, info);
        payload.red_mut().set(red as u8).expect("integer field");
        payload.green_mut().set(green as u8).expect("integer field");
        payload.blue_mut().set(blue as u8).expect("integer field");
        self.execute(AimeUnitTask::Led, info)
    }
}

/// Live result view with the distinct native per-field gates, not a unified successful-card predicate.
#[derive(Debug)]
pub struct AimeResult<'a> {
    client: &'a Client,
    index: usize,
}
impl AimeResult<'_> {
    fn data(&self) -> Result<wire::AimeUnitResultRef<'_>, Error> {
        Ok(unit_view(self.client, self.index)?.result())
    }
    /// Raw result validity. Invalid-index Logic fallback false.
    pub fn valid(&self) -> bool {
        crate::error::or(self.try_valid(), false)
    }

    pub fn try_valid(&self) -> Result<bool, Error> {
        Ok(self.data()?.valid())
    }
    /// Valid result and detected reader. Invalid-index Logic fallback false.
    pub fn is_reader_detected(&self) -> bool {
        crate::error::or(self.try_is_reader_detected(), false)
    }

    pub fn try_is_reader_detected(&self) -> Result<bool, Error> {
        let r = self.data()?;
        Ok(r.valid() && r.reader_detected())
    }
    /// Borrowed hardware version when valid and reader detected, else empty. Invalid-index Logic fallback null.
    pub fn hard_version(&self) -> &U16CStr {
        crate::error::or(self.try_hard_version(), widestring::u16cstr!(""))
    }

    pub fn try_hard_version(&self) -> Result<&U16CStr, Error> {
        let r = self.data()?;
        Ok(if r.valid() && r.reader_detected() { r.hard_version() } else { <&U16CStr>::default() })
    }
    /// Borrowed firmware version when valid and reader detected, else empty. Invalid-index Logic fallback null.
    pub fn firm_version(&self) -> &U16CStr {
        crate::error::or(self.try_firm_version(), widestring::u16cstr!(""))
    }

    pub fn try_firm_version(&self) -> Result<&U16CStr, Error> {
        let r = self.data()?;
        Ok(if r.valid() && r.reader_detected() { r.firm_version() } else { <&U16CStr>::default() })
    }
    /// Raw offline id when result valid, else zero17. Invalid-index Logic fallback zero17.
    pub fn offline_id(&self) -> AimeOfflineId {
        crate::error::or(self.try_offline_id(), AimeOfflineId([0; 17]))
    }

    pub fn try_offline_id(&self) -> Result<AimeOfflineId, Error> {
        let r = self.data()?;
        Ok(if r.valid() { AimeOfflineId(*r.offline_id()) } else { AimeOfflineId::NONE })
    }
    /// Valid result, valid offline id and published mobile flag. Invalid-index Logic fallback false.
    pub fn is_mobile(&self) -> bool {
        crate::error::or(self.try_is_mobile(), false)
    }

    pub fn try_is_mobile(&self) -> Result<bool, Error> {
        let r = self.data()?;
        Ok(r.valid() && AimeOfflineId(*r.offline_id()).valid() && r.mobile())
    }
    /// Raw access-code bytes when valid (without BCD validation), else FF×10. Logic fallback FF×10.
    pub fn access_code(&self) -> AccessCode {
        crate::error::or(self.try_access_code(), AccessCode([0xFF; 10]))
    }

    pub fn try_access_code(&self) -> Result<AccessCode, Error> {
        let r = self.data()?;
        Ok(if r.valid() { AccessCode(*r.access_code()) } else { AccessCode::INVALID })
    }
    /// Valid result and valid id yield the published id, otherwise FFFFFFFF. Logic fallback FFFFFFFF.
    pub fn aime_id(&self) -> AimeId {
        crate::error::or(self.try_aime_id(), AimeId(u32::MAX))
    }

    pub fn try_aime_id(&self) -> Result<AimeId, Error> {
        let r = self.data()?;
        let id = AimeId(r.aime_id());
        Ok(if r.valid() && id.valid() { id } else { AimeId::INVALID })
    }
    /// Valid result, valid id and raw SEGA registration flag. Invalid-index Logic fallback false.
    pub fn is_sega_id_registered(&self) -> bool {
        crate::error::or(self.try_is_sega_id_registered(), false)
    }

    pub fn try_is_sega_id_registered(&self) -> Result<bool, Error> {
        let r = self.data()?;
        Ok(r.valid() && AimeId(r.aime_id()).valid() && r.sega_id_registered())
    }
    /// Borrowed nonempty auth key only for a registered valid result/id. Logic fallback null.
    pub fn sega_id_auth_key(&self) -> Option<&U16CStr> {
        crate::error::or(self.try_sega_id_auth_key(), None)
    }

    pub fn try_sega_id_auth_key(&self) -> Result<Option<&U16CStr>, Error> {
        if !self.try_is_sega_id_registered()? {
            return Ok(None);
        }
        let r = self.data()?;
        Ok((r.valid() && !r.sega_id_auth_key().is_empty()).then(|| r.sega_id_auth_key()))
    }
    /// Raw count for registered result, otherwise zero, without clamping to two. Logic fallback zero.
    pub fn related_aime_id_count(&self) -> usize {
        crate::error::or(self.try_related_aime_id_count(), 0)
    }

    pub fn try_related_aime_id_count(&self) -> Result<usize, Error> {
        if !self.try_is_sega_id_registered()? {
            return Ok(0);
        }
        Ok(self.data()?.related_aime_id_count() as usize)
    }
    /// Raw related id without per-id validity check. Missing registration/index is Logic; fallback FFFFFFFF.
    pub fn related_aime_id(&self, index: usize) -> AimeId {
        crate::error::or(self.try_related_aime_id(index), AimeId(u32::MAX))
    }

    pub fn try_related_aime_id(&self, index: usize) -> Result<AimeId, Error> {
        if !self.try_is_sega_id_registered()? {
            return Err(Error::logic("the related Aime identity index is out of range"));
        }
        let r = self.data()?;
        if index >= r.related_aime_id_count() as usize {
            return Err(Error::logic("the related Aime identity index is out of range"));
        }
        r.related_aime_ids()
            .get(index)
            .map(AimeId)
            .ok_or_else(|| Error::logic("the related identity index exceeds the wire storage"))
    }
}

/// Live error view. No method requires a valid result or a busy unit.
#[derive(Debug)]
pub struct AimeErrorInfo<'a> {
    client: &'a Client,
    index: usize,
}
impl AimeErrorInfo<'_> {
    fn data(&self) -> Result<wire::AimeUnitErrorRef<'_>, Error> {
        Ok(unit_view(self.client, self.index)?.error())
    }
    /// Generic published error fields for the native API's base-error facade.
    pub fn base(&self) -> crate::error_ctrl::ErrorInfo<'_> {
        crate::error::or(self.try_base(), crate::error_ctrl::ErrorInfo::none())
    }

    pub fn try_base(&self) -> Result<crate::error_ctrl::ErrorInfo<'_>, Error> {
        Ok(crate::error_ctrl::ErrorInfo::from_data(self.data()?.data()))
    }
    /// Raw published error id. Invalid-index Logic fallback zero.
    pub fn id(&self) -> AimeErrorId {
        crate::error::or(self.try_id(), AimeErrorId(0))
    }

    pub fn try_id(&self) -> Result<AimeErrorId, Error> {
        Ok(AimeErrorId(self.data()?.id()))
    }
    /// Published category, NOT the mapping recomputed from id. Invalid-index Logic fallback None.
    pub fn category(&self) -> AimeErrorCategory {
        crate::error::or(self.try_category(), AimeErrorCategory::None)
    }

    pub fn try_category(&self) -> Result<AimeErrorCategory, Error> {
        Ok(match self.data()?.category() as u32 {
            0 => AimeErrorCategory::None,
            1 => AimeErrorCategory::Warning,
            2 => AimeErrorCategory::Network,
            3 => AimeErrorCategory::Fatal,
            _ => AimeErrorCategory::Unknown,
        })
    }
    /// Error-id nonzero, independently of number/category/result/busy. Invalid-index Logic fallback false.
    pub fn has_error(&self) -> bool {
        crate::error::or(self.try_has_error(), false)
    }

    pub fn try_has_error(&self) -> Result<bool, Error> {
        Ok(self.data()?.id() != 0)
    }
    /// Published number only when id!=0, else zero. Invalid-index Logic fallback zero.
    pub fn number(&self) -> u16 {
        crate::error::or(self.try_number(), 0)
    }

    pub fn try_number(&self) -> Result<u16, Error> {
        let e = self.data()?;
        Ok(if e.id() != 0 { e.data().number() } else { 0 })
    }
    /// One-based unit index if an error exists and at least two executors exist, else zero. Logic fallback zero.
    pub fn unit_no(&self) -> usize {
        crate::error::or(self.try_unit_no(), 0)
    }

    pub fn try_unit_no(&self) -> Result<usize, Error> {
        Ok(if self.try_has_error()? && self.client.controllers.aime.units.len() >= 2 { self.index + 1 } else { 0 })
    }
    /// Borrowed published message even without an error. Invalid-index Logic fallback empty.
    pub fn message(&self) -> &U16CStr {
        crate::error::or(self.try_message(), widestring::u16cstr!(""))
    }

    pub fn try_message(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.data().message())
    }
    /// Raw reset type even without an error. Invalid-index Logic fallback zero/None.
    pub fn reset_type(&self) -> ErrorResetType {
        crate::error::or(self.try_reset_type(), ErrorResetType::None)
    }

    pub fn try_reset_type(&self) -> Result<ErrorResetType, Error> {
        Ok(self.data()?.data().reset_type())
    }
    /// Published timestamp even without an error. Invalid-index Logic fallback zero time.
    pub fn time(&self) -> DateTime {
        crate::error::or(self.try_time(), DateTime::default())
    }

    pub fn try_time(&self) -> Result<DateTime, Error> {
        Ok(DateTime::from_micros(self.data()?.data().time() as u64))
    }
}
