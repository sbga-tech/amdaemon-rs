//! `Backup` / `ctrl::BackupCtrl`: game records kept in the daemon's NVRAM (`spec/client/core.md` §6).
//!
//! The game describes its records once (`setup_records`); the daemon loads them from NVRAM into the protected
//! shared memory and the client copies them into the game's buffers when the Setup completes. Saving queues the
//! record indices; the client copies the game's buffers into the protected memory at the moment the Write request
//! goes on the wire, and the daemon persists them. The game's buffers are reached through [`RecordBuffers`], so
//! the copies happen exactly at those two moments.

use amdaemon_proto::schema::backup::{
    BackupDevice, BackupRecordStatus, BackupTask, ClientBackup, MAX_RECORDS, SetupInfo, WriteInfo,
};
use amdaemon_proto::transport::BackupMemory;
use widestring::U16Str;

use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::payload::{Info, payload_mut};
use crate::received::received;
use crate::request::{Executor, Queued, RequestState};
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};

/// `ClientData` offset of the Backup block.
const CLIENT_OFFSET: usize = 0;
/// A Backup request's info union.
type BackupInfo = Info<0x210>;

/// One record of a Setup: its size and NVRAM device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupRecord {
    /// Payload size in bytes; must not be zero.
    pub size: u32,
    /// NVRAM device.
    pub device: BackupDevice,
}

/// Where the game keeps its records. The client copies into and out of it at the two moments the original reads
/// and writes the game's record memory: [`load`](Self::load) when a Setup completes, [`save`](Self::save) when a
/// Write goes on the wire.
pub trait RecordBuffers: std::fmt::Debug {
    /// Stores the loaded content of record `index` (its `size` bytes; zeroes when the daemon's copy was unreadable).
    fn load(&mut self, index: usize, data: &[u8]);
    /// Fills `out` (the record's `size` bytes) with the content of record `index` to save.
    fn save(&self, index: usize, out: &mut [u8]);
}

/// Records of the latest Setup with the buffers they load into and save from.
#[derive(Debug)]
struct Records {
    descriptors: Vec<BackupRecord>,
    buffers: Box<dyn RecordBuffers>,
}

#[derive(Debug)]
enum Param {
    Setup(Records),
    Write(Vec<u32>),
}

#[derive(Debug)]
struct Request {
    info: Box<BackupInfo>,
    param: Param,
}

const INTEGER: &str = "an integer accepts every value";

impl Request {
    fn setup(records: Records, game_id: [u16; 5]) -> Self {
        let mut info = Box::<BackupInfo>::default();
        let mut setup = payload_mut!(SetupInfo, info);
        setup.game_id_mut().copy_from(&game_id).expect("five units fill the game id");
        setup.record_count_mut().set(records.descriptors.len() as u32).expect(INTEGER);
        let mut slots = setup.records_mut();
        for (i, record) in records.descriptors.iter().enumerate() {
            let mut slot = slots.get_mut(i).expect("at most MAX_RECORDS records");
            slot.device_mut().set(record.device as u32).expect(INTEGER);
            slot.size_mut().set(record.size).expect(INTEGER);
        }
        Self { info, param: Param::Setup(records) }
    }

    fn write(indices: Vec<u32>) -> Self {
        let mut request = Self { info: Box::default(), param: Param::Write(Vec::new()) };
        request.set_indices(indices);
        request
    }

    fn set_indices(&mut self, indices: Vec<u32>) {
        *self.info = BackupInfo::default();
        let mut write = payload_mut!(WriteInfo, self.info);
        write.record_index_count_mut().set(indices.len() as u32).expect(INTEGER);
        let mut slots = write.record_indices_mut();
        for (i, &index) in indices.iter().enumerate() {
            slots.set(i, index).expect("at most MAX_RECORDS indices");
        }
        self.param = Param::Write(indices);
    }
}

/// `ctrl::BackupCtrl`.
#[derive(Debug)]
pub(crate) struct BackupCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Request>,
    memory: Box<dyn BackupMemory>,
    relation_index: Option<u32>,
    asynchronous: bool,
    execute_save_scope: bool,
    statuses: [BackupRecordStatus; MAX_RECORDS],
    setup_succeeded: bool,
    active: Option<Records>,
}

impl BackupCtrl {
    pub fn new(setup: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientBackup @ CLIENT_OFFSET),
            executor: Executor::default(),
            memory: setup.backup.take().expect("the transport's Backup object goes to the one Backup controller"),
            relation_index: setup.relation_index,
            asynchronous: false,
            execute_save_scope: false,
            statuses: [BackupRecordStatus::Valid; MAX_RECORDS],
            setup_succeeded: false,
            active: None,
        }
    }

    fn request_generation(&self) -> u32 {
        snapshot_ref!(ClientBackup, self.snapshot).generation()
    }

    fn task_of(request: &Queued<Request>) -> BackupTask {
        match request.info.param {
            Param::Setup(_) => BackupTask::Setup,
            Param::Write(_) => BackupTask::Write,
        }
    }

    fn has_task(&self, task: BackupTask) -> bool {
        self.executor.pending().iter().chain(self.executor.in_flight()).any(|request| Self::task_of(request) == task)
    }

    /// `setupRecords` (`0x5D2490`).
    pub fn setup_records(
        &mut self,
        records: &[BackupRecord],
        buffers: Box<dyn RecordBuffers>,
        game_id: Option<&U16Str>,
    ) -> Result<RequestState, Error> {
        if records.len() > MAX_RECORDS {
            return Err(Error::logic(format!("{} backup records are more than {MAX_RECORDS}", records.len())));
        }
        let mut id = [0u16; 5];
        if let Some(game_id) = game_id {
            if game_id.len() != 4 {
                return Err(Error::logic("the backup game id must be 4 characters"));
            }
            id[..4].copy_from_slice(game_id.as_slice());
        }
        if let Some(index) = records.iter().position(|record| record.size == 0) {
            return Err(Error::logic(format!("backup record {index} has no size")));
        }
        if self.has_task(BackupTask::Write) {
            return Ok(RequestState::empty());
        }
        self.setup_succeeded = false;
        self.active = None;
        let request = Request::setup(Records { descriptors: records.to_vec(), buffers }, id);
        if let Some(queued) =
            self.executor.pending_mut().iter_mut().find(|queued| matches!(queued.info.param, Param::Setup(_)))
        {
            queued.info = request;
            return Ok(queued.state());
        }
        Ok(self.executor.enqueue(BackupTask::Setup as u32, request))
    }

    /// Queues a Write of `indices` (`0x5D3D50`), merged into a queued Write.
    pub fn save_records(&mut self, indices: &[usize]) -> Result<RequestState, Error> {
        if !self.setup_succeeded {
            return Err(Error::operation("backup records are not set up"));
        }
        let count = self.record_count();
        if let Some(&index) = indices.iter().find(|&&index| index >= count) {
            return Err(Error::logic(format!("backup record index {index} is out of range")));
        }
        // Validated against the record count (at most 64), so every index fits the wire's `u32`.
        let indices = indices.iter().map(|&index| index as u32);
        if self.has_task(BackupTask::Setup) {
            return Ok(RequestState::empty());
        }
        if let Some(queued) =
            self.executor.pending_mut().iter_mut().find(|queued| matches!(queued.info.param, Param::Write(_)))
        {
            let Param::Write(existing) = &queued.info.param else { unreachable!("matched a Write") };
            let mut merged = existing.clone();
            for index in indices {
                if !merged.contains(&index) {
                    merged.push(index);
                }
            }
            if merged.len() > MAX_RECORDS {
                return Err(Error::logic("there are too many records for saving"));
            }
            queued.info.set_indices(merged);
            return Ok(queued.state());
        }
        let mut unique = Vec::with_capacity(indices.len());
        for index in indices {
            if !unique.contains(&index) {
                unique.push(index);
            }
        }
        if unique.len() > MAX_RECORDS {
            return Err(Error::logic("there are too many records for saving"));
        }
        Ok(self.executor.enqueue(BackupTask::Write as u32, Request::write(unique)))
    }

    /// `saveAllRecords` (`0x5D2DC0`).
    pub fn save_all_records(&mut self) -> Result<RequestState, Error> {
        if !self.setup_succeeded {
            return Err(Error::operation("backup records are not set up"));
        }
        let all: Vec<usize> = (0..self.record_count()).collect();
        self.save_records(&all)
    }

    /// The Write an `executeSave` waits for: the queued Write, else the one on the wire (`0x5D34F0`).
    pub fn current_write(&self) -> RequestState {
        self.executor
            .pending()
            .iter()
            .find(|request| Self::task_of(request) == BackupTask::Write)
            .or_else(|| self.executor.in_flight().filter(|request| Self::task_of(request) == BackupTask::Write))
            .map_or_else(RequestState::empty, Queued::state)
    }

    pub fn set_execute_save_scope(&mut self, active: bool) {
        self.execute_save_scope = active;
    }

    pub fn is_async(&self) -> bool {
        self.asynchronous
    }

    pub fn set_async(&mut self, asynchronous: bool) {
        self.asynchronous = asynchronous;
    }

    /// Requests are queued, on the wire, or unanswered (`0x5D1F90`), independent of the async mode.
    pub fn is_busy(&self, io_response_generation: u32) -> bool {
        self.executor.is_busy(self.request_generation(), io_response_generation)
    }

    pub fn is_setup_succeeded(&self) -> bool {
        self.setup_succeeded
    }

    /// Records of the latest successful Setup (`0x5D2000`).
    pub fn record_count(&self) -> usize {
        self.active.as_ref().map_or(0, |records| records.descriptors.len())
    }

    /// Load status of record `index` cached at Setup completion (`0x5D2A40`).
    pub fn record_status(&self, index: usize) -> Result<BackupRecordStatus, Error> {
        if !self.setup_succeeded {
            return Err(Error::operation("backup records are not set up"));
        }
        if index >= self.record_count() {
            return Err(Error::logic(format!("backup record index {index} is out of range")));
        }
        Ok(self.statuses[index])
    }

    /// `setupIpc` (`0x5D30B0`): attach the protected memory and load every record into the game's buffers.
    fn load_records(&mut self, records: &mut Records, errors: &mut Vec<Error>) -> bool {
        let Some(index) = self.relation_index else { return false };
        if !self.memory.open(index as i32) {
            return false;
        }
        if self.memory.record_count() as usize != records.descriptors.len() {
            errors.push(Error::runtime("the daemon's backup records do not match the setup"));
            return false;
        }
        for (i, record) in records.descriptors.iter().enumerate() {
            if self.memory.record_size(i as u32) != Some(record.size) {
                errors.push(Error::runtime(format!("the daemon's backup record {i} has another size")));
                return false;
            }
        }
        let mut scratch = Vec::new();
        for (i, record) in records.descriptors.iter().enumerate() {
            scratch.clear();
            scratch.resize(record.size as usize, 0);
            if !self.memory.get_record(i as u32, &mut scratch) {
                scratch.fill(0);
            }
            records.buffers.load(i, &scratch);
        }
        true
    }
}

impl Controller for BackupCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }

    /// `0x5D1EF0`.
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientBackup, self.snapshot);
        block.generation_mut().set(0).expect("an integer accepts every value");
        block.task_mut().set(0).expect("an integer accepts every value");
        self.setup_succeeded = false;
        self.active = None;
    }

    /// `0x5D2290`: promote a queued request; a Write copies the game's buffers into the protected memory first.
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let response_generation = received!(io.server, backup).response().generation();
        let request_generation = self.request_generation();
        if let Some(sent) = self.executor.try_send(request_generation, response_generation) {
            let generation = sent.generation;
            let task = sent.request.task;
            let info = sent.request.info.info.0;
            if let (Param::Write(indices), Some(records)) = (&sent.request.info.param, self.active.as_ref()) {
                let mut scratch = Vec::new();
                for &index in indices {
                    let index = index as usize;
                    if index < records.descriptors.len() && index < self.memory.record_count() as usize {
                        scratch.clear();
                        scratch.resize(records.descriptors[index].size as usize, 0);
                        records.buffers.save(index, &mut scratch);
                        if !self.memory.set_record(index as u32, &scratch) {
                            io.errors.push(Error::runtime(format!("storing backup record {index} failed")));
                        }
                    }
                }
            }
            let mut block = snapshot_mut!(ClientBackup, self.snapshot);
            block.generation_mut().set(generation).expect("an integer accepts every value");
            block.task_mut().set(task).expect("an integer accepts every value");
            block.info_mut().set(&info).expect("the payload has the info length");
        }
        self.snapshot.restore(io.client);
    }

    /// `0x5D2320`: a completed Setup caches the statuses and, when the daemon succeeded, loads the records.
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, backup);
        let response = server.response();
        let Some(done) =
            self.executor.try_complete(self.request_generation(), response.generation(), response.succeeded())
        else {
            return;
        };
        let Param::Setup(mut records) = done.info.param else { return };
        for (status, published) in self.statuses.iter_mut().zip(server.record_status().iter()) {
            *status = published;
        }
        if response.succeeded() && self.load_records(&mut records, io.errors) {
            self.setup_succeeded = true;
            self.active = Some(records);
        }
    }

    /// `0x5D2390`.
    fn keeps_pumping(&self, server: &amdaemon_proto::schema::image::ServerMirror) -> bool {
        if self.execute_save_scope {
            return self.current_write().is_valid();
        }
        let response_generation = received!(server, backup).response().generation();
        !self.asynchronous && self.is_busy(response_generation)
    }
}
