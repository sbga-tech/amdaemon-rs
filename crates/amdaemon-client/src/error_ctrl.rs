//! Fatal-error state and daemon-owned histories (`spec/client/services.md` §3).
//!
//! The current error has an owned wire-format copy: installing the communication error must be visible before
//! another publication. This storage and the generation state machine are specific to the recovered protocol;
//! schema access, UTF-16 and calendar formatting reuse the crate's existing implementations.

use std::fmt;

use amdaemon_proto::schema::error::{ClientError, SetInfo};
use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::shared::{ErrorData, ErrorDataRef};
use widestring::{U16CStr, U16String, u16cstr};
use zerocopy::IntoBytes;

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, payload_mut};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, DateTime, Error};

pub use amdaemon_proto::schema::error::ErrorTimesItem;
pub use amdaemon_proto::schema::shared::ErrorResetType;

/// A borrowed error record, including errors embedded in other facades.
#[derive(Debug, Clone, Copy)]
pub struct ErrorInfo<'a> {
    data: ErrorDataRef<'a>,
}

impl<'a> ErrorInfo<'a> {
    pub(crate) fn none() -> ErrorInfo<'static> {
        ErrorInfo { data: ErrorData::access_prefix(crate::zero::block()).expect("zero block").0 }
    }
    pub(crate) fn from_data(data: ErrorDataRef<'a>) -> Self {
        Self { data }
    }
    /// An error occurred (its number is nonzero).
    pub fn is_valid(&self) -> bool {
        self.number() != 0
    }
    /// Error number.
    pub fn number(&self) -> u16 {
        self.data.number()
    }
    /// Subnumber, suppressed while there is no error.
    pub fn sub_number(&self) -> u16 {
        if self.is_valid() { self.data.sub_number() } else { 0 }
    }
    /// Daemon-localized message, borrowed without transcoding.
    pub fn message(&self) -> &'a U16CStr {
        self.data.message()
    }
    /// The required reset action.
    pub fn reset_type(&self) -> ErrorResetType {
        self.data.reset_type()
    }
    /// Local calendar time of the error.
    pub fn time(&self) -> DateTime {
        DateTime::from_micros(self.data.time() as u64)
    }
    /// Empty if invalid; otherwise at least four zero-padded digits, followed by `-` and at least two
    /// zero-padded subnumber digits when nonzero. Inferred for 2024 from DLL `0x18004FC20`.
    pub fn make_number_string(&self) -> U16String {
        if !self.is_valid() {
            U16String::new()
        } else if self.sub_number() == 0 {
            U16String::from_str(&format!("{:04}", self.number()))
        } else {
            U16String::from_str(&format!("{:04}-{:02}", self.number(), self.sub_number()))
        }
    }
    /// Error display text, preserving the daemon message's UTF-16 units. Inferred from DLL `0x18004FE20`.
    pub fn to_u16string(&self) -> U16String {
        if !self.is_valid() {
            return U16String::new();
        }
        let number = self.make_number_string();
        let suffix = format!(" [{}]", self.time());
        let mut units = Vec::with_capacity(6 + number.len() + 3 + self.message().len() + suffix.len());
        units.extend("ERROR ".encode_utf16());
        units.extend_from_slice(number.as_slice());
        units.extend(" : ".encode_utf16());
        units.extend_from_slice(self.message().as_slice());
        units.extend(suffix.encode_utf16());
        U16String::from_vec(units)
    }
}

impl fmt::Display for ErrorInfo<'_> {
    /// Inferred for the 2024 facade from DLL `0x18004FE20`; invalid errors render as an empty string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_u16string().display().fmt(f)
    }
}

#[derive(Debug)]
pub(crate) struct ErrorCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<4>>,
    current: [u64; 52],
    watchdog_alarm: bool,
}

impl ErrorCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientError @ 0x1A58),
            executor: Executor::default(),
            current: [0; 52],
            watchdog_alarm: false,
        }
    }
    pub fn info(&self) -> ErrorInfo<'_> {
        ErrorInfo::from_data(ErrorData::access(self.current.as_bytes()).expect("the local error is schema-checked"))
    }
    pub fn has_error(&self) -> bool {
        self.info().is_valid()
    }
    pub fn set_watchdog_alarm(&mut self, alarm: bool) {
        self.watchdog_alarm = alarm;
    }
    pub fn install_communication_error(&mut self, time: DateTime) {
        if self.has_error() {
            return;
        }
        self.current.fill(0);
        let mut data = ErrorData::access_mut(self.current.as_mut_bytes()).expect("zeroed local error");
        data.number_mut().set(4102).expect("integer field");
        data.message_mut().set(u16cstr!("Unexpected Game Program Failure")).expect("fixed message fits");
        data.reset_type_mut().set(ErrorResetType::Shutdown).expect("valid reset type");
        data.time_mut().set(time.micros() as i64).expect("integer field");
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientError, self.snapshot).generation()
    }
}

impl Controller for ErrorCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientError, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let generation = self.generation();
        let response = received!(io.server, error).response();
        if let Some(sent) = self.executor.try_send(generation, response.generation()) {
            let mut block = snapshot_mut!(ClientError, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, error);
        let response = server.response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
        // Manager callback 0x562B60 is Process::isExitWatchdog, not the combined killed/watchdog exit predicate.
        let incoming = server.data();
        if !self.watchdog_alarm && (!self.has_error() || incoming.number() == 0) {
            let mut local = ErrorData::access_mut(self.current.as_mut_bytes()).expect("valid local error");
            local.number_mut().set(incoming.number()).expect("integer field");
            local.sub_number_mut().set(incoming.sub_number()).expect("integer field");
            local.message_mut().set(incoming.message()).expect("received message fits the same schema");
            local.reset_type_mut().set(incoming.reset_type()).expect("valid enum");
            local.time_mut().set(incoming.time()).expect("integer field");
        }
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, error).response().generation())
    }
}

/// The fatal-error facade (`amdaemon::Error`), distinct from the library's [`Error`] exception type.
#[derive(Debug)]
pub struct ErrorService<'a> {
    client: &'a mut Client,
}

impl Client {
    /// The current fatal error and error-control operations.
    pub fn error(&mut self) -> ErrorService<'_> {
        ErrorService { client: self }
    }
}

impl ErrorService<'_> {
    /// Current local error, including the immediately installed communication error.
    pub fn info(&self) -> ErrorInfo<'_> {
        self.client.controllers.error.info()
    }
    /// A valid error with reset type 1 or 3.
    pub fn can_reset(&self) -> bool {
        let info = self.info();
        info.is_valid() && matches!(info.reset_type(), ErrorResetType::Any | ErrorResetType::Operation)
    }
    /// Set an error, waiting for completion. Existing errors are not replaced. Original exception-hook
    /// fallback: false for invalid number/subnumber (1..=65535 and 0..=999).
    pub fn set(&mut self, number: u32, sub_number: u32) -> bool {
        crate::error::or(self.try_set(number, sub_number), false)
    }

    pub fn try_set(&mut self, number: u32, sub_number: u32) -> Result<bool, Error> {
        validate_number(number)?;
        if sub_number > 999 {
            return Err(Error::logic("error subnumber is greater than 999"));
        }
        if self.info().is_valid() {
            return Ok(false);
        }
        let mut info = Info::default();
        let mut payload = payload_mut!(SetInfo, info);
        payload.number_mut().set(number as u16).expect("validated error number");
        payload.sub_number_mut().set(sub_number as u16).expect("validated subnumber");
        self.request(1, info)
    }
    /// Reset a resettable error, waiting for completion; the local copy clears only on success.
    pub fn reset(&mut self) -> bool {
        crate::error::or(self.try_reset(), false)
    }

    pub fn try_reset(&mut self) -> Result<bool, Error> {
        if !self.can_reset() {
            return Ok(false);
        }
        let success = self.request(0, Info::default())?;
        if success {
            self.client.controllers.error.current.fill(0);
        }
        Ok(success)
    }
    /// Clear daemon logs with task 2. Blocking behavior inferred from DLL `0x1800A2940`.
    /// Original returning-hook fallback when not ready: false.
    pub fn clear_log(&mut self) -> bool {
        crate::error::or(self.try_clear_log(), false)
    }

    pub fn try_clear_log(&mut self) -> Result<bool, Error> {
        self.request(2, Info::default())
    }
    /// Read-only daemon histories.
    pub fn log(&self) -> ErrorLog<'_> {
        ErrorLog { client: self.client }
    }
    fn request(&mut self, task: u32, info: Info<4>) -> Result<bool, Error> {
        let state = self.client.controllers.error.executor.enqueue(task, info);
        self.client.execute_blocking(ControllerId::Error, state, |c| &mut c.error.executor)
    }
}

fn validate_number(number: u32) -> Result<(), Error> {
    if number == 0 || number > 65535 { Err(Error::logic("error number must be in 1..=65535")) } else { Ok(()) }
}

/// Read-only error log facade. Counts read the published fields (DLL count getters are direct reads).
#[derive(Debug, Clone, Copy)]
pub struct ErrorLog<'a> {
    client: &'a Client,
}

impl ErrorLog<'_> {
    /// Number of history records.
    pub fn history_item_count(&self) -> u32 {
        received!(self.client.server(), error).history().count()
    }
    /// Number of per-number occurrence counters.
    pub fn times_item_count(&self) -> u32 {
        received!(self.client.server(), error).times().count()
    }
    /// Number of system-history records.
    pub fn system_history_item_count(&self) -> u32 {
        received!(self.client.server(), error).system_history().count()
    }
    /// History row. Original returning-hook fallback: the no-error adapter.
    pub fn history_item(&self, index: u32) -> ErrorInfo<'_> {
        crate::error::or(self.try_history_item(index), ErrorInfo::none())
    }

    pub fn try_history_item(&self, index: u32) -> Result<ErrorInfo<'_>, Error> {
        let history = received!(self.client.server(), error).history();
        if index >= history.count() {
            return Err(Error::logic("error history index is out of range"));
        }
        history
            .items()
            .get(index as usize)
            .map(ErrorInfo::from_data)
            .ok_or_else(|| Error::logic("error history index exceeds wire storage"))
    }
    /// Occurrence row. Original returning-hook fallback: a zero counter.
    pub fn times_item(&self, index: u32) -> ErrorTimesItem {
        crate::error::or(self.try_times_item(index), ErrorTimesItem { number: 0, times: 0 })
    }

    pub fn try_times_item(&self, index: u32) -> Result<ErrorTimesItem, Error> {
        let times = received!(self.client.server(), error).times();
        if index >= times.count() {
            return Err(Error::logic("error times index is out of range"));
        }
        times
            .items()
            .get(index as usize)
            .map(|item| item.copy_into())
            .ok_or_else(|| Error::logic("error times index exceeds wire storage"))
    }
    /// First counter for `number`; a missing number yields the zero counter without an error.
    /// Invalid-number returning-hook fallback: the same zero counter.
    pub fn find_times_item(&self, number: u32) -> ErrorTimesItem {
        crate::error::or(self.try_find_times_item(number), ErrorTimesItem { number: 0, times: 0 })
    }

    pub fn try_find_times_item(&self, number: u32) -> Result<ErrorTimesItem, Error> {
        validate_number(number)?;
        let times = received!(self.client.server(), error).times();
        Ok(times
            .items()
            .iter()
            .take(times.count() as usize)
            .find(|item| u32::from(item.number()) == number)
            .map_or(ErrorTimesItem { number: 0, times: 0 }, |item| item.copy_into()))
    }
    /// System history row. Original returning-hook fallback: the no-error adapter.
    pub fn system_history_item(&self, index: u32) -> ErrorInfo<'_> {
        crate::error::or(self.try_system_history_item(index), ErrorInfo::none())
    }

    pub fn try_system_history_item(&self, index: u32) -> Result<ErrorInfo<'_>, Error> {
        let history = received!(self.client.server(), error).system_history();
        if index >= history.count() {
            return Err(Error::logic("system error history index is out of range"));
        }
        history
            .items()
            .get(index as usize)
            .map(ErrorInfo::from_data)
            .ok_or_else(|| Error::logic("system error history index exceeds wire storage"))
    }
}
