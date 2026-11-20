//! Accounting operations share the platform's initialized keychip and its single request slot.
//! Requests are queued here, issued by the billing frame pump, and consumed only after the platform
//! update has polled completion. Pending IO never blocks a frame or masquerades as an empty trace log.

use std::task::Poll;

use super::records::{RECORD_CAPACITY, Record};
use crate::platform::keychip::{KeychipError, Link, ioctl};
use backend::keychip::{KeychipDriver, Request};

/// The validated, cached accounting counters; status getters do not issue device IO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Play count.
    pub play_count: u32,
    /// Play limit.
    pub play_limit: u32,
    /// Near-full threshold, low half of the billing-mode word.
    pub near_full: u16,
    /// Billing type, bit 16 of the billing-mode word.
    pub billing_type: u32,
}

const KEY_CAPACITY: usize = 1024;
const READ_CHUNK: u32 = 100;
/// The live AR read-all capacity is independent of its at-most-100-record request.
const READ_CAPACITY: usize = 429240;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Read(u32),
    SystemFlag,
    PlayAppend,
    BackgroundLogCount,
    ReportAppend,
    AuthAppend,
    Update(u32),
    Readback(u32),
}

#[derive(Debug)]
struct Pending {
    operation: Operation,
    request: Option<Request>,
    issued: bool,
    result: Option<Result<Vec<u8>, KeychipError>>,
}

#[derive(Debug)]
struct ReadAll {
    total: u32,
    address: u32,
    capacity: usize,
    records: Vec<Record>,
}

/// The accounting cache and nonblocking operation phases, not a second device handle.
#[derive(Debug, Default)]
pub struct DriverDongle {
    pending: Option<Pending>,
    abandoned: bool,
    ready: bool,
    was_ready: bool,
    flag: Option<u8>,
    handshake: u8,
    public_key: Vec<u8>,
    play_count: Option<u32>,
    play_limit: Option<u32>,
    near_full: Option<u32>,
    counter_failed: bool,
    refresh_step: u8,
    update_step: Option<u32>,
    read_all: Option<ReadAll>,
}

impl DriverDongle {
    /// Borrows the platform lifecycle once per billing frame. The platform already polls it, so
    /// this pump only consumes our completion or issues our queued request; Auth/health retain theirs.
    pub fn update(&mut self, link: &mut Link, keychip: &mut dyn KeychipDriver) {
        self.ready = link.is_ready();
        self.was_ready |= self.ready;
        let Some(pending) = &mut self.pending else { return };
        if pending.issued {
            if pending.result.is_none()
                && let Poll::Ready(result) = link.poll_request()
            {
                pending.result = Some(result);
            }
        } else if self.ready {
            // An occupied shared slot is normal: retain the original request for the next frame.
            if link.properties().is_err() {
                return;
            }
            let result = if pending.operation == Operation::SystemFlag {
                link.request_system_flag()
            } else {
                let Some(request) = pending.request.take() else { return };
                link.issue(keychip, request)
            };
            match result {
                Ok(()) => pending.issued = true,
                Err(error) => pending.result = Some(Err(error)),
            }
        } else if self.was_ready {
            pending.result = Some(Err(KeychipError::NotReady));
        }
        if self.abandoned && self.pending.as_ref().is_some_and(|pending| pending.result.is_some()) {
            self.pending = None;
            self.abandoned = false;
        }
    }

    fn request(&mut self, operation: Operation, build: impl FnOnce() -> Request) -> Result<Vec<u8>, KeychipError> {
        self.queue(operation, || Some(build()))
    }

    fn queue(
        &mut self,
        operation: Operation,
        build: impl FnOnce() -> Option<Request>,
    ) -> Result<Vec<u8>, KeychipError> {
        if self.abandoned {
            return Err(KeychipError::Busy);
        }
        if let Some(pending) = &mut self.pending {
            if pending.operation != operation {
                return Err(KeychipError::Busy);
            }
            if let Some(result) = pending.result.take() {
                self.pending = None;
                return result;
            }
            return Err(KeychipError::Busy);
        }
        if !self.ready {
            return Err(if self.was_ready { KeychipError::NotReady } else { KeychipError::Busy });
        }
        self.pending = Some(Pending { operation, request: build(), issued: false, result: None });
        Err(KeychipError::Busy)
    }

    fn read(&mut self, code: u32, capacity: usize) -> Result<Vec<u8>, KeychipError> {
        self.request(Operation::Read(code), || Request { code, input: Vec::new(), output: vec![0; capacity] })
    }

    fn scalar(&mut self, code: u32) -> Result<u32, KeychipError> {
        word(&self.read(code, 4)?)
    }

    /// The validated system flag used independently of the near-full/billing-type word.
    pub fn system_flag(&self) -> Option<u8> {
        (self.handshake == 3).then_some(self.flag).flatten()
    }

    /// Foreground SAMA flag/version/public-key chain. The compatibility version callback is a
    /// successful stub, but still occupies its own initialization phase before the 1024-byte key read.
    /// Missing bit 5 stops AR with -7; any other handshake failure stops it with -2.
    pub fn initialize_handshake(&mut self) -> Result<(), i32> {
        match self.handshake {
            0 => {
                let reply = match self.queue(Operation::SystemFlag, || None) {
                    Ok(reply) => reply,
                    Err(KeychipError::Busy) => return Err(1),
                    Err(_) => return Err(-2),
                };
                let Some(&flag) = reply.first() else { return Err(-2) };
                self.flag = Some(flag);
                if flag & 0x20 == 0 {
                    return Err(-7);
                }
                self.handshake = 1;
                Err(1)
            }
            1 => {
                self.handshake = 2;
                Err(1)
            }
            2 => match self.read(ioctl::GET_SIGNATURE_PUB_KEY, KEY_CAPACITY) {
                Ok(key) => {
                    self.public_key = key;
                    self.handshake = 3;
                    Ok(())
                }
                Err(KeychipError::Busy) => Err(1),
                Err(_) => Err(-2),
            },
            _ => Ok(()),
        }
    }

    /// A completed counter read failed, rather than merely remaining pending.
    pub fn failed(&self) -> bool {
        self.counter_failed
    }

    /// A restart invalidates accounting caches without replacing the live platform driver.
    pub fn reset_counters(&mut self) {
        if self.pending.as_ref().is_some_and(|pending| pending.issued) {
            self.abandoned = true;
        } else {
            self.pending = None;
        }
        self.handshake = 0;
        self.public_key.clear();
        self.play_count = None;
        self.play_limit = None;
        self.near_full = None;
        self.counter_failed = false;
        self.refresh_step = 0;
        self.update_step = None;
        self.read_all = None;
    }

    /// Advances one validated initialization read in limit, near-full, count order.
    pub fn initialize_counters(&mut self) -> bool {
        if self.failed() {
            return false;
        }
        let result = if self.play_limit.is_none() {
            self.scalar(ioctl::GET_PLAYLIMIT).map(|value| self.play_limit = Some(value))
        } else if self.near_full.is_none() {
            self.scalar(ioctl::BILLING_MODE).map(|value| self.near_full = Some(value))
        } else if self.play_count.is_none() {
            self.scalar(ioctl::GET_PLAY_COUNT).map(|value| self.play_count = Some(value))
        } else {
            return true;
        };
        if matches!(result, Err(error) if error != KeychipError::Busy) {
            self.counter_failed = true;
        }
        self.counters().is_some()
    }

    /// Cached validated counters, with no driver effects.
    pub fn counters(&self) -> Option<Counters> {
        if self.counter_failed {
            return None;
        }
        let word = self.near_full?;
        Some(Counters {
            play_count: self.play_count?,
            play_limit: self.play_limit?,
            near_full: word as u16,
            billing_type: (word >> 16) & 1,
        })
    }

    /// Retained report refresh: count, then limit, without reissuing a completed count on retry.
    pub fn refresh_report_counters(&mut self) -> Result<Counters, KeychipError> {
        if self.refresh_step == 0 {
            self.play_count = Some(self.scalar(ioctl::GET_PLAY_COUNT)?);
            self.refresh_step = 1;
            return Err(KeychipError::Busy);
        }
        self.play_limit = Some(self.scalar(ioctl::GET_PLAYLIMIT)?);
        self.refresh_step = 0;
        self.counters().ok_or(KeychipError::NotReady)
    }

    /// Live cached keychip term-valid result; the native getter leaves zero when unavailable.
    pub fn term_valid(&self) -> Option<bool> {
        self.near_full.map(|word| word & 0x10000 != 0)
    }

    /// Background's separate trace-log-count query, retained across asynchronous device completion.
    pub fn log_count(&mut self) -> Result<u32, KeychipError> {
        let reply = self.request(Operation::BackgroundLogCount, || Request {
            code: ioctl::TD_GET_LOG_NUM,
            input: Vec::new(),
            output: vec![0; 8],
        })?;
        word(&reply)
    }

    /// Increments once and caches the returned count before the caller can append its play record.
    pub fn add_play_count(&mut self) -> Result<u32, KeychipError> {
        let reply = self.request(Operation::Read(ioctl::ADD_PLAY_COUNT), || Request {
            code: ioctl::ADD_PLAY_COUNT,
            input: 1u32.to_le_bytes().to_vec(),
            output: 1u32.to_le_bytes().to_vec(),
        })?;
        let count = word(&reply)?;
        self.play_count = Some(count);
        Ok(count)
    }

    fn signed_update(&mut self, code: u32, read_code: u32, value: u32, signature: &[u8]) -> Result<(), KeychipError> {
        let signature: &[u8; 128] = signature.try_into().map_err(|_| KeychipError::InvalidArgument)?;
        if self.update_step.is_none() {
            self.request(Operation::Update(code), || {
                let mut input = value.to_le_bytes().to_vec();
                input.extend_from_slice(signature);
                Request { code, input, output: Vec::new() }
            })?;
            self.update_step = Some(code);
            return Err(KeychipError::Busy);
        }
        if self.update_step != Some(code) {
            return Err(KeychipError::Busy);
        }
        let reply = self.request(Operation::Readback(read_code), || Request {
            code: read_code,
            input: Vec::new(),
            output: vec![0; 4],
        })?;
        self.update_step = None;
        if word(&reply)? != value {
            return Err(KeychipError::Failed);
        }
        Ok(())
    }

    /// Stores and reads back a signed play limit across frames.
    pub fn set_play_limit(&mut self, value: u32, signature: &[u8]) -> Result<(), KeychipError> {
        if self.play_limit == Some(value) {
            return Ok(());
        }
        self.signed_update(ioctl::UPDATE_PLAYLIMIT, ioctl::GET_PLAYLIMIT, value, signature)?;
        self.play_limit = Some(value);
        Ok(())
    }

    /// Stores and reads back the signed near-full word across frames.
    pub fn set_near_full(&mut self, value: u32, signature: &[u8]) -> Result<(), KeychipError> {
        if self.near_full == Some(value) {
            return Ok(());
        }
        self.signed_update(ioctl::UPDATE_NEARFULL, ioctl::BILLING_MODE, value, signature)?;
        self.near_full = Some(value);
        Ok(())
    }

    /// CA read failures stop report preparation before file/network effects.
    pub fn ca_certificate(&mut self) -> Result<Vec<u8>, KeychipError> {
        self.read(ioctl::GET_CA_CERTIFICATION, 1024)
    }

    /// Initial SAMA key retained for verification; fetching it was an initialization gate.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The capacity query uses its own no-input/four-byte IOCTL, not record-read success.
    pub fn free_log_num(&mut self) -> Result<u32, KeychipError> {
        self.scalar(ioctl::TD_GET_FREE_LOG_NUM)
    }

    /// Nonblocking read-all, preserving each completion's byte count as the next output capacity.
    /// Log-state and trace-read faults propagate instead of synthesizing an empty log.
    pub fn trace_records(&mut self) -> Result<Vec<Record>, KeychipError> {
        if self.read_all.is_none() {
            let reply = self.read(ioctl::TD_GET_LOG_NUM, 8)?;
            let total = word(&reply)?.min(RECORD_CAPACITY as u32);
            let address = word(reply.get(4..).ok_or(KeychipError::Failed)?)?;
            self.read_all = Some(ReadAll { total, address, capacity: READ_CAPACITY, records: Vec::new() });
            return Err(KeychipError::Busy);
        }
        let state = self.read_all.as_ref().ok_or(KeychipError::Failed)?;
        let first = state.records.len() as u32;
        if first == state.total {
            let mut state = self.read_all.take().ok_or(KeychipError::Failed)?;
            let mut number = state.address;
            for record in &mut state.records {
                if number == RECORD_CAPACITY as u32 {
                    number = 0;
                }
                record[56..60].copy_from_slice(&number.to_le_bytes());
                number += 1;
            }
            return Ok(state.records);
        }
        let count = (state.total - first).min(READ_CHUNK);
        let capacity = state.capacity;
        let reply = self.request(Operation::Read(ioctl::GET_TRACE_DATA), || {
            let mut input = first.to_le_bytes().to_vec();
            input.extend_from_slice(&count.to_le_bytes());
            Request { code: ioctl::GET_TRACE_DATA, input, output: vec![0; capacity] }
        })?;
        if reply.is_empty() || reply.len() % 60 != 0 || reply.len() / 60 > count as usize {
            return Err(KeychipError::Failed);
        }
        let state = self.read_all.as_mut().ok_or(KeychipError::Failed)?;
        state.capacity = reply.len();
        state.records.extend(reply.chunks_exact(60).filter_map(|record| Record::try_from(record).ok()));
        Err(KeychipError::Busy)
    }

    fn append(&mut self, operation: Operation, record: Record) -> Result<(), KeychipError> {
        self.request(operation, || Request { code: ioctl::PUT_TRACE_DATA, input: record.to_vec(), output: Vec::new() })
            .map(drop)
    }

    /// Play-book append; only the trace-full completion is tolerated by its caller.
    pub fn put_trace(&mut self, record: Record) -> Result<(), KeychipError> {
        self.append(Operation::PlayAppend, record)
    }

    /// Separate reporter completion ownership prevents a concurrent play append stealing its result.
    pub fn put_report_trace(&mut self, record: Record) -> Result<(), KeychipError> {
        self.append(Operation::ReportAppend, record)
    }

    /// Logical erase completion must precede report bookkeeping.
    pub fn erase_oldest(&mut self, count: usize) -> Result<(), KeychipError> {
        self.request(Operation::Read(ioctl::TD_LOGICAL_ERASE), || Request {
            code: ioctl::TD_LOGICAL_ERASE,
            input: u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes().to_vec(),
            output: Vec::new(),
        })
        .map(drop)
    }

    /// Frees logically erased sectors without waiting in the frame.
    pub fn erase_used_sectors(&mut self) -> Result<(), KeychipError> {
        self.read(ioctl::TD_ERASE_USED_SECTOR, 0).map(drop)
    }

    /// Repairs the trace area; its caller retains the restore phase until completion.
    pub fn restore_trace(&mut self) -> Result<(), KeychipError> {
        self.read(ioctl::TD_RESTORE, 0).map(drop)
    }
    /// Queued messages wait for report idle before starting, but retain an already started append.
    pub fn put_auth_trace(&mut self, record: Record, report_busy: bool) -> Result<(), KeychipError> {
        if report_busy && self.pending.as_ref().is_none_or(|pending| pending.operation != Operation::AuthAppend) {
            return Err(KeychipError::Busy);
        }
        self.append(Operation::AuthAppend, record)
    }
}

fn word(bytes: &[u8]) -> Result<u32, KeychipError> {
    let bytes = bytes.get(..4).ok_or(KeychipError::Failed)?;
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| KeychipError::Failed)?))
}
