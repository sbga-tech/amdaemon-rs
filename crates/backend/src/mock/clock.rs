//! The simulated clock.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, NaiveDate, Timelike};

use crate::clock::{Clock, ClockReading, WallTime};

/// Deterministic independent local/UTC clocks, moving only when told to (or when slept on). The local zone is the
/// fixed offset between the two starting readings; clones share the time.
#[derive(Debug, Clone)]
pub struct SimClock {
    ms: Rc<Cell<u64>>,
    /// Microseconds since the Unix epoch of the local and UTC readings at tick 1000.
    local_start: i64,
    utc_start: i64,
}

impl SimClock {
    /// A clock at 2024-05-14 16:00:00 local time (07:00:00 UTC) and tick 1000.
    pub fn new() -> Self {
        let at = |hour| WallTime { year: 2024, month: 5, day: 14, hour, minute: 0, second: 0 };
        Self::with_wall_times(at(16), at(7))
    }

    /// A clock with independent initial wall-clock readings and tick 1000.
    pub fn with_wall_times(local: WallTime, utc: WallTime) -> Self {
        Self { ms: Rc::new(Cell::new(1000)), local_start: micros_of(local), utc_start: micros_of(utc) }
    }

    /// Moves the clock forward.
    pub fn advance_ms(&self, ms: u64) {
        self.ms.set(self.ms.get() + ms);
    }

    fn elapsed_micros(&self) -> i64 {
        (self.ms.get() - 1000).cast_signed() * 1000
    }

    fn zone_micros(&self) -> i64 {
        self.local_start - self.utc_start
    }
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SimClock {
    fn tick_ms(&self) -> u64 {
        self.ms.get()
    }

    fn performance_counter(&self) -> Option<i64> {
        Some(self.ms.get().cast_signed() * 10_000)
    }

    fn sleep_ms(&self, ms: u64) {
        self.advance_ms(ms);
    }

    fn local_now(&self) -> ClockReading {
        reading(self.local_start + self.elapsed_micros())
    }

    fn utc_now(&self) -> ClockReading {
        reading(self.utc_start + self.elapsed_micros())
    }

    fn local_time_of(&self, time: SystemTime) -> Option<WallTime> {
        let micros = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_micros()).ok()?,
            Err(before) => -i64::try_from(before.duration().as_micros()).ok()?,
        };
        Some(reading(micros + self.zone_micros()).time)
    }

    fn system_time(&self) -> SystemTime {
        let micros = self.utc_start + self.elapsed_micros();
        let magnitude = Duration::from_micros(micros.unsigned_abs());
        if micros >= 0 { UNIX_EPOCH + magnitude } else { UNIX_EPOCH - magnitude }
    }

    fn local_from_unix(&self, seconds: i64) -> Option<WallTime> {
        Some(reading(seconds.checked_mul(1_000_000)?.checked_add(self.zone_micros())?).time)
    }

    fn unix_from_local(&self, local: WallTime) -> Option<i64> {
        Some((micros_of(local) - self.zone_micros()).div_euclid(1_000_000))
    }
}

/// Microseconds since the Unix epoch of a civil time read as UTC; 0 for an invalid date.
fn micros_of(time: WallTime) -> i64 {
    NaiveDate::from_ymd_opt(i32::from(time.year), u32::from(time.month), u32::from(time.day))
        .and_then(|date| date.and_hms_opt(u32::from(time.hour), u32::from(time.minute), u32::from(time.second)))
        .map_or(0, |civil| civil.and_utc().timestamp_micros())
}

/// The civil reading of microseconds since the Unix epoch read as UTC.
fn reading(micros: i64) -> ClockReading {
    let Some(time) = DateTime::from_timestamp_micros(micros) else { return ClockReading::default() };
    ClockReading {
        time: WallTime {
            year: u16::try_from(time.year()).unwrap_or_default(),
            month: time.month() as u16,
            day: time.day() as u16,
            hour: time.hour() as u16,
            minute: time.minute() as u16,
            second: time.second() as u16,
        },
        microsecond: time.timestamp_subsec_micros(),
    }
}
