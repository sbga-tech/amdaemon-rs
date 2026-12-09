//! `util::DateTime` and `util::TimeSpan` as the facades expose them (`spec/client/core.md` §8.2).
//!
//! A [`DateTime`] is unsigned microseconds since 0001-01-01 00:00:00 of the proleptic Gregorian calendar; it carries
//! no time zone, so whether a value is local or UTC is a property of where it came from. A [`TimeSpan`] is signed
//! microseconds. The current time and every local-time conversion read a [`Clock`] (the original's
//! `_Xtime_get_ticks`, `_localtime64_s` and `_mktime64`).

use std::fmt;
use std::time::UNIX_EPOCH;

use backend::clock::{Clock, WallTime};

use crate::error::Error;

const MICROS_PER_SECOND: u64 = 1_000_000;
const MICROS_PER_DAY: u64 = 86_400 * MICROS_PER_SECOND;
/// Seconds from 0001-01-01 to the Unix epoch.
const UNIX_EPOCH_SECONDS: i64 = 62_135_596_800;
const MAX_DAY: u64 = u64::MAX / MICROS_PER_DAY;

/// Calendar parts of a [`DateTime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateParts {
    /// Year, `1..`.
    pub year: u32,
    /// Month, `1..=12`.
    pub month: u32,
    /// Day of the month, `1..=31`.
    pub day: u32,
    /// Hour; `24..=47` roll into the next day when building a value.
    pub hour: u32,
    /// Minute, `0..=59`.
    pub minute: u32,
    /// Second, `0..=59`.
    pub second: u32,
    /// Millisecond, `0..=999`.
    pub millisecond: u32,
    /// Microsecond, `0..=999`.
    pub microsecond: u32,
}

/// Microseconds since 0001-01-01 00:00:00.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DateTime(u64);

/// Signed microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TimeSpan(i64);

fn is_leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn month_length(year: u64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(year) => 29,
        _ => 28,
    }
}

/// Days from 0001-01-01 to January 1 of `year`.
fn days_before_year(year: u64) -> u64 {
    let y = year - 1;
    365 * y + y / 4 - y / 100 + y / 400
}

impl DateTime {
    /// The raw value.
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    /// Microseconds since 0001-01-01.
    pub const fn micros(self) -> u64 {
        self.0
    }

    /// `make(year, month, day, hour, minute, second, millisecond, microsecond)` (`0x59C1C0`).
    pub fn from_parts(parts: DateParts) -> Self {
        Self::try_from_parts(parts).unwrap_or_else(|error| {
            crate::error::raise(error);
            Self::parts_fallback(parts)
        })
    }

    pub fn try_from_parts(parts: DateParts) -> Result<Self, Error> {
        let DateParts { year, month, day, hour, minute, second, millisecond, microsecond } = parts;
        let year = u64::from(year);
        if year == 0 || !(1..=12).contains(&month) || day == 0 || day > month_length(year, month) {
            return Err(Error::logic(format!("{year}-{month}-{day} is not a date")));
        }
        if hour > 47 || minute > 59 || second > 59 || millisecond > 999 || microsecond > 999 {
            return Err(Error::logic(format!(
                "{hour}:{minute}:{second}.{millisecond:03}{microsecond:03} is not a time"
            )));
        }
        let days_in_year: u64 = (1..month).map(|m| u64::from(month_length(year, m))).sum::<u64>() + u64::from(day) - 1;
        let time = ((u64::from(hour) * 60 + u64::from(minute)) * 60 + u64::from(second)) * MICROS_PER_SECOND
            + u64::from(millisecond) * 1000
            + u64::from(microsecond);
        (days_before_year(year) + days_in_year)
            .checked_mul(MICROS_PER_DAY)
            .and_then(|micros| micros.checked_add(time))
            .map(Self)
            .ok_or_else(|| Error::logic("the date is beyond the representable range"))
    }

    /// The calendar parts.
    pub fn parts(self) -> DateParts {
        let mut days = self.0 / MICROS_PER_DAY;
        let time = self.0 % MICROS_PER_DAY;
        // 400 years are 146 097 days; find the year, then the month.
        let mut year = 1 + days / 146_097 * 400;
        days %= 146_097;
        loop {
            let length = if is_leap(year) { 366 } else { 365 };
            if days < length {
                break;
            }
            days -= length;
            year += 1;
        }
        let mut month = 1;
        while days >= u64::from(month_length(year, month)) {
            days -= u64::from(month_length(year, month));
            month += 1;
        }
        let seconds = time / MICROS_PER_SECOND;
        let sub = time % MICROS_PER_SECOND;
        DateParts {
            year: year as u32,
            month,
            day: days as u32 + 1,
            hour: (seconds / 3600) as u32,
            minute: (seconds / 60 % 60) as u32,
            second: (seconds % 60) as u32,
            millisecond: (sub / 1000) as u32,
            microsecond: (sub % 1000) as u32,
        }
    }

    /// `make(time_t, utc)` (`0x59C3F0`): Unix seconds as a UTC value, or converted to local time by `clock`.
    pub fn from_unix(clock: &dyn Clock, seconds: i64, utc: bool) -> Self {
        Self::try_from_unix(clock, seconds, utc).unwrap_or_else(|error| {
            crate::error::raise(error);
            Self::out_of_range(seconds)
        })
    }

    pub fn try_from_unix(clock: &dyn Clock, seconds: i64, utc: bool) -> Result<Self, Error> {
        Self::from_unix_micros(clock, seconds, 0, utc)
    }

    /// `make(system_clock::now(), utc)` (`0x59C2E0`): the current time of `clock`, in UTC or local time.
    pub fn now(clock: &dyn Clock, utc: bool) -> Self {
        // Whole microseconds, truncated toward the epoch, then split into seconds and a non-negative remainder.
        let micros = match clock.system_time().duration_since(UNIX_EPOCH) {
            Ok(after) => i128::try_from(after.as_micros()).unwrap_or(i128::MAX),
            Err(before) => -i128::try_from(before.duration().as_micros()).unwrap_or(i128::MAX),
        };
        let seconds = i64::try_from(micros.div_euclid(1_000_000)).unwrap_or(i64::MAX);
        let sub = micros.rem_euclid(1_000_000) as u64;
        Self::from_unix_micros(clock, seconds, sub, utc).expect("the current time is representable")
    }

    /// Reinterprets a local value as UTC (`0x59D9F0`): `clock`'s `mktime` with the DST flag left to the zone
    /// rules, the subsecond microseconds kept.
    pub fn local_to_utc(self, clock: &dyn Clock) -> Self {
        crate::error::or(self.try_local_to_utc(clock), self)
    }

    pub fn try_local_to_utc(self, clock: &dyn Clock) -> Result<Self, Error> {
        let p = self.parts();
        let local = WallTime {
            year: u16::try_from(p.year).map_err(|_| Error::logic("the time cannot be converted"))?,
            month: p.month as u16,
            day: p.day as u16,
            hour: p.hour as u16,
            minute: p.minute as u16,
            second: p.second as u16,
        };
        let seconds = clock.unix_from_local(local).ok_or_else(|| Error::logic("the local time cannot be converted"))?;
        Self::from_unix_micros(clock, seconds, self.0 % MICROS_PER_SECOND, true)
    }

    /// Reinterprets a UTC value as local time (`0x59DB90`), converted by `clock`.
    pub fn utc_to_local(self, clock: &dyn Clock) -> Self {
        self.try_utc_to_local(clock).unwrap_or_else(|error| {
            crate::error::raise(error);
            Self::out_of_range((self.0 / MICROS_PER_SECOND) as i64 - UNIX_EPOCH_SECONDS)
        })
    }

    pub fn try_utc_to_local(self, clock: &dyn Clock) -> Result<Self, Error> {
        let seconds = (self.0 / MICROS_PER_SECOND) as i64 - UNIX_EPOCH_SECONDS;
        Self::from_unix_micros(clock, seconds, self.0 % MICROS_PER_SECOND, false)
    }

    /// `self + span`; an out-of-range result is an error.
    pub fn add(self, span: TimeSpan) -> Self {
        self.try_add(span).unwrap_or_else(|error| {
            crate::error::raise(error);
            Self(if span.0 < 0 { 0 } else { u64::MAX })
        })
    }

    pub fn try_add(self, span: TimeSpan) -> Result<Self, Error> {
        self.0
            .checked_add_signed(span.0)
            .map(Self)
            .ok_or_else(|| Error::logic("the date is beyond the representable range"))
    }

    /// `self - other`; a span beyond `i64` is an error.
    pub fn span_since(self, other: Self) -> TimeSpan {
        self.try_span_since(other).unwrap_or_else(|error| {
            crate::error::raise(error);
            TimeSpan(if self < other { i64::MIN } else { i64::MAX })
        })
    }

    pub fn try_span_since(self, other: Self) -> Result<TimeSpan, Error> {
        i64::try_from(i128::from(self.0) - i128::from(other.0))
            .map(TimeSpan)
            .map_err(|_| Error::logic("the span is beyond the representable range"))
    }

    /// The result a failed `make` returns (`0x59FFB0`): zero below the representable range, the maximum above it.
    fn out_of_range(seconds: i64) -> Self {
        Self(if seconds.saturating_add(UNIX_EPOCH_SECONDS) < 0 { 0 } else { u64::MAX })
    }

    /// The result a failed `make(year, month, ...)` returns (`0x59FD20`): zero below year 1, the maximum above the
    /// last representable year, else the date's valid part with an invalid time reset to midnight, an invalid month
    /// or day reset to January 1, and a range overflow the maximum.
    fn parts_fallback(parts: DateParts) -> Self {
        let year = u64::from(parts.year);
        if year == 0 {
            return Self(0);
        }
        if days_before_year(year) > MAX_DAY {
            return Self(u64::MAX);
        }
        let date_valid =
            (1..=12).contains(&parts.month) && parts.day != 0 && parts.day <= month_length(year, parts.month);
        let time_valid = parts.hour <= 47
            && parts.minute <= 59
            && parts.second <= 59
            && parts.millisecond <= 999
            && parts.microsecond <= 999;
        let (month, day) = if date_valid { (parts.month, parts.day) } else { (1, 1) };
        let midnight =
            DateParts { year: parts.year, month, day, hour: 0, minute: 0, second: 0, millisecond: 0, microsecond: 0 };
        let valid =
            if date_valid && time_valid { DateParts { year: parts.year, month, day, ..parts } } else { midnight };
        Self::try_from_parts(valid).unwrap_or(Self(u64::MAX))
    }

    /// `0x59FFB0`: Unix `seconds` plus `micros` (`< 1_000_000`), as UTC or converted to local time by `clock`.
    fn from_unix_micros(clock: &dyn Clock, seconds: i64, micros: u64, utc: bool) -> Result<Self, Error> {
        let whole = if utc {
            seconds
                .checked_add(UNIX_EPOCH_SECONDS)
                .and_then(|s| u64::try_from(s).ok())
                .and_then(|s| s.checked_mul(MICROS_PER_SECOND))
                .map(Self)
                .ok_or_else(|| Error::logic("the time is beyond the representable range"))?
        } else {
            let local = clock
                .local_from_unix(seconds)
                .ok_or_else(|| Error::logic("the time cannot be converted to local time"))?;
            Self::try_from_parts(DateParts {
                year: u32::from(local.year),
                month: u32::from(local.month),
                day: u32::from(local.day),
                hour: u32::from(local.hour),
                minute: u32::from(local.minute),
                second: u32::from(local.second).min(59),
                millisecond: 0,
                microsecond: 0,
            })?
        };
        whole.0.checked_add(micros).map(Self).ok_or_else(|| Error::logic("the time is beyond the representable range"))
    }
}

impl fmt::Display for DateTime {
    /// The default facade format `%Y/%02M/%02D %02h:%02m:%02s` (`0x59DF80`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let p = self.parts();
        write!(f, "{}/{:02}/{:02} {:02}:{:02}:{:02}", p.year, p.month, p.day, p.hour, p.minute, p.second)
    }
}

impl TimeSpan {
    /// The raw value.
    pub const fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    /// Signed microseconds.
    pub const fn micros(self) -> i64 {
        self.0
    }
}
