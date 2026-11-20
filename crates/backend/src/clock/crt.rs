//! The Universal CRT's local-time conversions as the original game-side library calls them, `_localtime64_s` and
//! `_mktime64` with `tm_isdst = -1`, over the zone state `__tzset` reads once per process. jiff evaluates the zone's
//! daylight-time rules and does the calendar; what stays here is the CRT's own behaviour, following the UCRT sources
//! Microsoft publishes (`time/tzset.cpp`, `localtime.cpp`, `mktime.cpp`): how it derives `_timezone`, `_daylight`
//! and `_dstbias`, which rules apply, how `_mktime64` resolves a skipped or repeated local time, and its range limits.
//!
//! The state is the `TZ` environment variable when it is set and not empty ([`Zone::from_tz`]), else
//! `GetTimeZoneInformation` ([`Zone::from_system`]), else, when that call fails, the CRT's initial Pacific zone
//! ([`Zone::unset`]). Reading the zone through `GetTimeZoneInformation`, the call the CRT makes, keeps hook stacks that
//! pin the cabinet's zone in effect: segatools' `[clock] timezone` patches that import in every module.
//!
//! A system zone's transitions become a POSIX TZ rule: a day-in-month date is `Mm.w.d`, an absolute date `Jn` (which
//! keeps its month and day in leap years), and the start in standard time and the end in daylight time are the
//! meanings Windows gives them too. Gaps against the CRT, all in rules no Windows zone has or where the CRT reads out of
//! bounds:
//! * rules POSIX cannot state have no daylight time: a month outside `1..=12`, a week outside `1..=5`, a weekday
//!   outside `0..=6`, a transition later than 167 hours, an offset beyond 24 hours;
//! * an absolute-date transition on 29 February falls on 1 March in leap years too;
//! * the CRT tests a time against the transitions of its local-standard calendar year, so a transition pushed across
//!   New Year by the daylight bias takes effect at the turn of the year there, at its own time here;
//! * the `TZ` parse's `wcstol` skips ASCII whitespace only, and the caller supplies the process environment's value
//!   where the CRT reads its own copy (which `_wputenv` updates and `SetEnvironmentVariableW` does not).

use std::num::IntErrorKind;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use jiff::tz::{Offset, TimeZone};

use crate::clock::WallTime;

const DAY: i64 = 86_400;
/// `__crt_time_time_t_traits<__time64_t>::max_time_t`: 3001-01-19 07:59:59 UTC (a PST-derived constant).
const MAX_TIME: i64 = 0x7_9358_2AFF;
/// The years `_mktime64` accepts, as years since 1900 (`_BASE_YEAR - 1` to `max_year + 1`).
const YEARS: std::ops::RangeInclusive<i64> = 69..=1102;
/// The range `_gmtime64_s` breaks down: `_MIN_LOCAL_TIME` to `max_time_t + _MAX_LOCAL_TIME`.
const BROKEN_DOWN: std::ops::RangeInclusive<i64> = -12 * 3600..=MAX_TIME + 14 * 3600;

/// A daylight-time transition as `TIME_ZONE_INFORMATION` gives it (a `SYSTEMTIME`): with `year == 0`, the `day`-th
/// `day_of_week` of `month` (5 is the last one), otherwise `day` of `month`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Transition {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

/// The fields of `TIME_ZONE_INFORMATION` the CRT reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SystemZone {
    pub bias: i32,
    pub standard_bias: i32,
    pub daylight_bias: i32,
    pub standard: Transition,
    pub daylight: Transition,
}

/// The daylight-time rules in force.
#[derive(Debug, Clone)]
enum Rules {
    /// `_daylight == 0`.
    None,
    /// The system zone's transition dates.
    System(TimeZone),
    /// The United States' rules, the CRT's fallback for a `TZ` zone or a failed system call: the CRT applies the
    /// rules of before 2007 to earlier local-standard years.
    Usa { before_2007: TimeZone, since_2007: TimeZone },
}

/// The CRT's zone after `__tzset`.
#[derive(Debug, Clone)]
pub(crate) struct Zone {
    /// `_timezone`: seconds west of UTC in standard time.
    timezone: i32,
    /// `_dstbias`: seconds added to standard time in daylight time.
    dstbias: i32,
    rules: Rules,
}

impl Zone {
    /// The state before `__tzset` changes it (`timeset.cpp`), kept when `GetTimeZoneInformation` fails: Pacific time,
    /// daylight time by the United States' rules.
    pub(crate) fn unset() -> Self {
        Self::usa(8 * 3600)
    }

    /// `tzset_from_system_nolock` of a successful `GetTimeZoneInformation`.
    pub(crate) fn from_system(zone: &SystemZone) -> Self {
        let mut timezone = zone.bias.wrapping_mul(60);
        if zone.standard.month != 0 {
            timezone = timezone.wrapping_add(zone.standard_bias.wrapping_mul(60));
        }
        if zone.daylight.month == 0 || zone.daylight_bias == 0 {
            return Self { timezone, dstbias: 0, rules: Rules::None };
        }
        let dstbias = zone.daylight_bias.wrapping_sub(zone.standard_bias).wrapping_mul(60);
        let rules = rule_date(&zone.daylight)
            .zip(rule_date(&zone.standard))
            .and_then(|(start, end)| posix(timezone, dstbias, &start, &end))
            .map_or(Rules::None, Rules::System);
        Self { timezone, dstbias, rules }
    }

    /// `tzset_from_environment_nolock` of a non-empty `TZ` value: a three-character zone name, the standard offset
    /// west of UTC as `[+|-]hh[:mm[:ss]]`, and any remaining text naming a daylight zone, which follows the United
    /// States' rules with the CRT's initial one-hour bias.
    pub(crate) fn from_tz(tz: &[u16]) -> Self {
        let tz = tz.iter().position(|&unit| unit == 0).map_or(tz, |end| &tz[..end]);
        let mut rest = &tz[tz.len().min(3)..];
        let negative = rest.first() == Some(&u16::from(b'-'));
        if negative {
            rest = &rest[1..];
        }
        let mut timezone = wcstol(rest).wrapping_mul(3600);
        rest = skip(rest, |unit| unit == b'+' || unit.is_ascii_digit());
        if let Some(minutes) = rest.strip_prefix(&[u16::from(b':')]) {
            timezone = timezone.wrapping_add(wcstol(minutes).wrapping_mul(60));
            rest = skip(minutes, |unit| unit.is_ascii_digit());
            if let Some(seconds) = rest.strip_prefix(&[u16::from(b':')]) {
                timezone = timezone.wrapping_add(wcstol(seconds));
                rest = skip(seconds, |unit| unit.is_ascii_digit());
            }
        }
        if negative {
            timezone = timezone.wrapping_neg();
        }
        if rest.is_empty() { Self { timezone, dstbias: -3600, rules: Rules::None } } else { Self::usa(timezone) }
    }

    /// A zone `timezone` seconds west of UTC with daylight time by the United States' rules and a one-hour bias.
    fn usa(timezone: i32) -> Self {
        let dstbias = -3600;
        let era = |start, end| posix(timezone, dstbias, start, end);
        let rules = match (era("M4.1.0/2", "M10.5.0/2"), era("M3.2.0/2", "M11.1.0/2")) {
            (Some(before_2007), Some(since_2007)) => Rules::Usa { before_2007, since_2007 },
            _ => Rules::None,
        };
        Self { timezone, dstbias, rules }
    }

    /// `_localtime64_s`: the local civil time of Unix `seconds`; `None` where the CRT returns an error.
    pub(crate) fn local_from_unix(&self, seconds: i64) -> Option<WallTime> {
        let (local, _) = self.localtime(seconds)?;
        let field = |value: i8| value as u16;
        Some(WallTime {
            year: u16::try_from(local.year()).ok()?,
            month: field(local.month()),
            day: field(local.day()),
            hour: field(local.hour()),
            minute: field(local.minute()),
            second: field(local.second()),
        })
    }

    /// `_mktime64` with `tm_isdst = -1`: the Unix seconds of a local civil time; `None` where the CRT returns -1. The
    /// time is read as standard time and moved by `_dstbias` when that instant is in daylight time, so a skipped
    /// local time counts as daylight time and a repeated one as standard time. Fields out of range carry over.
    pub(crate) fn unix_from_local(&self, local: WallTime) -> Option<i64> {
        let mut year = i64::from(local.year) - 1900;
        let mut month = i64::from(local.month) - 1;
        if !YEARS.contains(&year) {
            return None;
        }
        if !(0..=11).contains(&month) {
            year += month / 12;
            month %= 12;
            if month < 0 {
                month += 12;
                year -= 1;
            }
            if !YEARS.contains(&year) {
                return None;
            }
        }
        let first = Date::new((year + 1900) as i16, (month + 1) as i8, 1).ok()?;
        let month_start = Offset::UTC.to_timestamp(first.at(0, 0, 0, 0)).ok()?.as_second();
        let seconds = month_start
            + (i64::from(local.day) - 1) * DAY
            + i64::from(local.hour) * 3600
            + i64::from(local.minute) * 60
            + i64::from(local.second);
        let mut time = seconds + i64::from(self.timezone);
        if self.localtime(time)?.1 {
            time += i64::from(self.dstbias);
            self.localtime(time)?;
        }
        Some(time)
    }

    /// `common_localtime_s`: the local time of `time` and whether it is daylight time.
    fn localtime(&self, time: i64) -> Option<(DateTime, bool)> {
        if !(0..=MAX_TIME).contains(&time) {
            return None;
        }
        let standard = time - i64::from(self.timezone);
        // The CRT tests daylight time on the broken-down local standard time; within three days of either end of
        // its range it adjusts the broken-down UTC time field by field, testing that as if it were local standard time.
        let within = time > 3 * DAY && time < MAX_TIME - 3 * DAY;
        if within && !BROKEN_DOWN.contains(&standard) {
            return None;
        }
        let dst = self.is_dst(if within { time } else { time + i64::from(self.timezone) });
        let local = standard - if dst { i64::from(self.dstbias) } else { 0 };
        if within && !BROKEN_DOWN.contains(&local) {
            return None;
        }
        Some((Offset::UTC.to_datetime(Timestamp::from_second(local).ok()?), dst))
    }

    /// Whether the instant `time` falls in daylight time.
    fn is_dst(&self, time: i64) -> bool {
        let Ok(at) = Timestamp::from_second(time) else { return false };
        let zone = match &self.rules {
            Rules::None => return false,
            Rules::System(zone) => zone,
            Rules::Usa { before_2007, since_2007 } => {
                let standard = Timestamp::from_second(time - i64::from(self.timezone));
                match standard.map(|standard| Offset::UTC.to_datetime(standard).year()) {
                    Ok(year) if year < 2007 => before_2007,
                    _ => since_2007,
                }
            }
        };
        zone.to_offset_info(at).dst().is_dst()
    }
}

/// A zone `timezone` seconds west of UTC whose daylight time adds `dstbias` seconds from the rule date `start` to the
/// rule date `end`; `None` where POSIX cannot state it.
fn posix(timezone: i32, dstbias: i32, start: &str, end: &str) -> Option<TimeZone> {
    let daylight = timezone.checked_add(dstbias)?;
    let rule = format!("STD{}DST{},{start},{end}", hms(timezone.into()), hms(daylight.into()));
    TimeZone::posix(&rule).ok()
}

/// The POSIX rule date of a transition, its time rounded up to whole seconds: the CRT compares whole-second times
/// with the transition's milliseconds.
fn rule_date(date: &Transition) -> Option<String> {
    let milliseconds = ((u64::from(date.hour) * 60 + u64::from(date.minute)) * 60 + u64::from(date.second)) * 1000
        + u64::from(date.milliseconds);
    let time = hms(i64::try_from(milliseconds.div_ceil(1000)).ok()?);
    if date.year == 0 {
        return Some(format!("M{}.{}.{}/{time}", date.month, date.day, date.day_of_week));
    }
    // `Jn` numbers the days of a year without 29 February, so a date keeps its month and day in every year.
    let month = i8::try_from(date.month).ok()?;
    let first = Date::new(2001, month, 1).ok()?.day_of_year();
    Some(format!("J{}/{time}", i32::from(first) - 1 + i32::from(date.day)))
}

/// `[-]h:mm:ss` of `seconds`.
fn hms(seconds: i64) -> String {
    let sign = if seconds < 0 { "-" } else { "" };
    let seconds = seconds.unsigned_abs();
    format!("{sign}{}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

/// `wcstol(text, _, 10)` on a 32-bit `long`: leading whitespace, an optional sign and decimal digits, saturating at
/// the type's bounds; 0 without digits.
fn wcstol(text: &[u16]) -> i32 {
    let ascii: String = text.iter().map_while(|&unit| u8::try_from(unit).ok().map(char::from)).collect();
    let number = ascii.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\x0B');
    let sign = usize::from(number.starts_with(['+', '-']));
    let digits = number[sign..].bytes().take_while(u8::is_ascii_digit).count();
    match number[..sign + digits].parse::<i32>() {
        Ok(value) => value,
        Err(error) if *error.kind() == IntErrorKind::PosOverflow => i32::MAX,
        Err(error) if *error.kind() == IntErrorKind::NegOverflow => i32::MIN,
        Err(_) => 0,
    }
}

/// `text` after its leading units that are ASCII and match `predicate`.
fn skip(text: &[u16], predicate: impl Fn(u8) -> bool) -> &[u16] {
    let start = text.iter().position(|&unit| !u8::try_from(unit).is_ok_and(&predicate)).unwrap_or(text.len());
    &text[start..]
}

#[cfg(test)]
mod tests {
    //! The expected values are the UCRT's own answers (its functions compiled from Microsoft's published sources)
    //! for the same zone state.

    use super::*;

    fn wall(year: u16, month: u16, day: u16, hour: u16, minute: u16, second: u16) -> WallTime {
        WallTime { year, month, day, hour, minute, second }
    }

    /// The `week`-th Sunday of `month` at `hour`.
    fn sunday(month: u16, week: u16, hour: u16) -> Transition {
        Transition { month, day: week, hour, ..Transition::default() }
    }

    #[test]
    fn conversions_follow_the_ucrt() {
        // segatools' `[clock] timezone` answer: JST without daylight rules.
        let jst = Zone::from_system(&SystemZone { bias: -540, ..SystemZone::default() });
        let eastern = Zone::from_system(&SystemZone {
            bias: 300,
            daylight_bias: -60,
            standard: sunday(11, 1, 2),
            daylight: sunday(3, 2, 2),
            ..SystemZone::default()
        });
        let sydney = Zone::from_system(&SystemZone {
            bias: -600,
            daylight_bias: -60,
            standard: sunday(4, 1, 3),
            daylight: sunday(10, 1, 2),
            ..SystemZone::default()
        });
        let est5edt = Zone::from_tz(&"EST5EDT".encode_utf16().collect::<Vec<_>>());
        let unset = Zone::unset();

        let local = [
            (&jst, 1_710_034_200, wall(2024, 3, 10, 10, 30, 0)),
            (&jst, 0, wall(1970, 1, 1, 9, 0, 0)),
            (&eastern, 1_710_053_999, wall(2024, 3, 10, 1, 59, 59)),
            (&eastern, 1_710_054_000, wall(2024, 3, 10, 3, 0, 0)),
            (&sydney, 1_704_067_200, wall(2024, 1, 1, 11, 0, 0)),
            // A `TZ` zone keeps the United States' dates from before 2007 for earlier years.
            (&est5edt, 1_143_961_200, wall(2006, 4, 2, 3, 0, 0)),
            (&est5edt, 1_142_146_800, wall(2006, 3, 12, 2, 0, 0)),
            // A failed `GetTimeZoneInformation` leaves the CRT's Pacific zone.
            (&unset, 1_704_067_200, wall(2023, 12, 31, 16, 0, 0)),
        ];
        for (zone, seconds, expected) in local {
            assert_eq!(zone.local_from_unix(seconds), Some(expected), "{seconds} in {zone:?}");
        }
        assert_eq!(jst.local_from_unix(-1), None, "the CRT rejects times before the epoch");

        let unix = [
            (&jst, wall(2024, 3, 10, 10, 30, 0), 1_710_034_200),
            // The skipped hour counts as daylight time, the repeated hour as standard time.
            (&eastern, wall(2024, 3, 10, 2, 30, 0), 1_710_052_200),
            (&eastern, wall(2024, 11, 3, 1, 30, 0), 1_730_615_400),
            (&eastern, wall(2024, 7, 1, 12, 0, 0), 1_719_849_600),
            (&sydney, wall(2024, 1, 1, 11, 0, 0), 1_704_067_200),
            (&est5edt, wall(2006, 4, 2, 2, 30, 0), 1_143_959_400),
        ];
        for (zone, local, expected) in unix {
            assert_eq!(zone.unix_from_local(local), Some(expected), "{local:?} in {zone:?}");
        }
    }
}
