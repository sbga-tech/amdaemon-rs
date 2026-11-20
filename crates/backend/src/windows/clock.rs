//! The Win32 clock reads: `GetLocalTime` / `GetSystemTime` at their millisecond resolution, the file-time
//! conversions, and the zone of the CRT's local-time conversions, which `crate::clock::crt` models.

use std::os::windows::ffi::OsStrExt;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
use windows_sys::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
use windows_sys::Win32::System::Time::{
    FileTimeToSystemTime, GetTimeZoneInformation, TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION,
};

use crate::clock::crt::{SystemZone, Transition, Zone};
use crate::clock::{ClockReading, WallTime};

/// The zone of the CRT's conversions, read once per process as `__tzset` does: the `TZ` environment variable when it
/// is set and not empty, else `GetTimeZoneInformation` (the import segatools' `[clock] timezone` patches to JST),
/// else, when that call fails, the CRT's initial zone.
fn zone() -> &'static Zone {
    static ZONE: OnceLock<Zone> = OnceLock::new();
    ZONE.get_or_init(|| {
        let tz: Vec<u16> = std::env::var_os("TZ").map(|value| value.encode_wide().collect()).unwrap_or_default();
        if !tz.is_empty() {
            return Zone::from_tz(&tz);
        }
        let mut info = TIME_ZONE_INFORMATION::default();
        // SAFETY: the call only fills the TIME_ZONE_INFORMATION it is given, a live, writable local.
        if unsafe { GetTimeZoneInformation(&mut info) } == TIME_ZONE_ID_INVALID {
            return Zone::unset();
        }
        Zone::from_system(&SystemZone {
            bias: info.Bias,
            standard_bias: info.StandardBias,
            daylight_bias: info.DaylightBias,
            standard: transition(&info.StandardDate),
            daylight: transition(&info.DaylightDate),
        })
    })
}

fn transition(date: &SYSTEMTIME) -> Transition {
    Transition {
        year: date.wYear,
        month: date.wMonth,
        day_of_week: date.wDayOfWeek,
        day: date.wDay,
        hour: date.wHour,
        minute: date.wMinute,
        second: date.wSecond,
        milliseconds: date.wMilliseconds,
    }
}

/// `GetSystemTime` (UTC) or `GetLocalTime`, at their millisecond resolution.
pub(crate) fn wall_clock(utc: bool) -> ClockReading {
    let mut time = SYSTEMTIME::default();
    // SAFETY: both calls only fill the SYSTEMTIME they are given, which is a live, writable local.
    unsafe {
        if utc {
            GetSystemTime(&mut time);
        } else {
            GetLocalTime(&mut time);
        }
    }
    ClockReading { time: wall_time(&time), microsecond: u32::from(time.wMilliseconds) * 1000 }
}

/// `FileTimeToLocalFileTime` then `FileTimeToSystemTime` of `time` as a `FILETIME` (100 ns since 1601).
pub(crate) fn local_time_of(time: std::time::SystemTime) -> Option<WallTime> {
    const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let ticks = match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => UNIX_EPOCH_TICKS.checked_add(u64::try_from(after.as_nanos() / 100).ok()?)?,
        Err(before) => UNIX_EPOCH_TICKS.checked_sub(u64::try_from(before.duration().as_nanos() / 100).ok()?)?,
    };
    let utc = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let mut local = FILETIME::default();
    let mut civil = SYSTEMTIME::default();
    // SAFETY: every argument is a live, correctly typed local; the outputs are writable.
    let converted =
        unsafe { FileTimeToLocalFileTime(&utc, &mut local) != 0 && FileTimeToSystemTime(&local, &mut civil) != 0 };
    converted.then(|| wall_time(&civil))
}

/// `_localtime64_s` of Unix `seconds`; `None` where the CRT returns an error.
pub(crate) fn local_from_unix(seconds: i64) -> Option<WallTime> {
    zone().local_from_unix(seconds)
}

/// `_mktime64` with `tm_isdst = -1`; `None` where it returns -1.
pub(crate) fn unix_from_local(local: WallTime) -> Option<i64> {
    zone().unix_from_local(local)
}

fn wall_time(time: &SYSTEMTIME) -> WallTime {
    WallTime {
        year: time.wYear,
        month: time.wMonth,
        day: time.wDay,
        hour: time.wHour,
        minute: time.wMinute,
        second: time.wSecond,
    }
}
