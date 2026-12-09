//! The machine's clocks as the daemon, libam and the game-side library read them: the monotonic counters, the
//! wall clock in UTC and local time, local-time conversions of instants and civil times, and sleeping.
//!
//! One method per original read, so a Windows implementation calls the import the original calls and a hook stack
//! that patches that import (segatools' JST zone) is honoured:
//!
//! | method | original | reader |
//! |---|---|---|
//! | [`Clock::tick_ms`], [`Clock::performance_counter`], [`Clock::sleep_ms`] | `GetTickCount`, `QueryPerformanceCounter`, `Sleep` | libam |
//! | [`Clock::local_now`], [`Clock::utc_now`] | `GetLocalTime`, `GetSystemTime` (`DateTime::now`, `0x140262F00`) | libam |
//! | [`Clock::local_time_of`] | `FileTimeToLocalFileTime` + `FileTimeToSystemTime` | libam (ABaaS file times) |
//! | [`Clock::system_time`] | `_Xtime_get_ticks` (`GetSystemTimePreciseAsFileTime`) | the game-side library |
//! | [`Clock::local_from_unix`], [`Clock::unix_from_local`] | the CRT's `_localtime64_s`, `_mktime64`, which read `GetTimeZoneInformation` | the game-side library |
//!
//! [`NativeClock`] is the implementation of the platform being compiled for: `std` and `quanta` for the counters
//! and sleep everywhere; on Windows the Win32 calls, with the CRT's conversions as a pure model (`crt`) over the zone
//! `GetTimeZoneInformation` reports; chrono's `Local` elsewhere.

#[cfg(any(windows, test))]
pub(crate) mod crt;

use std::fmt::Debug;
use std::rc::Rc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::LazyLock;
use std::time::SystemTime;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

use crate::Unsupported;

/// A broken-down UTC or local time of the wall clock and the clock setters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WallTime {
    /// Year.
    pub year: u16,
    /// Month `1..=12`.
    pub month: u16,
    /// Day `1..=31`.
    pub day: u16,
    /// Hour.
    pub hour: u16,
    /// Minute.
    pub minute: u16,
    /// Second.
    pub second: u16,
}

/// One reading of the operating system's wall clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockReading {
    /// The civil date and time.
    pub time: WallTime,
    /// Microseconds within the second (Windows reads whole milliseconds).
    pub microsecond: u32,
}

/// The machine's clocks.
pub trait Clock: Debug {
    /// Monotonic milliseconds (`GetTickCount` style); only differences are meaningful.
    fn tick_ms(&self) -> u64;

    /// A machine-wide counter that only increases from machine start (`QueryPerformanceCounter`). Its unit is
    /// unspecified: consumers use it as an opaque value that differs between readings and between processes.
    /// `None` when there is no such counter.
    fn performance_counter(&self) -> Option<i64>;

    /// Blocks for `ms` milliseconds (`Sleep`); a simulated clock advances itself instead.
    fn sleep_ms(&self, ms: u64);

    /// The local wall clock (`GetLocalTime`).
    fn local_now(&self) -> ClockReading;

    /// The UTC wall clock, read independently of the local zone (`GetSystemTime`).
    fn utc_now(&self) -> ClockReading;

    /// The local civil time of a file time (`FileTimeToLocalFileTime` + `FileTimeToSystemTime`), with the zone's
    /// bias in effect now rather than at `time`. `None` when the instant has no civil form.
    fn local_time_of(&self, time: SystemTime) -> Option<WallTime>;

    /// The current instant at the system's finest resolution (`_Xtime_get_ticks`).
    fn system_time(&self) -> SystemTime;

    /// The local civil time of Unix `seconds` (`_localtime64_s`); `None` when the CRT refuses it.
    fn local_from_unix(&self, seconds: i64) -> Option<WallTime>;

    /// The Unix seconds of a local civil time with the daylight-saving flag left to the zone rules (`_mktime64`
    /// with `tm_isdst = -1`); `None` when the CRT returns -1.
    fn unix_from_local(&self, local: WallTime) -> Option<i64>;
}

/// The clocks of the platform being compiled for.
pub fn native() -> Rc<dyn Clock> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Rc::new(NativeClock)
    }
    #[cfg(target_arch = "wasm32")]
    {
        Rc::new(Unsupported)
    }
}

/// The clocks of the platform being compiled for (see the [module documentation](self)).
///
/// The tick count is the milliseconds of a `std::time::Instant` since the first reading; the performance counter is
/// `quanta::Clock::raw`: the CPU's invariant timestamp counter, or the operating system's monotonic counter scaled
/// to nanoseconds where the CPU has none. Sleeping is `std::thread::sleep`, which sleeps at least the requested
/// time, as the original's re-sleeping loop guarantees (`core.md` C.7).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeClock;

#[cfg(not(target_arch = "wasm32"))]
impl Clock for NativeClock {
    fn tick_ms(&self) -> u64 {
        static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);
        u64::try_from(ORIGIN.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn performance_counter(&self) -> Option<i64> {
        static COUNTER: LazyLock<quanta::Clock> = LazyLock::new(quanta::Clock::new);
        i64::try_from(COUNTER.raw()).ok()
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    fn local_now(&self) -> ClockReading {
        #[cfg(windows)]
        {
            crate::windows::clock::wall_clock(false)
        }
        #[cfg(not(windows))]
        {
            reading(chrono::Local::now())
        }
    }

    fn utc_now(&self) -> ClockReading {
        #[cfg(windows)]
        {
            crate::windows::clock::wall_clock(true)
        }
        #[cfg(not(windows))]
        {
            reading(chrono::Utc::now())
        }
    }

    fn local_time_of(&self, time: SystemTime) -> Option<WallTime> {
        #[cfg(windows)]
        {
            crate::windows::clock::local_time_of(time)
        }
        #[cfg(not(windows))]
        {
            Some(reading(chrono::DateTime::<chrono::Local>::from(time)).time)
        }
    }

    /// `std`'s system time is `GetSystemTimePreciseAsFileTime` on Windows, the call `_Xtime_get_ticks` makes.
    fn system_time(&self) -> SystemTime {
        SystemTime::now()
    }

    fn local_from_unix(&self, seconds: i64) -> Option<WallTime> {
        #[cfg(windows)]
        {
            crate::windows::clock::local_from_unix(seconds)
        }
        #[cfg(not(windows))]
        {
            use chrono::TimeZone;
            match chrono::Local.timestamp_opt(seconds, 0) {
                chrono::LocalResult::Single(local) => Some(reading(local).time),
                _ => None,
            }
        }
    }

    /// Elsewhere a local time that daylight saving skips has no answer, where the CRT normalises it forward.
    fn unix_from_local(&self, local: WallTime) -> Option<i64> {
        #[cfg(windows)]
        {
            crate::windows::clock::unix_from_local(local)
        }
        #[cfg(not(windows))]
        {
            use chrono::TimeZone;
            let naive =
                chrono::NaiveDate::from_ymd_opt(i32::from(local.year), u32::from(local.month), u32::from(local.day))?
                    .and_hms_opt(u32::from(local.hour), u32::from(local.minute), u32::from(local.second))?;
            Some(chrono::Local.from_local_datetime(&naive).earliest()?.timestamp())
        }
    }
}

fn reading(time: impl chrono::Datelike + chrono::Timelike) -> ClockReading {
    ClockReading {
        time: WallTime {
            year: u16::try_from(time.year()).unwrap_or_default(),
            month: time.month() as u16,
            day: time.day() as u16,
            hour: time.hour() as u16,
            minute: time.minute() as u16,
            second: time.second() as u16,
        },
        microsecond: time.nanosecond() / 1000,
    }
}

/// A cabinet whose clocks stand still: the tick count stays zero, there is no performance counter, sleeping returns
/// at once, and every reading is the Unix epoch in a zone without offset.
impl Clock for Unsupported {
    fn tick_ms(&self) -> u64 {
        0
    }

    fn performance_counter(&self) -> Option<i64> {
        None
    }

    fn sleep_ms(&self, _ms: u64) {}

    fn local_now(&self) -> ClockReading {
        self.utc_now()
    }

    fn utc_now(&self) -> ClockReading {
        reading(chrono::DateTime::UNIX_EPOCH)
    }

    fn local_time_of(&self, time: SystemTime) -> Option<WallTime> {
        Some(reading(chrono::DateTime::<chrono::Utc>::from(time)).time)
    }

    fn system_time(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn local_from_unix(&self, seconds: i64) -> Option<WallTime> {
        Some(reading(chrono::DateTime::from_timestamp(seconds, 0)?).time)
    }

    fn unix_from_local(&self, local: WallTime) -> Option<i64> {
        let date = chrono::NaiveDate::from_ymd_opt(i32::from(local.year), u32::from(local.month), u32::from(local.day))?;
        Some(date.and_hms_opt(u32::from(local.hour), u32::from(local.minute), u32::from(local.second))?.and_utc().timestamp())
    }
}
