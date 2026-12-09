use amdaemon_server::daemon::clock::{Clock, StdClock};
use windows_sys::Win32::Media::{timeBeginPeriod, timeEndPeriod};

const TIMER_PERIOD_MS: u32 = 1;

#[derive(Debug, Clone, Copy, Default)]
pub struct TimerClock(StdClock);

impl Clock for TimerClock {
    fn frequency(&self) -> i64 {
        self.0.frequency()
    }

    fn now(&self) -> i64 {
        self.0.now()
    }

    fn sleep(&self, milliseconds: u32) {
        self.0.sleep(milliseconds);
    }

    fn raise_timer_resolution(&self) {
        unsafe { timeBeginPeriod(TIMER_PERIOD_MS) };
    }

    fn restore_timer_resolution(&self) {
        unsafe { timeEndPeriod(TIMER_PERIOD_MS) };
    }
}
