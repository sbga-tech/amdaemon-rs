//! The system-actions interface: reboot, the clock and time-zone setters, computer name and the process environment.
//! The clocks themselves are the `clock` interface.

use crate::Unsupported;
use crate::clock::WallTime;

/// `ERROR_NOT_SUPPORTED`: the operating system cannot do it.
const NOT_SUPPORTED: u32 = 50;

/// One daylight-saving transition rule of `TIME_ZONE_INFORMATION` (all zero: no daylight saving).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransitionRule {
    /// Month.
    pub month: u16,
    /// Day (week number for day-of-week rules).
    pub day: u16,
    /// Day of week.
    pub day_of_week: u16,
    /// Hour.
    pub hour: u16,
    /// Minute.
    pub minute: u16,
}

/// `TIME_ZONE_INFORMATION` without names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeZoneInformation {
    /// Minutes west of UTC.
    pub bias: i32,
    /// Standard-time bias.
    pub standard_bias: i32,
    /// Daylight-time bias.
    pub daylight_bias: i32,
    /// Start of standard time.
    pub standard_date: TransitionRule,
    /// Start of daylight time.
    pub daylight_date: TransitionRule,
}

/// The Win32 privilege-preparation operation that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeStage {
    /// Opening the calling process's token.
    OpenProcessToken,
    /// Looking up the named privilege's identifier.
    LookupPrivilegeValue,
    /// Enabling the privilege in the token.
    AdjustTokenPrivileges,
}

/// A privilege-preparation failure, before the hooked action is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{stage:?} failed with code {error}")]
pub struct PrivilegeError {
    /// The failed preparation call.
    pub stage: PrivilegeStage,
    /// Its Win32 error code.
    pub error: u32,
}

/// Why an operating-system action failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SystemError {
    /// The action API failed, with the Win32 error code.
    #[error("system call failed with code {0}")]
    Failed(u32),
    /// Privilege preparation failed before the action.
    #[error(transparent)]
    Privilege(#[from] PrivilegeError),
}

/// Reboot failures retain their stage because only a prepared request incurs the 20-second wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RebootError {
    /// Shutdown privilege preparation failed; no reboot API call was made.
    #[error("reboot preparation failed: {0}")]
    Preparation(PrivilegeError),
    /// Privilege preparation succeeded, but `ExitWindowsEx` failed.
    #[error("reboot request failed: {0}")]
    Request(SystemError),
}

/// The raw ANSI `GetComputerNameA` output, before decoding or the board's 15-byte gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ComputerName {
    /// The API's 16-byte output buffer, including space for its terminator.
    pub bytes: [u8; 16],
    /// The API-reported byte count, excluding the terminator.
    pub len: u32,
}

impl From<&str> for ComputerName {
    fn from(name: &str) -> Self {
        let mut bytes = [0; 16];
        let copied = name.len().min(bytes.len());
        bytes[..copied].copy_from_slice(&name.as_bytes()[..copied]);
        Self { bytes, len: u32::try_from(name.len()).unwrap_or(u32::MAX) }
    }
}

/// System-wide actions.
pub trait SystemActions {
    /// Enables `SeShutdownPrivilege` and calls `ExitWindowsEx(EWX_REBOOT | EWX_FORCE)` (`core.md` C.7). The
    /// caller waits 20 seconds after successful preparation, even when the request API fails.
    fn reboot(&mut self) -> Result<(), RebootError> {
        self.prepare_reboot().map_err(RebootError::Preparation)?;
        self.request_reboot().map_err(RebootError::Request)
    }

    /// Enables shutdown privilege; action hooks must not bypass this preparation.
    fn prepare_reboot(&mut self) -> Result<(), PrivilegeError>;

    /// Calls `ExitWindowsEx` after successful privilege preparation.
    fn request_reboot(&mut self) -> Result<(), SystemError>;

    /// One `SetSystemTime` (UTC) call; the RTC owns the original's two-write sequence, including for hooks.
    fn set_system_time(&mut self, time: &WallTime) -> Result<(), SystemError>;

    /// `SetLocalTime`.
    fn set_local_time(&mut self, time: &WallTime) -> Result<(), SystemError>;

    /// Prepares time-zone privilege, calls the setter and attempts privilege disable, ignoring cleanup failure.
    fn set_time_zone(&mut self, zone: &TimeZoneInformation) -> Result<(), SystemError> {
        self.prepare_time_zone()?;
        let applied = self.apply_time_zone(zone);
        self.finish_time_zone();
        applied
    }

    /// Enables time-zone privilege and retains the prepared token until [`Self::finish_time_zone`].
    fn prepare_time_zone(&mut self) -> Result<(), PrivilegeError>;

    /// Calls `SetTimeZoneInformation` after preparation; hooks may replace only this operation.
    fn apply_time_zone(&mut self, zone: &TimeZoneInformation) -> Result<(), SystemError>;

    /// Attempts to disable the prepared time-zone privilege, ignoring the cleanup result.
    fn finish_time_zone(&mut self);

    /// Raw `GetComputerNameA` bytes and reported count; `None` on API failure.
    fn computer_name(&mut self) -> Option<ComputerName>;

    fn env_var(&self, name: &str) -> Option<String>;

    fn set_dynamic_time_zone_by_name(&mut self, _key_name: &str) -> Result<(), SystemError> {
        Err(SystemError::Failed(NOT_SUPPORTED))
    }
}

/// Neither reboot, clock nor time-zone setting is available, and there is no NetBIOS computer name. The process
/// environment exists everywhere, so variables are read from it.
impl SystemActions for Unsupported {
    fn prepare_reboot(&mut self) -> Result<(), PrivilegeError> {
        Err(PrivilegeError { stage: PrivilegeStage::OpenProcessToken, error: NOT_SUPPORTED })
    }

    fn request_reboot(&mut self) -> Result<(), SystemError> {
        Err(SystemError::Failed(NOT_SUPPORTED))
    }

    fn set_system_time(&mut self, _time: &WallTime) -> Result<(), SystemError> {
        Err(SystemError::Failed(NOT_SUPPORTED))
    }

    fn set_local_time(&mut self, _time: &WallTime) -> Result<(), SystemError> {
        Err(SystemError::Failed(NOT_SUPPORTED))
    }

    fn prepare_time_zone(&mut self) -> Result<(), PrivilegeError> {
        Err(PrivilegeError { stage: PrivilegeStage::OpenProcessToken, error: NOT_SUPPORTED })
    }

    fn apply_time_zone(&mut self, _zone: &TimeZoneInformation) -> Result<(), SystemError> {
        Err(SystemError::Failed(NOT_SUPPORTED))
    }

    fn finish_time_zone(&mut self) {}

    fn computer_name(&mut self) -> Option<ComputerName> {
        None
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}
