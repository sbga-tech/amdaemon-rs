//! The Unix system actions: the computer name from the host name (`uname`) and the process environment.
//!
//! Reboot, the clock and the time zone stay unsupported: they would act on the host itself, and Unix has no
//! counterpart of `SetTimeZoneInformation` (its zone is a tz database file, not a bias with transition rules).

use crate::system::ComputerName;
use crate::{PrivilegeError, SystemActions, SystemError, TimeZoneInformation, Unsupported, WallTime};

/// The computer name from the host name; reboot, clock and time zone as [`Unsupported`].
#[derive(Debug, Default, Clone, Copy)]
pub struct UnixSystem;

impl SystemActions for UnixSystem {
    fn prepare_reboot(&mut self) -> Result<(), PrivilegeError> {
        Unsupported.prepare_reboot()
    }

    fn request_reboot(&mut self) -> Result<(), SystemError> {
        Unsupported.request_reboot()
    }

    fn set_system_time(&mut self, time: &WallTime) -> Result<(), SystemError> {
        Unsupported.set_system_time(time)
    }

    fn set_local_time(&mut self, time: &WallTime) -> Result<(), SystemError> {
        Unsupported.set_local_time(time)
    }

    fn prepare_time_zone(&mut self) -> Result<(), PrivilegeError> {
        Unsupported.prepare_time_zone()
    }

    fn apply_time_zone(&mut self, zone: &TimeZoneInformation) -> Result<(), SystemError> {
        Unsupported.apply_time_zone(zone)
    }

    fn finish_time_zone(&mut self) {}

    /// The NetBIOS form Windows derives from a host name: the first label, at most 15 characters, upper case. A
    /// cabinet's name is its 15-character board serial.
    fn computer_name(&mut self) -> Option<ComputerName> {
        let uname = rustix::system::uname();
        let host = uname.nodename().to_str().ok()?;
        let label = host.split('.').next().filter(|label| !label.is_empty())?;
        let name: String = label.chars().take(15).collect::<String>().to_ascii_uppercase();
        Some(ComputerName::from(name.as_str()))
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}
