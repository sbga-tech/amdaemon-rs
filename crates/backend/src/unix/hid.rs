//! The USB I/O boards through `hidapi` on Linux (hidraw) and macOS (IOKit) (`usbio.md` 1.3.4).
//!
//! `hidapi`'s `write`/`read_timeout` are the interrupt pipes, `send_output_report`/`get_input_report` the control
//! pipe. A board is any HID device with the SEGA vendor id that opens and answers both strings. On Linux the
//! daemon's user needs read/write access to the board's `/dev/hidraw*` node (a udev rule).

use std::ffi::CString;

use hidapi::HidApi;

use crate::hid::{HidBoard, HidBus, HidDevice, HidError, INPUT_REPORT_ID, REPORT_LEN, Report};

/// The SEGA USB vendor id.
const SEGA_VENDOR: u16 = 0x0CA3;

/// The HID bus of a Linux or macOS machine.
#[derive(Default)]
pub struct UnixHid {
    /// Created by the first enumeration or open, then reused.
    api: Option<HidApi>,
}

impl std::fmt::Debug for UnixHid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixHid").finish_non_exhaustive()
    }
}

impl HidBus for UnixHid {
    fn enumerate(&mut self) -> Result<Vec<HidBoard>, HidError> {
        let api = match &mut self.api {
            Some(api) => {
                api.refresh_devices().map_err(|_| HidError)?;
                api
            }
            None => self.api.insert(HidApi::new().map_err(|_| HidError)?),
        };
        let api = &*api;
        Ok(api
            .device_list()
            .filter(|info| info.vendor_id() == SEGA_VENDOR)
            .filter_map(|info| {
                let device = info.open_device(api).ok()?;
                Some(HidBoard {
                    path: info.path().to_string_lossy().into_owned(),
                    manufacturer: device.get_manufacturer_string().ok()??,
                    product: device.get_product_string().ok()??,
                })
            })
            .collect())
    }

    fn open(&mut self, path: &str) -> Result<Box<dyn HidDevice>, HidError> {
        let path = CString::new(path).map_err(|_| HidError)?;
        let api = match &mut self.api {
            Some(api) => api,
            None => self.api.insert(HidApi::new().map_err(|_| HidError)?),
        };
        let device = api.open_path(&path).map_err(|_| HidError)?;
        Ok(Box::new(Board(device)))
    }
}

/// A board opened through `hidapi`.
#[derive(Debug)]
struct Board(hidapi::HidDevice);

impl HidDevice for Board {
    fn write_interrupt(&mut self, report: &Report) -> Result<(), HidError> {
        match self.0.write(report) {
            Ok(REPORT_LEN) => Ok(()),
            _ => Err(HidError),
        }
    }

    fn read_interrupt(&mut self) -> Result<Option<Report>, HidError> {
        let mut report = [0; REPORT_LEN];
        match self.0.read_timeout(&mut report, 0) {
            Ok(0) => Ok(None),
            Ok(REPORT_LEN) if report[0] != 0 => Ok(Some(report)),
            _ => Err(HidError),
        }
    }

    fn set_output_report(&mut self, report: &Report) -> Result<(), HidError> {
        self.0.send_output_report(report).map_err(|_| HidError)
    }

    fn get_input_report(&mut self) -> Result<Report, HidError> {
        let mut report = [0; REPORT_LEN];
        report[0] = INPUT_REPORT_ID;
        self.0.get_input_report(&mut report).map_err(|_| HidError)?;
        Ok(report)
    }
}
