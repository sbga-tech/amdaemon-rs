//! Native serial policies that `serialport` does not expose, and cancellation of synchronous writer I/O.
//!
//! The crate owns COM handles. Cancellation is repeated until the worker acknowledges purge or exits because
//! a write may begin between the shared-state check and the first cancellation request.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Devices::Communication::{
    COMMTIMEOUTS, DCB, GetCommState, SetCommState, SetCommTimeouts, SetupComm,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

use crate::serial::{RtsControl, SerialProfile, SerialSettings};

pub(crate) fn configure(port: &serialport::COMPort, settings: &SerialSettings) -> io::Result<()> {
    let handle = port.as_raw_handle();
    let mut dcb = DCB { DCBlength: std::mem::size_of::<DCB>() as u32, ..DCB::default() };
    // SAFETY: the port owns a live COM handle; all structures are valid for each synchronous call.
    unsafe {
        if GetCommState(handle, &mut dcb) == 0 {
            return Err(io::Error::last_os_error());
        }
        dcb._bitfield = (dcb._bitfield & !0x3000)
            | match settings.rts {
                RtsControl::Disabled => 0,
                RtsControl::Enabled => 0x1000,
                RtsControl::Handshake => 0x2000,
            };
        if settings.profile == SerialProfile::As6db {
            if SetupComm(handle, 1024, 1024) == 0 {
                return Err(io::Error::last_os_error());
            }
            dcb._bitfield = (dcb._bitfield & 0xFFFF_8000) | 0x4081;
            dcb.XonLim = 2048;
            dcb.XoffLim = 2048;
            dcb.XonChar = 0x11;
            dcb.XoffChar = 0x13;
            dcb.ErrorChar = 0;
            dcb.EofChar = 3;
            dcb.EvtChar = 2;
        }
        if SetCommState(handle, &dcb) == 0 {
            return Err(io::Error::last_os_error());
        }
        if settings.profile == SerialProfile::As6db || settings.write_timeout.is_zero() {
            let timeouts = COMMTIMEOUTS {
                ReadIntervalTimeout: if settings.profile == SerialProfile::As6db { u32::MAX } else { 0 },
                ..COMMTIMEOUTS::default()
            };
            if SetCommTimeouts(handle, &timeouts) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub(crate) fn cancel_write(worker: &JoinHandle<()>) {
    // SAFETY: the JoinHandle retains its native thread handle until it is joined.
    let _ = unsafe { CancelSynchronousIo(worker.as_raw_handle()) };
}

pub(crate) fn cancel_writer(worker: &JoinHandle<()>) {
    while !worker.is_finished() {
        cancel_write(worker);
        std::thread::sleep(Duration::from_millis(1));
    }
}
