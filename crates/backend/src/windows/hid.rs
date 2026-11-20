//! The production HID bus of the USB I/O boards (`usbio.md` 1.3.1, 1.3.4 and 1.10).
//!
//! Discovery follows `amUsbioSetupDevice` (0x1402D2C10) and its SetupAPI helper (0x140318EA0):
//! `HidD_GetHidGuid` (HID class {4D1E55B2-F16F-11CF-88CB-001111000030}), present interfaces, then
//! case-insensitive `vid_0ca3` path filtering (0x1402D30C0). PID, usage, serial and interface number are
//! not consulted. Identification reads only manufacturer/product strings (0x1402D3210).
//!
//! Direct `windows-sys` imports preserve segatools' SetupAPI/IO hooks and the returned path verbatim.
//! The maintained `hidapi` Windows backend instead enumerates through cfgmgr32, and opening requires
//! input-buffer/preparsed-data IOCTLs that IO4 does not implement; neither boundary is equivalent.
//! Native overlapped I/O retains nonblocking reads, 64-byte control/output reports and the 16 ms
//! completion + 16 ms cancellation policy. Transfer state stays heap-pinned until kernel completion.

use std::cell::UnsafeCell;
use std::fmt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HidD_GetHidGuid, HidD_GetInputReport, HidD_GetManufacturerString, HidD_GetProductString, HidD_SetOutputReport,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NO_MORE_ITEMS, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows_sys::core::GUID;

use super::util::{last_error, own_or_null};

use crate::hid::{HidBoard, HidBus, HidDevice, HidError, INPUT_REPORT_ID, REPORT_LEN, Report};

/// The SEGA vendor id as it appears in a device path (the product id is not examined).
const SEGA_VENDOR: &str = "vid_0ca3";

/// At most this many HID interfaces are examined, in enumeration order (`usbio.md` 1.3.1, open item 8).
const MAX_INTERFACES: usize = 32;

/// The HID bus of the machine.
#[derive(Default)]
pub struct WindowsHid;

impl WindowsHid {
    /// A bus that discovers the present interfaces on each [`HidBus::enumerate`].
    pub fn new() -> Self {
        Self
    }
}

impl fmt::Debug for WindowsHid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsHid").finish_non_exhaustive()
    }
}

impl HidBus for WindowsHid {
    fn enumerate(&mut self) -> Result<Vec<HidBoard>, HidError> {
        let mut guid = GUID::default();
        // SAFETY: `guid` is writable for the duration of the call.
        unsafe { HidD_GetHidGuid(&mut guid) };
        let mut paths = Vec::new();
        for index in 0..MAX_INTERFACES as u32 {
            let Some(path) = interface_path(&guid, index)? else { break };
            paths.push(path);
        }
        Ok(paths
            .into_iter()
            .filter_map(|mut path| {
                path.make_ascii_lowercase();
                if !path.contains(SEGA_VENDOR) {
                    return None;
                }
                let handle = open_device(&path).ok()?;
                let mut manufacturer = [0_u16; 127];
                let mut product = [0_u16; 127];
                // SAFETY: the handle is live, both buffers have the original 0xFE-byte size and
                // neither synchronous descriptor call retains its buffer.
                let identified = unsafe {
                    HidD_GetManufacturerString(handle.as_raw_handle(), manufacturer.as_mut_ptr().cast(), 0xFE)
                        && HidD_GetProductString(handle.as_raw_handle(), product.as_mut_ptr().cast(), 0xFE)
                };
                if !identified {
                    return None;
                }
                let manufacturer_end = manufacturer.iter().position(|&c| c == 0)?;
                let product_end = product.iter().position(|&c| c == 0)?;
                Some(HidBoard {
                    path,
                    manufacturer: String::from_utf16_lossy(&manufacturer[..manufacturer_end]),
                    product: String::from_utf16_lossy(&product[..product_end]),
                })
            })
            .collect())
    }

    fn open(&mut self, path: &str) -> Result<Box<dyn HidDevice>, HidError> {
        Ok(Box::new(ControlPipe::open(path)?))
    }
}

/// A SetupAPI information set must be destroyed, not passed to `CloseHandle`.
struct InterfaceSet(HDEVINFO);

impl Drop for InterfaceSet {
    fn drop(&mut self) {
        // SAFETY: this is the uniquely owned successful `SetupDiGetClassDevsW` result.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

/// The original helper's 0x400-byte detail buffer, with the ABI's variable-length path field.
#[repr(C)]
struct InterfaceDetail {
    cb_size: u32,
    path: [u16; 510],
}

fn interface_path(guid: &GUID, index: u32) -> Result<Option<String>, HidError> {
    // SAFETY: the GUID is valid; null enumerator/window select all present HID interfaces.
    let raw = unsafe {
        SetupDiGetClassDevsW(guid, std::ptr::null(), std::ptr::null_mut(), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    };
    if raw == -1 {
        return Err(HidError);
    }
    let set = InterfaceSet(raw);
    let mut interface = SP_DEVICE_INTERFACE_DATA {
        cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
        ..SP_DEVICE_INTERFACE_DATA::default()
    };
    // SAFETY: the set is live and the correctly sized interface structure is writable.
    if unsafe { SetupDiEnumDeviceInterfaces(set.0, std::ptr::null(), guid, index, &mut interface) } == 0 {
        return if last_error() == ERROR_NO_MORE_ITEMS { Ok(None) } else { Err(HidError) };
    }
    let mut required = 0;
    // SAFETY: a null detail buffer with size zero queries the required byte count.
    let queried = unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            set.0,
            &interface,
            std::ptr::null_mut(),
            0,
            &mut required,
            std::ptr::null_mut(),
        )
    };
    if queried == 0 && last_error() != ERROR_INSUFFICIENT_BUFFER {
        return Err(HidError);
    }
    if required > std::mem::size_of::<InterfaceDetail>() as u32 {
        return Err(HidError);
    }
    let mut detail =
        InterfaceDetail { cb_size: std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32, path: [0; 510] };
    // SAFETY: InterfaceDetail has the ABI header/path offsets and alignment, and its 0x400 bytes
    // cover `required`. The API only retains data in the caller-owned information set.
    if unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            set.0,
            &interface,
            (&raw mut detail).cast(),
            required,
            &mut required,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(HidError);
    }
    let end = detail.path.iter().position(|&c| c == 0).ok_or(HidError)?;
    if end >= 260 {
        return Err(HidError);
    }
    Ok(Some(String::from_utf16_lossy(&detail.path[..end])))
}

fn open_device(path: &str) -> Result<OwnedHandle, HidError> {
    if path.contains('\0') {
        return Err(HidError);
    }
    let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
    // SAFETY: the path is NUL-terminated and stays live for the call; no security/template handle.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(HidError);
    }
    // SAFETY: a successful CreateFileW result is an open handle with no other Rust owner.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Native report handle; pending transfers retain buffers and OVERLAPPED until kernel completion.
#[derive(Debug)]
struct ControlPipe {
    file: OwnedHandle,
    event: OwnedHandle,
    write: Box<WriteState>,
    pending: bool,
    read_event: OwnedHandle,
    read: Box<ReadState>,
    read_pending: bool,
}

#[derive(Debug)]
struct WriteState {
    overlapped: UnsafeCell<OVERLAPPED>,
    buffer: Report,
}

#[derive(Debug)]
struct ReadState {
    overlapped: UnsafeCell<OVERLAPPED>,
    buffer: UnsafeCell<Report>,
}

impl HidDevice for ControlPipe {
    fn write_interrupt(&mut self, report: &Report) -> Result<(), HidError> {
        ControlPipe::write_interrupt(self, report)
    }

    fn read_interrupt(&mut self) -> Result<Option<Report>, HidError> {
        let handle = self.file.as_raw_handle();
        let mut transferred = 0;
        // SAFETY: the boxed buffer/OVERLAPPED and event remain live and at stable addresses until
        // completion, including across calls returning None; Drop cancels and joins pending reads.
        unsafe {
            if !self.read_pending {
                ResetEvent(self.read_event.as_raw_handle());
                self.read
                    .overlapped
                    .get()
                    .write(OVERLAPPED { hEvent: self.read_event.as_raw_handle(), ..OVERLAPPED::default() });
                if ReadFile(
                    handle,
                    self.read.buffer.get().cast(),
                    REPORT_LEN as u32,
                    &mut transferred,
                    self.read.overlapped.get(),
                ) == 0
                {
                    if last_error() != ERROR_IO_PENDING {
                        return Err(HidError);
                    }
                    self.read_pending = true;
                }
            }
            if self.read_pending {
                if GetOverlappedResult(handle, self.read.overlapped.get(), &mut transferred, 0) == 0 {
                    if last_error() == ERROR_IO_INCOMPLETE {
                        return Ok(None);
                    }
                    self.read_pending = false;
                    return Err(HidError);
                }
                self.read_pending = false;
            }
            match transferred as usize {
                0 => Ok(None),
                REPORT_LEN if (*self.read.buffer.get())[0] != 0 => Ok(Some(*self.read.buffer.get())),
                _ => Err(HidError),
            }
        }
    }

    fn set_output_report(&mut self, report: &Report) -> Result<(), HidError> {
        ControlPipe::set_output_report(self, report)
    }

    fn get_input_report(&mut self) -> Result<Report, HidError> {
        ControlPipe::get_input_report(self)
    }
}

impl ControlPipe {
    fn open(path: &str) -> Result<Self, HidError> {
        let file = open_device(path)?;
        // SAFETY: unnamed event with default security; its returned handle has a single owner.
        let event = unsafe { own_or_null(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null())) }.ok_or(HidError)?;
        let write = Box::new(WriteState {
            overlapped: UnsafeCell::new(OVERLAPPED { hEvent: event.as_raw_handle(), ..OVERLAPPED::default() }),
            buffer: [0; REPORT_LEN],
        });
        // SAFETY: unnamed event with default security; its returned handle has a single owner.
        let read_event =
            unsafe { own_or_null(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null())) }.ok_or(HidError)?;
        let read = Box::new(ReadState {
            overlapped: UnsafeCell::new(OVERLAPPED { hEvent: read_event.as_raw_handle(), ..OVERLAPPED::default() }),
            buffer: UnsafeCell::new([0; REPORT_LEN]),
        });
        Ok(Self { file, event, write, pending: false, read_event, read, read_pending: false })
    }

    fn write_interrupt(&mut self, report: &Report) -> Result<(), HidError> {
        let handle = self.file.as_raw_handle();
        let mut transferred = 0;
        // SAFETY: file/event are live; the boxed buffer and OVERLAPPED stay at stable addresses until completion.
        // A cancelled operation is never overwritten while the kernel can still reference it.
        unsafe {
            if self.pending {
                if GetOverlappedResult(handle, self.write.overlapped.get(), &mut transferred, 0) == 0
                    && last_error() == ERROR_IO_INCOMPLETE
                {
                    return Err(HidError);
                }
                self.pending = false;
            }
            ResetEvent(self.event.as_raw_handle());
            self.write
                .overlapped
                .get()
                .write(OVERLAPPED { hEvent: self.event.as_raw_handle(), ..OVERLAPPED::default() });
            self.write.buffer.copy_from_slice(report);
            if WriteFile(
                handle,
                self.write.buffer.as_ptr(),
                REPORT_LEN as u32,
                &mut transferred,
                self.write.overlapped.get(),
            ) != 0
            {
                return Ok(());
            }
            if last_error() != ERROR_IO_PENDING {
                return Err(HidError);
            }
            self.pending = true;
            WaitForSingleObject(self.event.as_raw_handle(), 16);
            if GetOverlappedResult(handle, self.write.overlapped.get(), &mut transferred, 0) != 0 {
                self.pending = false;
                return Ok(());
            }
            if last_error() == ERROR_IO_INCOMPLETE {
                CancelIoEx(handle, self.write.overlapped.get());
                WaitForSingleObject(self.event.as_raw_handle(), 16);
            } else {
                self.pending = false;
            }
        }
        Err(HidError)
    }

    fn set_output_report(&self, report: &Report) -> Result<(), HidError> {
        // SAFETY: the handle is open for the call; `report` is `REPORT_LEN` readable bytes and the call does not
        // retain the pointer.
        let sent =
            unsafe { HidD_SetOutputReport(self.file.as_raw_handle(), report.as_ptr().cast(), REPORT_LEN as u32) };
        if sent { Ok(()) } else { Err(HidError) }
    }

    fn get_input_report(&self) -> Result<Report, HidError> {
        let mut report = [0; REPORT_LEN];
        report[0] = INPUT_REPORT_ID;
        // SAFETY: the handle is open for the call; `report` is `REPORT_LEN` writable bytes and the call does not
        // retain the pointer.
        let received =
            unsafe { HidD_GetInputReport(self.file.as_raw_handle(), report.as_mut_ptr().cast(), REPORT_LEN as u32) };
        if received { Ok(report) } else { Err(HidError) }
    }
}

impl Drop for ControlPipe {
    fn drop(&mut self) {
        if self.read_pending {
            let mut transferred = 0;
            // SAFETY: the read buffer, OVERLAPPED, file and event stay live until cancellation completes.
            unsafe {
                CancelIoEx(self.file.as_raw_handle(), self.read.overlapped.get());
                GetOverlappedResult(self.file.as_raw_handle(), self.read.overlapped.get(), &mut transferred, 1);
            }
        }
        if self.pending {
            let mut transferred = 0;
            // SAFETY: ownership is retained until the cancelled operation finishes, preventing dangling kernel pointers.
            unsafe {
                CancelIoEx(self.file.as_raw_handle(), self.write.overlapped.get());
                GetOverlappedResult(self.file.as_raw_handle(), self.write.overlapped.get(), &mut transferred, 1);
            }
        }
    }
}
