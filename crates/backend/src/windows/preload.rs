//! `amWorkaroundPreloadDatasec` (`spec/libam/platform.md` A.5): the preloader walks the module image ranges with
//! `proc-maps` and touches readable pages. Raw `windows-sys` retains the native/process-view architecture,
//! `IsWow64Process` success gate and exact process access mask before module enumeration.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use proc_maps::get_process_maps;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, IsWow64Process, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use crate::{PreloadError, Preloader};

/// `PROCESSOR_ARCHITECTURE_AMD64`.
const ARCHITECTURE_AMD64: u16 = 9;
/// `PROCESSOR_ARCHITECTURE_INTEL`.
const ARCHITECTURE_X86: u16 = 0;

/// `amWorkaroundPreloadDatasec(pid, 0)` (A.5).
pub struct WindowsPreloader;

impl Preloader for WindowsPreloader {
    fn preload(&mut self, process_id: u32) -> Result<(), PreloadError> {
        let owned = if process_id == 0 {
            None
        } else {
            // SAFETY: the requested access matches the original's process query/read operation.
            let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, process_id) };
            if raw.is_null() {
                return Err(PreloadError);
            }
            // SAFETY: successful OpenProcess returned a handle whose ownership is transferred here.
            Some(unsafe { OwnedHandle::from_raw_handle(raw) })
        };
        // SAFETY: the current-process pseudo handle is borrowed, never closed.
        let process = owned.as_ref().map_or_else(|| unsafe { GetCurrentProcess() }, AsRawHandle::as_raw_handle);
        let mut native = SYSTEM_INFO::default();
        let mut view = SYSTEM_INFO::default();
        // SAFETY: both writable structures are live and fully initialized.
        unsafe {
            GetNativeSystemInfo(&mut native);
            GetSystemInfo(&mut view);
        }
        // SAFETY: the architecture field of each initialized anonymous union is valid.
        let (native_arch, view_arch) = unsafe {
            (native.Anonymous.Anonymous.wProcessorArchitecture, view.Anonymous.Anonymous.wProcessorArchitecture)
        };
        if !architecture_supported(process, native_arch, view_arch) {
            return Err(PreloadError);
        }
        let page_size = if view.dwPageSize == 0 { 4096 } else { view.dwPageSize as usize };
        let process_id = if process_id == 0 { std::process::id() } else { process_id };
        page_in(process_id, process, page_size)
    }
}

/// `0x1402D3560`: the query's success is required even when native and process-view are both AMD64.
fn architecture_supported(process: HANDLE, native: u16, view: u16) -> bool {
    match (native, view) {
        (ARCHITECTURE_AMD64, ARCHITECTURE_AMD64 | ARCHITECTURE_X86) => {
            let mut wow64 = 0;
            // SAFETY: process is a valid query-capable handle; wow64 is a live output slot.
            let queried = unsafe { IsWow64Process(process, &mut wow64) } != 0;
            queried && (view == ARCHITECTURE_AMD64 || wow64 != 0)
        }
        (ARCHITECTURE_X86, ARCHITECTURE_X86) => true,
        _ => false,
    }
}

/// The architecture gate (`0x1402D3560`, for a 64-bit libam) and the touch loop over every module.
///
/// `0x1402D37E0` reads one byte of every page of each module image that is committed and accessible. The module
/// list failing is not an error, like the original's `EnumProcessModulesEx`.
fn page_in(process_id: u32, process: HANDLE, page_size: usize) -> Result<(), PreloadError> {
    let Ok(maps) = get_process_maps(process_id) else {
        return Ok(());
    };
    let mut byte = [0u8; 1];
    // Only the ranges that belong to a module image (`filename` is set for those). `PAGE_NOACCESS` is neither
    // readable nor executable; `PAGE_EXECUTE` alone is still touched.
    for range in maps.iter().filter(|range| range.filename().is_some() && (range.is_read() || range.is_exec())) {
        let end = range.start().saturating_add(range.size());
        for address in (range.start()..end).step_by(page_size) {
            // SAFETY: the output is a live byte. Invalid/unreadable source pages are reported by the API;
            // the failure is ignored like the original's touch loop.
            let _ = unsafe {
                ReadProcessMemory(process, address as *const _, byte.as_mut_ptr().cast(), 1, std::ptr::null_mut())
            };
        }
    }
    Ok(())
}
