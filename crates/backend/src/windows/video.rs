//! The vendor video DLL `amVideo` (`spec/libam/platform.md` C 2.7), bound with `libloading` by ordinal.
//! Initialization is separate from Command so CurrentSetting is committed before Exit/unload. A successful
//! Init with missing Command intentionally retains the loaded module, matching the original exceptional path.

use std::ffi::c_void;

use libloading::os::windows::Library;

use crate::video::VideoSession;
use crate::{DisplayRequest, VideoDriver, VideoError};

type VideoInit = unsafe extern "system" fn(*mut c_void) -> i32;
type VideoCommand = unsafe extern "system" fn(*mut c_void, *const c_void) -> i32;

/// The vendor video DLL, loaded for the one display call and freed again (`0x1402F9E90`, `0x1402F9730`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsVideoDriver;

/// The 28-byte request of command 2 (`0x1402F97F0`).
fn video_request(request: &DisplayRequest) -> [u8; 28] {
    let mut bytes = [0u8; 28];
    bytes[0..4].copy_from_slice(&2u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&request.mode.code().to_le_bytes());
    bytes[12..14].copy_from_slice(&request.width[0].to_le_bytes());
    bytes[14..16].copy_from_slice(&request.height[0].to_le_bytes());
    bytes[16..18].copy_from_slice(&request.width[1].to_le_bytes());
    bytes[18..20].copy_from_slice(&request.height[1].to_le_bytes());
    bytes[20..24].copy_from_slice(&request.rotation[0].to_le_bytes());
    bytes[24..28].copy_from_slice(&request.rotation[1].to_le_bytes());
    bytes
}

/// `ERROR_FILE_NOT_FOUND`. `libloading` keeps the code of a failed load private; its `Debug` is the plain number.
fn is_file_not_found(error: &libloading::Error) -> bool {
    match error {
        libloading::Error::LoadLibraryExW { source } => format!("{source:?}") == "2",
        _ => false,
    }
}

impl VideoDriver for WindowsVideoDriver {
    fn begin(&mut self, library: &str) -> Result<Box<dyn VideoSession>, VideoError> {
        // SAFETY: loading runs the DLL's initialization routines, as LoadLibraryW does in the original.
        let library = unsafe { Library::new(library) }
            .map_err(|error| if is_file_not_found(&error) { VideoError::NotFound } else { VideoError::Failed })?;
        // SAFETY: these vendor ordinals have the documented Init/Exit/Command signatures; copy their pointers
        // while retaining the loaded library for all subsequent calls.
        let (init, exit, command) = unsafe {
            let init = *library.get_ordinal::<VideoInit>(1).map_err(|_| VideoError::Failed)?;
            let exit = *library.get_ordinal::<VideoInit>(2).map_err(|_| VideoError::Failed)?;
            let command = library.get_ordinal::<VideoCommand>(3).ok().map(|symbol| *symbol);
            (init, exit, command)
        };
        // Allocate before Init so a vendor can retain the context pointer through Command and Exit.
        let mut session = Box::new(WindowsVideoSession { library, context: [0; 256], exit, command });
        session.context[0] = 1;
        // SAFETY: the boxed context is a writable 1 KiB image whose first dword is 1; the DLL is loaded.
        if unsafe { init(session.context.as_mut_ptr().cast()) } != 0 {
            return Err(VideoError::Failed);
        }
        if session.command.is_none() {
            // The original returns immediately without Close on this path. Only the module stays loaded;
            // its stack context does not survive the call, so the boxed context need not be leaked.
            let WindowsVideoSession { library, .. } = *session;
            std::mem::forget(library);
            return Err(VideoError::NotFound);
        }
        Ok(session)
    }
}

struct WindowsVideoSession {
    library: Library,
    context: [u32; 256],
    exit: VideoInit,
    command: Option<VideoCommand>,
}

impl VideoSession for WindowsVideoSession {
    fn command(&mut self, request: &DisplayRequest) -> Result<u32, VideoError> {
        let command = self.command.ok_or(VideoError::NotFound)?;
        let bytes = video_request(request);
        // SAFETY: the initialized context and 28-byte command-2 request are live; library retains the symbol.
        let code = unsafe { command(self.context.as_mut_ptr().cast(), bytes.as_ptr().cast()) };
        Ok(code.cast_unsigned())
    }

    fn close(mut self: Box<Self>) {
        // SAFETY: successful Init established this context; library is still loaded until after Exit returns.
        unsafe { (self.exit)(self.context.as_mut_ptr().cast()) };
        drop(self);
    }
}
