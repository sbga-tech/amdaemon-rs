//! Small helpers shared by the Win32 files.

use std::os::windows::io::{HandleOrNull, OwnedHandle};

use windows_sys::Win32::Foundation::{GetLastError, HANDLE};

/// `GetLastError()` of the calling thread.
pub(super) fn last_error() -> u32 {
    // SAFETY: `GetLastError` has no preconditions.
    unsafe { GetLastError() }
}

/// Takes ownership of a handle returned by a call that reports failure with NULL.
///
/// # Safety
///
/// `raw` is NULL or an open handle that nothing else owns or closes.
pub(super) unsafe fn own_or_null(raw: HANDLE) -> Option<OwnedHandle> {
    // SAFETY: guaranteed by the caller.
    OwnedHandle::try_from(unsafe { HandleOrNull::from_raw_handle(raw) }).ok()
}
