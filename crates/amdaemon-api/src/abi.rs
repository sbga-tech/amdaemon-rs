//! Reading the managed side's arguments: the only place raw pointers from the caller are dereferenced.
//!
//! The wrapper passes strings as `LPWStr` (`const wchar_t *`), arrays as pointer plus length, out parameters as
//! pointers, and `bool`s as one byte (`MarshalAs(U1)`) or as a 4-byte `BOOL`; both arrive in a register whose low
//! byte holds 0 or 1, so every incoming `bool` is taken as `u8`.

use widestring::{U16CStr, U16Str};

/// An incoming `bool`.
pub(crate) fn flag(value: u8) -> bool {
    value != 0
}

/// A `const wchar_t *` argument up to its terminator; `None` for null.
///
/// # Safety
///
/// `text` is null or a NUL-terminated UTF-16 string that stays valid and unchanged during the call.
pub(crate) unsafe fn text<'a>(text: *const u16) -> Option<&'a U16Str> {
    if text.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller.
    Some(unsafe { U16CStr::from_ptr_str(text) }.as_ustr())
}

/// A `byte[]` argument of `len` bytes; `None` for null or a negative length.
///
/// # Safety
///
/// `bytes` is null or valid for reads of `len` bytes during the call.
pub(crate) unsafe fn bytes<'a>(bytes: *const u8, len: i32) -> Option<&'a [u8]> {
    let len = usize::try_from(len).ok()?;
    if bytes.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller.
    Some(unsafe { std::slice::from_raw_parts(bytes, len) })
}

/// An `[In][Out] byte[]` argument of `len` bytes; `None` for null or a negative length.
///
/// # Safety
///
/// `bytes` is null or valid for reads and writes of `len` bytes during the call, and nothing else accesses them.
pub(crate) unsafe fn bytes_mut<'a>(bytes: *mut u8, len: i32) -> Option<&'a mut [u8]> {
    let len = usize::try_from(len).ok()?;
    if bytes.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller.
    Some(unsafe { std::slice::from_raw_parts_mut(bytes, len) })
}

/// Stores an `out` parameter; a null pointer is ignored.
///
/// # Safety
///
/// `slot` is null or valid for a write of `T`.
pub(crate) unsafe fn out<T>(slot: *mut T, value: T) {
    if !slot.is_null() {
        // SAFETY: guaranteed by the caller.
        unsafe { slot.write(value) };
    }
}

/// Writes a caller-owned Backup record at asynchronous Setup completion.
///
/// # Safety
/// `address` remains writable for `data.len()` bytes under the persistent Backup setup contract;
/// nothing else accesses it during the copy. The source and destination may overlap.
pub(crate) unsafe fn load_record(address: *mut u8, data: &[u8]) {
    // SAFETY: guaranteed by the retained-buffer contract at Backup_setupRecords.
    unsafe { std::ptr::copy(data.as_ptr(), address, data.len()) };
}

/// Reads a caller-owned Backup record while a queued Write goes on the wire.
///
/// # Safety
/// `address` remains readable for `out.len()` initialized bytes under the persistent Backup setup
/// contract; nothing mutates it during the copy. The source and destination may overlap.
pub(crate) unsafe fn save_record(address: *const u8, out: &mut [u8]) {
    // SAFETY: guaranteed by the retained-buffer contract at Backup_setupRecords.
    unsafe { std::ptr::copy(address, out.as_mut_ptr(), out.len()) };
}
