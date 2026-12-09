//! `Core_*`, `Exception_*`, `RequestState_*` and `Version_*` (`spec/client/core.md` §4, §5, §7, §8.1;
//! `spec/api/README.md`).

use std::ffi::c_void;

use amdaemon_client::{Error, NextProcess, Version};
use widestring::{U16CStr, U16String, u16cstr};

use crate::abi;
use crate::state::{self, ExceptionRecord};

/// `Core_getLibraryVersion`: the version of the interface this library implements, reported as the official
/// library string (`0x180051C00`) so version checks behave as with the original DLL.
const LIBRARY_VERSION: &U16CStr = u16cstr!("amdaemonLib Ver.a8720a20 Build:May 19 2026 18:32:41");

#[unsafe(no_mangle)]
pub extern "C" fn Core_getLibraryVersion() -> *const u16 {
    state::with(|_| LIBRARY_VERSION.as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_execute() {
    state::with(|api| api.client.execute());
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_isReady() -> bool {
    state::with(|api| api.client.is_ready())
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_isExited() -> bool {
    state::with(|api| api.client.is_exited())
}

/// `ProcessCtrl::kill`: an unknown next process is rejected before anything happens.
#[unsafe(no_mangle)]
pub extern "C" fn Core_kill(next_process: i32) {
    state::with(|api| {
        let result = match u32::try_from(next_process).ok().and_then(|raw| NextProcess::try_from(raw).ok()) {
            Some(next) => api.client.try_kill(next),
            None => Err(Error::logic(format!("{next_process} is not a next process"))),
        };
        api.or_raise(result, ());
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_getPlayerCount() -> i32 {
    state::with(|api| api.client.player_count() as i32)
}

/// A pointer into the received `ServerData` (the original returns the published field itself).
#[unsafe(no_mangle)]
pub extern "C" fn Core_getLanguage() -> *const u16 {
    state::with(|api| api.client.language().as_ptr())
}

/// # Safety
///
/// `language` is null or a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Core_changeLanguage(language: *const u16) -> bool {
    // SAFETY: forwarded to the caller.
    let language = unsafe { abi::text(language) };
    state::with(|api| {
        let result = api.client.try_change_language(language);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_reboot() {
    state::with(|api| {
        let result = api.client.try_reboot();
        api.or_raise(result, ());
    });
}

/// The preload's request state, held in one slot; null when the preload was refused.
#[unsafe(no_mangle)]
pub extern "C" fn Core_preloadDataSection() -> *mut c_void {
    state::with(|api| {
        let state = api.client.preload_data_section();
        api.request_handle("Core.preload", [0; 3], state)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_setExceptionHook_register() {
    state::with(|api| api.set_exception_hook(true));
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_resetExceptionHook() {
    state::with(|api| api.set_exception_hook(false));
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_setExceptionHook_count() -> i32 {
    state::with(|api| i32::try_from(api.exception_count()).unwrap_or(i32::MAX))
}

/// The oldest queued exception, or null.
#[unsafe(no_mangle)]
pub extern "C" fn Core_setExceptionHook_check() -> *mut c_void {
    state::with(|api| {
        api.front_exception().map_or(std::ptr::null_mut(), |record| std::ptr::from_ref(record).cast_mut().cast())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Core_setExceptionHook_done(all: u8) {
    state::with(|api| api.done_exception(abi::flag(all)));
}

/// Reads a field of the queued exception `ex`; `fallback` when `ex` is not a queued exception.
fn exception<T>(ex: *const c_void, fallback: T, read: impl FnOnce(&ExceptionRecord) -> T) -> T {
    state::with(|api| api.exception(ex).map_or(fallback, read))
}

/// An exception's text field, empty for an unknown exception.
fn exception_text(ex: *const c_void, field: impl FnOnce(&ExceptionRecord) -> &U16CStr) -> *const u16 {
    exception(ex, u16cstr!("").as_ptr(), |record| field(record).as_ptr())
}

/// The category; 4 (Unknown) for an unknown exception.
#[unsafe(no_mangle)]
pub extern "C" fn Exception_getCategory(ex: *const c_void) -> i32 {
    exception(ex, 4, |record| record.category as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Exception_getMessage(ex: *const c_void) -> *const u16 {
    exception_text(ex, |record| &record.message)
}

#[unsafe(no_mangle)]
pub extern "C" fn Exception_getFile(ex: *const c_void) -> *const u16 {
    exception_text(ex, |record| &record.file)
}

/// The line; -1 for an unknown exception.
#[unsafe(no_mangle)]
pub extern "C" fn Exception_getLine(ex: *const c_void) -> i32 {
    exception(ex, -1, |record| record.line)
}

#[unsafe(no_mangle)]
pub extern "C" fn Exception_getFunction(ex: *const c_void) -> *const u16 {
    exception_text(ex, |record| &record.function)
}

#[unsafe(no_mangle)]
pub extern "C" fn Exception_getStackTrace(ex: *const c_void) -> *const u16 {
    exception_text(ex, |record| &record.stack_trace)
}

#[unsafe(no_mangle)]
pub extern "C" fn Exception_toString(ex: *const c_void, _without_stack_trace: u8) -> *const u16 {
    exception_text(ex, |record| &record.text)
}

/// Reads a predicate of the request state `state`; false for an unknown handle.
fn request(state: *const c_void, predicate: impl FnOnce(&amdaemon_client::RequestState) -> bool) -> bool {
    state::with(|api| api.request_state(state).is_some_and(predicate))
}

#[unsafe(no_mangle)]
pub extern "C" fn RequestState_isSent(state: *const c_void) -> bool {
    request(state, amdaemon_client::RequestState::is_sent)
}

#[unsafe(no_mangle)]
pub extern "C" fn RequestState_isDone(state: *const c_void) -> bool {
    request(state, amdaemon_client::RequestState::is_done)
}

#[unsafe(no_mangle)]
pub extern "C" fn RequestState_isSucceeded(state: *const c_void) -> bool {
    request(state, amdaemon_client::RequestState::is_succeeded)
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_MajorLimit_get() -> u32 {
    Version::MAJOR_LIMIT
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_MinorLimit_get() -> u32 {
    Version::MINOR_LIMIT
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_PatchLimit_get() -> u32 {
    Version::PATCH_LIMIT
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_canMake_fromParts(major: u32, minor: u32, patch: u32) -> bool {
    Version::try_from_parts(major, minor, patch).is_ok()
}

/// `make(major, minor, patch)`; 0 for invalid parts.
#[unsafe(no_mangle)]
pub extern "C" fn Version_make_fromParts(major: u32, minor: u32, patch: u32) -> u32 {
    state::with(|api| api.or_raise(Version::try_from_parts(major, minor, patch).map(Version::raw), 0))
}

/// Parses UTF-16 version text; text that is not ASCII digits and dots is not a version.
fn parse(src: Option<&widestring::U16Str>) -> Result<Version, Error> {
    let src = src.ok_or_else(|| Error::logic("the version text is null"))?;
    let text = src.to_string().map_err(|_| Error::logic("the version text is not valid UTF-16"))?;
    Version::try_parse(&text)
}

/// # Safety
///
/// `src` is null or a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Version_canMake_fromString(src: *const u16) -> bool {
    // SAFETY: forwarded to the caller.
    parse(unsafe { abi::text(src) }).is_ok()
}

/// `make(string)`; 0 for text that is not a version.
///
/// # Safety
///
/// `src` is null or a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Version_make_fromString(src: *const u16) -> u32 {
    // SAFETY: forwarded to the caller.
    let src = unsafe { abi::text(src) };
    state::with(|api| api.or_raise(parse(src).map(Version::raw), 0))
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_major(value: u32) -> u32 {
    Version::from_raw(value).major()
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_minor(value: u32) -> u32 {
    Version::from_raw(value).minor()
}

#[unsafe(no_mangle)]
pub extern "C" fn Version_patch(value: u32) -> u32 {
    Version::from_raw(value).patch()
}

/// `%u.%02u.%02u` (or without the patch) through the shared string buffer.
#[unsafe(no_mangle)]
pub extern "C" fn Version_toString(value: u32, without_patch: u8) -> *const u16 {
    let text = U16String::from_str(&Version::from_raw(value).to_string_with(abi::flag(without_patch)));
    state::with(|api| api.shared_text(&text))
}
