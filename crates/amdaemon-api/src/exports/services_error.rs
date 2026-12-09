//! Native service forwarding (error); see spec/client/services.md.

use crate::state;
use std::ffi::c_void;
use widestring::{U16String, u16cstr};

/// Resolve embedded error interfaces on every access, just like their original adapters.
fn error_value<R>(
    api: &mut state::Api,
    handle: *const c_void,
    fallback: R,
    read: impl FnOnce(amdaemon_client::ErrorInfo<'_>) -> R,
) -> R {
    if api.handles.decode(handle, "ErrorInfo").is_some() {
        let service = api.client.error();
        return read(service.info());
    }
    if let Some([index, _, _]) = api.handles.decode(handle, "ErrorHistory") {
        let service = api.client.error();
        let log = service.log();
        return log.try_history_item(index).map_or(fallback, read);
    }
    if let Some([index, _, _]) = api.handles.decode(handle, "ErrorSystemHistory") {
        let service = api.client.error();
        let log = service.log();
        return log.try_system_history_item(index).map_or(fallback, read);
    }
    if let Some([selector, _, _]) = api.handles.decode(handle, "NetworkErrorInfo") {
        let network = api.client.network();
        let test = if selector == 0 { network.test_info() } else { network.power_on_test_info() };
        return read(test.error_info());
    }
    if let Some([index, _, _]) = api.handles.decode(handle, "AimeErrorInfo") {
        let aime = api.client.aime();
        if let Ok(error) = aime.try_error_info(index as usize) {
            return error.try_base().map_or(fallback, read);
        }
    }
    fallback
}

fn error_times(api: &mut state::Api, handle: *const c_void) -> Option<amdaemon_client::ErrorTimesItem> {
    if let Some([index, _, _]) = api.handles.decode(handle, "ErrorTimes") {
        return api.client.error().log().try_times_item(index).ok();
    }
    if let Some([number, _, _]) = api.handles.decode(handle, "ErrorTimesNumber") {
        return api.client.error().log().try_find_times_item(number).ok();
    }
    None
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_getMessage(info: *const c_void) -> *const u16 {
    state::with(|api| error_value(api, info, u16cstr!("").as_ptr(), |error| error.message().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_getNumber(info: *const c_void) -> i32 {
    state::with(|api| error_value(api, info, 0, |error| error.number() as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_getResetType(info: *const c_void) -> i32 {
    state::with(|api| error_value(api, info, 0, |error| error.reset_type() as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_getSubNumber(info: *const c_void) -> i32 {
    state::with(|api| error_value(api, info, 0, |error| error.sub_number() as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_getTime(info: *const c_void) -> u64 {
    state::with(|api| error_value(api, info, 0, |error| error.time().micros()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_isOccurred(info: *const c_void) -> bool {
    state::with(|api| error_value(api, info, false, |error| error.is_valid()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_makeNumberString(info: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = error_value(api, info, U16String::new(), |error| error.make_number_string());
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorInfo_toString(info: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = error_value(api, info, U16String::new(), |error| error.to_u16string());
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_findTimesItem(_log: *const c_void, number: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.error().log().try_find_times_item(number as u32).map(|_| ());
        let valid = api.or_raise(result.map(|()| true), false);
        api.handles.get(if valid { "ErrorTimesNumber" } else { "NoErrorTimes" }, [number as u32, 0, 0])
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_getHistoryItem(_log: *const c_void, index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.error().log().try_history_item(index as u32).map(|_| ());
        let valid = api.or_raise(result.map(|()| true), false);
        api.handles.get(if valid { "ErrorHistory" } else { "NoErrorInfo" }, [index as u32, 0, 0])
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_getHistoryItemCount(_log: *const c_void) -> i32 {
    state::with(|api| api.client.error().log().history_item_count() as i32)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_getSystemHistoryItem(_log: *const c_void, index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.error().log().try_system_history_item(index as u32).map(|_| ());
        let valid = api.or_raise(result.map(|()| true), false);
        api.handles.get(if valid { "ErrorSystemHistory" } else { "NoErrorInfo" }, [index as u32, 0, 0])
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_getSystemHistoryItemCount(_log: *const c_void) -> i32 {
    state::with(|api| api.client.error().log().system_history_item_count() as i32)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_getTimesItem(_log: *const c_void, index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.error().log().try_times_item(index as u32).map(|_| ());
        let valid = api.or_raise(result.map(|()| true), false);
        api.handles.get(if valid { "ErrorTimes" } else { "NoErrorTimes" }, [index as u32, 0, 0])
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorLog_getTimesItemCount(_log: *const c_void) -> i32 {
    state::with(|api| api.client.error().log().times_item_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn ErrorNumberLimit_get() -> i32 {
    state::with(|_| 65535)
}

#[unsafe(no_mangle)]
pub extern "C" fn ErrorSubNumberLimit_get() -> i32 {
    state::with(|_| 999)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorTimesItem_number_get(item: *const c_void) -> i32 {
    state::with(|api| error_times(api, item).map_or(0, |row| row.number as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ErrorTimesItem_times_get(item: *const c_void) -> i32 {
    state::with(|api| error_times(api, item).map_or(0, |row| row.times as i32))
}

#[unsafe(no_mangle)]
pub extern "C" fn Error_canReset() -> bool {
    state::with(|api| api.client.error().can_reset())
}

#[unsafe(no_mangle)]
pub extern "C" fn Error_clearLog() -> bool {
    state::with(|api| {
        let result = api.client.error().try_clear_log();
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Error_getInfo() -> *mut c_void {
    state::with(|api| api.handles.get("ErrorInfo", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Error_getLog() -> *mut c_void {
    state::with(|api| api.handles.get("ErrorLog", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Error_reset() -> bool {
    state::with(|api| {
        let result = api.client.error().try_reset();
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Error_set(number: i32, subNumber: i32) -> bool {
    state::with(|api| {
        let result = api.client.error().try_set(number as u32, subNumber as u32);
        api.or_raise(result, false)
    })
}
