//! Native service forwarding (network); see spec/client/services.md.

use crate::{abi, state};
use std::ffi::c_void;
use widestring::{U16String, u16cstr};

use std::sync::{LazyLock, Mutex};

// HOPS strings have one independent buffer per test selector, not the shared export buffer.
static HOPS_TEXT: LazyLock<Mutex<[widestring::U16CString; 2]>> =
    LazyLock::new(|| Mutex::new(std::array::from_fn(|_| widestring::U16CString::new())));

fn network_test<R>(
    api: &mut state::Api,
    handle: *const c_void,
    fallback: R,
    read: impl FnOnce(amdaemon_client::NetworkTestInfo<'_>) -> R,
) -> R {
    let Some([selector, _, _]) = api.handles.decode(handle, "NetworkTestInfo") else {
        return fallback;
    };
    let network = api.client.network();
    read(if selector == 0 { network.test_info() } else { network.power_on_test_info() })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_getAddress(property: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = if api.handles.decode(property, "NetworkProperty").is_some() {
            U16String::from_str(&api.client.network().property().address().to_string())
        } else {
            U16String::new()
        };
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_getGateway(property: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = if api.handles.decode(property, "NetworkProperty").is_some() {
            U16String::from_str(&api.client.network().property().gateway().to_string())
        } else {
            U16String::new()
        };
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_getPrimaryDns(property: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = if api.handles.decode(property, "NetworkProperty").is_some() {
            U16String::from_str(&api.client.network().property().primary_dns().to_string())
        } else {
            U16String::new()
        };
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_getSecondaryDns(property: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = if api.handles.decode(property, "NetworkProperty").is_some() {
            U16String::from_str(&api.client.network().property().secondary_dns().to_string())
        } else {
            U16String::new()
        };
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_getSubnetMask(property: *const c_void) -> *const u16 {
    state::with(|api| {
        let text = if api.handles.decode(property, "NetworkProperty").is_some() {
            U16String::from_str(&api.client.network().property().subnet_mask().to_string())
        } else {
            U16String::new()
        };
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_isDhcpEnabled(property: *const c_void) -> bool {
    state::with(|api| {
        api.handles.decode(property, "NetworkProperty").is_some() && api.client.network().property().is_dhcp_enabled()
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkProperty_valid(property: *const c_void) -> bool {
    state::with(|api| {
        api.handles.decode(property, "NetworkProperty").is_some() && api.client.network().property().is_valid()
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getAvailableItem(info: *const c_void, index: i32) -> i32 {
    state::with(|api| {
        let result =
            network_test(api, info, Ok(0), |test| test.try_available_item(index as u32).map(|value| value as i32));
        api.or_raise(result, 0)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getAvailableItemCount(info: *const c_void) -> i32 {
    state::with(|api| network_test(api, info, 0, |test| test.available_item_count() as i32))
}

#[unsafe(no_mangle)]
pub extern "C" fn NetworkTestInfo_getBusyStatusText(blink: u8) -> *const u16 {
    state::with(|api| api.client.network().test_info().busy_status_text(abi::flag(blink)).as_ptr())
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getErrorInfo(info: *const c_void) -> *mut c_void {
    state::with(|api| {
        api.handles
            .decode(info, "NetworkTestInfo")
            .map_or(std::ptr::null_mut(), |indices| api.handles.get("NetworkErrorInfo", indices))
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getHops(info: *const c_void) -> i32 {
    state::with(|api| network_test(api, info, 0, |test| test.hops() as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getResult(info: *const c_void, item: i32) -> i32 {
    state::with(|api| {
        let result = network_test(api, info, Ok(0), |test| test.try_result(item as u32).map(|value| value as i32));
        api.or_raise(result, 0)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getState(info: *const c_void, item: i32) -> i32 {
    state::with(|api| {
        let result = network_test(api, info, Ok(0), |test| test.try_state(item as u32).map(|value| value as i32));
        api.or_raise(result, 0)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_getStatusText(info: *const c_void, item: i32, blinkBusy: u8) -> *const u16 {
    state::with(|api| {
        let result = network_test(api, info, Ok(U16String::new()), |test| {
            test.try_status_text(item as u32, abi::flag(blinkBusy))
        });
        let text = api.or_raise(result, U16String::new());
        match text.as_slice() {
            [] => u16cstr!("").as_ptr(),
            [67, 72, 69, 67, 75] => u16cstr!("CHECK").as_ptr(),
            [78, 47, 65] => u16cstr!("N/A").as_ptr(),
            [71, 79, 79, 68] => u16cstr!("GOOD").as_ptr(),
            [66, 65, 68] => u16cstr!("BAD").as_ptr(),
            _ => {
                let selector = api.handles.decode(info, "NetworkTestInfo").map_or(0, |[i, _, _]| usize::from(i != 0));
                let mut buffers = HOPS_TEXT.lock().unwrap_or_else(|error| error.into_inner());
                buffers[selector] = widestring::U16CString::from_ustr_truncate(&text);
                buffers[selector].as_ptr()
            }
        }
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_isAvailableItem(info: *const c_void, item: i32) -> bool {
    state::with(|api| {
        let result = network_test(api, info, Ok(false), |test| test.try_is_available_item(item as u32));
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_isBusy(info: *const c_void, item: i32) -> bool {
    state::with(|api| {
        let result = network_test(api, info, Ok(false), |test| test.try_is_busy(item as u32));
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_isCompleted(info: *const c_void) -> bool {
    state::with(|api| network_test(api, info, false, |test| test.is_completed()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_isDone(info: *const c_void, item: i32) -> bool {
    state::with(|api| {
        let result = network_test(api, info, Ok(false), |test| test.try_is_done(item as u32));
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetworkTestInfo_isRunning(info: *const c_void) -> bool {
    state::with(|api| network_test(api, info, false, |test| test.is_running()))
}

#[unsafe(no_mangle)]
pub extern "C" fn NetworkTestItem_toString(item: i32) -> *const u16 {
    state::with(|_| {
        amdaemon_client::NetworkTestItem::try_from(item as u32)
            .ok()
            .map_or(std::ptr::null(), |item| item.as_str().as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_canStartTest() -> bool {
    state::with(|api| api.client.network().can_start_test())
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_getPowerOnTestInfo() -> *mut c_void {
    state::with(|api| api.handles.get("NetworkTestInfo", [1, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_getProperty() -> *mut c_void {
    state::with(|api| api.handles.get("NetworkProperty", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_getTestInfo() -> *mut c_void {
    state::with(|api| api.handles.get("NetworkTestInfo", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_isAvailable() -> bool {
    state::with(|api| api.client.network().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_isLanAvailable() -> bool {
    state::with(|api| api.client.network().is_lan_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_isLocationLanAvailable() -> bool {
    state::with(|api| api.client.network().is_location_lan_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_isWanAvailable() -> bool {
    state::with(|api| api.client.network().is_wan_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Network_startTest() -> bool {
    state::with(|api| {
        let result = api.client.network().try_start_test();
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn TestResult_toString(result: i32) -> *const u16 {
    state::with(|_| match result {
        0 => u16cstr!("").as_ptr(),
        1 => u16cstr!("N/A").as_ptr(),
        2 => u16cstr!("GOOD").as_ptr(),
        3 => u16cstr!("BAD").as_ptr(),
        _ => std::ptr::null(),
    })
}
