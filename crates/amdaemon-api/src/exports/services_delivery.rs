//! Native service forwarding (delivery); see spec/client/services.md.

use crate::{abi, state};
use std::ffi::c_void;

use std::sync::Mutex;

// The original has one overwritten sum object (DLL 0x180010B80), independent of live progress views.
static TOTAL_PROGRESS: Mutex<[u32; 2]> = Mutex::new([0, 0]);

fn delivery_progress(api: &mut state::Api, handle: *const c_void) -> [u32; 2] {
    let Some([index, _, _]) = api.handles.decode(handle, "NetDeliveryProgress") else {
        return [0, 0];
    };
    if index == 3 {
        return *TOTAL_PROGRESS.lock().unwrap_or_else(|error| error.into_inner());
    }
    let delivery = api.client.net_delivery();
    let progress = match index {
        0 => delivery.app_image_info().progress(),
        1 => delivery.option_image_info().progress(),
        2 => delivery.option_image_info().optional_progress(),
        _ => return [0, 0],
    };
    [progress.total(), progress.current()]
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryAppImageInfo_creationTime_get(info: *const c_void) -> u64 {
    state::with(|api| {
        api.handles
            .decode(info, "NetDeliveryAppImageInfo")
            .map_or(0, |_| api.client.net_delivery().app_image_info().creation_time().micros())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryAppImageInfo_progress_get(info: *const c_void) -> *mut c_void {
    let _ = info;
    state::with(|api| api.handles.get("NetDeliveryProgress", [0, 0, 0]))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryAppImageInfo_status_get(info: *const c_void) -> i32 {
    state::with(|api| {
        api.handles
            .decode(info, "NetDeliveryAppImageInfo")
            .map_or(0, |_| api.client.net_delivery().app_image_info().status().0 as i32)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryAppImageInfo_version_get(info: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(info, "NetDeliveryAppImageInfo")
            .map_or(0, |_| api.client.net_delivery().app_image_info().version().raw())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryOptionImageInfo_calcTotalProgress(info: *const c_void) -> *mut c_void {
    let _ = info;
    state::with(|api| {
        let progress = api.client.net_delivery().option_image_info().calc_total_progress();
        *TOTAL_PROGRESS.lock().unwrap_or_else(|error| error.into_inner()) = [progress.total(), progress.current()];
        api.handles.get("NetDeliveryProgress", [3, 0, 0])
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryOptionImageInfo_optionalProgress_get(info: *const c_void) -> *mut c_void {
    let _ = info;
    state::with(|api| api.handles.get("NetDeliveryProgress", [2, 0, 0]))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryOptionImageInfo_progress_get(info: *const c_void) -> *mut c_void {
    let _ = info;
    state::with(|api| api.handles.get("NetDeliveryProgress", [1, 0, 0]))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryOptionImageInfo_status_get(info: *const c_void) -> i32 {
    state::with(|api| {
        api.handles
            .decode(info, "NetDeliveryOptionImageInfo")
            .map_or(0, |_| api.client.net_delivery().option_image_info().status().0 as i32)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryProgress_current_get(progress: *const c_void) -> i32 {
    state::with(|api| {
        let [_, current] = delivery_progress(api, progress);
        current as i32
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryProgress_toPercentage(progress: *const c_void) -> f32 {
    state::with(|api| {
        let [total, current] = delivery_progress(api, progress);
        if total == 0 { 0.0 } else { (f64::from(current as i32) * 100.0 / f64::from(total as i32)) as f32 }
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryProgress_total_get(progress: *const c_void) -> i32 {
    state::with(|api| {
        let [total, _] = delivery_progress(api, progress);
        total as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDeliveryStatus_toString(status: i32, japanese: u8) -> *const u16 {
    state::with(|_| {
        amdaemon_client::NetDeliveryStatus(status as u32)
            .text(abi::flag(japanese))
            .map_or(std::ptr::null(), |text| text.as_ptr())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryTimeInfo_existsImage(info: *const c_void) -> bool {
    state::with(|api| {
        api.handles.decode(info, "NetDeliveryTimeInfo").is_some_and(|[i, _, _]| {
            let delivery = api.client.net_delivery();
            let time = if i == 0 { delivery.app_time_info() } else { delivery.option_time_info() };
            time.exists_image()
        })
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryTimeInfo_order_get(info: *const c_void) -> u64 {
    state::with(|api| {
        api.handles.decode(info, "NetDeliveryTimeInfo").map_or(0, |[i, _, _]| {
            let delivery = api.client.net_delivery();
            let time = if i == 0 { delivery.app_time_info() } else { delivery.option_time_info() };
            time.order().micros()
        })
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn NetDeliveryTimeInfo_release_get(info: *const c_void) -> u64 {
    state::with(|api| {
        api.handles.decode(info, "NetDeliveryTimeInfo").map_or(0, |[i, _, _]| {
            let delivery = api.client.net_delivery();
            let time = if i == 0 { delivery.app_time_info() } else { delivery.option_time_info() };
            time.release().micros()
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_existsApp() -> bool {
    state::with(|api| api.client.net_delivery().exists_app())
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_existsOption() -> bool {
    state::with(|api| api.client.net_delivery().exists_option())
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_getAppImageInfo() -> *mut c_void {
    state::with(|api| api.handles.get("NetDeliveryAppImageInfo", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_getAppTimeInfo() -> *mut c_void {
    state::with(|api| api.handles.get("NetDeliveryTimeInfo", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_getOptionImageInfo() -> *mut c_void {
    state::with(|api| api.handles.get("NetDeliveryOptionImageInfo", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_getOptionTimeInfo() -> *mut c_void {
    state::with(|api| api.handles.get("NetDeliveryTimeInfo", [1, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_isAvailable() -> bool {
    state::with(|api| api.client.net_delivery().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn NetDelivery_isExitNeeded() -> bool {
    state::with(|api| api.client.net_delivery().is_exit_needed())
}
