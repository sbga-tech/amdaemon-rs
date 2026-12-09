//! Native service forwarding (system); see spec/client/services.md.

use crate::{abi, state};
use amdaemon_client::{Error, Version};
use std::ffi::c_void;
use widestring::u16cstr;

fn serial<R>(
    api: &state::Api,
    handle: *const c_void,
    fallback: R,
    read: impl FnOnce(amdaemon_client::SerialId<'_>) -> R,
) -> R {
    let Some([index, _, _]) = api.handles.decode(handle, "SerialId") else {
        return fallback;
    };
    let system = api.client.system();
    read(if index == 0 { system.board_id() } else { system.keychip_id() })
}

#[unsafe(no_mangle)]
pub extern "C" fn Apm_exitGame(test: u8) -> bool {
    state::with(|api| {
        let result = api.client.apm().try_exit_game(abi::flag(test));
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Apm_getLastGameExitReason() -> i32 {
    state::with(|api| api.client.apm().last_game_exit_reason() as i32)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Apm_startGame(appVersionValue: u32, gameId: *const u16, withAime: u8) -> bool {
    // SAFETY: the caller provides a terminated string or null.
    let id = unsafe { abi::text(gameId) };
    state::with(|api| {
        let Some(id) = id else {
            api.raise(Error::logic("APM game id is null"));
            return false;
        };
        let result = api.client.apm().try_start_game(Version::from_raw(appVersionValue), id, abi::flag(withAime));
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AppImage_existsOption(optionName: *const u16) -> bool {
    // SAFETY: the caller provides a terminated string or null.
    let name = unsafe { abi::text(optionName) };
    state::with(|api| api.client.app_image().exists_option(name))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AppImage_findOptionInfo(optionName: *const u16) -> *mut c_void {
    // SAFETY: the caller provides a terminated string or null.
    let name = unsafe { abi::text(optionName) };
    state::with(|api| {
        let image = api.client.app_image();
        let index = name.and_then(|name| {
            (0..image.option_count())
                .find(|&i| image.try_option_info(i).is_ok_and(|item| item.name().as_slice() == name.as_slice()))
        });
        index.map_or(std::ptr::null_mut(), |i| api.handles.get("OptionImageInfo", [i, 0, 0]))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AppImage_getCreationTime() -> u64 {
    state::with(|api| api.client.app_image().creation_time().micros())
}

#[unsafe(no_mangle)]
pub extern "C" fn AppImage_getCurrentVersion() -> u32 {
    state::with(|api| api.client.app_image().current_version().raw())
}

#[unsafe(no_mangle)]
pub extern "C" fn AppImage_getOptionCount() -> i32 {
    state::with(|api| api.client.app_image().option_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn AppImage_getOptionInfo(index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.app_image().try_option_info(index as u32).map(|_| index as u32);
        let index = api.or_raise(result, u32::MAX);
        api.handles.get("OptionImageInfo", [index, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AppImage_getOptionMountRootPath() -> *const u16 {
    state::with(|api| api.client.app_image().option_mount_root_path().as_ptr())
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AppImage_makeOptionMountPath(optionName: *const u16) -> *const u16 {
    // SAFETY: the caller provides a terminated string or null.
    let name = unsafe { abi::text(optionName) };
    state::with(|api| {
        let Some(name) = name else {
            api.raise(Error::logic("option name is null"));
            return std::ptr::null();
        };
        let text = api.client.app_image().make_option_mount_path(name);
        api.shared_text(&text)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn LanInstall_getServerCount() -> i32 {
    state::with(|api| api.client.lan_install().server_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn LanInstall_isAvailable() -> bool {
    state::with(|api| api.client.lan_install().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn LanInstall_isClient() -> bool {
    state::with(|api| api.client.lan_install().is_client())
}

#[unsafe(no_mangle)]
pub extern "C" fn LanInstall_isExitNeeded() -> bool {
    state::with(|api| api.client.lan_install().is_exit_needed())
}

#[unsafe(no_mangle)]
pub extern "C" fn LanInstall_isServer() -> bool {
    state::with(|api| api.client.lan_install().is_server())
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OptionImageInfo_creationTime_get(info: *const c_void) -> u64 {
    state::with(|api| {
        api.handles
            .decode(info, "OptionImageInfo")
            .and_then(|[i, _, _]| {
                api.client.app_image().try_option_info(i).ok().map(|item| item.creation_time().micros())
            })
            .unwrap_or(0)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OptionImageInfo_name_get(info: *const c_void) -> *const u16 {
    state::with(|api| {
        api.handles
            .decode(info, "OptionImageInfo")
            .and_then(|[i, _, _]| api.client.app_image().try_option_info(i).ok().map(|item| item.name().as_ptr()))
            .unwrap_or(u16cstr!("").as_ptr())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Resolution_height_get(resolution: *const c_void) -> i32 {
    state::with(|api| {
        api.handles
            .decode(resolution, "Resolution")
            .and_then(|[i, _, _]| api.client.system().try_resolution(i).ok())
            .map_or(0, |r| r.height as i32)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Resolution_width_get(resolution: *const c_void) -> i32 {
    state::with(|api| {
        api.handles
            .decode(resolution, "Resolution")
            .and_then(|[i, _, _]| api.client.system().try_resolution(i).ok())
            .map_or(0, |r| r.width as i32)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SerialId_empty(serialId: *const c_void) -> bool {
    state::with(|api| serial(api, serialId, true, |id| id.standard().is_empty() && id.short().is_empty()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SerialId_id_value(serialId: *const c_void) -> *const u16 {
    state::with(|api| serial(api, serialId, u16cstr!("").as_ptr(), |id| id.standard().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SerialId_operator_equals(serialIdL: *const c_void, serialIdR: *const c_void) -> bool {
    state::with(|api| {
        serial(api, serialIdL, false, |left| {
            serial(api, serialIdR, false, |right| left.standard() == right.standard() && left.short() == right.short())
        })
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SerialId_shortId_value(serialId: *const c_void) -> *const u16 {
    state::with(|api| serial(api, serialId, u16cstr!("").as_ptr(), |id| id.short().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SerialId_toString(serialId: *const c_void, useShort: u8) -> *const u16 {
    state::with(|api| {
        serial(api, serialId, u16cstr!("").as_ptr(), |id| {
            if abi::flag(useShort) { id.short().as_ptr() } else { id.standard().as_ptr() }
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getAppRootPath() -> *const u16 {
    state::with(|api| api.client.system().app_root_path().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getBoardId() -> *mut c_void {
    state::with(|api| api.handles.get("SerialId", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getGameId() -> *const u16 {
    state::with(|api| api.client.system().game_id().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getKeychipId() -> *mut c_void {
    state::with(|api| api.handles.get("SerialId", [1, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getModelType() -> u32 {
    state::with(|api| api.client.system().model_type())
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getRegionCode() -> i32 {
    state::with(|api| api.client.system().region_code() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn System_getResolution(monitorIndex: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.system().try_resolution(monitorIndex as u32).map(|_| monitorIndex as u32);
        let index = api.or_raise(result, u32::MAX);
        api.handles.get("Resolution", [index, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn System_isDevelop() -> bool {
    state::with(|api| api.client.system().is_develop() != 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn abaas_Log_getRootPath() -> *const u16 {
    state::with(|api| api.client.abaas_log().root_path().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn abaas_Log_getUploadingFileCount() -> i32 {
    state::with(|api| api.client.abaas_log().uploading_file_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn abaas_Log_isAvailable() -> bool {
    state::with(|api| api.client.abaas_log().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn abaas_Log_isServerAlive() -> bool {
    state::with(|api| api.client.abaas_log().is_server_alive())
}

#[unsafe(no_mangle)]
pub extern "C" fn abaas_Log_isUploading() -> bool {
    state::with(|api| api.client.abaas_log().is_uploading())
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn abaas_Log_putErrorMessage(message: *const u16) -> bool {
    // SAFETY: the caller provides a terminated string or null.
    let message = unsafe { abi::text(message) };
    state::with(|api| {
        let Some(message) = message else {
            api.raise(Error::logic("ABaaS error message is null"));
            return false;
        };
        let result = api.client.abaas_log().try_put_error_message(message);
        api.or_raise(result, false)
    })
}
