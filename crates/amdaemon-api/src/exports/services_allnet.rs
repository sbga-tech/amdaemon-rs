//! Native service forwarding (allnet); see spec/client/services.md.

use crate::{abi, state};
use std::ffi::c_void;
use widestring::{U16String, u16cstr};

fn accounting_count<R>(
    api: &mut state::Api,
    handle: *const c_void,
    fallback: R,
    read: impl FnOnce(amdaemon_client::AccountingPlayCountItem) -> R,
) -> R {
    let Some([month, _, _]) = api.handles.decode(handle, "AccountingPlayCountItem") else {
        return fallback;
    };
    api.client.accounting().try_play_count_item(month).map_or(fallback, read)
}

fn wifi_unit<R>(
    api: &mut state::Api,
    handle: *const c_void,
    fallback: R,
    read: impl FnOnce(amdaemon_client::WiFiUnit<'_>) -> R,
) -> R {
    let Some([index, _, _]) = api.handles.decode(handle, "WiFiUnit") else {
        return fallback;
    };
    let wifi = api.client.wifi();
    wifi.try_unit(index).map_or(fallback, read)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingPlayCountItem_count_get(item: *const c_void) -> i32 {
    state::with(|api| accounting_count(api, item, 0, |item| item.count() as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingPlayCountItem_month_get(item: *const c_void) -> u64 {
    state::with(|api| accounting_count(api, item, 0, |item| item.month().micros()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingPlayCountItem_toString(item: *const c_void, countWidth: i32) -> *const u16 {
    state::with(|api| {
        let text =
            accounting_count(api, item, U16String::new(), |item| item.to_string_with_width(countWidth.max(0) as usize));
        api.shared_text(&text)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingPlayCountItem_valid(item: *const c_void) -> bool {
    state::with(|api| accounting_count(api, item, false, |item| item.is_valid()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_accountItem(
    unit: *const c_void,
    kindCode: i32,
    statusCode: i32,
    itemCount: i32,
) -> bool {
    state::with(|api| {
        let index = api.handles.decode(unit, "AccountingUnit").map_or(u32::MAX, |[i, _, _]| i);
        let result = api.client.accounting().player_key(index).try_account_item(
            kindCode as u32,
            statusCode as u32,
            itemCount as u32,
        );
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_beginPlay(unit: *const c_void, kindCode: i32, statusCode: i32) -> u32 {
    state::with(|api| {
        let index = api.handles.decode(unit, "AccountingUnit").map_or(u32::MAX, |[i, _, _]| i);
        let result = api
            .client
            .accounting()
            .player_key(index)
            .try_begin_play(kindCode as u32, statusCode as u32)
            .map(|handle| handle.0);
        api.or_raise(result, 0)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_canBeginPlay(unit: *const c_void) -> bool {
    let _ = unit;
    state::with(|api| api.client.accounting().is_playable())
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_continuePlay(
    unit: *const c_void,
    prevHandle: u32,
    prevKindCode: i32,
    prevStatusCode: i32,
    prevItemCount: i32,
    nextKindCode: i32,
    nextStatusCode: i32,
) -> u32 {
    state::with(|api| {
        let index = api.handles.decode(unit, "AccountingUnit").map_or(u32::MAX, |[i, _, _]| i);
        let result = api
            .client
            .accounting()
            .player_key(index)
            .try_continue_play(
                amdaemon_client::AccountingHandle(prevHandle),
                prevKindCode as u32,
                prevStatusCode as u32,
                prevItemCount as u32,
                nextKindCode as u32,
                nextStatusCode as u32,
            )
            .map(|handle| handle.0);
        api.or_raise(result, 0)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_endPlay(
    unit: *const c_void,
    handle: u32,
    kindCode: i32,
    statusCode: i32,
    itemCount: i32,
) -> bool {
    state::with(|api| {
        let index = api.handles.decode(unit, "AccountingUnit").map_or(u32::MAX, |[i, _, _]| i);
        let result = api.client.accounting().player_key(index).try_end_play(
            amdaemon_client::AccountingHandle(handle),
            kindCode as u32,
            statusCode as u32,
            itemCount as u32,
        );
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_AccountingUnit_getItemCountLimit() -> i32 {
    state::with(|_| amdaemon_client::AccountingUnit::ITEM_COUNT_LIMIT as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_AccountingUnit_getKindCodeLimit() -> i32 {
    state::with(|_| amdaemon_client::AccountingUnit::KIND_CODE_LIMIT as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_AccountingUnit_getMaxGeneralIdLength() -> i32 {
    state::with(|_| amdaemon_client::AccountingUnit::MAX_GENERAL_ID_LENGTH as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_AccountingUnit_getQuantityLimit() -> i32 {
    state::with(|_| amdaemon_client::AccountingUnit::QUANTITY_LIMIT as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_AccountingUnit_getStatusCodeLimit() -> i32 {
    state::with(|_| amdaemon_client::AccountingUnit::STATUS_CODE_LIMIT as i32)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_putGeneralId(
    unit: *const c_void,
    kindCode: i32,
    generalId: *const u16,
) -> bool {
    // SAFETY: the caller provides a terminated string or null.
    let id = unsafe { abi::text(generalId) }.unwrap_or(u16cstr!("").as_ustr());
    state::with(|api| {
        let index = api.handles.decode(unit, "AccountingUnit").map_or(u32::MAX, |[i, _, _]| i);
        let result = api.client.accounting().player_key(index).try_put_general_id(kindCode as u32, id);
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_AccountingUnit_putQuantity(unit: *const c_void, kindCode: i32, quantity: i32) -> bool {
    state::with(|api| {
        let index = api.handles.decode(unit, "AccountingUnit").map_or(u32::MAX, |[i, _, _]| i);
        let result = api.client.accounting().player_key(index).try_put_quantity(kindCode as u32, quantity as u32);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getBackgroundReportTime() -> u64 {
    state::with(|api| api.client.accounting().background_report_time().micros())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getMode() -> i32 {
    state::with(|api| api.client.accounting().mode() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getPlayCountItem(month: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.accounting().try_play_count_item(month as u32).map(|_| month as u32);
        let month = api.or_raise(result, u32::MAX);
        api.handles.get("AccountingPlayCountItem", [month, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getPlayer(playerIndex: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.accounting().try_player(playerIndex as u32).map(|unit| unit.player_index());
        let index = api.or_raise(result, u32::MAX);
        api.handles.get("AccountingUnit", [index, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getPlayerCount() -> i32 {
    state::with(|api| api.client.accounting().player_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getReportTime() -> u64 {
    state::with(|api| api.client.accounting().report_time().micros())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_getSpanUntilReport() -> i64 {
    state::with(|api| api.client.accounting().time_until_report().micros())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_isAvailable() -> bool {
    state::with(|api| api.client.accounting().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_isLogFull() -> bool {
    state::with(|api| api.client.accounting().is_log_full())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_isNearFullEnabled() -> bool {
    state::with(|api| api.client.accounting().is_near_full_enabled())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_isPlayable() -> bool {
    state::with(|api| api.client.accounting().is_playable())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_isReporting() -> bool {
    state::with(|api| api.client.accounting().is_reporting())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Accounting_setNearFullEnabled(enabled: u8) -> bool {
    state::with(|api| {
        let result = api.client.accounting().try_set_near_full_enabled(abi::flag(enabled));
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getAuthTime() -> u64 {
    state::with(|api| api.client.auth().auth_time().micros())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getCountryCode() -> *const u16 {
    state::with(|api| api.client.auth().country_code().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getGameServerHost() -> *const u16 {
    state::with(|api| api.client.auth().game_server_host().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getGameServerUri() -> *const u16 {
    state::with(|api| api.client.auth().game_server_uri().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getLineType() -> i32 {
    state::with(|api| api.client.auth().line_type() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getLocationId() -> u32 {
    state::with(|api| api.client.auth().location_id())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getLocationName() -> *const u16 {
    state::with(|api| api.client.auth().location_name().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getLocationNickname(partIndex: i32) -> *const u16 {
    state::with(|api| {
        let result = api.client.auth().try_location_nickname(partIndex as u32).map(|text| text.as_ptr());
        api.or_raise(result, std::ptr::null())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getLocationNicknamePartCount() -> i32 {
    state::with(|_| amdaemon_client::Auth::LOCATION_NICKNAME_PART_COUNT as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getRegionCode() -> i32 {
    state::with(|api| api.client.auth().region_code())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getRegionName(partIndex: i32) -> *const u16 {
    state::with(|api| {
        let result = api.client.auth().try_region_name(partIndex as u32).map(|text| text.as_ptr());
        api.or_raise(result, std::ptr::null())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_getRegionNamePartCount() -> i32 {
    state::with(|_| amdaemon_client::Auth::REGION_NAME_PART_COUNT as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_isAvailable() -> bool {
    state::with(|api| api.client.auth().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_isDevelop() -> bool {
    state::with(|api| api.client.auth().is_develop())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_Auth_isGood() -> bool {
    state::with(|api| api.client.auth().is_good())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_MaxWiFiUnitCount_get() -> i32 {
    state::with(|_| amdaemon_client::WiFi::MAX_UNIT_COUNT as i32)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_getAccessCount(unit: *const c_void) -> i32 {
    state::with(|api| wifi_unit(api, unit, 0, |unit| unit.access_count() as i32))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_getAuthGoodText(unit: *const c_void) -> *const u16 {
    state::with(|api| wifi_unit(api, unit, u16cstr!("").as_ptr(), |unit| unit.auth_good_text().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_getFirmVersion(unit: *const c_void) -> *const u16 {
    state::with(|api| wifi_unit(api, unit, u16cstr!("").as_ptr(), |unit| unit.firm_version().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_getMasterSerial(unit: *const c_void) -> *const u16 {
    state::with(|api| wifi_unit(api, unit, u16cstr!("").as_ptr(), |unit| unit.master_serial().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_getSerial(unit: *const c_void) -> *const u16 {
    state::with(|api| wifi_unit(api, unit, u16cstr!("").as_ptr(), |unit| unit.serial().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_getServerAliveText(unit: *const c_void) -> *const u16 {
    state::with(|api| wifi_unit(api, unit, u16cstr!("").as_ptr(), |unit| unit.server_alive_text().as_ptr()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_isAuthGood(unit: *const c_void) -> bool {
    state::with(|api| wifi_unit(api, unit, false, |unit| unit.is_auth_good()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_isCache(unit: *const c_void) -> bool {
    state::with(|api| wifi_unit(api, unit, false, |unit| unit.is_cache()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_isServerAlive(unit: *const c_void) -> bool {
    state::with(|api| wifi_unit(api, unit, false, |unit| unit.is_server_alive()))
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn allnet_WiFiUnit_valid(unit: *const c_void) -> bool {
    state::with(|api| wifi_unit(api, unit, false, |unit| unit.is_valid()))
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_WiFi_clearUnitCache() {
    state::with(|api| api.client.wifi().clear_unit_cache())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_WiFi_getUnit(unitIndex: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.wifi().try_unit(unitIndex as u32).map(|_| unitIndex as u32);
        let index = api.or_raise(result, u32::MAX);
        api.handles.get("WiFiUnit", [index, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_WiFi_getUnitCount() -> i32 {
    state::with(|api| api.client.wifi().unit_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_WiFi_isAvailable() -> bool {
    state::with(|api| api.client.wifi().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_WiFi_isUnitCacheSaved() -> bool {
    state::with(|api| api.client.wifi().is_unit_cache_saved())
}

#[unsafe(no_mangle)]
pub extern "C" fn allnet_WiFi_saveUnitCache() {
    state::with(|api| api.client.wifi().save_unit_cache())
}
