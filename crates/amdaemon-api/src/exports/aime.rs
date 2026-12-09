//! Aime ABI adapters. Byte layouts and UTF-16 parsing are binary-specific; identity logic lives in the client.
//! Campaign terminology follows the inferred 2024 client fields. Handles name live views, never snapshots.
use crate::{
    abi,
    state::{self, Api},
};
use amdaemon_client::{AccessCode, AimeErrorId, AimeId, AimeOfflineId, DateTime, Error, FeliCaId, RequestState};
use std::ffi::c_void;
use widestring::u16cstr;

// castTo<T> returns a zero-filled value after a returning exception hook.
unsafe fn blob<const N: usize>(api: &mut Api, src: *const u8, size: i32) -> [u8; N] {
    // SAFETY: forwarded caller buffer contract.
    let bytes = unsafe { abi::bytes(src, size) };
    match bytes.and_then(|v| v.get(..N)) {
        Some(v) => {
            let mut out = [0; N];
            out.copy_from_slice(v);
            out
        }
        None => {
            api.raise(Error::logic("source buffer is too small"));
            [0; N]
        }
    }
}
unsafe fn store(api: &mut Api, dest: *mut u8, size: i32, value: &[u8]) {
    // SAFETY: forwarded caller buffer contract.
    match unsafe { abi::bytes_mut(dest, size) }.and_then(|v| v.get_mut(..value.len())) {
        Some(v) => v.copy_from_slice(value),
        None => api.raise(Error::logic("destination buffer is too small")),
    }
}
fn index(api: &Api, handle: *const c_void, kind: &'static str) -> usize {
    api.handles.decode(handle, kind).map_or(u32::MAX, |v| v[0]) as usize
}

#[unsafe(no_mangle)]
pub extern "C" fn AccessCode_Size_get() -> i32 {
    10
}

#[unsafe(no_mangle)]
pub extern "C" fn AccessCode_DigitCount_get() -> i32 {
    20
}

#[unsafe(no_mangle)]
pub extern "C" fn FeliCaId_Size_get() -> i32 {
    16
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeOfflineId_Size_get() -> i32 {
    17
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignCountLimit_get() -> i32 {
    3
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_MaxNameLength_get() -> i32 {
    127
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeId_makeInvalid() -> u32 {
    AimeId::INVALID.0
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeId_valid(id: u32) -> bool {
    AimeId(id).valid()
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_operator_equals(
    srcL: *const u8,
    srcLSize: i32,
    srcR: *const u8,
    srcRSize: i32,
) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte arrays.
        let l = unsafe { blob::<10>(api, srcL, srcLSize) };
        let r = unsafe { blob::<10>(api, srcR, srcRSize) };
        AccessCode(l) == AccessCode(r)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_operator_less(
    srcL: *const u8,
    srcLSize: i32,
    srcR: *const u8,
    srcRSize: i32,
) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte arrays.
        let l = unsafe { blob::<10>(api, srcL, srcLSize) };
        let r = unsafe { blob::<10>(api, srcR, srcRSize) };
        AccessCode(l) < AccessCode(r)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_valid(src: *const u8, srcSize: i32) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte array.
        AccessCode(unsafe { blob(api, src, srcSize) }).valid()
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_toString(src: *const u8, srcSize: i32, separator: *const u16) -> *const u16 {
    state::with(|api| {
        // SAFETY: caller supplies readable array and terminated text.
        let value = AccessCode(unsafe { blob(api, src, srcSize) });
        let text = value.to_u16string(unsafe { abi::text(separator) });
        api.shared_text(&text)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn FeliCaId_operator_equals(
    srcL: *const u8,
    srcLSize: i32,
    srcR: *const u8,
    srcRSize: i32,
) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte arrays.
        let l = unsafe { blob::<16>(api, srcL, srcLSize) };
        let r = unsafe { blob::<16>(api, srcR, srcRSize) };
        FeliCaId(l) == FeliCaId(r)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn FeliCaId_operator_less(
    srcL: *const u8,
    srcLSize: i32,
    srcR: *const u8,
    srcRSize: i32,
) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte arrays.
        let l = unsafe { blob::<16>(api, srcL, srcLSize) };
        let r = unsafe { blob::<16>(api, srcR, srcRSize) };
        FeliCaId(l) < FeliCaId(r)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn FeliCaId_toString(src: *const u8, srcSize: i32) -> *const u16 {
    state::with(|api| {
        // SAFETY: caller supplies readable array and terminated text.
        let value = FeliCaId(unsafe { blob(api, src, srcSize) });
        let text = value.to_u16string();
        api.shared_text(&text)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_operator_equals(
    srcL: *const u8,
    srcLSize: i32,
    srcR: *const u8,
    srcRSize: i32,
) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte arrays.
        let l = unsafe { blob::<17>(api, srcL, srcLSize) };
        let r = unsafe { blob::<17>(api, srcR, srcRSize) };
        AimeOfflineId(l) == AimeOfflineId(r)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_operator_less(
    srcL: *const u8,
    srcLSize: i32,
    srcR: *const u8,
    srcRSize: i32,
) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte arrays.
        let l = unsafe { blob::<17>(api, srcL, srcLSize) };
        let r = unsafe { blob::<17>(api, srcR, srcRSize) };
        AimeOfflineId(l) < AimeOfflineId(r)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_valid(src: *const u8, srcSize: i32) -> bool {
    state::with(|api| {
        // SAFETY: caller supplies readable byte array.
        AimeOfflineId(unsafe { blob(api, src, srcSize) }).valid()
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_toString(src: *const u8, srcSize: i32) -> *const u16 {
    state::with(|api| {
        // SAFETY: caller supplies readable array and terminated text.
        let value = AimeOfflineId(unsafe { blob(api, src, srcSize) });
        let text = value.to_u16string();
        api.shared_text(&text)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_canMake(src: *const u16, separator: *const u16) -> bool {
    // SAFETY: caller supplies terminated strings.
    unsafe { abi::text(src).is_some_and(|s| AccessCode::can_make(s, abi::text(separator))) }
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_make(src: *const u16, separator: *const u16, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        // SAFETY: caller supplies terminated strings and writable destination.
        let result = unsafe {
            abi::text(src)
                .ok_or_else(|| Error::logic("null access-code text"))
                .and_then(|s| AccessCode::try_parse(s, abi::text(separator)))
        };
        let value = api.or_raise(result, AccessCode::INVALID);
        unsafe { store(api, dest, destSize, &value.0) };
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_makeInvalid(dest: *mut u8, destSize: i32) {
    state::with(|api| {
        // SAFETY: caller supplies writable destination.
        unsafe { store(api, dest, destSize, &AccessCode::INVALID.0) }
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AccessCode_getDigit(src: *const u8, srcSize: i32, digitIndex: i32) -> i32 {
    state::with(|api| {
        // SAFETY: caller supplies readable byte array.
        let value = AccessCode(unsafe { blob(api, src, srcSize) });
        api.or_raise(value.try_digit(digitIndex as usize), 0) as i32
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_getType(src: *const u8, srcSize: i32) -> i32 {
    state::with(|api| {
        // SAFETY: caller supplies readable byte array.
        AimeOfflineId(unsafe { blob(api, src, srcSize) }).kind() as i32
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_make_AccessCode(src: *const u8, srcSize: i32, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        // SAFETY: caller supplies readable source and writable destination.
        let value = AccessCode(unsafe { blob(api, src, srcSize) });
        let out = AimeOfflineId::from_access_code(value);
        unsafe { store(api, dest, destSize, &out.0) }
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_make_FeliCaId(src: *const u8, srcSize: i32, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        // SAFETY: caller supplies readable source and writable destination.
        let value = FeliCaId(unsafe { blob(api, src, srcSize) });
        let out = AimeOfflineId::from_felica_id(value);
        unsafe { store(api, dest, destSize, &out.0) }
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_getData_accessCode_get(
    src: *const u8,
    srcSize: i32,
    dest: *mut u8,
    destSize: i32,
) {
    state::with(|api| {
        // SAFETY: caller supplies readable source and writable destination.
        let value = AimeOfflineId(unsafe { blob(api, src, srcSize) });
        let out = value.access_code();
        unsafe { store(api, dest, destSize, &out.0) }
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeOfflineId_getData_feliCaId_get(
    src: *const u8,
    srcSize: i32,
    dest: *mut u8,
    destSize: i32,
) {
    state::with(|api| {
        // SAFETY: caller supplies readable source and writable destination.
        let value = AimeOfflineId(unsafe { blob(api, src, srcSize) });
        let out = value.felica_id();
        unsafe { store(api, dest, destSize, &out.0) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_isAvailable() -> bool {
    state::with(|api| api.client.aime().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_isDBAlive() -> bool {
    state::with(|api| api.client.aime().is_db_alive())
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_isFirmUpdating() -> bool {
    state::with(|api| api.client.aime().is_firm_updating())
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getFirmUpdateProgress() -> f32 {
    state::with(|api| api.client.aime().firm_update_progress())
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getUnitCount() -> i32 {
    state::with(|api| api.client.aime().unit_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignInfoCount() -> i32 {
    state::with(|api| api.client.aime().campaign_info_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getUnit(unitIndex: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.aime().try_unit(unitIndex as usize).map(|_| unitIndex as u32);
        let i = api.or_raise(result, u32::MAX);
        api.handles.get("AimeUnit", [i, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_canStart(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_can_start());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_cancel(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|mut v| v.try_cancel());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_isBusy(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_is_busy());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_hasConfirm(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_has_confirm());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_hasError(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_has_error());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_hasResult(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_has_result());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_acceptConfirm(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|mut v| v.try_accept_confirm());
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getBusyCommand(unit: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_busy_command());
        api.or_raise(result, 0) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getConfirm(unit: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_confirm());
        api.or_raise(result, 0) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getLedStatus(unit: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|v| v.try_led_status());
        api.or_raise(result, 0) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_start(unit: *const c_void, command: i32) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|mut v| v.try_start(command as u32));
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_setLedStatus(unit: *const c_void, status: i32) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api.client.aime().try_unit(i).and_then(|mut v| v.try_set_led_status(status as u32));
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_setLed(unit: *const c_void, onR: u8, onG: u8, onB: u8) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        let result = api
            .client
            .aime()
            .try_unit(i)
            .and_then(|mut v| v.try_set_led(abi::flag(onR), abi::flag(onG), abi::flag(onB)));
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getResult(unit: *const c_void) -> *mut c_void {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.handles.get("AimeResult", [i as u32, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getErrorInfo(unit: *const c_void) -> *mut c_void {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.handles.get("AimeErrorInfo", [i as u32, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_valid(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_valid());
        api.or_raise(r, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_isReaderDetected(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_is_reader_detected());
        api.or_raise(r, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_isMobile(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_is_mobile());
        api.or_raise(r, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_isSegaIdRegistered(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_is_sega_id_registered());
        api.or_raise(r, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getAimeId(result: *const c_void) -> u32 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_aime_id().map(|v| v.0));
        api.or_raise(r, u32::MAX)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getRelatedAimeIdCount(result: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_related_aime_id_count().map(|v| v as i32));
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getHardVersion(result: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_hard_version().map(|v| v.as_ptr()));
        api.or_raise(r, std::ptr::null())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getFirmVersion(result: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_firm_version().map(|v| v.as_ptr()));
        api.or_raise(r, std::ptr::null())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getSegaIdAuthKey(result: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api
            .client
            .aime()
            .try_result(i)
            .and_then(|v| v.try_sega_id_auth_key().map(|v| v.map_or(std::ptr::null(), |s| s.as_ptr())));
        api.or_raise(r, std::ptr::null())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getRelatedAimeId(result: *const c_void, index_: i32) -> u32 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_related_aime_id(index_ as usize)).map(|v| v.0);
        api.or_raise(r, u32::MAX)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeResult_getAccessCode(result: *const c_void, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_access_code());
        let value: AccessCode = api.or_raise(r, AccessCode::INVALID); // SAFETY: caller supplies writable destination.
        unsafe { store(api, dest, destSize, &value.0) }
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeResult_getOfflineId(result: *const c_void, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let r = api.client.aime().try_result(i).and_then(|v| v.try_offline_id());
        let value: AimeOfflineId = api.or_raise(r, AimeOfflineId::NONE); // SAFETY: caller supplies writable destination.
        unsafe { store(api, dest, destSize, &value.0) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeErrorId_getCategory(errorId: i32) -> i32 {
    state::with(|api| {
        let r = AimeErrorId(errorId as u32).try_category().map(|v| v as i32);
        api.or_raise(r, 4)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeErrorInfo_base(info: *const c_void) -> *mut c_void {
    state::with(|api| {
        let i = index(api, info, "AimeErrorInfo");
        api.handles.get("AimeErrorInfo", [i as u32, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeErrorInfo_getCategory(info: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, info, "AimeErrorInfo");
        let r = api.client.aime().try_error_info(i).and_then(|v| v.try_category()).map(|v| v as u32 as i32);
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeErrorInfo_getId(info: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, info, "AimeErrorInfo");
        let r = api.client.aime().try_error_info(i).and_then(|v| v.try_id()).map(|v| v.0 as i32);
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignInfo(index_: i32) -> *mut c_void {
    state::with(|api| {
        let r = api.client.aime().try_campaign_info(index_ as usize).map(|_| index_ as u32);
        let i = api.or_raise(r, u32::MAX);
        api.handles.get("AimeCampaignInfo", [i, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_id_get(info: *const c_void) -> u32 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.campaign_id());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_name_get(info: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return u16cstr!("").as_ptr();
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.name().as_ptr());
        api.or_raise(r, u16cstr!("").as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_noticeTime_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.notice_time().micros());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_openTimeRange_begin_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.open_time_range().start.micros());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_openTimeRange_end_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.open_time_range().end.micros());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_rewardTimeRange_begin_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.reward_time_range().start.micros());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_rewardTimeRange_end_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        let r = api.client.aime().try_campaign_info(i).map(|v| v.reward_time_range().end.micros());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignProgressCount(aimeId: u32) -> i32 {
    state::with(|api| {
        let r = api.client.aime().try_campaign_progress_count(AimeId(aimeId));
        api.or_raise(r, 0) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignProgress(aimeId: u32, index_: i32) -> *mut c_void {
    state::with(|api| {
        let r = api
            .client
            .aime()
            .try_campaign_progress(AimeId(aimeId), index_ as usize)
            .map(|_| [aimeId, index_ as u32, 0]);
        let key = api.or_raise(r, [0, u32::MAX, 0]);
        api.handles.get("AimeCampaignProgress", key)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignProgress_id_get(progress: *const c_void) -> u32 {
    state::with(|api| {
        let Some([id, i, _]) = api.handles.decode(progress, "AimeCampaignProgress") else {
            return 0;
        };
        if i == u32::MAX {
            return 0;
        }
        let r = api.client.aime().try_campaign_progress(AimeId(id), i as usize).map(|v| v.campaign_id());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignProgress_entry_get(progress: *const c_void) -> bool {
    state::with(|api| {
        let Some([id, i, _]) = api.handles.decode(progress, "AimeCampaignProgress") else {
            return false;
        };
        if i == u32::MAX {
            return false;
        }
        let r = api.client.aime().try_campaign_progress(AimeId(id), i as usize).map(|v| v.entry());
        api.or_raise(r, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignProgress_bits_get(progress: *const c_void) -> u32 {
    state::with(|api| {
        let Some([id, i, _]) = api.handles.decode(progress, "AimeCampaignProgress") else {
            return 0;
        };
        if i == u32::MAX {
            return 0;
        }
        let r = api.client.aime().try_campaign_progress(AimeId(id), i as usize).map(|v| v.bits());
        api.or_raise(r, 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_requestCampaignProgress(aimeId: u32) -> *mut c_void {
    state::with(|api| {
        let r = api.client.aime().try_request_campaign_progress(AimeId(aimeId));
        let state = api.or_raise(r, RequestState::empty());
        api.request_handle("AimeCampaignRequest", [aimeId, 0, 0], state)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_requestCampaignProgress_lastResult(aimeId: u32) -> *mut c_void {
    state::with(|api| {
        if !AimeId(aimeId).valid() {
            api.raise(Error::logic("invalid Aime identity"));
            return std::ptr::null_mut();
        }
        let h = api.handles.get("AimeCampaignRequest", [aimeId, 0, 0]);
        if api.request_state(h).is_some() { h } else { std::ptr::null_mut() }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_sendLog(aimeId: u32, status: i32, gameCostIndex: i32, gameCostCount: i32) -> *mut c_void {
    state::with(|api| {
        let r = api.client.aime().try_send_log(
            AimeId(aimeId),
            status as u32,
            gameCostIndex as usize,
            gameCostCount as u32,
            DateTime::from_micros(0),
            true,
        );
        let state = api.or_raise(r, RequestState::empty());
        api.request_handle("AimeLog", [0, 0, 0], state)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_sendLogWithCredit(aimeId: u32, status: i32, credit: u32) -> *mut c_void {
    state::with(|api| {
        let r = api.client.aime().try_send_log_with_credit(
            AimeId(aimeId),
            status as u32,
            credit,
            DateTime::from_micros(0),
            true,
        );
        let state = api.or_raise(r, RequestState::empty());
        api.request_handle("AimeLog", [0, 0, 0], state)
    })
}
