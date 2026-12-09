//! Aime ABI adapters. Byte layouts and UTF-16 parsing are binary-specific; identity logic lives in the client.
//! Campaign terminology follows the inferred 2024 client fields. Handles name live views, never snapshots.
use crate::{
    abi,
    state::{self, Api},
};
use amdaemon_client::{AccessCode, AimeErrorId, AimeId, AimeOfflineId, DateTime, Error, FeliCaId};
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
        let value = match unsafe { abi::text(src) } {
            Some(text) => AccessCode::parse(text, unsafe { abi::text(separator) }),
            None => {
                api.raise(Error::logic("null access-code text"));
                AccessCode::INVALID
            }
        };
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
        value.digit(digitIndex as usize) as i32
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
        let i = api.attempt_or(u32::MAX, |c| {
            c.aime().unit(unitIndex as usize);
            unitIndex as u32
        });
        api.handles.get("AimeUnit", [i, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_canStart(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).can_start())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_cancel(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).cancel())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_isBusy(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).is_busy())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_hasConfirm(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).has_confirm())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_hasError(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).has_error())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_hasResult(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).has_result())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_acceptConfirm(unit: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).accept_confirm())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getBusyCommand(unit: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).busy_command()) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getConfirm(unit: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).confirm()) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_getLedStatus(unit: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).led_status()) as i32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_start(unit: *const c_void, command: i32) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).start(command as u32))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_setLedStatus(unit: *const c_void, status: i32) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).set_led_status(status as u32))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeUnit_setLed(unit: *const c_void, onR: u8, onG: u8, onB: u8) -> bool {
    state::with(|api| {
        let i = index(api, unit, "AimeUnit");
        api.chain(|c| c.aime().unit(i).set_led(abi::flag(onR), abi::flag(onG), abi::flag(onB)))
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
        api.chain(|c| c.aime().result(i).valid())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_isReaderDetected(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).is_reader_detected())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_isMobile(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).is_mobile())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_isSegaIdRegistered(result: *const c_void) -> bool {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).is_sega_id_registered())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getAimeId(result: *const c_void) -> u32 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).aime_id().0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getRelatedAimeIdCount(result: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).related_aime_id_count() as i32)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getHardVersion(result: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.attempt_or(std::ptr::null(), |c| c.aime().result(i).hard_version().as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getFirmVersion(result: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.attempt_or(std::ptr::null(), |c| c.aime().result(i).firm_version().as_ptr())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getSegaIdAuthKey(result: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).sega_id_auth_key().map_or(std::ptr::null(), |s| s.as_ptr()))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeResult_getRelatedAimeId(result: *const c_void, index_: i32) -> u32 {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        api.chain(|c| c.aime().result(i).related_aime_id(index_ as usize).0)
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeResult_getAccessCode(result: *const c_void, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let value: AccessCode = api.chain(|c| c.aime().result(i).access_code()); // SAFETY: caller supplies writable destination.
        unsafe { store(api, dest, destSize, &value.0) }
    })
}

/// # Safety
/// Strings must be NUL-terminated UTF-16; buffers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimeResult_getOfflineId(result: *const c_void, dest: *mut u8, destSize: i32) {
    state::with(|api| {
        let i = index(api, result, "AimeResult");
        let value: AimeOfflineId = api.chain(|c| c.aime().result(i).offline_id()); // SAFETY: caller supplies writable destination.
        unsafe { store(api, dest, destSize, &value.0) }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeErrorId_getCategory(errorId: i32) -> i32 {
    state::with(|_| AimeErrorId(errorId as u32).category() as i32)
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
        api.chain(|c| c.aime().error_info(i).category() as u32 as i32)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeErrorInfo_getId(info: *const c_void) -> i32 {
    state::with(|api| {
        let i = index(api, info, "AimeErrorInfo");
        api.chain(|c| c.aime().error_info(i).id().0 as i32)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignInfo(index_: i32) -> *mut c_void {
    state::with(|api| {
        let i = api.attempt_or(u32::MAX, |c| {
            c.aime().campaign_info(index_ as usize);
            index_ as u32
        });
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
        api.client.aime().campaign_info(i).campaign_id()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_name_get(info: *const c_void) -> *const u16 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return u16cstr!("").as_ptr();
        }
        api.client.aime().campaign_info(i).name().as_ptr()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_noticeTime_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        api.client.aime().campaign_info(i).notice_time().micros()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_openTimeRange_begin_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        api.client.aime().campaign_info(i).open_time_range().start.micros()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_openTimeRange_end_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        api.client.aime().campaign_info(i).open_time_range().end.micros()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_rewardTimeRange_begin_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        api.client.aime().campaign_info(i).reward_time_range().start.micros()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn AimeCampaignInfo_rewardTimeRange_end_get(info: *const c_void) -> u64 {
    state::with(|api| {
        let i = index(api, info, "AimeCampaignInfo");
        if i == u32::MAX as usize {
            return 0;
        }
        api.client.aime().campaign_info(i).reward_time_range().end.micros()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignProgressCount(aimeId: u32) -> i32 {
    state::with(|api| api.client.aime().campaign_progress_count(AimeId(aimeId)) as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_getCampaignProgress(aimeId: u32, index_: i32) -> *mut c_void {
    state::with(|api| {
        let key = api.attempt_or([0, u32::MAX, 0], |c| {
            c.aime().campaign_progress(AimeId(aimeId), index_ as usize);
            [aimeId, index_ as u32, 0]
        });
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
        api.client.aime().campaign_progress(AimeId(id), i as usize).campaign_id()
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
        api.client.aime().campaign_progress(AimeId(id), i as usize).entry()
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
        api.client.aime().campaign_progress(AimeId(id), i as usize).bits()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_requestCampaignProgress(aimeId: u32) -> *mut c_void {
    state::with(|api| {
        let state = api.client.aime().request_campaign_progress(AimeId(aimeId));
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
        let state = api.client.aime().send_log(
            AimeId(aimeId),
            status as u32,
            gameCostIndex as usize,
            gameCostCount as u32,
            DateTime::from_micros(0),
            true,
        );
        api.request_handle("AimeLog", [0, 0, 0], state)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Aime_sendLogWithCredit(aimeId: u32, status: i32, credit: u32) -> *mut c_void {
    state::with(|api| {
        let state = api.client.aime().send_log_with_credit(
            AimeId(aimeId),
            status as u32,
            credit,
            DateTime::from_micros(0),
            true,
        );
        api.request_handle("AimeLog", [0, 0, 0], state)
    })
}
