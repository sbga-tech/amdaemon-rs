//! Aime Pay live selectors, packed AccessCode blobs and blocking start requests (`payment.md` §5).

use std::ffi::c_void;

use amdaemon_client::{AccessCode, AimeId, AimePayDealResult, Client, Error};
use widestring::u16cstr;

use crate::abi;
use crate::state::{self, Api};

use super::index;

macro_rules! export {
    ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty, |$api:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: $ty),*) -> $ret { state::with(|$api| $body) }
    };
}

export!(AimePay_isAvailable() -> bool, |api| api.client.aime_pay().is_available());
export!(AimePay_isActivated() -> bool, |api| api.client.aime_pay().is_activated());
export!(AimePay_getActivatedLocationInfo() -> *mut c_void, |api| api.handles.get("AimePayLocationInfo", [1, 0, 0]));
export!(AimePay_getCurrentLocationInfo() -> *mut c_void, |api| api.handles.get("AimePayLocationInfo", [0; 3]));
export!(AimePay_getOperation() -> *mut c_void, |api| api.handles.get("AimePayOperation", [0; 3]));
export!(AimePay_getDealResultCount() -> i32, |api| api.client.aime_pay().deal_result_count() as i32);
export!(AimePay_getDealSummaryCount() -> i32, |api| api.client.aime_pay().deal_summary_count() as i32);
export!(AimePay_getDealResult(index: i32) -> *mut c_void, |api| {
    let result = api.client.aime_pay().try_deal_result(index as u32).map(|_| index as u32);
    let index = api.or_raise(result, 5);
    api.handles.get("AimePayDealResult", [index, 0, 0])
});
export!(AimePay_getDealSummary(index: i32) -> *mut c_void, |api| {
    let result = api.client.aime_pay().try_deal_summary(index as u32).map(|_| index as u32);
    let index = api.or_raise(result, 7);
    api.handles.get("AimePayDealSummary", [index, 0, 0])
});

export!(AimePayLocationInfo_valid(info: *const c_void) -> bool, |api| {
    let activated = index(api, info, "AimePayLocationInfo") == 1;
    let aime = api.client.aime_pay();
    if activated { aime.activated_location_info().valid() } else { aime.current_location_info().valid() }
});
export!(AimePayLocationInfo_getName(info: *const c_void) -> *const u16, |api| {
    let activated = index(api, info, "AimePayLocationInfo") == 1;
    let aime = api.client.aime_pay();
    if activated {
        aime.activated_location_info().name().as_ptr()
    } else {
        aime.current_location_info().name().as_ptr()
    }
});
export!(AimePayLocationInfo_getCompanyName(info: *const c_void) -> *const u16, |api| {
    let activated = index(api, info, "AimePayLocationInfo") == 1;
    let aime = api.client.aime_pay();
    if activated {
        aime.activated_location_info().company_name().as_ptr()
    } else {
        aime.current_location_info().company_name().as_ptr()
    }
});

export!(AimePayOperation_isDealAvailable(_operation: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .is_deal_available());
export!(AimePayOperation_canOperateDeal(_operation: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .can_operate_deal());
export!(AimePayOperation_isBusy(_operation: *const c_void) -> bool, |api| api.client.aime_pay().operation().is_busy());
export!(AimePayOperation_isCancellable(_operation: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .is_cancellable());
export!(AimePayOperation_hasConfirm(_operation: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .has_confirm());
export!(
    AimePayOperation_getConfirm(_operation: *const c_void) -> i32,
    |api| api.client.aime_pay().operation().confirm() as i32
);
export!(AimePayOperation_isErrorOccurred(_operation: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .is_error_occurred());
export!(AimePayOperation_hasDealResult(_operation: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .has_deal_result());
export!(AimePayOperation_getUserSetting(_operation: *const c_void) -> *mut c_void, |api| api
    .handles
    .get("AimePayUserSetting", [0; 3]));
export!(AimePayOperation_getDealResult(_operation: *const c_void) -> *mut c_void, |api| api
    .handles
    .get("AimePayDealResult", [u32::MAX, 0, 0]));
export!(AimePayOperation_cancel(_operation: *const c_void) -> bool, |api| {
    let result = api.client.aime_pay().operation().try_cancel();
    api.or_raise(result, false)
});
export!(AimePayOperation_checkDisplay(_operation: *const c_void) -> bool, |api| {
    let result = api.client.aime_pay().operation().try_check_display();
    api.or_raise(result, false)
});
export!(AimePayOperation_activate(_operation: *const c_void) -> bool, |api| {
    let result = api.client.aime_pay().operation().try_activate();
    api.or_raise(result, false)
});
export!(AimePayOperation_deactivate(_operation: *const c_void) -> bool, |api| {
    let result = api.client.aime_pay().operation().try_deactivate();
    api.or_raise(result, false)
});
export!(AimePayOperation_requestUserSetting(_operation: *const c_void, aime_id: u32) -> bool, |api| {
    let result = api.client.aime_pay().operation().try_request_user_setting(AimeId(aime_id));
    api.or_raise(result, false)
});
export!(AimePayOperation_canAddCoin(_operation: *const c_void, player_index: i32, coin: u32) -> bool, |api| {
    let result = api.client.aime_pay().operation().try_can_add_coin(player_index as u32, coin);
    api.or_raise(result, false)
});

/// # Safety
/// `param` is null or a terminated UTF-16 string, readable throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimePayOperation_acceptConfirm(_operation: *const c_void, param: *const u16) -> bool {
    // SAFETY: the caller supplies the optional terminated UTF-16 string.
    let param = unsafe { abi::text(param) };
    state::with(|api| {
        let result = api.client.aime_pay().operation().try_accept_confirm(param);
        api.or_raise(result, false)
    })
}

/// `castTo<AccessCode>` consumes the first ten bytes, accepts trailing bytes and continues with zero storage
/// after a size exception. AccessCode's BCD validity is checked later by the client in its normal argument order.
fn access_code(api: &mut Api, bytes: Option<&[u8]>) -> AccessCode {
    match bytes.and_then(|bytes| bytes.get(..AccessCode::SIZE)).and_then(|bytes| bytes.try_into().ok()) {
        Some(bytes) => AccessCode::from_bytes(bytes),
        None => {
            api.raise(Error::logic("the access-code source size is not enough"));
            AccessCode::default()
        }
    }
}

/// # Safety
/// `access_code_bytes` is null or readable for `access_code_size` bytes during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimePayOperation_payToCoin(
    _operation: *const c_void,
    player_index: i32,
    aime_id: u32,
    access_code_bytes: *const u8,
    access_code_size: i32,
    coin: u32,
) -> bool {
    // SAFETY: the caller keeps the input byte array readable.
    let bytes = unsafe { abi::bytes(access_code_bytes, access_code_size) };
    state::with(|api| {
        let access = access_code(api, bytes);
        let result =
            api.client.aime_pay().operation().try_pay_to_coin(player_index as u32, AimeId(aime_id), access, coin);
        api.or_raise(result, false)
    })
}

/// # Safety
/// `access_code_bytes` is null or readable for `access_code_size` bytes; `item_id` is null or terminated UTF-16.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimePayOperation_payAmount(
    _operation: *const c_void,
    aime_id: u32,
    access_code_bytes: *const u8,
    access_code_size: i32,
    item_id: *const u16,
    count: u32,
    option_number: i64,
) -> bool {
    // SAFETY: the caller supplies both readable input buffers.
    let bytes = unsafe { abi::bytes(access_code_bytes, access_code_size) };
    // SAFETY: the caller supplies the optional terminated string.
    let item = unsafe { abi::text(item_id) };
    state::with(|api| {
        let access = access_code(api, bytes);
        let Some(item) = item else {
            api.raise(Error::logic("the item id is null"));
            return false;
        };
        let result =
            api.client.aime_pay().operation().try_pay_amount(AimeId(aime_id), access, item, count, option_number);
        api.or_raise(result, false)
    })
}

export!(AimePayUserSetting_valid(_setting: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .user_setting()
    .valid());
export!(AimePayUserSetting_getAimeId(_setting: *const c_void) -> u32, |api| api
    .client
    .aime_pay()
    .operation()
    .user_setting()
    .aime_id()
    .raw());
export!(AimePayUserSetting_isCreditCardAvailable(_setting: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .user_setting()
    .is_credit_card_available());
export!(AimePayUserSetting_canSkipAimeHold(_setting: *const c_void) -> bool, |api| api
    .client
    .aime_pay()
    .operation()
    .user_setting()
    .can_skip_aime_hold());

fn result<T>(
    client: &mut Client,
    index: u32,
    read: impl FnOnce(&AimePayDealResult<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut aime = client.aime_pay();
    if index == u32::MAX {
        let operation = aime.operation();
        read(&operation.deal_result())
    } else {
        read(&aime.try_deal_result(index)?)
    }
}
fn result_field<T>(
    api: &mut Api,
    handle: *const c_void,
    fallback: T,
    read: impl FnOnce(&AimePayDealResult<'_>) -> Result<T, Error>,
) -> T {
    let index = index(api, handle, "AimePayDealResult");
    let result = result(&mut api.client, index, read);
    api.or_raise(result, fallback)
}

export!(AimePayDealResult_valid(result: *const c_void) -> bool, |api| result_field(api, result, false, |result| {
    result.try_valid()
}));
export!(AimePayDealResult_getStatus(result: *const c_void) -> i32, |api| result_field(api, result, 0, |result| result
    .try_status()
    .map(|value| value as i32)));
export!(AimePayDealResult_getTime(result: *const c_void) -> u64, |api| result_field(api, result, 0, |result| result
    .try_time()
    .map(|time| time.micros())));
export!(AimePayDealResult_getErrorCode(result: *const c_void) -> *const u16, |api| result_field(
    api,
    result,
    u16cstr!("").as_ptr(),
    |result| result.try_error_code().map(|text| text.as_ptr())
));
export!(AimePayDealResult_getItemId(result: *const c_void) -> *const u16, |api| result_field(
    api,
    result,
    u16cstr!("").as_ptr(),
    |result| result.try_item_id().map(|text| text.as_ptr())
));
export!(AimePayDealResult_getItemCount(result: *const c_void) -> u32, |api| result_field(api, result, 0, |result| {
    result.try_item_count()
}));
export!(AimePayDealResult_getAmount(result: *const c_void) -> i32, |api| result_field(api, result, 0, |result| result
    .try_amount()));
export!(AimePayDealResult_getReceiptId(result: *const c_void) -> u64, |api| result_field(api, result, 0, |result| {
    result.try_receipt_id()
}));

/// # Safety
/// `dest` is null or exclusively writable for `dest_size` bytes. A successful copy writes exactly ten bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AimePayDealResult_getAccessCode(result: *const c_void, dest: *mut u8, dest_size: i32) {
    state::with(|api| {
        let access = result_field(api, result, AccessCode::default(), |result| result.try_access_code());
        if dest_size < 0 {
            api.raise(Error::logic("the destination size is less than zero"));
            return;
        }
        if dest_size < AccessCode::SIZE as i32 {
            api.raise(Error::logic("the destination size is not enough"));
            return;
        }
        // SAFETY: the caller supplies exclusive writable output storage.
        let Some(dest) = (unsafe { abi::bytes_mut(dest, dest_size) }) else {
            api.raise(Error::logic("the destination is null"));
            return;
        };
        dest[..AccessCode::SIZE].copy_from_slice(access.as_bytes());
    });
}

export!(AimePayDealSummary_getDate(summary: *const c_void) -> u64, |api| {
    let index = index(api, summary, "AimePayDealSummary");
    let result =
        api.client.aime_pay().try_deal_summary(index).and_then(|summary| summary.try_date()).map(|date| date.micros());
    api.or_raise(result, 0)
});
export!(AimePayDealSummary_getAmount(summary: *const c_void) -> u32, |api| {
    let index = index(api, summary, "AimePayDealSummary");
    let result = api.client.aime_pay().try_deal_summary(index).and_then(|summary| summary.try_amount());
    api.or_raise(result, 0)
});
export!(AimePayDealSummary_getCount(summary: *const c_void) -> u32, |api| {
    let index = index(api, summary, "AimePayDealSummary");
    let result = api.client.aime_pay().try_deal_summary(index).and_then(|summary| summary.try_count());
    api.or_raise(result, 0)
});
