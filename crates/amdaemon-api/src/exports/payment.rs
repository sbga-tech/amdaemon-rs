//! Credit, e-money and Aime Pay C facades (`spec/client/payment.md`, especially the §6 language bridges).
//! Handles retain selectors, never snapshots. Bridge queues intentionally outlive hook reset; each event is
//! boxed so an outstanding `check` pointer survives queue growth. These binary-specific bridges reuse the
//! client's native hook/executor machinery rather than introducing a second IPC implementation.

use std::ffi::c_void;
use std::rc::Rc;

use amdaemon_client::{Client, CreditUnit, EMoneyBrand, EMoneyResult, Error};
use widestring::{U16CString, u16cstr};

use crate::abi;
use crate::state::{self, Api, CoinEvent, SoundEvent};

mod aime_pay;

macro_rules! export {
    ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty, |$api:ident| $body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: $ty),*) -> $ret {
            state::with(|$api| $body)
        }
    };
}

macro_rules! constant {
    ($($name:ident: $ty:ty = $value:expr;)*) => {$ (
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() -> $ty { $value }
    )*};
}

constant! {
    CreditBookkeeping_CoinChuteCount_get: i32 = 4;
    CreditConfig_MaxCoinChuteCount_get: i32 = 2;
    CreditConfig_MaxGameCostCount_get: i32 = 8;
    EMoneyBrandIdCount_get: i32 = 7;
    MaxAimePayAmountCount_get: u32 = 99999;
    MaxAimePayDealResultCount_get: i32 = 5;
    MaxAimePayDealSummaryCount_get: i32 = 7;
    MaxAimePayErrorCodeLength_get: i32 = 18;
    MaxAimePayItemIdLength_get: i32 = 13;
    MaxEMoneyAmountCount_get: u32 = 99999;
    MaxEMoneyBrandNameLength_get: i32 = 15;
    MaxEMoneyCardNumberLength_get: i32 = 20;
    MaxEMoneyDealNumberLength_get: i32 = 20;
    MaxEMoneyDealResultCount_get: i32 = 20;
    MaxEMoneyItemIdLength_get: i32 = 13;
    MaxEMoneyReportCount_get: i32 = 20;
    MaxEMoneyTerminalIdLength_get: i32 = 30;
    MaxEMoneyTerminalSerialLength_get: i32 = 20;
    AimePayCheckInPinCodeLength_get: i32 = 4;
}

fn index(api: &Api, handle: *const c_void, kind: &'static str) -> u32 {
    api.handles.decode(handle, kind).map_or(u32::MAX, |indices| indices[0])
}

fn credit_unit<T>(
    api: &mut Api,
    handle: *const c_void,
    fallback: T,
    read: impl FnOnce(&mut CreditUnit<'_>) -> Result<T, Error>,
) -> T {
    let player = index(api, handle, "CreditUnit");
    let result = {
        let mut credit = api.client.credit();
        credit.try_player(player).and_then(|mut unit| read(&mut unit))
    };
    api.or_raise(result, fallback)
}

export!(Credit_isAvailable() -> bool, |api| api.client.credit().is_available());
export!(Credit_isCoinInIgnored() -> bool, |api| api.client.credit().is_coin_in_ignored());
export!(Credit_getPlayerCount() -> i32, |api| api.client.credit().player_count() as i32);
export!(Credit_setCoinInIgnored(ignored: u8) -> bool, |api| {
    let result = api.client.credit().try_set_coin_in_ignored(abi::flag(ignored));
    api.or_raise(result, false)
});
export!(Credit_clearBackup() -> bool, |api| {
    let result = api.client.credit().try_clear_backup();
    api.or_raise(result, false)
});
export!(Credit_getBookkeeping() -> *mut c_void, |api| api.handles.get("CreditBookkeeping", [0; 3]));
export!(Credit_getConfig() -> *mut c_void, |api| api.handles.get("CreditConfig", [0; 3]));
export!(Credit_getSpecialDevice() -> *mut c_void, |api| api.handles.get("CreditSpecialDevice", [0; 3]));
export!(Credit_getPlayer(player_index: i32) -> *mut c_void, |api| {
    let result = api.client.credit().try_player(player_index as u32).map(|_| player_index as u32);
    let player = api.or_raise(result, u32::MAX);
    api.handles.get("CreditUnit", [player, 0, 0])
});

export!(Credit_setCoinInHook_register() -> (), |api| {
    let events = Rc::clone(&api.payment.coins);
    api.client.credit().set_coin_in_hook(Box::new(move |sound, players| {
        let mut event = CoinEvent { sound: sound.map_or(0, |sound| sound as i32), count: players.len().min(8) as i32, players: [0; 8] };
        for (slot, player) in event.players.iter_mut().zip(players.iter().take(8)) {
            *slot = *player as i32;
        }
        events.borrow_mut().push_back(Box::new(event));
        true
    }));
});
export!(Credit_resetCoinInHook() -> (), |api| api.client.credit().reset_coin_in_hook());
export!(Credit_setCoinInHook_done() -> (), |api| { api.payment.coins.borrow_mut().pop_front(); });

/// # Safety
/// Output pointers are null or writable for their declared types. The returned player array remains valid
/// until `Credit_setCoinInHook_done` consumes the event.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Credit_setCoinInHook_check(
    sound: *mut i32,
    player_indices: *mut *const i32,
    player_count: *mut i32,
) -> bool {
    state::with(|api| {
        let events = api.payment.coins.borrow();
        let front = events.front();
        // SAFETY: the caller supplies the output slots; event storage is boxed and retained through done.
        unsafe {
            abi::out(sound, front.map_or(0, |event| event.sound));
            abi::out(player_indices, front.map_or(std::ptr::null(), |event| event.players.as_ptr()));
            abi::out(player_count, front.map_or(0, |event| event.count));
        }
        front.is_some()
    })
}

export!(CreditUnit_getCredit(unit: *const c_void) -> u32, |api| credit_unit(api, unit, u32::MAX, |unit| unit
    .try_credit()));
export!(CreditUnit_getRemain(unit: *const c_void) -> u32, |api| credit_unit(api, unit, u32::MAX, |unit| unit
    .try_remain()));
export!(CreditUnit_getAddableCoin(unit: *const c_void) -> u32, |api| credit_unit(api, unit, u32::MAX, |unit| unit
    .try_addable_coin()));
export!(CreditUnit_isZero(unit: *const c_void) -> bool, |api| credit_unit(api, unit, false, |unit| unit.try_is_zero()));
// These properties deliberately do not validate the player selector.
export!(CreditUnit_getCoinToCredit(_unit: *const c_void) -> u32, |api| api
    .client
    .credit()
    .config()
    .coin_to_credit()
    .max(1));
export!(CreditUnit_isFreePlay(_unit: *const c_void) -> bool, |api| api.client.credit().config().is_free_play());
export!(CreditUnit_getGameCost(_unit: *const c_void, game_cost_index: i32) -> u32, |api| {
    let result = api.client.credit().config().try_game_cost(game_cost_index as u32);
    api.or_raise(result, 0)
});
export!(CreditUnit_isGameCostEnough(unit: *const c_void, game_cost_index: i32, count: i32) -> bool, |api| {
    let player = index(api, unit, "CreditUnit");
    let credit = api.client.credit().try_player(player).and_then(|unit| unit.try_credit());
    let credit = match credit {
        Ok(value) => value,
        Err(error) => {
            api.raise(error);
            return false;
        }
    };
    // Returning from the invalid-cost exception continues with cost zero in the original.
    let cost = api.client.credit().config().try_game_cost(game_cost_index as u32);
    let cost = api.or_raise(cost, 0);
    if !(1..=99).contains(&count) {
        api.raise(Error::logic("the count is out of range"));
        return false;
    }
    api.client.credit().config().is_free_play() || credit >= (count as u32).wrapping_mul(cost)
});
export!(CreditUnit_payGameCost(unit: *const c_void, game_cost_index: i32, count: i32) -> bool, |api| {
    credit_unit(api, unit, false, |unit| unit.try_pay_game_cost(game_cost_index as u32, count as u32))
});
export!(CreditUnit_toString(unit: *const c_void) -> *const u16, |api| {
    credit_unit(api, unit, std::ptr::null(), |unit| unit.try_with_formatted_text(|text| text.as_ptr()))
});

export!(CreditConfig_coinChuteCommon_get(_config: *const c_void) -> bool, |api| api
    .client
    .credit()
    .config()
    .coin_chute_common());
export!(CreditConfig_serviceCommon_get(_config: *const c_void) -> bool, |api| api
    .client
    .credit()
    .config()
    .service_common());
export!(CreditConfig_freePlay_get(_config: *const c_void) -> bool, |api| api.client.credit().config().is_free_play());
export!(CreditConfig_bonusAdder_get(_config: *const c_void) -> u32, |api| api.client.credit().config().bonus_adder());
export!(CreditConfig_coinToCredit_get(_config: *const c_void) -> u32, |api| api
    .client
    .credit()
    .config()
    .coin_to_credit());
export!(CreditConfig_coinAmount_get(_config: *const c_void) -> u32, |api| api.client.credit().config().coin_amount());
export!(CreditConfig_coinMultipliers_get(_config: *const c_void, coin_chute_index: i32) -> u32, |api| {
    let result = api.client.credit().config().try_coin_multiplier(coin_chute_index as u32);
    api.or_raise(result, 0)
});
export!(CreditConfig_gameCosts_get(_config: *const c_void, game_cost_index: i32) -> u32, |api| {
    let result = api.client.credit().config().try_game_cost(game_cost_index as u32);
    api.or_raise(result, 0)
});
export!(CreditBookkeeping_coins_get(_bookkeeping: *const c_void, coin_chute_index: i32) -> u32, |api| {
    let result = api.client.credit().bookkeeping().try_coin(coin_chute_index as u32);
    api.or_raise(result, 0)
});
export!(CreditBookkeeping_totalCoin_get(_bookkeeping: *const c_void) -> u32, |api| api
    .client
    .credit()
    .bookkeeping()
    .total_coin());
export!(CreditBookkeeping_coinCredit_get(_bookkeeping: *const c_void) -> u32, |api| api
    .client
    .credit()
    .bookkeeping()
    .coin_credit());
export!(CreditBookkeeping_serviceCredit_get(_bookkeeping: *const c_void) -> u32, |api| api
    .client
    .credit()
    .bookkeeping()
    .service_credit());
export!(CreditBookkeeping_eMoneyCoin_get(_bookkeeping: *const c_void) -> u32, |api| api
    .client
    .credit()
    .bookkeeping()
    .e_money_coin());
export!(CreditBookkeeping_eMoneyCredit_get(_bookkeeping: *const c_void) -> u32, |api| api
    .client
    .credit()
    .bookkeeping()
    .e_money_credit());
export!(CreditBookkeeping_totalCredit_get(_bookkeeping: *const c_void) -> u32, |api| api
    .client
    .credit()
    .bookkeeping()
    .total_credit());
export!(CreditSpecialDevice_isAvailable(_device: *const c_void) -> bool, |api| api
    .client
    .credit()
    .special_device()
    .is_available());
export!(CreditSpecialDevice_isLockoutOn(_device: *const c_void) -> bool, |api| api
    .client
    .credit()
    .special_device()
    .is_lockout_on());
export!(CreditSpecialDevice_lockout(_device: *const c_void, on: u8) -> bool, |api| {
    let result = api.client.credit().special_device().try_lockout(abi::flag(on));
    api.or_raise(result, false)
});

export!(EMoney_isAvailable() -> bool, |api| api.client.emoney().is_available());
export!(EMoney_isServiceAlive() -> bool, |api| api.client.emoney().is_service_alive());
export!(EMoney_isAuthCompleted() -> bool, |api| api.client.emoney().is_auth_completed());
export!(EMoney_getTerminalId() -> *const u16, |api| api.client.emoney().terminal_id().map_or(std::ptr::null(), |text| text.as_ptr()));
export!(EMoney_getTerminalSerial() -> *const u16, |api| api.client.emoney().terminal_serial().map_or(std::ptr::null(), |text| text.as_ptr()));
export!(EMoney_getOperation() -> *mut c_void, |api| api.handles.get("EMoneyOperation", [0; 3]));
export!(EMoney_getAvailableBrandCount(for_balance: u8) -> i32, |api| api
    .client
    .emoney()
    .available_brand_count(abi::flag(for_balance))
    as i32);
export!(EMoney_isBrandAvailable(brand_id: i32, for_balance: u8) -> bool, |api| {
    let result = api.client.emoney().try_is_brand_available(brand_id as u32, abi::flag(for_balance));
    api.or_raise(result, false)
});
export!(EMoney_getAvailableBrand(index: i32, for_balance: u8) -> *mut c_void, |api| {
    let result = api.client.emoney().try_available_brand(index as u32, abi::flag(for_balance)).map(|_| ());
    let valid = api.or_raise(result.map(|()| true), false);
    api.handles
        .get("EMoneyBrand", if valid { [if abi::flag(for_balance) { 2 } else { 1 }, index as u32, 0] } else { [0; 3] })
});
export!(EMoney_getBrand(brand_id: i32) -> *mut c_void, |api| {
    let result = api.client.emoney().try_brand(brand_id as u32).map(|_| ());
    let valid = api.or_raise(result.map(|()| true), false);
    api.handles.get("EMoneyBrand", if valid { [5, brand_id as u32, 0] } else { [0; 3] })
});
export!(EMoney_getDealResultCount() -> i32, |api| api.client.emoney().deal_result_count() as i32);
export!(EMoney_getDealResult(index: i32) -> *mut c_void, |api| {
    let result = api.client.emoney().try_deal_result(index as u32).map(|_| index as u32);
    let index = api.or_raise(result, 20);
    api.handles.get("EMoneyResult", [index, 0, 0])
});
export!(EMoney_isReporting() -> bool, |api| api.client.emoney().is_reporting());
export!(EMoney_getReportCount() -> i32, |api| api.client.emoney().report_count() as i32);
/// Reports are deprecated for every index; the retained fallback is inert, not a synthetic report.
#[unsafe(no_mangle)]
pub extern "C" fn EMoney_getReport(index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.emoney().try_report(index as u32);
        api.or_raise(result.map(|_| ()), ());
        api.handles.get("EMoneyReport", [0; 3])
    })
}

export!(EMoney_setSoundHook_register() -> (), |api| {
    let events = Rc::clone(&api.payment.sounds);
    api.client.emoney().set_sound_hook(Box::new(move |sound| {
        events.borrow_mut().push_back(Box::new(SoundEvent {
            id: sound.id().map(U16CString::from_ustr_truncate),
            path: sound.file_path().map(U16CString::from_ustr_truncate),
        }));
    }));
});
export!(EMoney_resetSoundHook() -> (), |api| api.client.emoney().reset_sound_hook());
export!(EMoney_setSoundHook_done() -> (), |api| { api.payment.sounds.borrow_mut().pop_front(); });
/// # Safety
/// Each output slot is null or writable for a pointer. Returned text lasts until `EMoney_setSoundHook_done`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EMoney_setSoundHook_check(id: *mut *const u16, file_path: *mut *const u16) -> bool {
    state::with(|api| {
        let events = api.payment.sounds.borrow();
        let front = events.front();
        // SAFETY: outputs are caller-provided slots; the event owns its terminated UTF-16 buffers.
        unsafe {
            abi::out(id, front.and_then(|event| event.id.as_ref()).map_or(std::ptr::null(), |text| text.as_ptr()));
            abi::out(
                file_path,
                front.and_then(|event| event.path.as_ref()).map_or(std::ptr::null(), |text| text.as_ptr()),
            );
        }
        front.is_some()
    })
}

fn emoney_result<T>(
    client: &mut Client,
    index: u32,
    read: impl FnOnce(&EMoneyResult<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut emoney = client.emoney();
    if index == u32::MAX {
        let operation = emoney.operation();
        read(&operation.result())
    } else {
        read(&emoney.try_deal_result(index)?)
    }
}

fn result_field<T>(
    api: &mut Api,
    handle: *const c_void,
    fallback: T,
    read: impl FnOnce(&EMoneyResult<'_>) -> Result<T, Error>,
) -> T {
    let index = index(api, handle, "EMoneyResult");
    let result = emoney_result(&mut api.client, index, read);
    api.or_raise(result, fallback)
}

fn brand_field<T>(
    api: &mut Api,
    handle: *const c_void,
    fallback: T,
    read: impl FnOnce(&EMoneyBrand<'_>) -> Result<T, Error>,
) -> T {
    let [kind, index, _] = api.handles.decode(handle, "EMoneyBrand").unwrap_or([0; 3]);
    if kind == 0 {
        return fallback;
    }
    let result = match kind {
        1 | 2 => {
            let emoney = api.client.emoney();
            emoney.try_available_brand(index, kind == 2).and_then(|brand| read(&brand))
        }
        3 | 4 => {
            emoney_result(&mut api.client, if kind == 3 { u32::MAX } else { index }, |result| read(&result.brand()))
        }
        5 => {
            let emoney = api.client.emoney();
            emoney.try_brand(index).and_then(|brand| read(&brand))
        }
        _ => Err(Error::logic("the brand reference is invalid")),
    };
    api.or_raise(result, fallback)
}

export!(EMoneyBrand_getId(brand: *const c_void) -> i32, |api| brand_field(api, brand, -1, |brand| brand
    .try_id()
    .map(|id| id as i32)));
export!(EMoneyBrand_getName(brand: *const c_void) -> *const u16, |api| brand_field(
    api,
    brand,
    u16cstr!("").as_ptr(),
    |brand| brand.try_name().map(|text| text.as_ptr())
));
export!(EMoneyBrand_getIconFilePath(brand: *const c_void) -> *const u16, |api| brand_field(
    api,
    brand,
    u16cstr!("").as_ptr(),
    |brand| brand.try_icon_file_path().map(|text| text.as_ptr())
));
export!(EMoneyBrand_hasBalance(brand: *const c_void) -> bool, |api| brand_field(api, brand, false, |brand| brand
    .try_has_balance()));

export!(EMoneyOperation_isDealAvailable(_operation: *const c_void) -> bool, |api| api
    .client
    .emoney()
    .operation()
    .is_deal_available());
export!(EMoneyOperation_canOperateDeal(_operation: *const c_void) -> bool, |api| api
    .client
    .emoney()
    .operation()
    .can_operate_deal());
export!(EMoneyOperation_isBusy(_operation: *const c_void) -> bool, |api| api.client.emoney().operation().is_busy());
export!(EMoneyOperation_isCancellable(_operation: *const c_void) -> bool, |api| api
    .client
    .emoney()
    .operation()
    .is_cancellable());
export!(EMoneyOperation_isHeldOver(_operation: *const c_void) -> bool, |api| api
    .client
    .emoney()
    .operation()
    .is_held_over());
export!(EMoneyOperation_isErrorOccurred(_operation: *const c_void) -> bool, |api| api
    .client
    .emoney()
    .operation()
    .is_error_occurred());
export!(EMoneyOperation_hasResult(_operation: *const c_void) -> bool, |api| api
    .client
    .emoney()
    .operation()
    .has_result());
export!(EMoneyOperation_getResult(_operation: *const c_void) -> *mut c_void, |api| api
    .handles
    .get("EMoneyResult", [u32::MAX, 0, 0]));
export!(EMoneyOperation_cancel(_operation: *const c_void) -> bool, |api| {
    let result = api.client.emoney().operation().try_cancel();
    api.or_raise(result, false)
});
export!(EMoneyOperation_checkDisplay(_operation: *const c_void) -> bool, |api| {
    let result = api.client.emoney().operation().try_check_display();
    api.or_raise(result, false)
});
export!(EMoneyOperation_authTerminal(_operation: *const c_void) -> bool, |api| {
    let result = api.client.emoney().operation().try_auth_terminal();
    api.or_raise(result, false)
});
export!(EMoneyOperation_removeTerminal(_operation: *const c_void) -> bool, |api| {
    let result = api.client.emoney().operation().try_remove_terminal();
    api.or_raise(result, false)
});
export!(EMoneyOperation_requestBalance(_operation: *const c_void, brand_id: i32) -> bool, |api| {
    let result = api.client.emoney().operation().try_request_balance(brand_id as u32);
    api.or_raise(result, false)
});
export!(EMoneyOperation_canAddCoin(_operation: *const c_void, player_index: i32, coin: u32) -> bool, |api| {
    let result = api.client.emoney().operation().try_can_add_coin(player_index as u32, coin);
    api.or_raise(result, false)
});
export!(
    EMoneyOperation_payToCoin(_operation: *const c_void, player_index: i32, brand_id: i32, coin: u32) -> bool,
    |api| {
        let result = api.client.emoney().operation().try_pay_to_coin(player_index as u32, brand_id as u32, coin);
        api.or_raise(result, false)
    }
);

/// # Safety
/// `item_id` is null or a terminated UTF-16 string, unchanged throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EMoneyOperation_payAmount(
    _operation: *const c_void,
    brand_id: i32,
    item_id: *const u16,
    amount: i32,
    count: u32,
    hooking: u8,
) -> bool {
    // SAFETY: the caller owns and keeps the input string readable.
    let item = unsafe { abi::text(item_id) };
    state::with(|api| {
        // The native controller validates the brand before the nullable item argument.
        if !(0..7).contains(&brand_id) {
            api.raise(Error::logic("the brand id is invalid"));
            return false;
        }
        let Some(item) = item else {
            api.raise(Error::logic("the item id is null"));
            return false;
        };
        let bridge = Rc::clone(&api.payment.amount);
        let hook: Option<amdaemon_client::EMoneyPayAmountHook> = abi::flag(hooking).then(|| {
            Box::new(move |_: &EMoneyResult<'_>| {
                let (pending, _) = bridge.get();
                bridge.set((pending, pending));
                !pending
            }) as amdaemon_client::EMoneyPayAmountHook
        });
        let result = api.client.emoney().operation().try_pay_amount(brand_id as u32, item, amount, count, hook);
        let succeeded = api.or_raise(result, false);
        if succeeded {
            api.payment.amount.set((abi::flag(hooking), false));
        }
        succeeded
    })
}
export!(EMoneyOperation_payAmount_check() -> bool, |api| { let (pending, done) = api.payment.amount.get(); pending && done });
export!(EMoneyOperation_payAmount_done() -> (), |api| {
    let (pending, done) = api.payment.amount.get();
    if pending && done { api.payment.amount.set((false, done)); }
});

export!(EMoneyResult_valid(result: *const c_void) -> bool, |api| result_field(api, result, false, |result| result
    .try_valid()));
export!(EMoneyResult_getStatus(result: *const c_void) -> i32, |api| result_field(api, result, 0, |result| result
    .try_status()
    .map(|value| value as i32)));
export!(EMoneyResult_getTime(result: *const c_void) -> u64, |api| result_field(api, result, 0, |result| result
    .try_time()
    .map(|time| time.micros())));
export!(EMoneyResult_getBrand(result: *const c_void) -> *mut c_void, |api| {
    let index = index(api, result, "EMoneyResult");
    api.handles.get("EMoneyBrand", [if index == u32::MAX { 3 } else { 4 }, index, 0])
});
export!(EMoneyResult_getDealNumber(result: *const c_void) -> *const u16, |api| result_field(
    api,
    result,
    u16cstr!("").as_ptr(),
    |result| result.try_deal_number().map(|text| text.as_ptr())
));
export!(EMoneyResult_getCardNumber(result: *const c_void) -> *const u16, |api| result_field(
    api,
    result,
    u16cstr!("").as_ptr(),
    |result| result.try_card_number().map(|text| text.as_ptr())
));
export!(EMoneyResult_getAmount(result: *const c_void) -> i32, |api| result_field(api, result, 0, |result| result
    .try_amount()));
export!(EMoneyResult_getBalanceBefore(result: *const c_void) -> i32, |api| result_field(api, result, 0, |result| {
    result.try_balance_before()
}));
export!(EMoneyResult_getBalanceAfter(result: *const c_void) -> i32, |api| result_field(api, result, 0, |result| {
    result.try_balance_after()
}));

// The original exposes these inert values even though obtaining a report always raises deprecated.
export!(EMoneyReport_getTime(_report: *const c_void) -> u64, |_api| amdaemon_client::EMoneyReport.time().micros());
export!(EMoneyReport_isSucceeded(_report: *const c_void) -> bool, |_api| amdaemon_client::EMoneyReport.is_succeeded());
export!(EMoneyReport_getCount(_report: *const c_void) -> i32, |_api| amdaemon_client::EMoneyReport.count() as i32);
export!(EMoneyReport_getAmount(_report: *const c_void) -> i32, |_api| amdaemon_client::EMoneyReport.amount() as i32);
export!(EMoneyReport_getAlarmCount(_report: *const c_void) -> i32, |_api| amdaemon_client::EMoneyReport.alarm_count()
    as i32);
export!(
    EMoneyReport_getAlarmAmount(_report: *const c_void) -> i32,
    |_api| amdaemon_client::EMoneyReport.alarm_amount() as i32
);
