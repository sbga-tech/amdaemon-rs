//! Native service forwarding (sequence); see spec/client/services.md.

use crate::{abi, state};
use std::ffi::c_void;

#[unsafe(no_mangle)]
pub extern "C" fn SequenceBookkeeping_MaxTimeHistogramCount_get() -> i32 {
    state::with(|_| amdaemon_client::SequenceBookkeeping::MAX_TIME_HISTOGRAM_COUNT as i32)
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_averagePlayTime_get(bookkeeping: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().average_play_time())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_longestPlayTime_get(bookkeeping: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().longest_play_time())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_numberOfGames_get(bookkeeping: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().number_of_games())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_playTime_get(bookkeeping: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().play_time())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_shortestPlayTime_get(bookkeeping: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().shortest_play_time())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_timeHistogramCount_get(bookkeeping: *const c_void) -> i32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().time_histogram_count() as i32)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_timeHistogram_get(
    bookkeeping: *const c_void,
    timeHistogramIndex: i32,
) -> *mut c_void {
    state::with(|api| {
        if api.handles.decode(bookkeeping, "SequenceBookkeeping").is_none() {
            return std::ptr::null_mut();
        }
        let result = api.client.sequence().bookkeeping().try_time_histogram_slot(timeHistogramIndex as u32).map(|_| ());
        match result {
            Ok(()) => api.handles.get("TimeHistogramItem", [timeHistogramIndex as u32, 0, 0]),
            Err(error) => {
                api.raise(error);
                std::ptr::null_mut()
            }
        }
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SequenceBookkeeping_totalTime_get(bookkeeping: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(bookkeeping, "SequenceBookkeeping")
            .map_or(0, |_| api.client.sequence().bookkeeping().total_time())
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Sequence_beginPlay(
    playerIndex: i32,
    gameCostIndex: i32,
    gameCostCount: i32,
    accountingBeginValid: u8,
    accountingBeginKindCode: i32,
    accountingBeginStatusCode: i32,
    accountingEndValid: u8,
    accountingEndKindCode: i32,
    accountingEndStatusCode: i32,
    accountingEndItemCount: i32,
    aimeId: u32,
    errorId: *mut i32,
) -> bool {
    state::with(|api| {
        let mut param = amdaemon_client::PlayParamHolder::new();
        if gameCostIndex >= 0 && gameCostCount > 0 {
            let result = param.try_set_game_cost(gameCostIndex as u32, gameCostCount as u32);
            api.or_raise(result, ());
        }
        if abi::flag(accountingBeginValid) {
            let result =
                param.try_set_accounting_begin(accountingBeginKindCode as u32, accountingBeginStatusCode as u32);
            api.or_raise(result, ());
        }
        if abi::flag(accountingEndValid) {
            let result = param.try_set_accounting_end(
                accountingEndKindCode as u32,
                accountingEndStatusCode as u32,
                accountingEndItemCount as u32,
            );
            api.or_raise(result, ());
        }
        if aimeId != 0 && aimeId != u32::MAX {
            let result = param.try_set_aime_id(aimeId);
            api.or_raise(result, ());
        }
        let mut error = amdaemon_client::PlayErrorId::Success;
        let result = api.client.sequence().try_begin_play(playerIndex as u32, &param, &mut error);
        // SAFETY: the caller provides a writable output slot or null.
        unsafe { abi::out(errorId, error as i32) };
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_beginTest() -> bool {
    state::with(|api| {
        let result = api.client.sequence().try_begin_test();
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_clearBackup() -> bool {
    state::with(|api| {
        let result = api.client.sequence().try_clear_backup();
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Sequence_continuePlay(
    playerIndex: i32,
    gameCostIndex: i32,
    gameCostCount: i32,
    accountingBeginValid: u8,
    accountingBeginKindCode: i32,
    accountingBeginStatusCode: i32,
    accountingEndValid: u8,
    accountingEndKindCode: i32,
    accountingEndStatusCode: i32,
    accountingEndItemCount: i32,
    errorId: *mut i32,
) -> bool {
    state::with(|api| {
        let mut param = amdaemon_client::PlayParamHolder::new();
        if gameCostIndex >= 0 && gameCostCount > 0 {
            let result = param.try_set_game_cost(gameCostIndex as u32, gameCostCount as u32);
            api.or_raise(result, ());
        }
        if abi::flag(accountingBeginValid) {
            let result =
                param.try_set_accounting_begin(accountingBeginKindCode as u32, accountingBeginStatusCode as u32);
            api.or_raise(result, ());
        }
        if abi::flag(accountingEndValid) {
            let result = param.try_set_accounting_end(
                accountingEndKindCode as u32,
                accountingEndStatusCode as u32,
                accountingEndItemCount as u32,
            );
            api.or_raise(result, ());
        }

        let mut error = amdaemon_client::PlayErrorId::Success;
        let result = api.client.sequence().try_continue_play(playerIndex as u32, &param, &mut error);
        // SAFETY: the caller provides a writable output slot or null.
        unsafe { abi::out(errorId, error as i32) };
        api.or_raise(result, false)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Sequence_endPlay(
    playerIndex: i32,
    accountingBeginValid: u8,
    accountingBeginKindCode: i32,
    accountingBeginStatusCode: i32,
    accountingEndValid: u8,
    accountingEndKindCode: i32,
    accountingEndStatusCode: i32,
    accountingEndItemCount: i32,
    cancel: u8,
    errorId: *mut i32,
) -> bool {
    state::with(|api| {
        let mut param = amdaemon_client::PlayParamHolder::new();
        if abi::flag(accountingBeginValid) {
            let result =
                param.try_set_accounting_begin(accountingBeginKindCode as u32, accountingBeginStatusCode as u32);
            api.or_raise(result, ());
        }
        if abi::flag(accountingEndValid) {
            let result = param.try_set_accounting_end(
                accountingEndKindCode as u32,
                accountingEndStatusCode as u32,
                accountingEndItemCount as u32,
            );
            api.or_raise(result, ());
        }
        param.set_cancel(abi::flag(cancel));
        let mut error = amdaemon_client::PlayErrorId::Success;
        let result = api.client.sequence().try_end_play(playerIndex as u32, &param, &mut error);
        // SAFETY: the caller provides a writable output slot or null.
        unsafe { abi::out(errorId, error as i32) };
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_endTest() -> bool {
    state::with(|api| {
        let result = api.client.sequence().try_end_test();
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_getBookkeeping() -> *mut c_void {
    state::with(|api| api.handles.get("SequenceBookkeeping", [0, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_getPlayAccountingTiming() -> i32 {
    state::with(|api| api.client.sequence().play_accounting_timing() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_getPlayerCount() -> i32 {
    state::with(|api| api.client.sequence().player_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_getPlayingAimeId(playerIndex: i32) -> u32 {
    state::with(|api| {
        let result = api.client.sequence().try_playing_aime_id(playerIndex as u32);
        api.or_raise(result, u32::MAX)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_isAccountingPlaying(playerIndex: i32) -> bool {
    state::with(|api| {
        let result = api.client.sequence().try_is_accounting_playing(playerIndex as u32);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_isPlaying(playerIndex: i32) -> bool {
    state::with(|api| {
        let result = api.client.sequence().try_is_playing(playerIndex as u32);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_isPlayingAny() -> bool {
    state::with(|api| api.client.sequence().is_playing_any())
}

#[unsafe(no_mangle)]
pub extern "C" fn Sequence_isTest() -> bool {
    state::with(|api| api.client.sequence().is_test())
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TimeHistogramItem_count_get(item: *const c_void) -> i32 {
    state::with(|api| {
        api.handles
            .decode(item, "TimeHistogramItem")
            .and_then(|[i, _, _]| api.client.sequence().bookkeeping().try_time_histogram_slot(i).ok())
            .map_or(0, |row| row.count as i32)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TimeHistogramItem_timeRangeMax_get(item: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(item, "TimeHistogramItem")
            .and_then(|[i, _, _]| api.client.sequence().bookkeeping().try_time_histogram_slot(i).ok())
            .map_or(0, |row| row.upper)
    })
}

/// # Safety
/// Caller-owned strings must be terminated UTF-16; output pointers must be writable.
/// Object pointers must be handles returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TimeHistogramItem_timeRangeMin_get(item: *const c_void) -> u32 {
    state::with(|api| {
        api.handles
            .decode(item, "TimeHistogramItem")
            .and_then(|[i, _, _]| api.client.sequence().bookkeeping().try_time_histogram_slot(i).ok())
            .map_or(0, |row| row.lower)
    })
}
