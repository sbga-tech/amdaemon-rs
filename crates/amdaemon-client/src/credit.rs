//! Game-side credit requests and live credit facades (`spec/client/payment.md` §3).
//! The state machine and fixed payload layout are specific to this binary; the queue, wire schemas and UTF-16
//! storage reuse the framework and `widestring`. Coin hooks run before exchange and acknowledge only acceptance.

use std::cell::RefCell;
use std::fmt;

use crate::payload::{Info, payload_mut};
use amdaemon_proto::schema::credit::{
    self as wire, ClientCredit, CoinInIgnoreInfo, CreditConfig as CreditConfigValue, CreditSound, CreditTask, PayInfo,
    SpecialLockoutInfo,
};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::{U16CString, U16Str, U16String};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, Error};

/// A coin-in callback. Returning false retains the event and its player vector for another update.
pub type CoinInHook = Box<dyn FnMut(Option<CreditSound>, &[u32]) -> bool>;

type FormatCache = Option<(u32, u32, u32, U16CString)>;

pub(crate) struct CreditCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<0x38>>,
    hook: Option<CoinInHook>,
    hook_players: Vec<u32>,
    dispatching: bool,
    formatted: RefCell<[FormatCache; 8]>,
}

impl fmt::Debug for CreditCtrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreditCtrl")
            .field("snapshot", &self.snapshot)
            .field("executor", &self.executor)
            .field("has_hook", &self.hook.is_some())
            .finish_non_exhaustive()
    }
}

impl CreditCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientCredit @ 0xC40),
            executor: Executor::default(),
            hook: None,
            hook_players: Vec::with_capacity(8),
            dispatching: false,
            formatted: RefCell::new(std::array::from_fn(|_| None)),
        }
    }

    fn generation(&self) -> u32 {
        snapshot_ref!(ClientCredit, self.snapshot).request().generation()
    }

    pub(crate) fn can_add_coin(server: &ServerMirror, players: u32, player: u32, coin: u32) -> bool {
        let data = received!(server, credit);
        if !data.available()
            || player >= players
            || player >= 8
            || !(1..=99).contains(&coin)
            || data.config().freeplay()
        {
            return false;
        }
        coin.wrapping_mul(data.config().multipliers().get(0).expect("two multipliers"))
            <= data.players().get(player as usize).expect("validated player").addable_coin()
    }
}

impl Controller for CreditCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        self.hook_players.clear();
        let mut data = snapshot_mut!(ClientCredit, self.snapshot);
        data.request_mut().generation_mut().set(0).expect("integer field");
        data.request_mut().task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, credit);
        let response = server.response().generation();
        let generation = self.generation();
        if let Some(sent) = self.executor.try_send(generation, response) {
            let mut data = snapshot_mut!(ClientCredit, self.snapshot);
            let mut request = data.request_mut();
            request.generation_mut().set(sent.generation).expect("integer field");
            request.task_mut().set(sent.request.task).expect("integer field");
            request.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        if !self.executor.is_busy(self.generation(), response) && !self.dispatching {
            let event = server.coin_in();
            let acknowledged = snapshot_ref!(ClientCredit, self.snapshot).coin_in().generation();
            if event.generation() > acknowledged
                && let Some(hook) = self.hook.as_mut()
            {
                if self.hook_players.is_empty() {
                    for (index, affected) in event.players().iter().enumerate() {
                        if affected {
                            self.hook_players.push(index as u32);
                        }
                    }
                }
                self.dispatching = true;
                // The guard restores the flag even when application code unwinds.
                struct Guard<'a>(&'a mut bool);
                impl Drop for Guard<'_> {
                    fn drop(&mut self) {
                        *self.0 = false;
                    }
                }
                let _guard = Guard(&mut self.dispatching);
                if hook(event.sound(), &self.hook_players) {
                    snapshot_mut!(ClientCredit, self.snapshot)
                        .coin_in_mut()
                        .generation_mut()
                        .set(event.generation())
                        .expect("integer field");
                    self.hook_players.clear();
                }
            }
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, credit).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, credit).response().generation())
    }
}

impl Client {
    /// The live credit facade.
    pub fn credit(&mut self) -> Credit<'_> {
        Credit { client: self }
    }
}

/// Published credit state and blocking requests.
#[derive(Debug)]
pub struct Credit<'a> {
    client: &'a mut Client,
}

impl Credit<'_> {
    /// Whether the credit module is enabled.
    pub fn is_available(&self) -> bool {
        received!(self.client.server(), credit).available()
    }
    /// The published ignore flag, independent of availability.
    pub fn is_coin_in_ignored(&self) -> bool {
        received!(self.client.server(), credit).coin_in_ignored()
    }
    /// Changes coin-in ignore. The original returning-exception fallback is false.
    pub fn set_coin_in_ignored(&mut self, ignore: bool) -> bool {
        crate::error::or(self.try_set_coin_in_ignored(ignore), false)
    }

    pub fn try_set_coin_in_ignored(&mut self, ignore: bool) -> Result<bool, Error> {
        if !self.is_available() {
            return Ok(false);
        }
        if self.is_coin_in_ignored() == ignore {
            return Ok(true);
        }
        let mut info = Info::default();
        payload_mut!(CoinInIgnoreInfo, info).ignore_mut().set(ignore).expect("boolean field");
        request(self.client, CreditTask::CoinInIgnore, info)
    }
    /// Asks the daemon to clear its backup. Returning-exception fallback: false.
    pub fn clear_backup(&mut self) -> bool {
        crate::error::or(self.try_clear_backup(), false)
    }

    pub fn try_clear_backup(&mut self) -> Result<bool, Error> {
        if !self.is_available() {
            return Ok(false);
        }
        request(self.client, CreditTask::Clear, Info::default())
    }
    /// Published bookkeeping, even when unavailable.
    pub fn bookkeeping(&self) -> CreditBookkeeping<'_> {
        CreditBookkeeping { server: self.client.server() }
    }
    /// Published configuration, even when unavailable.
    pub fn config(&self) -> CreditConfig<'_> {
        CreditConfig { server: self.client.server() }
    }
    /// Sends the exact aggregate without client field validation; this daemon rejects Config requests.
    /// Returning-exception fallback: false.
    pub fn set_config(&mut self, config: &CreditConfigValue) -> bool {
        crate::error::or(self.try_set_config(config), false)
    }

    pub fn try_set_config(&mut self, config: &CreditConfigValue) -> Result<bool, Error> {
        if !self.is_available() {
            return Ok(false);
        }
        let mut info = Info::default();
        payload_mut!(CreditConfigValue, info)
            .coin_chute_common_mut()
            .set(config.coin_chute_common)
            .expect("boolean field");
        payload_mut!(CreditConfigValue, info).service_common_mut().set(config.service_common).expect("boolean field");
        payload_mut!(CreditConfigValue, info).freeplay_mut().set(config.freeplay).expect("boolean field");
        let mut payload = payload_mut!(CreditConfigValue, info);
        for i in 0..2 {
            payload
                .multipliers_mut()
                .get_mut(i)
                .expect("multiplier slot")
                .set(config.multipliers[i])
                .expect("integer field");
        }
        payload.bonus_adder_mut().set(config.bonus_adder).expect("integer field");
        payload.coin_to_credit_mut().set(config.coin_to_credit).expect("integer field");
        for i in 0..8 {
            payload.game_cost_mut().get_mut(i).expect("cost slot").set(config.game_cost[i]).expect("integer field");
        }
        payload.coin_amount_mut().set(config.coin_amount).expect("integer field");
        request(self.client, CreditTask::Config, info)
    }
    /// Configured game player count, or zero when unavailable.
    pub fn player_count(&self) -> u32 {
        if self.is_available() { self.client.player_count() } else { 0 }
    }
    /// Selects a player. Original returning-exception fallback: invalid selector 0xFFFFFFFF (not player zero).
    pub fn player(&mut self, index: u32) -> CreditUnit<'_> {
        let index = crate::error::or(validate_player(self.client, index).map(|()| index), u32::MAX);
        CreditUnit { client: self.client, index }
    }

    pub fn try_player(&mut self, index: u32) -> Result<CreditUnit<'_>, Error> {
        validate_player(self.client, index)?;
        Ok(CreditUnit { client: self.client, index })
    }
    /// The special lockout device.
    pub fn special_device(&mut self) -> CreditSpecialDevice<'_> {
        CreditSpecialDevice { client: self.client }
    }
    /// Replaces the native coin-in callback; no request is sent.
    pub fn set_coin_in_hook(&mut self, hook: CoinInHook) {
        self.client.controllers.credit.hook = Some(hook);
    }
    /// Removes the callback. Unhandled coin events remain unacknowledged.
    pub fn reset_coin_in_hook(&mut self) {
        self.client.controllers.credit.hook = None;
    }
    /// Pure credit capacity predicate: invalid arguments are refused without an exception.
    pub fn can_add_coin(&self, player: u32, coin: u32) -> bool {
        CreditCtrl::can_add_coin(self.client.server(), self.client.player_count(), player, coin)
    }
}

fn request(client: &mut Client, task: CreditTask, info: Info<0x38>) -> Result<bool, Error> {
    let state = client.controllers.credit.executor.enqueue(task as u32, info);
    client.execute_blocking(ControllerId::Credit, state, |c| &mut c.credit.executor)
}

fn validate_player(client: &Client, player: u32) -> Result<(), Error> {
    if !received!(client.server(), credit).available() || player >= client.player_count() || player >= 8 {
        return Err(Error::logic("the player index is out of range"));
    }
    Ok(())
}

/// One player's live credit selector.
#[derive(Debug)]
pub struct CreditUnit<'a> {
    client: &'a mut Client,
    index: u32,
}

impl CreditUnit<'_> {
    fn data(&self) -> Result<wire::ServerPlayerRef<'_>, Error> {
        validate_player(self.client, self.index)?;
        Ok(received!(self.client.server(), credit).players().get(self.index as usize).expect("validated player"))
    }
    /// Published credit. Returning-exception fallback: 0xFFFFFFFF.
    pub fn credit(&self) -> u32 {
        crate::error::or(self.try_credit(), u32::MAX)
    }

    pub fn try_credit(&self) -> Result<u32, Error> {
        Ok(self.data()?.credit())
    }
    /// Published fractional remainder. Returning-exception fallback: 0xFFFFFFFF.
    pub fn remain(&self) -> u32 {
        crate::error::or(self.try_remain(), u32::MAX)
    }

    pub fn try_remain(&self) -> Result<u32, Error> {
        Ok(self.data()?.remain())
    }
    /// Both credit and remainder are zero (free play is ignored). Returning-exception fallback: false.
    pub fn is_zero(&self) -> bool {
        crate::error::or(self.try_is_zero(), false)
    }

    pub fn try_is_zero(&self) -> Result<bool, Error> {
        let data = self.data()?;
        Ok(data.credit() == 0 && data.remain() == 0)
    }
    /// Remaining coin capacity. Returning-exception fallback: 0xFFFFFFFF.
    pub fn addable_coin(&self) -> u32 {
        crate::error::or(self.try_addable_coin(), u32::MAX)
    }

    pub fn try_addable_coin(&self) -> Result<u32, Error> {
        Ok(self.data()?.addable_coin())
    }
    /// Conversion divisor clamped to at least one; does not validate the player.
    pub fn coin_to_credit(&self) -> u32 {
        received!(self.client.server(), credit).config().coin_to_credit().max(1)
    }
    /// Published free-play flag; does not validate the player.
    pub fn is_free_play(&self) -> bool {
        received!(self.client.server(), credit).config().freeplay()
    }
    /// Formats credit into the NUL-terminated per-player cache and borrows it for `read`.
    pub fn with_formatted_text<T>(&self, read: impl FnOnce(&U16Str) -> T) -> T {
        match self.data() {
            Ok(player) => self.format_text(player.credit(), player.remain(), read),
            Err(error) => {
                crate::error::raise(error);
                read(U16Str::from_slice(&[]))
            }
        }
    }

    pub fn try_with_formatted_text<T>(&self, read: impl FnOnce(&U16Str) -> T) -> Result<T, Error> {
        let player = self.data()?;
        Ok(self.format_text(player.credit(), player.remain(), read))
    }

    fn format_text<T>(&self, credit: u32, remain: u32, read: impl FnOnce(&U16Str) -> T) -> T {
        let divisor = received!(self.client.server(), credit).config().coin_to_credit();
        let mut caches = self.client.controllers.credit.formatted.borrow_mut();
        let cache = &mut caches[self.index as usize];
        if let Some((old_credit, old_remain, old_divisor, text)) = cache.as_ref()
            && (*old_credit, *old_remain, *old_divisor) == (credit, remain, divisor)
        {
            return read(text.as_ustr());
        }
        let formatted = if divisor <= 1 || remain == 0 {
            format!("{credit}")
        } else if credit != 0 {
            format!("{credit} {remain}/{divisor}")
        } else {
            format!("{remain}/{divisor}")
        };
        *cache = Some((credit, remain, divisor, U16CString::from_str_truncate(&formatted)));
        read(cache.as_ref().expect("just cached").3.as_ustr())
    }
    /// Formats credit using the raw (unclamped) divisor. Returning-exception fallback: null.
    pub fn to_u16string(&self) -> U16String {
        crate::error::or(self.try_to_u16string(), U16String::new())
    }

    pub fn try_to_u16string(&self) -> Result<U16String, Error> {
        self.try_with_formatted_text(|text| text.to_ustring())
    }
    /// Published game cost; does not validate the player. Returning-exception fallback: zero.
    pub fn game_cost(&self, index: u32) -> u32 {
        crate::error::or(self.try_game_cost(index), 0)
    }

    pub fn try_game_cost(&self, index: u32) -> Result<u32, Error> {
        game_cost(self.client.server(), index)
    }
    /// Free play or enough whole credits for the wrapping u32 product. Returning-exception fallback: false.
    pub fn is_game_cost_enough(&self, index: u32, count: u32) -> bool {
        crate::error::or(self.try_is_game_cost_enough(index, count), false)
    }

    pub fn try_is_game_cost_enough(&self, index: u32, count: u32) -> Result<bool, Error> {
        let credit = self.data()?.credit();
        let cost = self.try_game_cost(index)?;
        validate_count(count)?;
        Ok(self.is_free_play() || credit >= count.wrapping_mul(cost))
    }
    /// Starts a Pay without prechecking sufficient credit. Returning-exception fallback: false.
    pub fn pay_game_cost(&mut self, index: u32, count: u32) -> bool {
        crate::error::or(self.try_pay_game_cost(index, count), false)
    }

    pub fn try_pay_game_cost(&mut self, index: u32, count: u32) -> Result<bool, Error> {
        validate_player(self.client, self.index)?;
        self.try_game_cost(index)?;
        validate_count(count)?;
        let mut info = Info::default();
        let mut payload = payload_mut!(PayInfo, info);
        payload.player_index_mut().set(self.index).expect("integer field");
        payload.game_cost_index_mut().set(index as u16).expect("integer field");
        payload.count_mut().set(count as u16).expect("integer field");
        request(self.client, CreditTask::Pay, info)
    }
}

fn validate_count(count: u32) -> Result<(), Error> {
    if !(1..=99).contains(&count) {
        return Err(Error::logic("the count is out of range"));
    }
    Ok(())
}
fn game_cost(server: &ServerMirror, index: u32) -> Result<u32, Error> {
    if index >= 8 {
        return Err(Error::logic("the game cost index is out of range"));
    }
    Ok(received!(server, credit).config().game_cost().get(index as usize).expect("validated cost index"))
}

/// The published aggregate's read-only properties (no availability check).
#[derive(Debug)]
pub struct CreditConfig<'a> {
    server: &'a ServerMirror,
}
impl CreditConfig<'_> {
    pub const MAX_COIN_CHUTE_COUNT: u32 = 2;
    pub const MAX_GAME_COST_COUNT: u32 = 8;
    pub fn coin_chute_common(&self) -> bool {
        received!(self.server, credit).config().coin_chute_common()
    }
    pub fn service_common(&self) -> bool {
        received!(self.server, credit).config().service_common()
    }
    pub fn is_free_play(&self) -> bool {
        received!(self.server, credit).config().freeplay()
    }
    pub fn coin_multiplier(&self, index: u32) -> u32 {
        crate::error::or(self.try_coin_multiplier(index), 0)
    }

    pub fn try_coin_multiplier(&self, index: u32) -> Result<u32, Error> {
        if index >= 2 {
            return Err(Error::logic("the coin chute index is out of range"));
        }
        Ok(received!(self.server, credit).config().multipliers().get(index as usize).expect("validated chute index"))
    }
    pub fn bonus_adder(&self) -> u32 {
        received!(self.server, credit).config().bonus_adder()
    }
    pub fn coin_to_credit(&self) -> u32 {
        received!(self.server, credit).config().coin_to_credit()
    }
    pub fn coin_amount(&self) -> u32 {
        received!(self.server, credit).config().coin_amount()
    }
    pub fn game_cost(&self, index: u32) -> u32 {
        crate::error::or(self.try_game_cost(index), 0)
    }

    pub fn try_game_cost(&self, index: u32) -> Result<u32, Error> {
        game_cost(self.server, index)
    }
}

/// The published bookkeeping counters.
#[derive(Debug)]
pub struct CreditBookkeeping<'a> {
    server: &'a ServerMirror,
}
impl CreditBookkeeping<'_> {
    pub const COIN_CHUTE_COUNT: u32 = 4;
    pub fn coin(&self, index: u32) -> u32 {
        crate::error::or(self.try_coin(index), 0)
    }

    pub fn try_coin(&self, index: u32) -> Result<u32, Error> {
        if index >= 4 {
            return Err(Error::logic("the coin chute index is out of range"));
        }
        Ok(received!(self.server, credit).bookkeeping().coin().get(index as usize).expect("validated chute index"))
    }
    pub fn total_coin(&self) -> u32 {
        received!(self.server, credit).bookkeeping().total_coin()
    }
    pub fn coin_credit(&self) -> u32 {
        received!(self.server, credit).bookkeeping().coin_credit()
    }
    pub fn service_credit(&self) -> u32 {
        received!(self.server, credit).bookkeeping().service_credit()
    }
    pub fn e_money_coin(&self) -> u32 {
        received!(self.server, credit).bookkeeping().e_money_coin()
    }
    pub fn e_money_credit(&self) -> u32 {
        received!(self.server, credit).bookkeeping().e_money_credit()
    }
    pub fn total_credit(&self) -> u32 {
        received!(self.server, credit).bookkeeping().total_credit()
    }
}

/// The special coin lockout device.
#[derive(Debug)]
pub struct CreditSpecialDevice<'a> {
    client: &'a mut Client,
}
impl CreditSpecialDevice<'_> {
    pub fn is_available(&self) -> bool {
        let data = received!(self.client.server(), credit);
        data.available() && data.special().available()
    }
    pub fn is_lockout_on(&self) -> bool {
        self.is_available() && received!(self.client.server(), credit).special().lockout_on()
    }
    /// Requires can_lockout even if already in the requested state. Returning-exception fallback: false.
    pub fn lockout(&mut self, on: bool) -> bool {
        crate::error::or(self.try_lockout(on), false)
    }

    pub fn try_lockout(&mut self, on: bool) -> Result<bool, Error> {
        let special = received!(self.client.server(), credit).special();
        if !self.is_available() || !special.can_lockout() {
            return Ok(false);
        }
        if special.lockout_on() == on {
            return Ok(true);
        }
        let mut info = Info::default();
        payload_mut!(SpecialLockoutInfo, info).lockout_mut().set(on).expect("boolean field");
        request(self.client, CreditTask::SpecialLockout, info)
    }
}
