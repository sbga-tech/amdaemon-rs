//! E-money requests, live selectors and pre-exchange acknowledgement hooks (`spec/client/payment.md` §4).
//! Protocol-specific state reuses the framework executor/snapshot and existing wire and UTF-16 crates. The
//! cached balance list deliberately changes only with the published id list, not with balance flags alone.

use std::fmt;

use amdaemon_proto::schema::emoney::{
    self as wire, AmountPayInfo, BRAND_COUNT, BalanceInfo, ClientEMoney, CoinPayInfo, EMoneyBrandId, EMoneyTask,
};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::{U16CStr, U16Str, U16String};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::credit::CreditCtrl;
use crate::payload::{Info, payload_mut, until_nul, validate_amount, validate_coin};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, DateTime, Error};

/// The sound hook consumes an owned, retainable value; it has no acceptance return.
pub type EMoneySoundHook = Box<dyn FnMut(EMoneySound)>;
/// Returning false delays acknowledgement of the separate pay-completion channel.
pub type EMoneyPayAmountHook = Box<dyn FnMut(&EMoneyResult<'_>) -> bool>;

/// Retainable sound request. Empty id/path means stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EMoneySound {
    id: U16String,
    file_path: U16String,
}
impl EMoneySound {
    fn from_path(path: &U16CStr) -> Self {
        let units = path.as_slice();
        let base = units
            .iter()
            .rposition(|unit| *unit == u16::from(b'/') || *unit == u16::from(b'\\'))
            .map_or(0, |index| index + 1);
        let file = &units[base..];
        let end = file.iter().rposition(|unit| *unit == u16::from(b'.')).unwrap_or(file.len());
        Self { id: U16String::from_vec(file[..end].to_vec()), file_path: path.to_ustring() }
    }
    pub fn is_stop(&self) -> bool {
        self.file_path.is_empty()
    }
    pub fn id(&self) -> Option<&U16Str> {
        (!self.id.is_empty()).then_some(self.id.as_ustr())
    }
    pub fn file_path(&self) -> Option<&U16Str> {
        (!self.file_path.is_empty()).then_some(self.file_path.as_ustr())
    }
}

pub(crate) struct EMoneyCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<0x28>>,
    normal: Vec<EMoneyBrandId>,
    balance: Vec<EMoneyBrandId>,
    sound_hook: Option<EMoneySoundHook>,
    pay_hook: Option<EMoneyPayAmountHook>,
    dispatching: bool,
}
impl fmt::Debug for EMoneyCtrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EMoneyCtrl")
            .field("snapshot", &self.snapshot)
            .field("executor", &self.executor)
            .field("normal", &self.normal)
            .field("balance", &self.balance)
            .finish_non_exhaustive()
    }
}
impl EMoneyCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientEMoney @ 0xD04),
            executor: Executor::default(),
            normal: Vec::with_capacity(BRAND_COUNT),
            balance: Vec::with_capacity(BRAND_COUNT),
            sound_hook: None,
            pay_hook: None,
            dispatching: false,
        }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientEMoney, self.snapshot).generation()
    }
    fn brands(&self, balance: bool) -> &[EMoneyBrandId] {
        if balance { &self.balance } else { &self.normal }
    }
    fn refresh_brands(&mut self, server: &ServerMirror) {
        let data = received!(server, emoney);
        let count = usize::from(data.available_brand_count()).min(BRAND_COUNT);
        if self.normal.len() == count && self.normal.iter().copied().eq(data.available_brand_ids().iter().take(count)) {
            return;
        }
        self.normal.clear();
        self.balance.clear();
        for id in data.available_brand_ids().iter().take(count) {
            self.normal.push(id);
            if data.brands().get(id as usize).expect("brand slot").balance() != 0 {
                self.balance.push(id);
            }
        }
    }
}
impl Controller for EMoneyCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut data = snapshot_mut!(ClientEMoney, self.snapshot);
        data.generation_mut().set(0).expect("integer field");
        data.task_mut().set(0).expect("integer field");
        self.refresh_brands(io.server);
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, emoney);
        let response = server.response().generation();
        if let Some(sent) = self.executor.try_send(self.generation(), response) {
            let mut data = snapshot_mut!(ClientEMoney, self.snapshot);
            data.generation_mut().set(sent.generation).expect("integer field");
            data.task_mut().set(sent.request.task).expect("integer field");
            data.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        if !self.executor.is_busy(self.generation(), response) && !self.dispatching {
            self.dispatching = true;
            struct Guard<'a>(&'a mut bool);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    *self.0 = false;
                }
            }
            let _guard = Guard(&mut self.dispatching);
            let sound = server.sound();
            let mut data = snapshot_mut!(ClientEMoney, self.snapshot);
            if sound.generation() > data.sound_generation()
                && let Some(hook) = self.sound_hook.as_mut()
            {
                hook(EMoneySound::from_path(sound.file_path()));
                data.sound_generation_mut().set(sound.generation()).expect("integer field");
            }
            let completion = server.pay_completion().generation();
            if completion > data.pay_completion_generation() {
                let accepted =
                    self.pay_hook.as_mut().is_none_or(|hook| hook(&EMoneyResult { server: io.server, index: None }));
                if accepted {
                    data.pay_completion_generation_mut().set(completion).expect("integer field");
                }
            }
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, emoney).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
        self.refresh_brands(io.server);
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, emoney).response().generation())
    }
}

impl Client {
    /// The live electronic-money facade.
    pub fn emoney(&mut self) -> EMoney<'_> {
        EMoney { client: self }
    }
}

/// E-money service state and selectors.
#[derive(Debug)]
pub struct EMoney<'a> {
    client: &'a mut Client,
}
impl EMoney<'_> {
    pub fn is_available(&self) -> bool {
        received!(self.client.server(), emoney).available()
    }
    pub fn is_service_alive(&self) -> bool {
        received!(self.client.server(), emoney).alive()
    }
    pub fn is_auth_completed(&self) -> bool {
        !received!(self.client.server(), emoney).terminal_serial().is_empty()
    }
    pub fn terminal_id(&self) -> Option<&U16CStr> {
        self.is_auth_completed().then(|| received!(self.client.server(), emoney).terminal_id())
    }
    pub fn terminal_serial(&self) -> Option<&U16CStr> {
        self.is_auth_completed().then(|| received!(self.client.server(), emoney).terminal_serial())
    }
    pub fn qr_code_path(&self) -> &U16CStr {
        received!(self.client.server(), emoney).qr_code_path()
    }
    pub fn set_sound_hook(&mut self, hook: EMoneySoundHook) {
        self.client.controllers.emoney.sound_hook = Some(hook);
    }
    pub fn reset_sound_hook(&mut self) {
        self.client.controllers.emoney.sound_hook = None;
    }
    /// Returning-exception fallback: false.
    pub fn is_brand_available(&self, id: u32, balance: bool) -> bool {
        crate::error::or(self.try_is_brand_available(id, balance), false)
    }

    fn try_is_brand_available(&self, id: u32, balance: bool) -> Result<bool, Error> {
        let id = validate_brand(id)?;
        Ok(self.client.controllers.emoney.brands(balance).contains(&id))
    }
    pub fn available_brand_count(&self, balance: bool) -> u32 {
        self.client.controllers.emoney.brands(balance).len() as u32
    }
    /// Returning-exception fallback: invalid-brand facade.
    pub fn available_brand(&self, index: u32, balance: bool) -> EMoneyBrand<'_> {
        crate::error::or(self.try_available_brand(index, balance), self.invalid_brand())
    }

    fn try_available_brand(&self, index: u32, balance: bool) -> Result<EMoneyBrand<'_>, Error> {
        let ids = self.client.controllers.emoney.brands(balance);
        if index as usize >= ids.len() {
            return Err(Error::logic("the brand index is out of range"));
        }
        Ok(EMoneyBrand { server: self.client.server(), selector: BrandSelector::List(index), ids })
    }
    /// Returning-exception fallback: invalid-brand facade.
    pub fn brand(&self, id: u32) -> EMoneyBrand<'_> {
        crate::error::or(self.try_brand(id), self.invalid_brand())
    }

    fn invalid_brand(&self) -> EMoneyBrand<'_> {
        EMoneyBrand { server: self.client.server(), selector: BrandSelector::List(u32::MAX), ids: &[] }
    }

    fn try_brand(&self, id: u32) -> Result<EMoneyBrand<'_>, Error> {
        let id = validate_brand(id)?;
        Ok(EMoneyBrand { server: self.client.server(), selector: BrandSelector::Explicit(id), ids: &[] })
    }
    pub fn operation(&mut self) -> EMoneyOperation<'_> {
        EMoneyOperation { client: self.client }
    }
    pub fn deal_result_count(&self) -> u32 {
        received!(self.client.server(), emoney).deal_result().count()
    }
    /// Returning-exception fallback: history selector 20 backed by a zero result.
    pub fn deal_result(&self, index: u32) -> EMoneyResult<'_> {
        crate::error::or(self.try_deal_result(index), EMoneyResult { server: self.client.server(), index: Some(20) })
    }

    fn try_deal_result(&self, index: u32) -> Result<EMoneyResult<'_>, Error> {
        if index >= self.deal_result_count() || index >= 20 {
            return Err(Error::logic("the result index is out of range"));
        }
        Ok(EMoneyResult { server: self.client.server(), index: Some(index) })
    }
    /// Reporting is unsupported in this build.
    pub fn is_reporting(&self) -> bool {
        false
    }
    pub fn report_count(&self) -> u32 {
        0
    }
    /// Always deprecated (Operation error), for every index. Returning-exception fallback: inert report.
    pub fn report(&self, _index: u32) -> EMoneyReport {
        crate::error::or(self.try_report(_index), EMoneyReport)
    }

    fn try_report(&self, _index: u32) -> Result<EMoneyReport, Error> {
        Err(Error::operation("e-money reporting is deprecated"))
    }
}

fn validate_brand(id: u32) -> Result<EMoneyBrandId, Error> {
    EMoneyBrandId::ALL.get(id as usize).copied().ok_or_else(|| Error::logic("the brand id is invalid"))
}

fn request(client: &mut Client, task: EMoneyTask, info: Info<0x28>) -> Result<bool, Error> {
    let state = client.controllers.emoney.executor.enqueue(task as u32, info);
    client.execute_blocking(ControllerId::EMoney, state, |c| &mut c.emoney.executor)
}

#[derive(Debug, Clone, Copy)]
enum BrandSelector {
    List(u32),
    Explicit(EMoneyBrandId),
    Result(Option<u32>),
}
/// A brand selected by list position, explicit id or a live result.
#[derive(Debug)]
pub struct EMoneyBrand<'a> {
    server: &'a ServerMirror,
    selector: BrandSelector,
    ids: &'a [EMoneyBrandId],
}
impl EMoneyBrand<'_> {
    /// Resolves the live id. Returning-exception fallback: -1.
    pub fn id(&self) -> Option<EMoneyBrandId> {
        crate::error::or(self.try_id().map(Some), None)
    }

    fn try_id(&self) -> Result<EMoneyBrandId, Error> {
        match self.selector {
            BrandSelector::List(index) => {
                self.ids.get(index as usize).copied().ok_or_else(|| Error::logic("the brand index is out of range"))
            }
            BrandSelector::Explicit(id) => Ok(id),
            BrandSelector::Result(index) => Ok(result(self.server, index)?.brand_id()),
        }
    }
    fn data(&self) -> Result<wire::ServerBrandRef<'_>, Error> {
        Ok(received!(self.server, emoney).brands().get(self.try_id()? as usize).expect("a validated brand slot"))
    }
    /// Returning-exception fallback: empty string.
    pub fn name(&self) -> &U16CStr {
        crate::error::or(self.try_name(), widestring::u16cstr!(""))
    }

    fn try_name(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.name())
    }
    /// Returning-exception fallback: empty string.
    pub fn icon_file_path(&self) -> &U16CStr {
        crate::error::or(self.try_icon_file_path(), widestring::u16cstr!(""))
    }

    fn try_icon_file_path(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.icon_file_path())
    }
    /// Returning-exception fallback: false.
    pub fn has_balance(&self) -> bool {
        crate::error::or(self.try_has_balance(), false)
    }

    fn try_has_balance(&self) -> Result<bool, Error> {
        Ok(self.data()?.balance() != 0)
    }
    pub fn is_qr_code(&self) -> bool {
        crate::error::or(self.try_is_qr_code(), false)
    }

    fn try_is_qr_code(&self) -> Result<bool, Error> {
        Ok(self.data()?.qr_code() != 0)
    }
}

/// The current e-money operation. Mutations wait only for the daemon's start/cancel response.
#[derive(Debug)]
pub struct EMoneyOperation<'a> {
    client: &'a mut Client,
}
impl EMoneyOperation<'_> {
    fn data(&self) -> wire::ServerOperationRef<'_> {
        received!(self.client.server(), emoney).operation()
    }
    fn available(&self) -> bool {
        received!(self.client.server(), emoney).available()
    }
    pub fn is_deal_available(&self) -> bool {
        self.data().deal_available()
    }
    pub fn can_operate_deal(&self) -> bool {
        self.data().can_operate_deal()
    }
    pub fn is_busy(&self) -> bool {
        self.data().busy()
    }
    pub fn is_cancellable(&self) -> bool {
        self.is_busy() && self.data().cancellable()
    }
    pub fn is_held_over(&self) -> bool {
        self.is_busy() && self.data().held_over()
    }
    pub fn is_error_occurred(&self) -> bool {
        self.data().error_occurred()
    }
    pub fn has_result(&self) -> bool {
        self.data().result().valid()
    }
    pub fn result(&self) -> EMoneyResult<'_> {
        EMoneyResult { server: self.client.server(), index: None }
    }
    /// Returning-exception fallback: false.
    pub fn cancel(&mut self) -> bool {
        crate::error::or(self.try_cancel(), false)
    }

    fn try_cancel(&mut self) -> Result<bool, Error> {
        if !self.available() || !self.is_cancellable() {
            return Ok(false);
        }
        request(self.client, EMoneyTask::Cancel, Info::default())
    }
    fn idle_request(&mut self, task: EMoneyTask) -> Result<bool, Error> {
        if !self.available() || self.is_busy() {
            return Ok(false);
        }
        request(self.client, task, Info::default())
    }
    /// Returning-exception fallback: false.
    pub fn check_display(&mut self) -> bool {
        crate::error::or(self.try_check_display(), false)
    }

    fn try_check_display(&mut self) -> Result<bool, Error> {
        self.idle_request(EMoneyTask::DisplayCheck)
    }
    /// Returning-exception fallback: false.
    pub fn auth_terminal(&mut self) -> bool {
        crate::error::or(self.try_auth_terminal(), false)
    }

    fn try_auth_terminal(&mut self) -> Result<bool, Error> {
        self.idle_request(EMoneyTask::TerminalAuth)
    }
    /// Returning-exception fallback: false.
    pub fn remove_terminal(&mut self) -> bool {
        crate::error::or(self.try_remove_terminal(), false)
    }

    fn try_remove_terminal(&mut self) -> Result<bool, Error> {
        self.idle_request(EMoneyTask::TerminalRemove)
    }
    /// Returning-exception fallback: false.
    pub fn request_balance(&mut self, id: u32) -> bool {
        crate::error::or(self.try_request_balance(id), false)
    }

    fn try_request_balance(&mut self, id: u32) -> Result<bool, Error> {
        let id = validate_brand(id)?;
        if !self.available() || !self.can_operate_deal() || !self.client.controllers.emoney.balance.contains(&id) {
            return Ok(false);
        }
        let mut info = Info::default();
        payload_mut!(BalanceInfo, info).brand_id_mut().set(id).expect("brand enum");
        request(self.client, EMoneyTask::Balance, info)
    }
    /// Installs the completion hook only after a successful start. Returning-exception fallback: false.
    pub fn pay_amount(
        &mut self,
        id: u32,
        item: &U16Str,
        amount: i32,
        count: u32,
        hook: Option<EMoneyPayAmountHook>,
    ) -> bool {
        crate::error::or(self.try_pay_amount(id, item, amount, count, hook), false)
    }

    fn try_pay_amount(
        &mut self,
        id: u32,
        item: &U16Str,
        amount: i32,
        count: u32,
        hook: Option<EMoneyPayAmountHook>,
    ) -> Result<bool, Error> {
        let id = validate_brand(id)?;
        let item = validate_amount(item, count)?;
        if amount <= 0 {
            return Err(Error::logic("the amount is out of range"));
        }
        if !self.available() || !self.can_operate_deal() || !self.client.controllers.emoney.normal.contains(&id) {
            return Ok(false);
        }
        let mut info = Info::default();
        let mut payload = payload_mut!(AmountPayInfo, info);
        payload.brand_id_mut().set(id).expect("brand enum");
        payload
            .item_id_mut()
            .set(&widestring::U16CString::from_ustr(until_nul(item)).expect("validated text"))
            .expect("13 units fit the 14-unit field");
        payload.amount_mut().set(amount).expect("integer field");
        payload.item_count_mut().set(count).expect("integer field");
        let succeeded = request(self.client, EMoneyTask::AmountPay, info)?;
        if succeeded {
            self.client.controllers.emoney.pay_hook = hook;
        }
        Ok(succeeded)
    }
    /// Returning-exception fallback: false.
    pub fn pay_to_coin(&mut self, player: u32, id: u32, coin: u32) -> bool {
        crate::error::or(self.try_pay_to_coin(player, id, coin), false)
    }

    fn try_pay_to_coin(&mut self, player: u32, id: u32, coin: u32) -> Result<bool, Error> {
        validate_coin(self.client, player, coin)?;
        let id = validate_brand(id)?;
        if !self.available()
            || !self.can_operate_deal()
            || !self.client.controllers.emoney.normal.contains(&id)
            || !CreditCtrl::can_add_coin(self.client.server(), self.client.player_count(), player, coin)
            || received!(self.client.server(), sequence).test()
        {
            return Ok(false);
        }
        let mut info = Info::default();
        let mut payload = payload_mut!(CoinPayInfo, info);
        payload.brand_id_mut().set(id).expect("brand enum");
        payload.coin_mut().set(coin).expect("integer field");
        payload.player_index_mut().set(player).expect("integer field");
        request(self.client, EMoneyTask::CoinPay, info)
    }
    /// Only argument validation and the credit predicate; not a payment-readiness check. Returning-exception fallback: false.
    pub fn can_add_coin(&self, player: u32, coin: u32) -> bool {
        crate::error::or(self.try_can_add_coin(player, coin), false)
    }

    fn try_can_add_coin(&self, player: u32, coin: u32) -> Result<bool, Error> {
        validate_coin(self.client, player, coin)?;
        Ok(CreditCtrl::can_add_coin(self.client.server(), self.client.player_count(), player, coin))
    }
}

fn result(server: &ServerMirror, index: Option<u32>) -> Result<wire::ServerResultRef<'_>, Error> {
    let data = received!(server, emoney);
    match index {
        None => Ok(data.operation().result()),
        Some(index) => {
            if index >= data.deal_result().count() {
                return Err(Error::logic("the result index is out of range"));
            }
            data.deal_result()
                .items()
                .get(index as usize)
                .ok_or_else(|| Error::logic("the result index is out of range"))
        }
    }
}
/// Live operation/history result. Fields do not require valid=true.
#[derive(Debug)]
pub struct EMoneyResult<'a> {
    server: &'a ServerMirror,
    index: Option<u32>,
}
impl EMoneyResult<'_> {
    fn data(&self) -> Result<wire::ServerResultRef<'_>, Error> {
        result(self.server, self.index)
    }
    /// Returning-exception fallback: false (history selection errors).
    pub fn valid(&self) -> bool {
        crate::error::or(self.try_valid(), false)
    }

    fn try_valid(&self) -> Result<bool, Error> {
        Ok(self.data()?.valid())
    }
    /// Returning-exception fallback: zero.
    pub fn status(&self) -> u32 {
        crate::error::or(self.try_status(), 0)
    }

    fn try_status(&self) -> Result<u32, Error> {
        Ok(self.data()?.status())
    }
    /// Returning-exception fallback: default DateTime.
    pub fn time(&self) -> DateTime {
        crate::error::or(self.try_time(), DateTime::default())
    }

    fn try_time(&self) -> Result<DateTime, Error> {
        Ok(DateTime::from_micros(self.data()?.time() as u64))
    }
    pub fn brand(&self) -> EMoneyBrand<'_> {
        EMoneyBrand { server: self.server, selector: BrandSelector::Result(self.index), ids: &[] }
    }
    /// Returning-exception fallback: empty string.
    pub fn deal_number(&self) -> &U16CStr {
        crate::error::or(self.try_deal_number(), widestring::u16cstr!(""))
    }

    fn try_deal_number(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.deal_number())
    }
    /// Returning-exception fallback: empty string.
    pub fn card_number(&self) -> &U16CStr {
        crate::error::or(self.try_card_number(), widestring::u16cstr!(""))
    }

    fn try_card_number(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.card_number())
    }
    /// Returning-exception fallback: zero.
    pub fn amount(&self) -> i32 {
        crate::error::or(self.try_amount(), 0)
    }

    fn try_amount(&self) -> Result<i32, Error> {
        Ok(self.data()?.amount())
    }
    /// Returning-exception fallback: zero.
    pub fn balance_before(&self) -> i32 {
        crate::error::or(self.try_balance_before(), 0)
    }

    fn try_balance_before(&self) -> Result<i32, Error> {
        Ok(self.data()?.balance_before())
    }
    /// Returning-exception fallback: zero.
    pub fn balance_after(&self) -> i32 {
        crate::error::or(self.try_balance_after(), 0)
    }

    fn try_balance_after(&self) -> Result<i32, Error> {
        Ok(self.data()?.balance_after())
    }
}

/// Retained inert deprecated report values; never synthesized from deal history.
#[derive(Debug, Clone, Copy, Default)]
pub struct EMoneyReport;
impl EMoneyReport {
    pub fn time(&self) -> DateTime {
        DateTime::default()
    }
    pub fn is_succeeded(&self) -> bool {
        false
    }
    pub fn count(&self) -> u32 {
        0
    }
    pub fn amount(&self) -> u32 {
        0
    }
    pub fn alarm_count(&self) -> u32 {
        0
    }
    pub fn alarm_amount(&self) -> u32 {
        0
    }
}
