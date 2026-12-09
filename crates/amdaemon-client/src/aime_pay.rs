//! Aime Pay live facades and blocking request state (`spec/client/payment.md` §5).
//! These binary-specific acceptance rules reuse the framework executor, wire schemas and shared AccessCode;
//! notably confirmation takes four digits, despite the wire's larger reserved string.

use amdaemon_proto::schema::aime_pay::{
    self as wire, AimePayConfirm, AimePayTask, AmountPayInfo, ClientAimePay, CoinPayInfo, ConfirmInfo, UserSettingInfo,
};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::{U16CStr, U16Str};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::credit::CreditCtrl;
use crate::payload::{Info, payload_mut, until_nul, validate_amount, validate_coin};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{AccessCode, AimeId, Client, DateTime, Error};

#[derive(Debug)]
pub(crate) struct AimePayCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<0x38>>,
}
impl AimePayCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientAimePay @ 0xCC0), executor: Executor::default() }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientAimePay, self.snapshot).generation()
    }
}
impl Controller for AimePayCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut data = snapshot_mut!(ClientAimePay, self.snapshot);
        data.generation_mut().set(0).expect("integer field");
        data.task_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, aime_pay).response().generation();
        if let Some(sent) = self.executor.try_send(self.generation(), response) {
            let mut data = snapshot_mut!(ClientAimePay, self.snapshot);
            data.generation_mut().set(sent.generation).expect("integer field");
            data.task_mut().set(sent.request.task).expect("integer field");
            data.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, aime_pay).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, aime_pay).response().generation())
    }
}

impl Client {
    /// The live Aime Pay facade.
    pub fn aime_pay(&mut self) -> AimePay<'_> {
        AimePay { client: self }
    }
}

/// Aime Pay service and history selectors.
#[derive(Debug)]
pub struct AimePay<'a> {
    client: &'a mut Client,
}
impl AimePay<'_> {
    pub fn is_available(&self) -> bool {
        received!(self.client.server(), aime_pay).available()
    }
    pub fn is_activated(&self) -> bool {
        received!(self.client.server(), aime_pay).activated_location().valid()
    }
    pub fn activated_location_info(&self) -> AimePayLocationInfo<'_> {
        AimePayLocationInfo { server: self.client.server(), activated: true }
    }
    pub fn current_location_info(&self) -> AimePayLocationInfo<'_> {
        AimePayLocationInfo { server: self.client.server(), activated: false }
    }
    pub fn operation(&mut self) -> AimePayOperation<'_> {
        AimePayOperation { client: self.client }
    }
    pub fn deal_result_count(&self) -> u32 {
        received!(self.client.server(), aime_pay).deal_result().count()
    }
    /// Returning-exception fallback: zero result record.
    pub fn deal_result(&self, index: u32) -> AimePayDealResult<'_> {
        let index = crate::error::or(deal_result(self.client.server(), Some(index)).map(|_| index), u32::MAX);
        AimePayDealResult { server: self.client.server(), index: Some(index) }
    }

    pub fn try_deal_result(&self, index: u32) -> Result<AimePayDealResult<'_>, Error> {
        deal_result(self.client.server(), Some(index))?;
        Ok(AimePayDealResult { server: self.client.server(), index: Some(index) })
    }
    pub fn deal_summary_count(&self) -> u32 {
        received!(self.client.server(), aime_pay).deal_summary().count()
    }
    /// Returning-exception fallback: zero summary record.
    pub fn deal_summary(&self, index: u32) -> AimePayDealSummary<'_> {
        let index = crate::error::or(summary(self.client.server(), index).map(|_| index), u32::MAX);
        AimePayDealSummary { server: self.client.server(), index }
    }

    pub fn try_deal_summary(&self, index: u32) -> Result<AimePayDealSummary<'_>, Error> {
        summary(self.client.server(), index)?;
        Ok(AimePayDealSummary { server: self.client.server(), index })
    }
}

/// Live activated/current location information, with no validity prerequisites on its fields.
#[derive(Debug)]
pub struct AimePayLocationInfo<'a> {
    server: &'a ServerMirror,
    activated: bool,
}
impl AimePayLocationInfo<'_> {
    fn data(&self) -> wire::ServerLocationRef<'_> {
        let data = received!(self.server, aime_pay);
        if self.activated { data.activated_location() } else { data.current_location() }
    }
    pub fn valid(&self) -> bool {
        self.data().valid()
    }
    pub fn name(&self) -> &U16CStr {
        self.data().name()
    }
    pub fn company_name(&self) -> &U16CStr {
        self.data().company_name()
    }
}

/// The user setting published by the most recent query.
#[derive(Debug)]
pub struct AimePayUserSetting<'a> {
    server: &'a ServerMirror,
}
impl AimePayUserSetting<'_> {
    fn data(&self) -> wire::ServerUserSettingRef<'_> {
        received!(self.server, aime_pay).operation().user_setting()
    }
    pub fn valid(&self) -> bool {
        self.aime_id().valid()
    }
    pub fn aime_id(&self) -> AimeId {
        AimeId(self.data().aime_id())
    }
    pub fn is_credit_card_available(&self) -> bool {
        self.data().credit_card_available()
    }
    pub fn can_skip_aime_hold(&self) -> bool {
        self.data().aime_hold_skip()
    }
}

fn deal_result(server: &ServerMirror, index: Option<u32>) -> Result<wire::ServerDealResultRef<'_>, Error> {
    let data = received!(server, aime_pay);
    match index {
        None => Ok(data.operation().deal_result()),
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

/// Live current/history deal result; fields do not require valid=true.
#[derive(Debug)]
pub struct AimePayDealResult<'a> {
    server: &'a ServerMirror,
    index: Option<u32>,
}
impl AimePayDealResult<'_> {
    fn data(&self) -> Result<wire::ServerDealResultRef<'_>, Error> {
        deal_result(self.server, self.index)
    }
    /// Returning-exception fallback: false on a history selection error.
    pub fn valid(&self) -> bool {
        crate::error::or(self.try_valid(), false)
    }

    pub fn try_valid(&self) -> Result<bool, Error> {
        Ok(self.data()?.valid())
    }
    /// Returning-exception fallback: zero.
    pub fn status(&self) -> u32 {
        crate::error::or(self.try_status(), 0)
    }

    pub fn try_status(&self) -> Result<u32, Error> {
        Ok(self.data()?.status())
    }
    /// Returning-exception fallback: default DateTime; raw time bits are preserved.
    pub fn time(&self) -> DateTime {
        crate::error::or(self.try_time(), DateTime::default())
    }

    pub fn try_time(&self) -> Result<DateTime, Error> {
        Ok(DateTime::from_micros(self.data()?.time() as u64))
    }
    /// Returning-exception fallback: empty string.
    pub fn error_code(&self) -> &U16CStr {
        crate::error::or(self.try_error_code(), widestring::u16cstr!(""))
    }

    pub fn try_error_code(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.error_code())
    }
    /// Returning-exception fallback: zero AccessCode.
    pub fn access_code(&self) -> AccessCode {
        crate::error::or(self.try_access_code(), AccessCode([0; 10]))
    }

    pub fn try_access_code(&self) -> Result<AccessCode, Error> {
        Ok(AccessCode::from_bytes(*self.data()?.access_code()))
    }
    /// Returning-exception fallback: empty string.
    pub fn item_id(&self) -> &U16CStr {
        crate::error::or(self.try_item_id(), widestring::u16cstr!(""))
    }

    pub fn try_item_id(&self) -> Result<&U16CStr, Error> {
        Ok(self.data()?.item_id())
    }
    /// Returning-exception fallback: zero.
    pub fn item_count(&self) -> u32 {
        crate::error::or(self.try_item_count(), 0)
    }

    pub fn try_item_count(&self) -> Result<u32, Error> {
        Ok(self.data()?.item_count())
    }
    /// Returning-exception fallback: zero.
    pub fn amount(&self) -> i32 {
        crate::error::or(self.try_amount(), 0)
    }

    pub fn try_amount(&self) -> Result<i32, Error> {
        Ok(self.data()?.amount())
    }
    /// Returning-exception fallback: zero.
    pub fn receipt_id(&self) -> u64 {
        crate::error::or(self.try_receipt_id(), 0)
    }

    pub fn try_receipt_id(&self) -> Result<u64, Error> {
        Ok(self.data()?.receipt_id())
    }
}

fn summary(server: &ServerMirror, index: u32) -> Result<wire::ServerDealSummaryRef<'_>, Error> {
    let data = received!(server, aime_pay).deal_summary();
    if index >= data.count() {
        return Err(Error::logic("the summary index is out of range"));
    }
    data.items().get(index as usize).ok_or_else(|| Error::logic("the summary index is out of range"))
}
/// Live published daily summary. Returning-exception fallback for its getters: zero/default.
#[derive(Debug)]
pub struct AimePayDealSummary<'a> {
    server: &'a ServerMirror,
    index: u32,
}
impl AimePayDealSummary<'_> {
    pub fn date(&self) -> DateTime {
        crate::error::or(self.try_date(), DateTime::default())
    }

    pub fn try_date(&self) -> Result<DateTime, Error> {
        Ok(DateTime::from_micros(summary(self.server, self.index)?.date() as u64))
    }
    pub fn amount(&self) -> u32 {
        crate::error::or(self.try_amount(), 0)
    }

    pub fn try_amount(&self) -> Result<u32, Error> {
        Ok(summary(self.server, self.index)?.amount())
    }
    pub fn count(&self) -> u32 {
        crate::error::or(self.try_count(), 0)
    }

    pub fn try_count(&self) -> Result<u32, Error> {
        Ok(summary(self.server, self.index)?.count())
    }
}

fn request(client: &mut Client, task: AimePayTask, info: Info<0x38>) -> Result<bool, Error> {
    let state = client.controllers.aime_pay.executor.enqueue(task as u32, info);
    client.execute_blocking(ControllerId::AimePay, state, |c| &mut c.aime_pay.executor)
}
fn validate_aime(id: AimeId) -> Result<(), Error> {
    if !id.valid() {
        return Err(Error::logic("the Aime id is invalid"));
    }
    Ok(())
}
fn validate_access(code: AccessCode) -> Result<(), Error> {
    if !code.valid() {
        return Err(Error::logic("the access code is invalid"));
    }
    Ok(())
}

/// The live Aime Pay operation. Request booleans describe daemon start acceptance, not physical completion.
#[derive(Debug)]
pub struct AimePayOperation<'a> {
    client: &'a mut Client,
}
impl AimePayOperation<'_> {
    /// Required check-in PIN length (the schema reserves more storage).
    pub const CHECK_IN_PIN_CODE_LENGTH: usize = 4;
    fn data(&self) -> wire::ServerOperationRef<'_> {
        received!(self.client.server(), aime_pay).operation()
    }
    fn available(&self) -> bool {
        received!(self.client.server(), aime_pay).available()
    }
    pub fn is_deal_available(&self) -> bool {
        self.data().deal_available()
    }
    pub fn can_operate_deal(&self) -> bool {
        let emoney = received!(self.client.server(), emoney);
        self.is_deal_available() && !self.is_busy() && !(emoney.available() && emoney.operation().busy())
    }
    pub fn is_busy(&self) -> bool {
        self.data().busy()
    }
    pub fn is_cancellable(&self) -> bool {
        self.is_busy() && self.data().cancellable()
    }
    /// Returning-exception fallback: false.
    pub fn cancel(&mut self) -> bool {
        crate::error::or(self.try_cancel(), false)
    }

    pub fn try_cancel(&mut self) -> Result<bool, Error> {
        if !self.available() || !self.is_cancellable() {
            return Ok(false);
        }
        request(self.client, AimePayTask::Cancel, Info::default())
    }
    pub fn has_confirm(&self) -> bool {
        self.confirm() != AimePayConfirm::None
    }
    pub fn confirm(&self) -> AimePayConfirm {
        self.data().confirm()
    }
    /// WithParam accepts exactly four decimal digits, without exceptions for invalid parameters.
    /// Accept uses an empty string for None and truncates other parameters to four units.
    /// Returning-exception fallback for blocking readiness failure: false.
    pub fn accept_confirm(&mut self, param: Option<&U16Str>) -> bool {
        crate::error::or(self.try_accept_confirm(param), false)
    }

    pub fn try_accept_confirm(&mut self, param: Option<&U16Str>) -> Result<bool, Error> {
        let param = param.map(until_nul);
        if !self.available() {
            return Ok(false);
        }
        match self.confirm() {
            AimePayConfirm::None => return Ok(false),
            AimePayConfirm::Accept => {}
            AimePayConfirm::WithParam => {
                if !param
                    .is_some_and(|text| text.len() == 4 && text.as_slice().iter().all(|unit| (48..=57).contains(unit)))
                {
                    return Ok(false);
                }
            }
        }
        let mut info = Info::default();
        let write_param = param.map(|text| U16Str::from_slice(&text.as_slice()[..text.len().min(4)]));
        let text =
            widestring::U16CString::from_ustr(write_param.unwrap_or(U16Str::from_slice(&[]))).expect("validated text");
        payload_mut!(ConfirmInfo, info).param_mut().set(&text).expect("four units fit");
        request(self.client, AimePayTask::Confirm, info)
    }
    pub fn is_error_occurred(&self) -> bool {
        self.data().error_occurred()
    }
    pub fn user_setting(&self) -> AimePayUserSetting<'_> {
        AimePayUserSetting { server: self.client.server() }
    }
    pub fn has_deal_result(&self) -> bool {
        self.data().deal_result().valid()
    }
    pub fn deal_result(&self) -> AimePayDealResult<'_> {
        AimePayDealResult { server: self.client.server(), index: None }
    }
    fn idle_request(&mut self, task: AimePayTask) -> Result<bool, Error> {
        if !self.available() || self.is_busy() {
            return Ok(false);
        }
        request(self.client, task, Info::default())
    }
    /// Returning-exception fallback: false.
    pub fn check_display(&mut self) -> bool {
        crate::error::or(self.try_check_display(), false)
    }

    pub fn try_check_display(&mut self) -> Result<bool, Error> {
        self.idle_request(AimePayTask::DisplayCheck)
    }
    /// No requirement that activation is currently absent. Returning-exception fallback: false.
    pub fn activate(&mut self) -> bool {
        crate::error::or(self.try_activate(), false)
    }

    pub fn try_activate(&mut self) -> Result<bool, Error> {
        self.idle_request(AimePayTask::Activate)
    }
    /// Returning-exception fallback: false.
    pub fn deactivate(&mut self) -> bool {
        crate::error::or(self.try_deactivate(), false)
    }

    pub fn try_deactivate(&mut self) -> Result<bool, Error> {
        if !received!(self.client.server(), aime_pay).activated_location().valid() {
            return Ok(false);
        }
        self.idle_request(AimePayTask::Deactivate)
    }
    /// Does not check test mode or e-money conflict. Returning-exception fallback: false.
    pub fn request_user_setting(&mut self, aime: AimeId) -> bool {
        crate::error::or(self.try_request_user_setting(aime), false)
    }

    pub fn try_request_user_setting(&mut self, aime: AimeId) -> Result<bool, Error> {
        validate_aime(aime)?;
        if !self.available() || !self.is_deal_available() || self.is_busy() {
            return Ok(false);
        }
        let mut info = Info::default();
        payload_mut!(UserSettingInfo, info).aime_id_mut().set(aime.raw()).expect("integer field");
        request(self.client, AimePayTask::UserSetting, info)
    }
    /// Returning-exception fallback: false.
    pub fn pay_to_coin(&mut self, player: u32, aime: AimeId, access: AccessCode, coin: u32) -> bool {
        crate::error::or(self.try_pay_to_coin(player, aime, access, coin), false)
    }

    pub fn try_pay_to_coin(&mut self, player: u32, aime: AimeId, access: AccessCode, coin: u32) -> Result<bool, Error> {
        validate_coin(self.client, player, coin)?;
        validate_aime(aime)?;
        validate_access(access)?;
        if !self.available()
            || !self.can_operate_deal()
            || !CreditCtrl::can_add_coin(self.client.server(), self.client.player_count(), player, coin)
            || received!(self.client.server(), sequence).test()
        {
            return Ok(false);
        }
        let mut info = Info::default();
        let mut payload = payload_mut!(CoinPayInfo, info);
        payload.aime_id_mut().set(aime.raw()).expect("integer field");
        payload.access_code_mut().set(access.as_bytes()).expect("fixed access code");
        payload.player_index_mut().set(player).expect("integer field");
        payload.coin_mut().set(coin).expect("integer field");
        request(self.client, AimePayTask::CoinPay, info)
    }
    /// Only validates arguments and calls the credit predicate. Returning-exception fallback: false.
    pub fn can_add_coin(&self, player: u32, coin: u32) -> bool {
        crate::error::or(self.try_can_add_coin(player, coin), false)
    }

    pub fn try_can_add_coin(&self, player: u32, coin: u32) -> Result<bool, Error> {
        validate_coin(self.client, player, coin)?;
        Ok(CreditCtrl::can_add_coin(self.client.server(), self.client.player_count(), player, coin))
    }
    /// The signed option number is passed unchanged, without validation. Returning-exception fallback: false.
    pub fn pay_amount(
        &mut self,
        aime: AimeId,
        access: AccessCode,
        item: &U16Str,
        count: u32,
        option_number: i64,
    ) -> bool {
        crate::error::or(self.try_pay_amount(aime, access, item, count, option_number), false)
    }

    pub fn try_pay_amount(
        &mut self,
        aime: AimeId,
        access: AccessCode,
        item: &U16Str,
        count: u32,
        option_number: i64,
    ) -> Result<bool, Error> {
        let item = validate_amount(item, count)?;
        validate_aime(aime)?;
        validate_access(access)?;
        if !self.available() || !self.can_operate_deal() || received!(self.client.server(), sequence).test() {
            return Ok(false);
        }
        let mut info = Info::default();
        let mut payload = payload_mut!(AmountPayInfo, info);
        payload.aime_id_mut().set(aime.raw()).expect("integer field");
        payload.access_code_mut().set(access.as_bytes()).expect("fixed access code");
        payload
            .item_id_mut()
            .set(&widestring::U16CString::from_ustr(until_nul(item)).expect("validated text"))
            .expect("13 units fit");
        payload.item_count_mut().set(count).expect("integer field");
        payload.option_number_mut().set(option_number).expect("integer field");
        request(self.client, AimePayTask::AmountPay, info)
    }
}
