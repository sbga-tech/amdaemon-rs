//! ALL.Net authentication, accounting, WiFi and Air (`spec/client/services.md` §§4–6).
//!
//! The generation protocol and task unions are binary-specific. String storage and checked wire access reuse
//! the existing schema/widestring implementations; there is no local network or accounting implementation.

use std::ffi::CStr;

use amdaemon_proto::schema::allnet::{
    ClientAccounting, ClientAccountingGeneralIdInfo, ClientAccountingNearFullInfo, ClientAccountingUnitInfo, ClientAir,
    ServerAccountingRef, ServerAuthRef, ServerWiFi, ServerWiFiRef, ServerWiFiUnitRef,
};
use amdaemon_proto::schema::image::ServerMirror;
use widestring::{U16CStr, U16Str, U16String, u16cstr};
use zerocopy::IntoBytes;

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::payload::{Info, Terminated, payload_mut, until_nul};
use crate::received::{ZERO_SERVER, received};
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, DateTime, Error, TimeSpan};

pub use amdaemon_proto::schema::allnet::AuthLineType;

/// Read-only authentication view.
#[derive(Debug, Clone, Copy)]
pub struct Auth<'a> {
    client: &'a Client,
}
impl Auth<'_> {
    fn data(&self) -> ServerAuthRef<'_> {
        received!(self.client.server(), allnet_auth)
    }
    /// Availability inferred from DLL `0x18004CED0`: authentication checker enabled in the power-on test.
    pub fn is_available(&self) -> bool {
        received!(self.client.server(), network).power_on_test().items().get(5).is_some_and(|item| item.available())
    }
    /// Authentication succeeded.
    pub fn is_good(&self) -> bool {
        self.data().good()
    }
    /// Develop flag; direct-read inference from the DLL facade.
    pub fn is_develop(&self) -> bool {
        self.data().develop()
    }
    /// Detected line type; direct-read inference from the DLL facade.
    pub fn line_type(&self) -> AuthLineType {
        self.data().line_type()
    }
    /// Published URI; not parsed or rebuilt.
    pub fn game_server_uri(&self) -> &U16CStr {
        self.data().game_server_uri()
    }
    /// Published host; direct-read inference from the DLL facade, not parsed from the URI.
    pub fn game_server_host(&self) -> &U16CStr {
        self.data().game_server_host()
    }
    /// Location id.
    pub fn location_id(&self) -> u32 {
        self.data().location_id()
    }
    /// Location name.
    pub fn location_name(&self) -> &U16CStr {
        self.data().location_name()
    }
    /// Number of nickname parts.
    pub const LOCATION_NICKNAME_PART_COUNT: usize = 2;
    /// Nickname part. Invalid-index returning-hook fallback: null.
    pub fn location_nickname(&self, part: u32) -> &U16CStr {
        crate::error::or(self.try_location_nickname(part), widestring::u16cstr!(""))
    }

    fn try_location_nickname(&self, part: u32) -> Result<&U16CStr, Error> {
        self.data()
            .location_nicknames()
            .get(part as usize)
            .ok_or_else(|| Error::logic("location nickname part is out of range"))
    }
    /// Raw region-code bits.
    pub fn region_code(&self) -> i32 {
        self.data().region_code()
    }
    /// Number of region-name parts.
    pub const REGION_NAME_PART_COUNT: usize = 4;
    /// Region-name part. Invalid-index returning-hook fallback: null.
    pub fn region_name(&self, part: u32) -> &U16CStr {
        crate::error::or(self.try_region_name(part), widestring::u16cstr!(""))
    }

    fn try_region_name(&self, part: u32) -> Result<&U16CStr, Error> {
        self.data().region_names().get(part as usize).ok_or_else(|| Error::logic("region name part is out of range"))
    }
    /// Published country code, without ISO validation.
    pub fn country_code(&self) -> &U16CStr {
        self.data().country_code()
    }
    /// Narrow auth-data token (not UTF-16).
    pub fn auth_data(&self) -> &CStr {
        self.data().auth_text()
    }
    /// Local time of last authentication; direct-read inference from DLL `allnet_Auth_getAuthTime`.
    pub fn auth_time(&self) -> DateTime {
        DateTime::from_micros(self.data().last_auth_time() as u64)
    }
}

/// A daemon accounting handle, not a player index. Zero is invalid.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AccountingHandle(pub u32);
impl AccountingHandle {
    /// Invalid handle.
    pub const INVALID: Self = Self(0);
    /// A valid (nonzero) handle.
    pub fn is_valid(self) -> bool {
        self.0 != 0
    }
}

/// Monthly accounting counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountingPlayCountItem {
    month: DateTime,
    count: u32,
}
impl AccountingPlayCountItem {
    /// First instant of the represented month.
    pub fn month(self) -> DateTime {
        self.month
    }
    /// Published low 32 bits of the play count.
    pub fn count(self) -> u32 {
        self.count
    }
    /// Whether the month is nonzero.
    pub fn is_valid(self) -> bool {
        self.month.micros() != 0
    }
    /// Target `0x1010690` count spacing and month literal `%Y/%02M ` at `0x1993798`.
    pub fn to_string_with_width(self, width: usize) -> U16String {
        if !self.is_valid() {
            return U16String::new();
        }
        let month = self.month.parts();
        U16String::from_str(&format!("{}/{:02} {:>width$}", month.year, month.month, self.count))
    }
}

#[derive(Debug)]
pub(crate) struct AccountingCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<Info<264>>,
    until_report: TimeSpan,
}
impl AccountingCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientAccounting @ 0xD80),
            executor: Executor::default(),
            until_report: TimeSpan::from_micros(i64::MAX),
        }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientAccounting, self.snapshot).generation()
    }
}
impl Controller for AccountingCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientAccounting, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
        self.until_report = TimeSpan::from_micros(i64::MAX);
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let generation = self.generation();
        let response = received!(io.server, allnet_accounting).response().header();
        if let Some(sent) = self.executor.try_send(generation, response.generation()) {
            let mut block = snapshot_mut!(ClientAccounting, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.info_mut().set(&sent.request.info.0).expect("fixed payload length");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let server = received!(io.server, allnet_accounting);
        let response = server.response().header();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
        if server.mode() != 0 {
            self.until_report = TimeSpan::from_micros(if server.seconds_until_report() == u32::MAX {
                i64::MAX
            } else {
                i64::from(server.seconds_until_report()) * 1_000_000
            });
        }
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, allnet_accounting).response().header().generation())
    }
}

/// Global accounting facade.
#[derive(Debug)]
pub struct Accounting<'a> {
    client: &'a mut Client,
}
impl Accounting<'_> {
    fn data(&self) -> ServerAccountingRef<'_> {
        received!(self.client.server(), allnet_accounting)
    }
    /// Accounting enabled (mode !=0).
    pub fn is_available(&self) -> bool {
        self.mode() != 0
    }
    /// Raw published mode.
    pub fn mode(&self) -> u32 {
        self.data().mode()
    }
    /// Global playable flag, also used by every unit.
    pub fn is_playable(&self) -> bool {
        self.data().playable()
    }
    /// Cached report delay; unknown is INT64_MAX and disabled accounting retains the previous cache.
    pub fn time_until_report(&self) -> TimeSpan {
        self.client.controllers.accounting.until_report
    }
    /// Reporting now when the cached delay is zero; inferred from DLL `allnet_Accounting_isReporting`.
    pub fn is_reporting(&self) -> bool {
        self.time_until_report().micros() == 0
    }
    /// Monthly item 0=current, 1=last, 2=before-last. Invalid-month returning-hook fallback: zero item.
    pub fn play_count_item(&self, month: u32) -> AccountingPlayCountItem {
        crate::error::or(
            self.try_play_count_item(month),
            AccountingPlayCountItem { month: DateTime::default(), count: 0 },
        )
    }

    fn try_play_count_item(&self, month: u32) -> Result<AccountingPlayCountItem, Error> {
        let counts = self.data().play_count();
        let item = match month {
            0 => counts.current(),
            1 => counts.last(),
            2 => counts.before_last(),
            _ => return Err(Error::logic("accounting month must be 0, 1 or 2")),
        };
        Ok(AccountingPlayCountItem { month: DateTime::from_micros(item.month() as u64), count: item.count() })
    }
    /// Last report time.
    pub fn report_time(&self) -> DateTime {
        DateTime::from_micros(self.data().report_time() as u64)
    }
    /// Last background-report time.
    pub fn background_report_time(&self) -> DateTime {
        DateTime::from_micros(self.data().bg_report_time() as u64)
    }
    /// Log-full flag.
    pub fn is_log_full(&self) -> bool {
        self.data().log_full()
    }
    /// Near-full reporting enabled.
    pub fn is_near_full_enabled(&self) -> bool {
        self.data().near_full_enabled()
    }
    /// Change near-full reporting, waiting for completion; equal published values succeed without a request.
    /// Original not-ready returning-hook fallback: false.
    pub fn set_near_full_enabled(&mut self, enabled: bool) -> bool {
        crate::error::or(self.try_set_near_full_enabled(enabled), false)
    }

    fn try_set_near_full_enabled(&mut self, enabled: bool) -> Result<bool, Error> {
        if !self.is_available() {
            return Ok(false);
        }
        if self.is_near_full_enabled() == enabled {
            return Ok(true);
        }
        let mut info = Info::default();
        payload_mut!(ClientAccountingNearFullInfo, info).enable_mut().set(u8::from(enabled)).expect("integer field");
        accounting_request(self.client, 0, info)
    }
    /// Configured count when enabled, otherwise zero.
    pub fn player_count(&self) -> u32 {
        if self.is_available() { self.client.player_count() } else { 0 }
    }
    /// Player-key facade. Invalid-index returning-hook fallback: a unit keyed by UINT32_MAX, not null.
    pub fn player(&mut self, index: u32) -> AccountingUnit<'_> {
        let index = if index < self.player_count() {
            index
        } else {
            crate::error::raise(Error::logic("accounting player index is out of range"));
            u32::MAX
        };
        AccountingUnit { client: self.client, index }
    }

    /// An unvalidated player key, including the original returning-hook fallback key UINT32_MAX.
    /// Request methods still validate the key against the configured player count.
    pub fn player_key(&mut self, index: u32) -> AccountingUnit<'_> {
        AccountingUnit { client: self.client, index }
    }
}

fn accounting_request(client: &mut Client, task: u32, info: Info<264>) -> Result<bool, Error> {
    let state = client.controllers.accounting.executor.enqueue(task, info);
    client.execute_blocking(ControllerId::Accounting, state, |c| &mut c.accounting.executor)
}

/// Player-key accounting facade. Each request still targets the single shared accounting executor.
#[derive(Debug)]
pub struct AccountingUnit<'a> {
    client: &'a mut Client,
    index: u32,
}
impl AccountingUnit<'_> {
    /// Maximum kind code.
    pub const KIND_CODE_LIMIT: u32 = 654;
    /// Maximum status code.
    pub const STATUS_CODE_LIMIT: u32 = 99;
    /// Maximum item count.
    pub const ITEM_COUNT_LIMIT: u32 = 255;
    /// Maximum quantity.
    pub const QUANTITY_LIMIT: u32 = 7679;
    /// Maximum general-id UTF-16 length.
    pub const MAX_GENERAL_ID_LENGTH: usize = 127;
    /// Player key.
    pub fn player_index(&self) -> u32 {
        self.index
    }
    /// Global playable flag. The DLL names this `canBeginPlay`; it is not per-player handle state.
    pub fn can_begin_play(&self) -> bool {
        received!(self.client.server(), allnet_accounting).playable()
    }
    fn validate(&self, kind: u32, status: u32) -> Result<bool, Error> {
        if self.index >= self.client.player_count() {
            return Err(Error::logic("accounting player index is out of range"));
        }
        if received!(self.client.server(), allnet_accounting).mode() == 0 {
            return Ok(false);
        }
        if kind > Self::KIND_CODE_LIMIT {
            return Err(Error::logic("accounting kind code exceeds 654"));
        }
        if status > Self::STATUS_CODE_LIMIT {
            return Err(Error::logic("accounting status code exceeds 99"));
        }
        Ok(true)
    }
    fn unit_info(
        &self,
        kind: u32,
        status: u32,
        count: u32,
        handle: AccountingHandle,
        next_kind: u32,
        next_status: u32,
    ) -> Info<264> {
        let mut info = Info::default();
        let mut payload = payload_mut!(ClientAccountingUnitInfo, info);
        payload.player_mut().set(self.index).expect("integer field");
        payload.kind_code_mut().set(kind).expect("integer field");
        payload.status_code_mut().set(status).expect("integer field");
        payload.item_count_mut().set(count).expect("integer field");
        payload.handle_mut().set(handle.0).expect("integer field");
        payload.next_kind_code_mut().set(next_kind).expect("integer field");
        payload.next_status_code_mut().set(next_status).expect("integer field");
        info
    }
    fn handle_result(&self, succeeded: bool) -> AccountingHandle {
        if succeeded {
            AccountingHandle(received!(self.client.server(), allnet_accounting).response().handle())
        } else {
            AccountingHandle::INVALID
        }
    }
    /// Begin accounting and return the daemon's handle after successful completion.
    /// Invalid-argument/not-ready returning-hook fallback: handle 0.
    pub fn begin_play(&mut self, kind: u32, status: u32) -> AccountingHandle {
        crate::error::or(self.try_begin_play(kind, status), AccountingHandle(0))
    }

    fn try_begin_play(&mut self, kind: u32, status: u32) -> Result<AccountingHandle, Error> {
        if !self.validate(kind, status)? {
            return Ok(AccountingHandle::INVALID);
        }
        let info = self.unit_info(kind, status, 0, AccountingHandle::INVALID, 0, 0);
        let succeeded = accounting_request(self.client, 1, info)?;
        Ok(self.handle_result(succeeded))
    }
    /// End accounting. Count <=255 and handle !=0; returning-hook fallback: false.
    pub fn end_play(&mut self, handle: AccountingHandle, kind: u32, status: u32, item_count: u32) -> bool {
        crate::error::or(self.try_end_play(handle, kind, status, item_count), false)
    }

    fn try_end_play(
        &mut self,
        handle: AccountingHandle,
        kind: u32,
        status: u32,
        item_count: u32,
    ) -> Result<bool, Error> {
        if !self.validate(kind, status)? {
            return Ok(false);
        }
        check_handle_count(handle, item_count)?;
        let info = self.unit_info(kind, status, item_count, handle, 0, 0);
        accounting_request(self.client, 2, info)
    }
    /// End the old handle then begin another; old handle is copied unchanged into the payload.
    /// Invalid-argument/not-ready returning-hook fallback: handle 0.
    pub fn continue_play(
        &mut self,
        handle: AccountingHandle,
        kind: u32,
        status: u32,
        item_count: u32,
        next_kind: u32,
        next_status: u32,
    ) -> AccountingHandle {
        crate::error::or(
            self.try_continue_play(handle, kind, status, item_count, next_kind, next_status),
            AccountingHandle(0),
        )
    }

    fn try_continue_play(
        &mut self,
        handle: AccountingHandle,
        kind: u32,
        status: u32,
        item_count: u32,
        next_kind: u32,
        next_status: u32,
    ) -> Result<AccountingHandle, Error> {
        if !self.validate(kind, status)? {
            return Ok(AccountingHandle::INVALID);
        }
        check_handle_count(handle, item_count)?;
        if next_kind > 654 || next_status > 99 {
            return Err(Error::logic("next accounting codes are out of range"));
        }
        let info = self.unit_info(kind, status, item_count, handle, next_kind, next_status);
        let succeeded = accounting_request(self.client, 3, info)?;
        Ok(self.handle_result(succeeded))
    }
    /// Account an item. Count <=255; invalid-argument/not-ready returning-hook fallback: false.
    pub fn account_item(&mut self, kind: u32, status: u32, item_count: u32) -> bool {
        crate::error::or(self.try_account_item(kind, status, item_count), false)
    }

    fn try_account_item(&mut self, kind: u32, status: u32, item_count: u32) -> Result<bool, Error> {
        if !self.validate(kind, status)? {
            return Ok(false);
        }
        if item_count > 255 {
            return Err(Error::logic("accounting item count exceeds 255"));
        }
        let info = self.unit_info(kind, status, item_count, AccountingHandle::INVALID, 0, 0);
        accounting_request(self.client, 4, info)
    }
    /// Put a quantity (<=7679), with status_code zero. Returning-hook fallback: false.
    pub fn put_quantity(&mut self, kind: u32, quantity: u32) -> bool {
        crate::error::or(self.try_put_quantity(kind, quantity), false)
    }

    fn try_put_quantity(&mut self, kind: u32, quantity: u32) -> Result<bool, Error> {
        if !self.validate(kind, 0)? {
            return Ok(false);
        }
        if quantity > 7679 {
            return Err(Error::logic("accounting quantity exceeds 7679"));
        }
        let info = self.unit_info(kind, 0, quantity, AccountingHandle::INVALID, 0, 0);
        accounting_request(self.client, 5, info)
    }
    /// Put a general id: nonempty, <=127 units, every unit ASCII 0..9 (`0x5A18B0`).
    /// Invalid-argument/not-ready returning-hook fallback: false.
    pub fn put_general_id(&mut self, kind: u32, id: &U16Str) -> bool {
        crate::error::or(self.try_put_general_id(kind, id), false)
    }

    fn try_put_general_id(&mut self, kind: u32, id: &U16Str) -> Result<bool, Error> {
        if !self.validate(kind, 0)? {
            return Ok(false);
        }
        let id = until_nul(id);
        if id.is_empty() || id.len() > 127 {
            return Err(Error::logic("general id length must be 1..=127"));
        }
        if !id.as_slice().iter().all(|unit| (u16::from(b'0')..=u16::from(b'9')).contains(unit)) {
            return Err(Error::logic("general id must contain ASCII digits only"));
        }
        let mut info = Info::default();
        let id = Terminated::<128>::new(id).expect("validated general id length");
        let mut payload = payload_mut!(ClientAccountingGeneralIdInfo, info);
        payload.player_mut().set(self.index).expect("integer field");
        payload.kind_code_mut().set(kind).expect("integer field");
        payload.general_id_mut().set(id.as_ucstr()).expect("bounded general id");
        accounting_request(self.client, 6, info)
    }
}
fn check_handle_count(handle: AccountingHandle, count: u32) -> Result<(), Error> {
    if !handle.is_valid() {
        return Err(Error::logic("accounting handle is zero"));
    }
    if count > 255 {
        return Err(Error::logic("accounting item count exceeds 255"));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct WifiCtrl {
    cache: Box<[u64; 124]>,
    cached: bool,
}
impl WifiCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { cache: Box::new([0; 124]), cached: false }
    }
    fn data<'a>(&'a self, server: &'a ServerMirror) -> ServerWiFiRef<'a> {
        if self.cached {
            ServerWiFi::access(&self.cache.as_bytes()[..ServerWiFi::SCHEMA_SIZE]).expect("valid WiFi cache")
        } else {
            received!(server, allnet_wifi)
        }
    }
}
impl Controller for WifiCtrl {
    fn activate(&mut self, _: &mut Io<'_>, _: bool) {}
    fn reset(&mut self, _: &mut Io<'_>) {}
    fn before_exchange(&mut self, _: &mut Io<'_>) {}
    fn after_exchange(&mut self, _: &mut Io<'_>) {}
    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

/// WiFi view and explicit snapshot selection. Cache methods are inferred from DLL `0x1800E9830`,
/// `0x1800E90D0`, `0x1800E90F0`: save copies all 0x3DC bytes, clear selects live data without erasing the copy.
#[derive(Debug)]
pub struct WiFi<'a> {
    client: &'a mut Client,
}
impl WiFi<'_> {
    fn data(&self) -> ServerWiFiRef<'_> {
        self.client.controllers.wifi.data(self.client.server())
    }
    /// Configured availability.
    pub fn is_available(&self) -> bool {
        self.data().available()
    }
    /// Published unit count in the selected source.
    pub fn unit_count(&self) -> u32 {
        self.data().unit_count()
    }
    /// Maximum unit slots.
    pub const MAX_UNIT_COUNT: usize = 10;
    /// Save and select the current snapshot.
    pub fn save_unit_cache(&mut self) {
        // Keep the field and session borrows disjoint without duplicating the entire server root.
        let source = received!(self.client.server(), allnet_wifi);
        let mut cache = [0u64; 124];
        let mut target =
            ServerWiFi::access_mut(&mut cache.as_mut_bytes()[..ServerWiFi::SCHEMA_SIZE]).expect("zero WiFi cache");
        target.available_mut().set(source.available()).expect("boolean field");
        target.unit_count_mut().set(source.unit_count()).expect("integer field");
        for (i, unit) in source.units().iter().enumerate() {
            let mut units = target.units_mut();
            let mut out = units.get_mut(i).expect("fixed unit count");
            out.auth_good_mut().set(unit.auth_good()).expect("boolean field");
            out.server_alive_mut().set(unit.server_alive()).expect("boolean field");
            out.access_count_mut().set(unit.access_count()).expect("integer field");
            out.serial_mut().set(unit.serial()).expect("same capacity");
            out.firm_version_mut().set(unit.firm_version()).expect("same capacity");
            out.master_serial_mut().set(unit.master_serial()).expect("same capacity");
        }
        *self.client.controllers.wifi.cache = cache;
        self.client.controllers.wifi.cached = true;
    }
    /// Select live data again.
    pub fn clear_unit_cache(&mut self) {
        self.client.controllers.wifi.cached = false;
    }
    /// Snapshot selected.
    pub fn is_unit_cache_saved(&self) -> bool {
        self.client.controllers.wifi.cached
    }
    /// Slots below 10 but beyond unit_count return a zero unit silently; >=10 returns an error.
    /// Original returning-hook fallback: zero unit.
    pub fn unit(&self, index: u32) -> WiFiUnit<'_> {
        crate::error::or(self.try_unit(index), WiFiUnit { client: self.client, index: Self::MAX_UNIT_COUNT as u32 })
    }

    fn try_unit(&self, index: u32) -> Result<WiFiUnit<'_>, Error> {
        if index >= 10 {
            return Err(Error::logic("WiFi unit index is out of range"));
        }
        Ok(WiFiUnit { client: self.client, index })
    }
}

/// A live key into the selected WiFi source. Validity/text rules are inferred from DLL `0x18004D6D0`–`0x18004D9E0`.
#[derive(Debug, Clone, Copy)]
pub struct WiFiUnit<'a> {
    client: &'a Client,
    index: u32,
}
impl WiFiUnit<'_> {
    fn data(&self) -> ServerWiFiUnitRef<'_> {
        let wifi = self.client.controllers.wifi.data(self.client.server());
        if self.index < wifi.unit_count() {
            wifi.units().get(self.index as usize).expect("unit index validated by WiFi")
        } else {
            received!(&*ZERO_SERVER, allnet_wifi).units().get(0).expect("zero unit")
        }
    }
    /// Uses a saved snapshot.
    pub fn is_cache(&self) -> bool {
        self.client.controllers.wifi.cached
    }
    /// A nonempty serial identifies a valid unit.
    pub fn is_valid(&self) -> bool {
        !self.data().serial().is_empty()
    }
    /// Valid unit's published auth flag (the daemon's duplicate-alive quirk is preserved).
    pub fn is_auth_good(&self) -> bool {
        self.is_valid() && self.data().auth_good()
    }
    /// GOOD/BAD, or empty for an invalid unit.
    pub fn auth_good_text(&self) -> &'static U16CStr {
        if !self.is_valid() {
            u16cstr!("")
        } else if self.is_auth_good() {
            u16cstr!("GOOD")
        } else {
            u16cstr!("BAD")
        }
    }
    /// Serial, borrowed from the selected source.
    pub fn serial(&self) -> &U16CStr {
        self.data().serial()
    }
    /// Firmware version, or empty for an invalid unit.
    pub fn firm_version(&self) -> &U16CStr {
        if self.is_valid() { self.data().firm_version() } else { u16cstr!("") }
    }
    /// Valid unit's server-alive flag.
    pub fn is_server_alive(&self) -> bool {
        self.is_valid() && self.data().server_alive()
    }
    /// GOOD/BAD, or empty for an invalid unit.
    pub fn server_alive_text(&self) -> &'static U16CStr {
        if !self.is_valid() {
            u16cstr!("")
        } else if self.is_server_alive() {
            u16cstr!("GOOD")
        } else {
            u16cstr!("BAD")
        }
    }
    /// Access count, zero for invalid units.
    pub fn access_count(&self) -> u16 {
        if self.is_valid() { self.data().access_count() } else { 0 }
    }
    /// Master serial, empty for invalid units.
    pub fn master_serial(&self) -> &U16CStr {
        if self.is_valid() { self.data().master_serial() } else { u16cstr!("") }
    }
}

#[derive(Debug)]
pub(crate) struct AirCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<u8>,
}
impl AirCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self { snapshot: client_snapshot!(ClientAir @ 0x1AE4), executor: Executor::default() }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientAir, self.snapshot).generation()
    }
}
impl Controller for AirCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientAir, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
        block.valid_mut().set(0).expect("integer field");
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, allnet_air).payload().response();
        if let Some(sent) = self.executor.try_send(self.generation(), response.generation()) {
            let mut block = snapshot_mut!(ClientAir, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
            block.valid_mut().set(sent.request.info).expect("integer field");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, allnet_air).payload().response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, allnet_air).payload().response().generation())
    }
}

#[derive(Debug)]
pub struct Air<'a> {
    client: &'a mut Client,
}
impl Air<'_> {
    pub fn is_enabled(&self) -> bool {
        received!(self.client.server(), allnet_air).enabled()
    }
    pub fn state(&self) -> u32 {
        received!(self.client.server(), allnet_air).payload().state()
    }
    pub fn activation_code(&self) -> u32 {
        received!(self.client.server(), allnet_air).payload().activation_code()
    }
    pub fn status_code(&self) -> i32 {
        received!(self.client.server(), allnet_air).payload().status_code()
    }
    pub fn text(&self) -> &U16CStr {
        received!(self.client.server(), allnet_air).payload().text()
    }
    pub fn clear(&mut self) -> bool {
        crate::error::or(self.try_clear(), false)
    }

    fn try_clear(&mut self) -> Result<bool, Error> {
        let state = self.client.controllers.air.executor.enqueue(0, 0);
        self.client.execute_blocking(ControllerId::Air, state, |c| &mut c.air.executor)
    }

    pub fn validate(&mut self, valid: bool) -> bool {
        crate::error::or(self.try_validate(valid), false)
    }

    fn try_validate(&mut self, valid: bool) -> Result<bool, Error> {
        let state = self.client.controllers.air.executor.enqueue(1, u8::from(valid));
        self.client.execute_blocking(ControllerId::Air, state, |c| &mut c.air.executor)
    }
}

impl Client {
    /// ALL.Net authentication.
    pub fn auth(&self) -> Auth<'_> {
        Auth { client: self }
    }
    /// ALL.Net accounting.
    pub fn accounting(&mut self) -> Accounting<'_> {
        Accounting { client: self }
    }
    /// ALL.Net WiFi.
    pub fn wifi(&mut self) -> WiFi<'_> {
        WiFi { client: self }
    }
    /// ALL.Net Air.
    pub fn air(&mut self) -> Air<'_> {
        Air { client: self }
    }
}
