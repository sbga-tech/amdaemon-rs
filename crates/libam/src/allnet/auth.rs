//! The alw authentication phases (`spec/libam/allnet.md` parts 3 and 4): network bring-up after the network
//! module, the DNS service, the Auth 2.0 leg, the alAbEx launch, the response parse and the latched error codes.
//! One phase handler runs per frame, then the alAbEx pump and the alAuth pump (part 2.5).
//! App-status operation changes suspend rearming, not exchanges already in flight. A root fatal latch stops
//! vendor callbacks only on subsequent frames; outer manager publication remains live.

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use crate::allnet::{AuthLocation, TimeSlot};
use crate::config::AllnetAuthConfig;
use crate::time::{DateTime, Tm};

use super::abex::{Mode, Notice, ServerTime, Session};
use super::alauth::{self, AlAuth, Env, Kind, State};
use super::billing::{AuthLink, BillingToAuth, Identity};
use super::client::{Abex, Pump, stat};
use super::netinfo::{NetClass, classify_address};
use super::services::KeychipIdentity;
use super::trace::{Trace, Tracer};
use crate::module::Cx;
use crate::network::{AmNetwork, PropertyBuffer};
use crate::platform::keychip::{KeychipError, Link};
use crate::platform::rtc::{Rtc, RtcTime};
use backend::Clock;
use backend::dns::{DnsTickets, TicketResult};
use backend::random::{Random, RandomError};

const NETWORK_TIMEOUT_MS: u64 = 120_000;
const LOC_WAIT_MS: u64 = 20_000;
/// Seconds from 0001-01-01 to 1970-01-01.
const UNIX_OFFSET: i64 = 62_135_596_800;
/// The JST offset the RTC call carries (`+32400` s, `-540` min).
const JST_SECONDS: i64 = 32_400;
const JST_MINUTES: i32 = 540;

/// The alw phases this machine runs (`ALWE_AUTH_PHASE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Waits for the keychip identity.
    Setup,
    /// 4: asynchronous eth0 link/property requests.
    LinkUp,
    /// 5: address validation and keychip-network classification.
    IpAddress,
    /// 6: waits at most 20 seconds for the default route to exist.
    DefaultGateway,
    /// 7: asynchronous ICMP traceroute to the default gateway.
    Gateway,
    /// 8: gateway back-off, beginning with the native 5 ms table entry.
    GatewayRetryWait,
    /// 9: router discovery by the `.loc` names.
    DnsLan,
    /// 11: traceroute to the router.
    Traceroute,
    /// 10: detected line against the configured mask.
    LineType,
    /// 12: WAN names.
    DnsWan,
    /// 13.
    Auth20Init,
    /// 14.
    Auth20Wait,
    /// 15.
    Auth20Dongle,
    /// 16.
    Auth20Server,
    /// 17.
    AuthInit,
    /// 18.
    Authentication,
    /// 22.
    AuthOk,
    /// 27: the WAN is unusable.
    Offline,
    /// 28: the cabinet address or gateway configuration is unusable.
    OfflineLan,
    /// 29.
    Fatal,
}

/// The authentication of `am::allnet::Manager`.
pub struct Auth {
    cfg: AllnetAuthConfig,
    phase: Phase,
    sub: u8,
    entered: u64,
    allnet_type: u8,
    identity: Option<KeychipIdentity>,
    property: Option<PropertyBuffer>,
    network_class: Option<NetClass>,
    keychip_network: u32,
    link_up: bool,
    ip_obtained: bool,
    gateway_retry: usize,
    /// Suppresses power-on pumping while an unknown-hop retry revalidates line/DNS/auth inputs.
    retracing: bool,
    tenpo: Option<Ipv4Addr>,
    /// Title activation's unvalidated inet_addr result; never a .loc discovery result.
    title_location_ip: Option<Ipv4Addr>,
    mobi: Option<Ipv4Addr>,
    bb: Option<Ipv4Addr>,
    dsl: Option<Ipv4Addr>,
    auth_host: Option<Ipv4Addr>,
    op_host: Option<Ipv4Addr>,
    title_host: Option<Ipv4Addr>,
    line: u8,
    hops: i32,
    trace_failures: u8,
    /// Background altr traceroute; one worker, replaced when the target changes.
    tracer: Tracer,
    al: AlAuth,
    round: u8,
    packet: Vec<u8>,
    auth_text: String,
    abex: Abex,
    done: bool,
    good: bool,
    latched: u32,
    offline_from_billing: bool,
    location: Option<AuthLocation>,
    time: Option<TimeSlot>,
    text: Option<[u8; 1536]>,
    client_id: u32,
    wan_latched: bool,
    rtc: Rtc,
    generation: u32,
    restarted: bool,
    /// `AW+52`: a download order may be requested (set by a finished authentication or download order).
    dl_allowed: bool,
    /// `AW+56`: a download order was requested and not started yet.
    dl_requested: bool,
    /// Phase 23: the download order runs.
    dl_waiting: bool,
    /// `AW+426232`: `22` no order yet, `24` refused, `25` timed out, `26` answered.
    dl_result: u32,
    /// `AW+5104`: up to 257 raw non-NUL URI bytes; only served while the owning auth is valid.
    dl_uri: Option<Vec<u8>>,
    /// `AW+426300`: the network-retry option (`alwSetOption` kind 0) is on; libam sets it for accounting mode 3.
    recovery_enabled: bool,
    /// The effective billing operating mode; no billing object leaves all switches clear.
    operating_mode: Option<u32>,
    /// Error classes 8001/2, 8006/8301, 8008, mixed-line 8005, and auth 8201/2.
    fatal_switches: [bool; 5],
    /// `AW+426304`: the wait-recovery mode; `alwGetStatus(0)` answers 2 while it lasts.
    recovering: bool,
    /// `AW+426216`: the Auth 2.0 progress code (18 working, 20 communication error, 21 timeout, 0 none).
    al_progress: u32,
    /// `R+272 & 0x100`: the alw test-mode flag. The init parameter sets it; every network-mode restart sets it
    /// again from the process state, and billing reads it as the test mode.
    test_flag: bool,
    /// `R+276`: the latched fatal error code (0 none). Only a restart clears it.
    fatal: u32,
    /// App-status operation table: entries 0..3 enable retry, entry 4 suspends it.
    suspended: bool,
    /// Accounting's explicit router-mode publication wakes WAIT_START_SETUP.
    router_determined: bool,
    /// Root DNS service, shared with accounting; auth releases only its own tickets on a restart.
    dns: Option<DnsTickets>,
    dns_tickets: [Option<usize>; 8],
    /// Real accounting host-publication recovery gate, independent of auth's router-address slots.
    billing_recovery_eligible: bool,
    /// Receive-response protocol messages awaiting the live accounting frame queue.
    billing_messages: VecDeque<String>,
    /// Optional root service-file error; network injection has a distinct 8001..8099 predicate.
    test_error: u32,
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            cfg: AllnetAuthConfig::default(),
            phase: Phase::Setup,
            sub: 0,
            entered: 0,
            allnet_type: 1,
            identity: None,
            property: None,
            network_class: None,
            keychip_network: 0,
            link_up: false,
            ip_obtained: false,
            gateway_retry: 0,
            retracing: false,
            tenpo: None,
            title_location_ip: None,
            mobi: None,
            bb: None,
            dsl: None,
            auth_host: None,
            op_host: None,
            title_host: None,
            line: 0,
            hops: 0,
            trace_failures: 0,
            tracer: Tracer::default(),
            al: AlAuth::default(),
            round: 0,
            packet: Vec::new(),
            auth_text: String::new(),
            abex: Abex::default(),
            done: false,
            good: false,
            latched: 0,
            offline_from_billing: false,
            location: None,
            time: None,
            text: None,
            client_id: 0,
            wan_latched: false,
            rtc: Rtc::new(),
            generation: 0,
            restarted: false,
            dl_allowed: false,
            dl_requested: false,
            dl_waiting: false,
            dl_result: 0,
            dl_uri: None,
            recovery_enabled: false,
            operating_mode: None,
            fatal_switches: [false; 5],
            recovering: false,
            al_progress: 0,
            test_flag: false,
            fatal: 0,
            suspended: false,
            router_determined: false,
            dns: None,
            dns_tickets: [None; 8],
            billing_recovery_eligible: true,
            billing_messages: VecDeque::new(),
            test_error: 0,
        }
    }
}

/// Strict UTF-8 publication: conversion/capacity failures leave the native zeroed field unset.
fn wide<const N: usize>(bytes: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let Ok(text) = std::str::from_utf8(bytes) else { return out };
    let mut units = text.encode_utf16();
    for slot in out.iter_mut().take(N - 1) {
        let Some(unit) = units.next() else { return out };
        *slot = unit;
    }
    if units.next().is_some() { [0; N] } else { out }
}

fn local_secs(clock: &dyn Clock) -> i64 {
    DateTime::from(clock.local_now()).0 / 1_000_000
}

/// `strtoul` that must consume the whole text (the vendor getters' check of the end pointer).
fn number(bytes: &[u8], radix: u32) -> Option<u32> {
    let (value, rest) = crate::util::strtoul(bytes, radix);
    rest.is_empty().then_some(value)
}

/// Decimal `strtol` that must consume the whole text; the unset signed sentinel, which junk and `LONG_MIN` leave, is
/// not a published region code.
fn region_code(bytes: &[u8]) -> i32 {
    match crate::util::strtol(bytes, 10) {
        (value, []) if value != i32::MIN => value,
        _ => 0,
    }
}

/// The two 56-byte nickname lines; explicit `#` splitting is byte-based, automatic splitting keeps characters.
fn nickname_lines(bytes: &[u8]) -> [&[u8]; 2] {
    if let Some(at) = bytes.iter().position(|&byte| byte == b'#') {
        let rest = &bytes[at + 1..];
        return [&bytes[..at.min(56)], &rest[..rest.len().min(56)]];
    }
    let boundary = |text: &[u8]| {
        let mut at = 0;
        while at < text.len() && at < 56 {
            let width = match text[at] {
                0..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                0xf8..=0xfb => 5,
                0xfc..=0xfd => 6,
                _ => return None,
            };
            if at + width > 56 || at + width > text.len() {
                break;
            }
            at += width;
        }
        Some(at)
    };
    if bytes.len() <= 56 {
        return [bytes, &[]];
    }
    let Some(first) = boundary(bytes) else { return [&[], &[]] };
    let rest = &bytes[first..];
    let Some(second) = boundary(rest) else { return [&bytes[..first], &[]] };
    [&bytes[..first], &rest[..second]]
}

impl Auth {
    /// Context initialization takes the already validated dongle network once; later registry changes belong
    /// only to native LAN-install acquisition, not this context's first successful classification.
    pub(crate) fn set_keychip_network(&mut self, address: u32) {
        self.keychip_network = address;
    }

    /// `OperatingState::enter`; the RTC is initialised here.
    pub fn initialize(&mut self, cx: &Cx<'_>, cfg: &AllnetAuthConfig, test_mode: bool) {
        *self = Self {
            cfg: cfg.clone(),
            recovery_enabled: cx.config.allnet_accounting.mode == 3,
            operating_mode: match cx.config.allnet_accounting.mode {
                0 => None,
                3 => Some(2),
                _ => Some(1),
            },
            test_flag: test_mode,
            ..Self::default()
        };
        self.derive_fatal_switches();
        // `amRtcInit` over the system file; without one the RTC stays uninitialised and never reports a sync.
        let _ = self.rtc.init(cx.backend.fs.as_ref(), cx.nvram);
    }

    /// Terminate: closes alAuth and alAbEx (`0x1403C5BD0`).
    pub fn terminate(&mut self) {
        let _ = self.al.reset();
        self.abex.terminate();
        let _ = self.rtc.exit();
        *self = Self { cfg: std::mem::take(&mut self.cfg), ..Self::default() };
    }

    fn auth20(&self) -> bool {
        self.cfg.auth_type == 1
    }

    /// The auth result is good (`LM+0x4B8 == 0`).
    pub fn is_good(&self) -> bool {
        self.good
    }

    /// The detected line mask.
    pub fn line_mask(&self) -> u32 {
        u32::from(self.line & 0x0E)
    }

    /// The location answer.
    pub fn location(&self) -> Option<AuthLocation> {
        self.location
    }

    /// The last authentication time.
    pub fn time(&self) -> Option<TimeSlot> {
        self.time
    }

    /// The Auth 2.0 text.
    pub fn text(&self) -> Option<[u8; 1536]> {
        self.text
    }

    /// `AuthInfo +0x0C`: the client id (`allnet_id=`), 0 until authenticated.
    pub fn client_id(&self) -> u32 {
        self.client_id
    }

    /// The latched alw error code (0 none).
    pub fn latched(&self) -> u32 {
        self.latched
    }
    /// Supplies the service-file error. Validation belongs to the native transition that consumes it.
    pub fn set_test_error(&mut self, code: u32) {
        self.test_error = code;
    }

    /// The vendor-root fatal latch; callbacks resume only after an accepted restart clears it.
    pub fn fatal_error(&self) -> u32 {
        self.fatal
    }

    /// Synchronizes the effective app operation without cancelling a running authentication exchange.
    pub fn set_app_status(&mut self, status: u32) {
        self.suspended = status == 4;
    }

    /// The current phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Current persisted RTC server-synchronization validity, independent of auth notices.
    pub fn date_synced(&self, clock: &dyn Clock) -> bool {
        self.rtc.is_server_synchronised(clock)
    }

    /// The allnet type (1 allnet, 2 title router).
    pub fn allnet_type(&self) -> u8 {
        self.allnet_type
    }

    /// The alw status kind 0 (`0x1403B3330`, allnet.md "Status kinds"): `0` not started, `1` network bring-up,
    /// `2` wait-recovery mode, `3` authenticating, `5` / `6` timeout / refusal, `4` authenticated, `7` offline,
    /// `25` fatal. Phase 14 (Auth 2.0 wait) answers by the Auth 2.0 progress code: `5` after a timeout, `6`
    /// after a communication error, else `3`.
    pub fn status(&self) -> u32 {
        if self.recovering && self.phase != Phase::Fatal {
            return 2;
        }
        match self.phase {
            Phase::Setup => 0,
            Phase::LinkUp
            | Phase::IpAddress
            | Phase::DefaultGateway
            | Phase::Gateway
            | Phase::GatewayRetryWait
            | Phase::DnsLan => 1,
            Phase::Traceroute
            | Phase::LineType
            | Phase::DnsWan
            | Phase::Auth20Init
            | Phase::Auth20Dongle
            | Phase::Auth20Server
            | Phase::AuthInit => 3,
            Phase::Auth20Wait => match self.al_progress {
                21 => 5,
                20 => 6,
                _ => 3,
            },
            Phase::Authentication => match self.abex.state() {
                stat::AUTH_NG => 6,
                stat::AUTH_TIMEOUT => 5,
                stat::RETRY_WAIT if self.abex.last_failure_timeout() == Some(true) => 5,
                stat::RETRY_WAIT => 6,
                _ => 3,
            },
            Phase::AuthOk => 4,
            Phase::Offline => 7,
            Phase::OfflineLan => 8,
            Phase::Fatal => 25,
        }
    }

    /// `AuthInfo +0x20`: the alw status generation (kind 0) as of the last frame.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The hop count of the traceroute to the router (`0x1403B4480`), 0 when it failed or never ran.
    pub fn hops(&self) -> i32 {
        self.hops
    }

    /// `AuthInfo +0x24`: the generation became 3 in the last frame (an authentication (re)started).
    pub fn restarted(&self) -> bool {
        self.restarted
    }

    /// `amRtcIsServerSync` (`0x1402D9EA0`).
    pub fn server_time_synced(&self, clock: &dyn Clock) -> bool {
        self.rtc.is_server_synchronised(clock)
    }

    /// The RTC continuous clock, not the frame tick or local wall clock, drives accounting command waits.
    pub fn continuous_seconds(&self, clock: &dyn Clock) -> Option<i64> {
        self.rtc.continuous_time(clock).ok()?.to_time_t().ok()
    }

    /// RTC server calendar and location bias for delivery's independent schedule and UTC gates.
    pub fn delivery_clock(&self, clock: &dyn Clock) -> Option<(i64, i32)> {
        Some((self.rtc.server_time_and_bias(clock).ok()?.0, self.rtc.time_zone().ok()?.location_bias))
    }

    /// Accounting uses live RTC validity and server bias, including persisted and failed-set semantics.
    /// Read failures are -9; native accounting calendar-conversion failures are -801.
    pub fn accounting_clock(&self, clock: &dyn Clock) -> Result<super::billing::ReportClock, i32> {
        let (time, synced, bias) = self.rtc.server_time_and_bias(clock).map_err(|_| -9)?;
        super::billing::ReportClock::from_server(time, synced, bias).map_err(|_| -801)
    }
    /// `alwGetDlUri`: native raw C-string key of the last order (`6` unavailable, `10` empty/`null`).
    pub fn download_uri(&self) -> Result<&[u8], u32> {
        let uri = self.dl_uri.as_deref().ok_or(6u32)?;
        if uri.is_empty() || uri == b"null" { Err(10) } else { Ok(uri) }
    }

    /// `alwRequestDownloadInstruction` (`0x1403B31C0`): asks for a download order. Refused with `6` unless the
    /// last authentication or download order finished (`AW+52`); the order starts at the next AUTH_OK frame.
    pub fn request_download(&mut self) -> Result<(), u32> {
        if !self.dl_allowed {
            return Err(6);
        }
        self.dl_requested = true;
        self.dl_allowed = false;
        Ok(())
    }

    /// The alw status kind 1 (`0x1403B36C0`): `9` not authenticated, `10` authenticated, `11` download order
    /// running, `12` / `13` / `14` answered / timed out / refused, `25` fatal.
    pub fn download_status(&self) -> u32 {
        match self.phase {
            Phase::Setup => 0,
            Phase::Fatal => 25,
            Phase::AuthOk if self.dl_waiting => 11,
            Phase::AuthOk => match self.dl_result {
                24 => 14,
                25 => 13,
                26 => 12,
                _ => 10,
            },
            _ => 9,
        }
    }

    /// Authentication loss invalidates cached shop metadata and Auth2 text; last-auth time has separate validity.
    fn lose_authentication(&mut self) {
        self.dl_uri = None;
        self.dl_allowed = false;
        self.location = None;
        self.text = None;
    }

    /// What billing reads from this module each frame.
    pub fn link(&self, operating_mode: u32) -> AuthLink {
        let identity = self.identity.clone().unwrap_or_default();
        AuthLink {
            done: self.done,
            offline: matches!(self.phase, Phase::Offline | Phase::OfflineLan) || self.offline_from_billing,
            good: self.good,
            line_byte: self.line,
            test_mode: self.test_flag,
            server: self.op_host,
            tenpo: if self.allnet_type == 2 {
                self.title_location_ip
            } else if self.line & 0x0B != 0 {
                self.tenpo
            } else {
                self.mobi
            },
            identity: Identity {
                keychip: identity.keychip,
                board: identity.board,
                game_id: identity.game_id,
                game_version: identity.game_version,
                function_type: identity.function_type,
            },
            accounting_clock: None,
            accounting_clock_error: 0,
            rtc_synced: false,
            operating_mode,
            router_mode: self.allnet_type,
            continuous_seconds: None,
        }
    }

    /// Applies what billing reported back.
    pub fn apply(&mut self, back: &BillingToAuth) {
        if let Some(t) = back.allnet_type {
            self.allnet_type = t;
            self.router_determined = true;
            self.derive_fatal_switches();
        }
        if let Some(offline) = back.offline {
            self.offline_from_billing = offline;
        }
        if let Some(cause) = back.offline_cause {
            self.latched = cause;
        }
        if let Some(eligible) = back.recovery_eligible {
            self.billing_recovery_eligible = eligible;
        }
        if let Some(code) = back.fatal {
            self.fatal = code;
            self.phase = Phase::Fatal;
            self.latch(code);
            self.generation = self.status();
            self.restarted = false;
        }
    }

    fn latch(&mut self, code: u32) {
        self.latched = code;
        self.good = false;
        self.lose_authentication();
    }

    /// Native recovery depends on accounting's host-publication procedure, not auth's router address.
    fn recovery_allowed(&self) -> bool {
        self.billing_recovery_eligible
    }

    /// `AW+426304 := 1` when the option is on, the mode is not set yet and the predicate holds.
    fn enter_recovery(&mut self, router: &str) {
        if self.recovery_enabled && !self.recovering && self.recovery_allowed() {
            self.recovering = true;
            tracing::error!(router, "allnet: router is unreachable; waiting for the network to recover");
        }
    }

    /// Auth2/alAbEx title recovery does not use the billing DnsProc eligibility predicate.
    fn enter_title_recovery(&mut self) {
        if self.allnet_type == 2 && self.recovery_enabled {
            self.recovering = true;
        }
    }

    /// `AW+426304 := 0`.
    fn leave_recovery(&mut self) {
        if self.recovering {
            self.recovering = false;
            tracing::error!("allnet: the network has recovered");
        }
    }

    /// One frame; returns an alw fatal error code when the machine entered the fatal phase. `link` is the dongle
    /// manager's keychip request layer, lent for the Auth 2.0 calls; `supplied` is the identity the platform
    /// managers publish, which the set-up phase waits for.
    pub fn update(
        &mut self,
        cx: &mut Cx<'_>,
        link: &mut Link,
        net: &mut AmNetwork,
        network_ready: bool,
        supplied: Option<&KeychipIdentity>,
    ) -> Option<u32> {
        if !self.cfg.enable || self.phase == Phase::Fatal {
            return None;
        }
        let tick = cx.clock.tick_ms();
        if let Some(dns) = &mut self.dns {
            dns.update(tick);
        }
        // Initialization can reset either client's operation field, so apply before dispatch and before pumping.
        self.abex.set_paused(self.suspended);
        self.al.set_operation(self.suspended);
        let fatal = self.run_phase(cx, link, net, network_ready, tick, supplied);
        self.abex.set_paused(self.suspended);
        self.al.set_operation(self.suspended);
        let epoch = local_secs(cx.clock) - UNIX_OFFSET;
        let tls = cx.backend.tls.as_ref();
        if !self.retracing {
            self.abex.pump(&Pump { tls, workers: &*cx.backend.workers, fs: cx.backend.fs.as_ref(), tick, epoch });
            let utc_epoch = DateTime::from(cx.clock.utc_now()).0 / 1_000_000 - UNIX_OFFSET;
            let env = Env { tls, workers: &*cx.backend.workers, tick, now: u64::try_from(utc_epoch).unwrap_or(0) };
            self.al.exec(&env);
        }
        if let Some(notice) = self.abex.take_notice() {
            match notice {
                Notice::Time(server) => self.set_rtc(cx, &server),
                Notice::Code(_) if self.operating_mode.is_some() => {
                    self.billing_messages.push_back("Sys Auth NG".into())
                }
                Notice::Code(_) => {}
            }
        }
        if let Some(code) = fatal {
            self.phase = Phase::Fatal;
            self.fatal = code;
            self.latch(code);
        }
        // The generation snapshot of `AuthInfo +0x20` and its "just became 3" flag (`+0x24`).
        let generation = self.status();
        if generation != self.generation && !self.good {
            self.location = None;
            self.text = None;
        }
        self.restarted = generation == 3 && self.generation != 3;
        self.generation = generation;
        fatal
    }

    /// The receive-response callback records the server/local clock pair before RTC adjustment,
    /// repeats it only after success, then records system authentication even if RTC adjustment failed.
    fn set_rtc(&mut self, cx: &mut Cx<'_>, server: &ServerTime) {
        let field = |value: i32| u8::try_from(value).ok();
        let utc = (|| {
            Some(RtcTime {
                year: u16::try_from(server.year).ok()?,
                month: field(server.month)?,
                day: field(server.day)?,
                hour: field(server.hour)?,
                minute: field(server.minute)?,
                second: field(server.second)?,
            })
        })();
        let Some(epoch) = utc.and_then(|time| time.to_time_t().ok()) else { return };
        let Ok(display) = RtcTime::from_time_t(epoch + 60 * i64::from(server.tz_minutes)) else { return };
        if self.operating_mode.is_some() {
            self.queue_clock_message(display, cx.clock);
        }
        let Ok(shifted) = RtcTime::from_time_t(epoch + JST_SECONDS) else { return };
        let result = self.rtc.set_server_time(
            cx.backend.fs.as_ref(),
            cx.clock,
            &mut *cx.backend.system,
            &shifted,
            -server.tz_minutes,
            -JST_MINUTES,
        );
        if self.operating_mode.is_some() {
            if result.is_ok() {
                self.queue_clock_message(display, cx.clock);
            }
            self.billing_messages.push_back("Sys Auth OK".into());
        }
    }

    fn queue_clock_message(&mut self, server: RtcTime, clock: &dyn Clock) {
        let local = DateTime::from(clock.local_now()).civil();
        self.billing_messages.push_back(format!(
            "Clock {:02}{:02}{:02}{:02}{:02}{:02} {:02}{:02}{:02}{:02}{:02}{:02}",
            server.year % 100,
            server.month,
            server.day,
            server.hour,
            server.minute,
            server.second,
            local.year % 100,
            local.month,
            local.day,
            local.hour,
            local.minute,
            local.second,
        ));
    }

    /// Transfers each callback message once; accounting stamps records when its FIFO head is built.
    pub(crate) fn drain_billing_messages(&mut self) -> impl Iterator<Item = String> + '_ {
        self.billing_messages.drain(..)
    }

    fn run_phase(
        &mut self,
        cx: &mut Cx<'_>,
        link: &mut Link,
        net: &mut AmNetwork,
        network_ready: bool,
        tick: u64,
        supplied: Option<&KeychipIdentity>,
    ) -> Option<u32> {
        match self.phase {
            Phase::Setup => return self.setup(cx, link, supplied),
            Phase::LinkUp => {
                if network_ready {
                    return self.link_up(cx, net, tick);
                }
            }
            Phase::IpAddress => return self.ip_address(cx),
            Phase::DefaultGateway => self.default_gateway(cx, tick),
            Phase::Gateway => return self.gateway(cx, tick),
            Phase::GatewayRetryWait => {
                const DELAYS: [u64; 5] = [5, 60_000, 120_000, 240_000, 480_000];
                if tick.wrapping_sub(self.entered) > DELAYS[self.gateway_retry] {
                    self.gateway_retry = (self.gateway_retry + 1).min(4);
                    self.sub = 0;
                    self.phase = Phase::Gateway;
                }
            }
            Phase::DnsLan => return self.dns_lan(tick),
            Phase::Traceroute => self.traceroute(cx),
            Phase::LineType => return self.line_type(),
            Phase::DnsWan => self.dns_wan(tick),
            Phase::Auth20Init => {
                let _ = self.al.reset();
                let Some(server) = self.auth_host else { return Some(800) };
                if self.al.init(server).is_err() {
                    return Some(800);
                }
                self.phase = Phase::Auth20Wait;
            }
            Phase::Auth20Wait => {
                self.al_progress = 18;
                if matches!(self.al.state(), State::Idle | State::PacketReady) {
                    self.round = 0;
                    self.sub = 0;
                    self.phase = Phase::Auth20Dongle;
                } else if self.al.state() != State::Running {
                    return self.al_error();
                }
            }
            Phase::Auth20Dongle => return self.dongle_round(cx, link),
            Phase::Auth20Server => return self.server_round(),
            Phase::AuthInit => return self.auth_init(cx),
            Phase::Authentication => return self.authentication(cx),
            Phase::AuthOk => return self.auth_ok(),
            Phase::Offline | Phase::OfflineLan | Phase::Fatal => {}
        }
        None
    }

    /// The root service remains available to accounting while auth waits or retries; one worker serializes
    /// both subsystems' tickets, including the persistent accounting host.
    pub fn dns_tickets_mut(&mut self) -> Option<&mut DnsTickets> {
        self.dns.as_mut()
    }

    /// Accounting's decision, not identity readiness, wakes setup. Otherwise the cached flag getter uses
    /// the shared asynchronous request/Busy lifecycle; Link serialization replaces the native lock.
    fn setup(&mut self, cx: &Cx<'_>, link: &mut Link, supplied: Option<&KeychipIdentity>) -> Option<u32> {
        if self.identity.is_none() {
            let identity = supplied?;
            self.identity = Some(identity.clone());
        }
        if self.dns.is_none() {
            let identity = self.identity.as_ref()?;
            match DnsTickets::new(&*cx.backend.workers, std::sync::Arc::clone(&cx.backend.dns), identity.keychip.as_bytes()) {
                Ok(dns) => self.dns = Some(dns),
                Err(_) => return Some(800),
            }
        }
        if self.operating_mode.is_some() {
            if self.router_determined {
                self.sub = 0;
                self.phase = Phase::LinkUp;
            }
            return None;
        }
        if self.sub == 12 && !link.is_ready() {
            return Some(949);
        }
        match self.sub {
            0 => match link.properties() {
                Ok(_) => self.sub = 11,
                Err(KeychipError::Busy) => {}
                Err(_) => return Some(800),
            },
            11 => match link.request_system_flag() {
                Ok(()) => self.sub = 12,
                Err(KeychipError::Busy) => {}
                Err(_) => return Some(949),
            },
            _ => match link.poll_request() {
                std::task::Poll::Pending | std::task::Poll::Ready(Err(KeychipError::Busy)) => {}
                std::task::Poll::Ready(Ok(flag)) => {
                    let Some(flag) = flag.first() else { return Some(949) };
                    self.allnet_type = 1 + u8::from(flag & 0x10 != 0);
                    self.router_determined = true;
                    self.derive_fatal_switches();
                    self.sub = 0;
                    self.phase = Phase::LinkUp;
                }
                std::task::Poll::Ready(Err(_)) => return Some(949),
            },
        }
        None
    }

    /// Derives the five native fatal switches from effective operating mode, router mode, test and retry.
    fn derive_fatal_switches(&mut self) {
        let active = !self.test_flag;
        self.fatal_switches = match self.operating_mode {
            None | Some(1) => [false; 5],
            Some(2) if self.recovery_enabled => [active, false, false, active, false],
            Some(2) => [active, active, active, active, active && self.allnet_type == 2],
            Some(_) => [false, false, false, active, false],
        };
    }

    /// Uses the process-wide async property slot, retaining the original link/DHCP timeout across retries.
    fn link_up(&mut self, cx: &mut Cx<'_>, net: &mut AmNetwork, tick: u64) -> Option<u32> {
        if self.sub == 0 {
            self.entered = tick;
            self.sub = 11;
        }
        if self.sub == 11 {
            if net.start_get_property(cx.backend) == 0 {
                self.sub = 12;
            }
            return None;
        }
        if tick.wrapping_sub(self.entered) > NETWORK_TIMEOUT_MS {
            let code = if self.link_up { 8006 } else { 8301 };
            self.latch(code);
            if self.fatal_switches[1] && self.recovery_allowed() {
                return Some(code);
            }
            self.enter_recovery("title router");
        }
        match net.result() {
            1 => {}
            0 => {
                let property = net.property();
                self.link_up = property.flags & PropertyBuffer::LINK_DOWN == 0;
                if self.link_up {
                    self.property = Some(property);
                    self.sub = 0;
                    self.phase = Phase::IpAddress;
                    if (8001..=8099).contains(&self.test_error) {
                        return Some(self.test_error);
                    }
                } else {
                    self.sub = 11;
                }
            }
            -13 => {
                self.link_up = true;
                self.sub = 11;
            }
            _ => {
                self.link_up = false;
                self.sub = 11;
            }
        }
        None
    }

    fn ip_address(&mut self, cx: &mut Cx<'_>) -> Option<u32> {
        let Some(property) = self.property else { return Some(800) };
        if self.sub == 0 {
            if property.ip == 0 || property.ip.to_le_bytes()[..2] == [169, 254] {
                self.phase = Phase::LinkUp;
                self.sub = 11;
            } else {
                self.sub = 14;
            }
            return None;
        }
        self.ip_obtained = true;
        self.leave_recovery();
        let class = classify_address(&property, self.keychip_network, self.allnet_type == 2);
        self.network_class = Some(class);
        let accepted = match cx.config.network.location_router_directly {
            0 => class == NetClass::Keychip,
            1 => class == NetClass::Net10,
            2 => class != NetClass::Other,
            _ => true,
        };
        if !accepted {
            let code = if property.flags & PropertyBuffer::DHCP != 0 { 8001 } else { 8002 };
            return self.offline_lan(code);
        }
        self.latched = 0;
        self.sub = 0;
        self.phase = Phase::DefaultGateway;
        None
    }

    fn offline_lan(&mut self, code: u32) -> Option<u32> {
        self.latch(code);
        if self.fatal_switches[0] && self.recovery_allowed() {
            Some(code)
        } else {
            self.phase = Phase::OfflineLan;
            None
        }
    }

    /// Route readiness is a bounded wait, not a failure: gateway probing begins even after 20 seconds.
    fn default_gateway(&mut self, cx: &Cx<'_>, tick: u64) {
        if self.sub == 0 {
            self.entered = tick;
            self.sub = 12;
        } else if self.sub == 14 {
            self.phase = Phase::Gateway;
            self.sub = 0;
        } else if self
            .property
            .is_some_and(|property| cx.backend.adapters.route_ready(Ipv4Addr::from(property.ip.to_le_bytes())))
            || tick.wrapping_sub(self.entered) > LOC_WAIT_MS
        {
            self.sub = 14;
        }
    }

    /// Reuses altr's worker and the backend ICMP boundary; no echo wait runs on the frame thread.
    fn gateway(&mut self, cx: &Cx<'_>, tick: u64) -> Option<u32> {
        let Some(property) = self.property else { return Some(800) };
        if self.sub == 0 {
            if property.flags & PropertyBuffer::DHCP == 0
                && property.mask & property.gateway != property.mask & property.ip
            {
                return self.offline_lan(8002);
            }
            self.hops = 0;
            self.sub = 12;
            return None;
        }
        match self.tracer.poll(cx.backend, Ipv4Addr::from(property.gateway.to_le_bytes())) {
            Trace::Running => None,
            Trace::Done(Some(hops)) if hops > 0 => {
                self.leave_recovery();
                self.latched = 0;
                self.gateway_retry = 0;
                self.sub = 0;
                if self.allnet_type == 2 {
                    self.hops = 1;
                    self.line |= 2;
                    self.phase = Phase::DnsWan;
                } else {
                    self.phase = Phase::DnsLan;
                }
                None
            }
            Trace::Done(_) => {
                self.latch(8301);
                if self.fatal_switches[1] && self.recovery_allowed() {
                    return Some(8301);
                }
                self.enter_recovery("title router");
                self.entered = tick;
                self.phase = Phase::GatewayRetryWait;
                self.sub = 0;
                None
            }
        }
    }

    /// Eth0 property facts after the address was validated, shared with the manager's immutable publication.
    pub(super) fn network_info(&self) -> Option<(PropertyBuffer, NetClass)> {
        Some((self.property?, self.network_class?))
    }

    /// Native network status kind 3's IP-obtained result, including OFFLINE_LAN.
    pub(super) fn ip_obtained(&self) -> bool {
        self.link_up && self.ip_obtained
    }

    /// Polls a completed ticket and releases its slot; failed attempts remain pending in the service's timer.
    fn dns_answer(&mut self, slot: usize) -> TicketResult {
        let Some(ticket) = self.dns_tickets[slot] else { return TicketResult::Pending };
        let Some(dns) = &mut self.dns else { return TicketResult::Pending };
        let result = dns.result(ticket);
        if result != TicketResult::Pending {
            dns.release(ticket);
            self.dns_tickets[slot] = None;
        }
        result
    }

    fn queue_dns(&mut self, slot: usize, host: &str, tick: u64, lifetime: i32) {
        if self.dns_tickets[slot].is_none()
            && let Some(dns) = &mut self.dns
        {
            self.dns_tickets[slot] = dns.queue(host, tick, lifetime);
        }
    }

    fn release_auth_dns(&mut self) {
        if let Some(dns) = &mut self.dns {
            for ticket in &mut self.dns_tickets {
                if let Some(ticket) = ticket.take() {
                    dns.release(ticket);
                }
            }
        }
    }

    fn dns_lan(&mut self, tick: u64) -> Option<u32> {
        match self.sub {
            0 => {
                self.entered = tick;
                self.queue_dns(0, "tenporouter.loc", tick, -1);
                self.queue_dns(2, "mobirouter.loc", tick, -1);
                self.sub = 1;
            }
            1 => {
                if let TicketResult::Address(address) = self.dns_answer(0) {
                    self.tenpo = Some(address);
                }
                if let TicketResult::Address(address) = self.dns_answer(2) {
                    self.mobi = Some(address);
                }
                let waited = tick.wrapping_sub(self.entered);
                if (self.tenpo.is_some() || self.mobi.is_some()) && waited > LOC_WAIT_MS {
                    self.sub = if self.tenpo.is_some() { 2 } else { 6 };
                } else if waited > NETWORK_TIMEOUT_MS {
                    if !self.wan_latched {
                        self.wan_latched = true;
                        self.latch(8008);
                    }
                    if self.fatal_switches[2] && self.recovery_allowed() {
                        return Some(8008);
                    }
                    self.enter_recovery("ALL.Net router");
                }
            }
            2 => {
                self.leave_recovery();
                self.queue_dns(1, "bbrouter.loc", tick, 0);
                self.sub = 3;
            }
            3 => match self.dns_answer(1) {
                TicketResult::Address(address) => {
                    self.bb = Some(address);
                    self.sub = 6;
                }
                TicketResult::Timeout => self.sub = 4,
                TicketResult::Pending => {}
            },
            4 => {
                self.queue_dns(3, "dslrouter.loc", tick, 0);
                self.sub = 5;
            }
            5 => match self.dns_answer(3) {
                TicketResult::Address(address) => {
                    self.dsl = Some(address);
                    self.sub = 6;
                }
                TicketResult::Timeout => self.sub = 6,
                TicketResult::Pending => {}
            },
            _ => {
                self.release_auth_dns();
                self.line = self.classify();
                self.leave_recovery();
                self.good = false;
                self.sub = 0;
                self.phase = Phase::Traceroute;
            }
        }
        None
    }

    /// `0x1403C56D0`: bit 1 tenporouter only, 2 tenpo == bbrouter, 8 tenpo == dslrouter, 4 mobirouter present.
    fn classify(&self) -> u8 {
        let mut f = 0;
        if let Some(tenpo) = self.tenpo {
            f = if self.bb == Some(tenpo) {
                2
            } else if self.dsl == Some(tenpo) {
                8
            } else {
                1
            };
        }
        if self.mobi.is_some() {
            f |= 4;
        }
        f
    }

    fn traceroute(&mut self, cx: &mut Cx<'_>) {
        let target = if self.line == 4 { self.mobi } else { self.tenpo };
        let hops = match target {
            Some(t) => match self.tracer.poll(cx.backend, t) {
                Trace::Running => return,
                Trace::Done(hops) => hops,
            },
            None => None,
        };
        match hops {
            Some(n) if n > 0 => {
                self.hops = i32::try_from(n).unwrap_or(99).min(99);
                self.trace_failures = 0;
                self.phase = Phase::LineType;
            }
            _ if self.trace_failures == 0 => self.trace_failures = 1,
            _ => {
                self.hops = 0;
                self.trace_failures = 0;
                self.phase = Phase::LineType;
            }
        }
    }

    fn line_type(&mut self) -> Option<u32> {
        let f = self.line;
        let mask = (self.cfg.support_line & 0x0E) as u8;
        let mixed = f & 4 != 0 && f & 0xFB != 0;
        if mixed || f & mask == 0 {
            self.latch(8005);
            if mixed && self.fatal_switches[3] {
                return Some(8005);
            }
            self.phase = Phase::Offline;
            self.retracing = false;
        } else {
            self.latched = 0;
            self.sub = 0;
            self.phase = Phase::DnsWan;
        }
        None
    }

    fn dns_wan(&mut self, tick: u64) {
        let auth20 = self.auth20();
        if self.sub == 0 {
            self.entered = tick;
            if auth20 && self.auth_host.is_none() {
                self.queue_dns(7, alauth::HOST, tick, -1);
            }
            if self.op_host.is_none() {
                self.queue_dns(4, if auth20 { "op.auth.sys-all.net" } else { "naominet.jp" }, tick, -1);
            }
            if self.allnet_type == 2 && self.title_host.is_none() {
                self.queue_dns(6, "at.sys-all.net", tick, -1);
            }
            self.sub = 1;
        }
        if let TicketResult::Address(address) = self.dns_answer(7) {
            self.auth_host = Some(address);
        }
        if let TicketResult::Address(address) = self.dns_answer(4) {
            self.op_host = Some(address);
        }
        if let TicketResult::Address(address) = self.dns_answer(6) {
            self.title_host = Some(address);
        }
        let ready = (!auth20 || self.auth_host.is_some())
            && self.op_host.is_some()
            && (self.allnet_type != 2 || self.title_host.is_some());
        if ready {
            self.sub = 0;
            self.latched = 0;
            self.phase = if auth20 { Phase::Auth20Init } else { Phase::AuthInit };
        } else if tick.wrapping_sub(self.entered) > NETWORK_TIMEOUT_MS && !self.wan_latched {
            self.wan_latched = true;
            self.latch(8007);
        }
    }

    /// The `E` handling shared by the Auth 2.0 phases. `Some(code)` when fatal.
    fn al_error(&mut self) -> Option<u32> {
        let error = self.al.error();
        if error == 0 || self.al.limit_valid() {
            return None;
        }
        if error == 1 {
            return Some(800);
        }
        let code = if error == 2 { 8201 } else { 8202 };
        self.lose_authentication();
        self.al_progress = if error == 2 { 21 } else { 20 };
        self.latch(code);
        if self.fatal_switches[4] {
            return Some(code);
        }
        self.enter_title_recovery();
        None
    }

    /// Issues one dongle request and consumes its completion on a later frame. Contention and pending
    /// completion leave the phase unchanged; only genuine failure uses the native 64/32-byte random fallback.
    fn dongle_round(&mut self, cx: &mut Cx<'_>, link: &mut Link) -> Option<u32> {
        let from_dongle = if self.sub == 0 {
            let device = cx.backend.keychip.as_mut();
            let issued = if self.round == 0 {
                link.issue_auth_start(device)
            } else {
                match self.al.get_data(Kind::Packet, 256) {
                    Ok(server) => link.issue_auth_packet(device, &server),
                    Err(_) => Err(KeychipError::InvalidArgument),
                }
            };
            match issued {
                Ok(()) => {
                    self.sub = 1;
                    return None;
                }
                Err(KeychipError::Busy) => return None,
                Err(_) => None,
            }
        } else {
            match link.poll_auth() {
                std::task::Poll::Pending | std::task::Poll::Ready(Err(KeychipError::Busy)) => return None,
                std::task::Poll::Ready(result) => result.ok(),
            }
        };
        let fallback = if self.round == 0 { 64 } else { 32 };
        let Some(bytes) = from_dongle.or_else(|| {
            random_bytes(&*cx.backend.random, fallback)
                .inspect_err(|error| tracing::error!(%error, "alAuth: the random fallback packet was not generated"))
                .ok()
        }) else {
            return Some(800);
        };
        self.packet = bytes;
        self.sub = 0;
        self.phase = Phase::Auth20Server;
        None
    }

    fn server_round(&mut self) -> Option<u32> {
        if self.sub == 0 {
            if matches!(self.al.state(), State::Idle | State::PacketReady)
                && self.al.set_packet_data(&self.packet).is_ok()
            {
                self.sub = 1;
            }
            return None;
        }
        if self.al.state() == State::Running {
            return None;
        }
        if let Some(code) = self.al_error() {
            return Some(code);
        }
        self.sub = 0;
        match self.al.state() {
            State::PacketReady => {
                self.round = 1;
                self.phase = Phase::Auth20Dongle;
            }
            State::Finished => {
                let data = self.al.get_data(Kind::AuthData, 1536).unwrap_or_default();
                let end = data.iter().position(|&c| c == 0).unwrap_or(data.len());
                self.auth_text = String::from_utf8_lossy(&data[..end]).into_owned();
                self.phase = Phase::AuthInit;
            }
            _ => self.phase = Phase::Auth20Wait,
        }
        None
    }

    fn auth_init(&mut self, cx: &mut Cx<'_>) -> Option<u32> {
        let identity = self.identity.clone().unwrap_or_default();
        let auth20 = self.auth20();
        let mode = if self.allnet_type == 2 {
            Mode::Title
        } else if auth20 {
            Mode::AuthData
        } else {
            Mode::Plain
        };
        let server_ip =
            if mode == Mode::Title { self.title_host } else { self.op_host }.unwrap_or(Ipv4Addr::UNSPECIFIED);
        // Native power-on ip= is the discovered shop/mobile router, not this cabinet's eth0 address;
        // the title request format ignores the field.
        let session = Session {
            mode,
            game_id: identity.game_id,
            version: identity.game_version,
            serial: identity.keychip,
            client_ip: (if self.line & 0x0B != 0 { self.tenpo } else { self.mobi }).unwrap_or(Ipv4Addr::UNSPECIFIED),
            server_ip,
            server_ip2: self.op_host.unwrap_or(Ipv4Addr::UNSPECIFIED),
            hops: self.hops,
            auth_data: (auth20 && !self.auth_text.is_empty()).then(|| self.auth_text.clone()),
            encode: "UTF-8",
        };
        self.retracing = false;
        if self.abex.init(session, u32::from(!auth20), local_secs(cx.clock) - UNIX_OFFSET, cx.clock.tick_ms()).is_err()
        {
            return Some(800);
        }
        self.abex.stage_title_certificate(cx.backend.fs.as_ref());
        if self.abex.start() != 0 {
            return Some(800);
        }
        self.phase = Phase::Authentication;
        None
    }

    fn authentication(&mut self, cx: &mut Cx<'_>) -> Option<u32> {
        match self.abex.state() {
            stat::AUTH_BUSY => {}
            stat::AUTH_OK => self.succeed(cx),
            stat::START_WAIT => {
                if self.auth20() && self.al.state() == State::Idle {
                    self.retry_authentication(Phase::Auth20Wait);
                } else if self.hops == 0 {
                    self.retry_authentication(Phase::Authentication);
                }
            }
            stat::AUTH_NG => return self.auth_failure(8202),
            stat::AUTH_TIMEOUT | stat::AUTH_COMMUNICATION => return self.auth_failure(8201),
            stat::RETRY_WAIT => {
                let code = if self.abex.last_failure_timeout() == Some(true) { 8201 } else { 8202 };
                return self.auth_failure(code);
            }
            _ => return Some(800),
        }
        None
    }

    fn auth_failure(&mut self, code: u32) -> Option<u32> {
        self.lose_authentication();
        self.latch(code);
        if self.fatal_switches[4] {
            Some(code)
        } else {
            self.enter_title_recovery();
            None
        }
    }

    /// Unknown hops get two trace attempts before normal line/DNS/auth initialization regenerates the request.
    fn retry_authentication(&mut self, next: Phase) {
        self.sub = 0;
        if self.hops == 0 {
            self.trace_failures = 0;
            self.retracing = true;
            self.phase = Phase::Traceroute;
        } else {
            self.phase = next;
        }
    }

    /// Phases 22 and 23: Auth2 Idle has priority over alAbEx's independent daily renewal trigger.
    fn auth_ok(&mut self) -> Option<u32> {
        if self.dl_waiting {
            self.download_wait();
            return None;
        }
        if self.auth20() && self.al.state() == State::Idle {
            self.retry_authentication(Phase::Auth20Wait);
            return None;
        }
        match self.abex.state() {
            stat::START_WAIT => {
                self.retry_authentication(Phase::Authentication);
            }
            stat::AUTH_BUSY => self.phase = Phase::Authentication,
            // 6.3: authenticated and idle; a requested download order starts.
            stat::AUTH_OK if self.dl_requested => {
                if self.abex.start_dl() != 0 {
                    return Some(800);
                }
                self.dl_requested = false;
                self.dl_allowed = false;
                self.dl_waiting = true;
            }
            _ => {}
        }
        None
    }

    /// 6.4: waits for the download order; any outcome returns to AUTH_OK without invalidating the
    /// authentication.
    fn download_wait(&mut self) {
        let result = match self.abex.state() {
            stat::START_WAIT | stat::DLINSTR_BUSY => return,
            stat::DLINSTR_OK => 26,
            stat::DLINSTR_TIMEOUT => 25,
            _ => 24,
        };
        if result == 26 {
            // The native 258-byte C buffer preserves at most 257 raw bytes before any decoding.
            self.dl_uri = self.abex.dl_response().map(|response| {
                let uri = response.dl_uri();
                uri[..uri.len().min(257)].to_vec()
            });
        } else {
            self.dl_uri = None;
        }
        self.dl_result = result;
        self.dl_allowed = true;
        self.dl_waiting = false;
    }

    /// `0x1403C64F0`: reads the power-on answer into the location, the time and the Auth 2.0 text.
    fn succeed(&mut self, cx: &mut Cx<'_>) {
        // 6.2 step 2: a committed authentication leaves the wait recovery.
        self.leave_recovery();
        let Some(response) = self.abex.response() else { return };
        let value = |i: usize, capacity: usize| response.value(i, capacity).unwrap_or_default();
        let nicknames = nickname_lines(value(3, 109));
        self.client_id = number(value(12, 12), 10).unwrap_or(0);
        if self.allnet_type == 2
            && let Ok(bytes) = response.value(15, 256)
        {
            self.title_location_ip = Some(super::services::inet_addr(bytes));
        }
        let location = AuthLocation {
            id: number(value(9, 5), 16).filter(|&id| id <= 0xffff).unwrap_or(0),
            develop: self.client_id & 0x8000_0000 != 0,
            name: Some(wide::<61>(value(2, 161))),
            nicknames: [Some(wide::<41>(nicknames[0])), Some(wide::<41>(nicknames[1]))],
            region_code: region_code(value(4, 12)),
            region_names: [
                Some(wide::<49>(value(5, 65))),
                Some(wide::<49>(value(6, 65))),
                Some(wide::<49>(value(7, 65))),
                Some(wide::<49>(value(8, 65))),
            ],
            country: Some(wide::<4>(value(11, 257))),
            uri: Some(wide::<129>(value(0, 1025))),
            host: Some(wide::<129>(value(1, 257))),
        };
        self.location = Some(location).filter(|l| l.id != 0);
        let civil = DateTime::from(cx.clock.local_now()).civil();
        self.time = Some(TimeSlot {
            valid: true,
            tm: Tm {
                sec: civil.second as i32,
                min: civil.minute as i32,
                hour: civil.hour as i32,
                mday: civil.day as i32,
                mon: civil.month as i32 - 1,
                year: civil.year as i32 - 1900,
                ..Tm::default()
            },
        });
        self.text = None;
        if !self.auth_text.is_empty() && self.auth_text.len() < 1536 {
            let mut text = [0u8; 1536];
            let bytes = self.auth_text.as_bytes();
            text[..bytes.len()].copy_from_slice(bytes);
            self.text = Some(text);
        }
        self.done = true;
        self.good = true;
        self.latched = 0;
        // 6.2 steps 5 and 6: a finished authentication allows a download order and forgets the last result.
        self.dl_allowed = true;
        self.dl_result = 22;
        self.phase = Phase::AuthOk;
    }
}

/// An `alwRestart` request (`0x1403B1F80`, allnet.md "alwRestart"): `{kind, testMode, reserved, keep}` plus the
/// flag `a2`. libam only issues these two shapes, both with `keep == 0` and outside the daily re-authentication, so
/// the result-keeping checkpoint of the original is not modelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// `{8, test_mode, 0, 0}`, the manager reset (`0x14023C620`): sets the test flag, and takes the authentication
    /// back to its start only when a fatal error that the retry covers is latched.
    Network {
        /// The process is not in game mode.
        test_mode: bool,
    },
    /// `{1, 1, 0, 0}`, the test restart (`0x14023D0D0`): the network is checked again from the beginning.
    Recheck,
}

impl Auth {
    /// The alw test-mode flag (`R+272 & 0x100`).
    pub fn test_flag(&self) -> bool {
        self.test_flag
    }

    /// `0x1403C6D20`: fatal retryable errors always permit a soft restart; latched network/auth errors additionally
    /// use their corresponding fatal switch (network classes also require billing DNS recovery eligibility).
    fn recoverable(&self, request: Restart) -> bool {
        match request {
            Restart::Recheck => true,
            Restart::Network { .. } => {
                let class = match self.latched {
                    8001 | 8002 => Some(0),
                    8006 | 8301 => Some(1),
                    8008 => Some(2),
                    8201 | 8202 => Some(4),
                    _ => None,
                };
                matches!(self.fatal, 800 | 901 | 8001..=8008 | 8201 | 8202)
                    || class.is_some_and(|index| {
                        self.operating_mode == Some(2)
                            && self.fatal_switches[index]
                            && (index == 4 || self.recovery_allowed())
                    })
            }
        }
    }

    /// `alwRestart` (`0x1403B1F80`, wrapper `0x1403B2BC0`) on the authentication side. `accounting` is the alw
    /// accounting flag (`0x1403B1E50`: the accounting mode is not 0), which decides whether the billing host of the
    /// DNS service survives a restart. The restart bookkeeping of the original (`R+572`, `R+576`, `R+580`, the
    /// deferred request) only waits for the DNS service to stop; every call completes here, so a restart is
    /// never in progress when the next one arrives. Errors are the alw result codes: `6` for a test restart
    /// while the test flag is not set, `18` while a fatal error is latched.
    pub fn restart(&mut self, request: Restart, accounting: bool) -> Result<(), u32> {
        if request == Restart::Recheck {
            if !self.test_flag {
                return Err(6);
            }
            if self.fatal != 0 {
                return Err(18);
            }
        }
        if let Restart::Network { test_mode } = request {
            self.test_flag = test_mode;
            self.derive_fatal_switches();
        }
        // `0x1403C71E0`: a re-check is refused (6, which the caller treats as done) while the alw phase is
        // INITIALIZE, WAIT_START_SETUP or SETUP.
        let refused = request == Restart::Recheck && self.phase == Phase::Setup;
        if self.recoverable(request) && !refused {
            self.reset_session(request, accounting);
        }
        self.fatal = 0;
        Ok(())
    }

    /// `0x1403C5D80` (terminate without abort), `0x1403C6960` (`0x1403C5770` for kind 8, the network re-check
    /// for kind 1), `0x1403BCAB0` and the DNS stop / re-initialisation of the pump (`0x1403BE4F0`, `0x1403BDCC0`):
    /// the phase machine starts over, the results and the resolved hosts are dropped.
    fn reset_session(&mut self, request: Restart, accounting: bool) {
        self.done = false;
        self.good = false;
        self.abex.terminate();
        let _ = self.al.reset();
        // A network-mode restart repeats native setup and accounting's explicit wakeup; a recheck keeps
        // the already-decided router mode but restarts network bring-up.
        if matches!(request, Restart::Network { .. }) {
            self.router_determined = false;
            self.phase = Phase::Setup;
        } else {
            self.phase = if self.identity.is_some() { Phase::LinkUp } else { Phase::Setup };
        }
        self.sub = 0;
        self.round = 0;
        self.packet.clear();
        self.line = 0;
        self.hops = 0;
        self.trace_failures = 0;
        self.property = None;
        self.network_class = None;
        self.link_up = false;
        self.ip_obtained = false;
        self.gateway_retry = 0;
        self.retracing = false;
        self.tracer = Tracer::default();
        self.release_auth_dns();
        self.latched = 0;
        self.wan_latched = false;
        self.recovering = false;
        self.al_progress = 0;
        self.dl_requested = false;
        self.dl_waiting = false;
        self.lose_authentication();
        match request {
            Restart::Network { .. } => self.auth_text.clear(),
            Restart::Recheck => self.dl_result = 0,
        }
        // The DNS region is initialised again; slot 5 (the billing host) is saved and restored unless the billing
        // side restarts as well (`R+580`: accounting and a network-mode restart) [INFERENCE: slot 5 is `op_host`].
        let billing_host = self.op_host.take();
        self.tenpo = None;
        self.mobi = None;
        self.bb = None;
        self.dsl = None;
        self.auth_host = None;
        self.title_host = None;
        if request == Restart::Recheck || !accounting {
            self.op_host = billing_host;
        }
    }

    /// The AuthInfo reset of `0x14023D860` (`0x14028E300`): client id, time, location and Auth 2.0 text, the status
    /// generation and its "became 3" flag.
    pub fn clear_info(&mut self) {
        self.client_id = 0;
        self.time = None;
        self.location = None;
        self.text = None;
        self.generation = 0;
        self.restarted = false;
    }
}

fn random_bytes(random: &dyn Random, n: usize) -> Result<Vec<u8>, RandomError> {
    let mut buf = vec![0u8; n];
    random.fill(&mut buf)?;
    Ok(buf)
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("phase", &self.phase)
            .field("done", &self.done)
            .field("good", &self.good)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod accounting_clock_tests {
    use super::*;
    use crate::platform::rtc::{RtcTime, TimeZoneRecord};
    use backend::mock::SimClock;

    #[test]
    fn accounting_clock_uses_persisted_rtc_validity_utc_and_server_bias() {
        let root = tempfile::tempdir().expect("temp dir");
        let path = root.path().join("sysfile.dat");
        std::fs::write(&path, vec![0u8; 24_576]).expect("system file");
        let clock = SimClock::with_wall_times(
            backend::WallTime { year: 2024, month: 5, day: 14, hour: 8, minute: 0, second: 0 },
            backend::WallTime { year: 2024, month: 5, day: 14, hour: 7, minute: 0, second: 0 },
        );
        let mut auth = Auth::default();
        assert_eq!(auth.accounting_clock(&clock).expect_err("RTC not initialized"), -9);
        let stamp =
            RtcTime { year: 2024, month: 5, day: 14, hour: 7, minute: 0, second: 0 }.to_time_t().expect("stamp");
        let mut record = TimeZoneRecord::default();
        record.sync_stamp = stamp;
        record.location_bias = -60;
        record.server_bias = -540;
        record.store(&backend::fs::NativeFs, &path).expect("persisted stamp");
        auth.rtc.init_file(&backend::fs::NativeFs, &path).expect("RTC initialization");
        assert!(auth.date_synced(&clock), "no new auth notice is required");
        let report = auth.accounting_clock(&clock).expect("report clock");
        assert_eq!(report.stamp.digits(), "20240514070000");
        assert_eq!((report.synced, report.server_bias), (true, -540));
        let backwards = SimClock::with_wall_times(
            backend::WallTime { year: 2024, month: 5, day: 14, hour: 7, minute: 59, second: 59 },
            backend::WallTime { year: 2024, month: 5, day: 14, hour: 6, minute: 59, second: 59 },
        );
        assert!(!auth.date_synced(&backwards));
        assert!(!auth.accounting_clock(&backwards).expect("live clock").synced);

        let fresh_path = root.path().join("fresh.dat");
        std::fs::write(&fresh_path, vec![0u8; 24_576]).expect("fresh system file");
        let mut fresh = Auth::default();
        fresh.rtc.init_file(&backend::fs::NativeFs, &fresh_path).expect("fresh RTC");
        let mut system = backend::mock::SimSystem::new();
        system.state.borrow_mut().fail = true;
        let server = RtcTime { year: 2024, month: 5, day: 14, hour: 16, minute: 0, second: 0 };
        assert!(fresh.rtc.set_server_time(&backend::fs::NativeFs, &clock, &mut system, &server, -60, -540).is_err());
        assert!(!fresh.date_synced(&clock), "failed RTC setters cannot latch synchronization");
        assert!(!fresh.accounting_clock(&clock).expect("clock after failed update").synced);
        let outside_trace_years = SimClock::with_wall_times(
            backend::WallTime { year: 2100, month: 1, day: 1, hour: 9, minute: 0, second: 0 },
            backend::WallTime { year: 2100, month: 1, day: 1, hour: 0, minute: 0, second: 0 },
        );
        assert_eq!(fresh.accounting_clock(&outside_trace_years).expect_err("invalid trace year"), -801);
    }
}
