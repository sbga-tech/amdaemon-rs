//! The Aime module through `AimePort` on a running libam: one reader on a simulated COM port, the
//! Aime DB on the simulated server (`spec/libam/aime.md` A.3, A.4, A.8).

#[path = "support/allnet.rs"]
mod allnet;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use backend::mock::tls::{Responder, Script};
use libam::Libam;
use libam::aime::{AimeEvent, AimePort, FinishedStatus, FinishedTask, LedPattern, LibamAimeId, PlayLogStatus};
use libam::allnet::AuthPort;
use libam::apm::{ApmPort, AppVersion};
use libam::config::{AimeUnit, WideStr};
use libam::interface::{AmInterface, CabinetAppConfig, LibamwConfig};
use libam::mock::{SIMULATED_RESOURCE_PATH, SimBackend};
use libam::nvram::GameId;
use libam::result::AmError;
use libam::time::Tm;
use tempfile::TempDir;

/// The access code of the card on the reader and of the account on the server.
const ACCESS_CODE: [u8; 10] = [0x00, 0x03, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56];
/// The Aime id the server holds for [`ACCESS_CODE`].
const AIME_ID: i32 = 4_711_001;
/// COM port of the one configured reader.
const COM_PORT: u16 = 1;

/// A libam in Operating with one enabled Aime reader.
struct Cabinet {
    interface: Box<dyn AmInterface>,
    aime: Box<dyn AimePort>,
    auth: Box<dyn AuthPort>,
    apm: Box<dyn ApmPort>,
    sim: SimBackend,
    _root: TempDir,
}

impl Cabinet {
    fn new() -> Self {
        Self::configured(false, false)
    }

    fn configured(apm: bool, online: bool) -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let (backend, sim) = SimBackend::new(root.path());
        if online {
            sim.keychip.set_property("systemFlag", backend::keychip::Property::Dword(0x24));
            let router = Ipv4Addr::new(10, 1, 0, 1);
            sim.dns.set_host("tenporouter.loc", Some(router));
            sim.dns.set_host("bbrouter.loc", Some(router));
            sim.dns.set_host("naominet.jp", Some(Ipv4Addr::new(10, 2, 0, 1)));
            sim.icmp.set_hops(router, Some(2));
            sim.adapters.set_local(Ipv4Addr::new(192, 168, 1, 10));
            sim.tls.push_script(Script { responder: Some(Responder(Arc::new(allnet::answer))), ..Script::default() });
        }
        let libam = Libam::new(backend);
        let mut interface = libam.interface();

        let mut config = CabinetAppConfig::default();
        config.am.common.resource.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("resource path");
        config.am.common.resource.language = WideStr::new("en").expect("language");
        config.am.aime.enable = true;
        config.am.apm.enable = apm;
        if online {
            config.am.allnet_auth.enable = true;
            config.am.allnet_auth.support_line = 2;
        }
        config.controllers.aime.install_listeners();
        config
            .am
            .aime
            .units
            .push(AimeUnit { com_port: u64::from(COM_PORT), unit_index: 1, flag: false })
            .expect("unit");

        interface.initialize(&LibamwConfig::default()).expect("initialize");
        for _ in 0..20 {
            let requested = interface
                .execute()
                .iter()
                .any(|event| matches!(event, libam::interface::LibamEvent::LoadCabinetType(_)));
            if requested {
                break;
            }
        }
        interface.load_cabinet_type_result(true, config);
        Self { interface, aime: libam.aime(), apm: libam.apm(), auth: libam.auth(), sim, _root: root }
    }

    fn ready() -> Self {
        let mut cabinet = Self::new();
        cabinet
            .run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Succeeded)));
        cabinet.frame();
        let _ = cabinet.aime.take_events();
        cabinet
    }

    fn advance(&mut self, ms: u64) {
        self.sim.clock.advance_ms(ms);
        self.interface.execute();
    }

    fn patterns(&mut self) -> Vec<u32> {
        self.aime
            .take_events()
            .into_iter()
            .filter_map(|event| match event {
                AimeEvent::ChangeLedLightPattern { unit: 0, pattern } => Some(pattern),
                _ => None,
            })
            .collect()
    }

    /// One frame: 20 ms of simulated time, then a short real pause for the Aime DB worker thread.
    fn frame(&mut self) {
        self.sim.clock.advance_ms(20);
        self.interface.execute();
        thread::sleep(Duration::from_millis(1));
    }

    /// Frames until `done` holds on the events taken from the port so far; returns every event taken.
    fn run_until(&mut self, mut done: impl FnMut(&[AimeEvent]) -> bool) -> Vec<AimeEvent> {
        let mut seen = Vec::new();
        for _ in 0..3000 {
            self.frame();
            seen.extend(self.aime.take_events());
            if done(&seen) {
                return seen;
            }
        }
        let kinds: Vec<_> = seen
            .iter()
            .map(|event| match event {
                AimeEvent::UnitTaskFinished(f) => format!("{:?}/{:?}/e{}", f.task, f.status, f.error_code),
                other => format!("{other:?}").chars().take(60).collect(),
            })
            .collect();
        panic!("condition not reached, events: {kinds:#?}");
    }
}

/// `(task, status)` of every task-finished event of unit 0, in order.
fn tasks(events: &[AimeEvent]) -> Vec<(FinishedTask, FinishedStatus)> {
    events
        .iter()
        .filter_map(|event| match event {
            AimeEvent::UnitTaskFinished(finished) if finished.unit == 0 => Some((finished.task, finished.status)),
            _ => None,
        })
        .collect()
}

#[test]
fn scan_reads_the_card_and_resolves_the_aime_id() {
    let mut cabinet = Cabinet::configured(false, true);
    cabinet.sim.aime_db.add_account(ACCESS_CODE, AIME_ID, 1);
    cabinet.sim.serial.aime_reader(COM_PORT).place_aime_card(ACCESS_CODE);

    // The start-up pass detects the reader; then the unit is available.
    let startup = cabinet
        .run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Succeeded)));
    assert_eq!(cabinet.aime.unit_count(), 1);
    assert!(cabinet.aime.reader_info(0).expect("reader info").detected);
    assert!(cabinet.aime.card_info(0).is_none(), "the detect sequence reads no card");
    assert!(
        startup.iter().any(|event| matches!(event, AimeEvent::ChangeLedLightPattern { unit: 0, pattern: 0 })),
        "the LED controller reports pattern 0 at construction: {startup:?}"
    );

    // The start-up pass ends one frame after its last unit finished; scans are refused until then.
    assert!(cabinet.aime.start_scan(0).is_err(), "a scan during the start-up pass is refused");
    cabinet.frame();
    for _ in 0..4000 {
        if cabinet.auth.is_good() {
            break;
        }
        cabinet.frame();
    }
    assert!(cabinet.auth.is_good(), "DNS: {:?}, TLS: {:?}", cabinet.sim.dns.resolved(), cabinet.sim.tls.connections());
    cabinet.frame();
    cabinet.aime.start_scan(0).expect("start scan");
    let events = cabinet
        .run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Succeeded)));

    use FinishedStatus::{Queued, Started, Succeeded};
    use FinishedTask::{
        CheckAimeIdRegistered, CheckFelicaRegistered, DetectCardReader, RegisterAimeId, RegisterFelica, ScanNfcChip,
        SequenceFinished,
    };
    assert_eq!(
        tasks(&events),
        [
            (DetectCardReader, Queued),
            (ScanNfcChip, Queued),
            (CheckFelicaRegistered, Queued),
            (RegisterFelica, Queued),
            (CheckAimeIdRegistered, Queued),
            (RegisterAimeId, Queued),
            // Then the chain {Detect, Scan, CheckFelica, RegisterFelica, CheckAime, RegisterAime} in order.
            (DetectCardReader, Started),
            (DetectCardReader, Succeeded),
            (ScanNfcChip, Started),
            (ScanNfcChip, Succeeded),
            (CheckFelicaRegistered, Started),
            (CheckFelicaRegistered, Succeeded),
            (RegisterFelica, Started),
            (RegisterFelica, Succeeded),
            (CheckAimeIdRegistered, Started),
            (CheckAimeIdRegistered, Succeeded),
            (RegisterAimeId, Started),
            (RegisterAimeId, Succeeded),
            (SequenceFinished, Succeeded),
        ]
    );
    assert!(
        !events.iter().any(|event| matches!(event, AimeEvent::NeedAcceptation { .. })),
        "a registered account asks no question: {events:?}"
    );

    let aime_id = cabinet.aime.aime_id(0).expect("aime id");
    assert_eq!(aime_id.id, AIME_ID as u32);
    let access_code = cabinet.aime.access_code(0).expect("access code");
    assert_eq!(access_code.0, ACCESS_CODE);
    assert!(cabinet.aime.card_info(0).is_some());
    assert!(tasks(&startup).contains(&(FinishedTask::UpdateFirmware, Queued)));
}

#[test]
fn reader_status_colours_and_expiry_reach_the_serial_device() {
    let mut cabinet = Cabinet::ready();
    let reader = cabinet.sim.serial.aime_reader(COM_PORT);
    cabinet.aime.set_led_pattern(0, LedPattern::Scanning).unwrap();
    cabinet.advance(1);
    cabinet.advance(1);
    assert_eq!(reader.led_colour(), [255; 3]);
    cabinet.advance(5_000);
    assert_eq!(cabinet.patterns(), [1]);
    assert_eq!(reader.led_colour(), [255; 3]);
    for (pattern, rgb, duration) in [
        (LedPattern::Success, [0, 0, 255], 2_000),
        (LedPattern::Warning, [255, 255, 0], 2_000),
        (LedPattern::Error, [255, 0, 0], 3_000),
    ] {
        cabinet.aime.set_led_pattern(0, pattern).unwrap();
        cabinet.advance(1);
        cabinet.advance(1);
        assert_eq!(reader.led_colour(), rgb);
        cabinet.advance(duration - 3);
        assert_eq!(cabinet.patterns(), [pattern as u32]);
        assert_eq!(reader.led_colour(), rgb);
        cabinet.advance(1);
        assert_eq!(cabinet.patterns(), [0]);
        cabinet.advance(1);
        assert_eq!(reader.led_colour(), [0; 3]);
    }
}

#[test]
fn repeated_status_renews_the_deadline_and_direct_rgb_cancels_it() {
    let mut cabinet = Cabinet::ready();
    let reader = cabinet.sim.serial.aime_reader(COM_PORT);
    cabinet.aime.set_led_pattern(0, LedPattern::Success).unwrap();
    cabinet.advance(1);
    cabinet.advance(1_499);
    cabinet.aime.set_led_pattern(0, LedPattern::Success).unwrap();
    cabinet.advance(500);
    assert_eq!(cabinet.patterns(), [2]);
    assert_eq!(reader.led_colour(), [0, 0, 255]);
    cabinet.aime.set_led(0, 0, 255, 0).unwrap();
    assert_eq!(cabinet.patterns(), [0]);
    cabinet.advance(1);
    cabinet.advance(3_000);
    cabinet.advance(1);
    assert_eq!(reader.led_colour(), [0, 255, 0]);
    cabinet.aime.set_led_pattern(0, LedPattern::None).unwrap();
    cabinet.advance(1);
    cabinet.advance(1);
    assert_eq!(reader.led_colour(), [0; 3]);
}

#[test]
fn a_detected_reader_stays_idle_until_the_next_scan() {
    let mut cabinet = Cabinet::ready();
    cabinet.advance(60_000);
    assert!(tasks(&cabinet.aime.take_events()).is_empty());
    cabinet.sim.serial.aime_reader(COM_PORT).place_aime_card(ACCESS_CODE);
    cabinet.aime.start_scan_offline(0).unwrap();
    let events = cabinet
        .run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Succeeded)));
    assert_eq!(
        tasks(&events),
        [
            (FinishedTask::DetectCardReader, FinishedStatus::Queued),
            (FinishedTask::ScanNfcChip, FinishedStatus::Queued),
            (FinishedTask::DetectCardReader, FinishedStatus::Started),
            (FinishedTask::DetectCardReader, FinishedStatus::Succeeded),
            (FinishedTask::ScanNfcChip, FinishedStatus::Started),
            (FinishedTask::ScanNfcChip, FinishedStatus::Succeeded),
            (FinishedTask::SequenceFinished, FinishedStatus::Succeeded),
        ]
    );
    assert!(events.iter().any(|event| matches!(event, AimeEvent::ChangeLedLightPattern { unit: 0, pattern: 0 })));
    cabinet.advance(20);
    assert_eq!(cabinet.sim.serial.aime_reader(COM_PORT).led_colour(), [0; 3]);
}

#[test]
fn an_offline_scan_joins_the_automatic_retry_for_a_missing_reader() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.serial.aime_reader(COM_PORT).silence();
    cabinet.run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Failed)));
    cabinet.advance(59_999);
    assert!(tasks(&cabinet.aime.take_events()).is_empty());
    cabinet.advance(1);
    cabinet.advance(20);
    assert!(tasks(&cabinet.aime.take_events()).contains(&(FinishedTask::DetectCardReader, FinishedStatus::Started)));
    cabinet.aime.start_scan_offline(0).unwrap();
    assert_eq!(tasks(&cabinet.aime.take_events()), [(FinishedTask::ScanNfcChip, FinishedStatus::Queued)]);
    let events =
        cabinet.run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Failed)));
    assert_eq!(
        tasks(&events),
        [
            (FinishedTask::DetectCardReader, FinishedStatus::Failed),
            (FinishedTask::SequenceFinished, FinishedStatus::Failed),
        ]
    );
}

#[test]
fn cancelling_a_scan_clears_the_white_reader_light() {
    let mut cabinet = Cabinet::ready();
    let reader = cabinet.sim.serial.aime_reader(COM_PORT);
    cabinet.aime.start_scan_offline(0).unwrap();
    cabinet.run_until(|_| reader.led_colour() == [255; 3]);
    cabinet.aime.cancel(0).unwrap();
    let events = cabinet.run_until(|_| reader.led_colour() == [0; 3]);
    assert!(events.iter().any(|e| matches!(e, AimeEvent::ChangeLedLightPattern { unit: 0, pattern: 0 })));
}

#[test]
fn detected_reader_without_allnet_cannot_start_account_lookup() {
    let mut cabinet = Cabinet::ready();
    cabinet.sim.serial.aime_reader(COM_PORT).place_aime_card(ACCESS_CODE);
    cabinet.aime.start_scan(0).unwrap();
    let events =
        cabinet.run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Failed)));
    assert!(tasks(&events).contains(&(FinishedTask::ScanNfcChip, FinishedStatus::Succeeded)));
    assert!(!tasks(&events).iter().any(|(task, _)| *task == FinishedTask::CheckAimeIdRegistered));
    assert!(events.iter().any(|e| matches!(e, AimeEvent::UnitTaskFinished(f) if f.error_code == 10)));
}

#[test]
fn apm_handover_only_adds_a_busy_poll_for_usable_nonempty_play_logs() {
    let mut cabinet = Cabinet::configured(true, false);
    cabinet.run_until(|events| tasks(events).contains(&(FinishedTask::SequenceFinished, FinishedStatus::Succeeded)));
    for _ in 0..20 {
        cabinet.frame();
    }
    let id = GameId::parse(&[b'S', b'B', b'Z', b'Z', 0].map(u16::from)).expect("game id");
    let version = AppVersion::from_raw(0x0001_0000).expect("version");
    // A reader exists but an empty usable log store does not need the send opportunity/BUSY poll.
    cabinet.apm.start_app(&id, version, false).expect("empty queue handover completes immediately");
    cabinet.apm.end_app(false).expect("empty queue exit completes immediately");
    cabinet
        .aime
        .send_play_log(
            PlayLogStatus::from_request(0),
            LibamAimeId { id: AIME_ID as u32, flag: false },
            &Tm::default(),
            1,
        )
        .expect("queue play log");
    let busy = cabinet.apm.start_app(&id, version, true).expect_err("nonempty queue gets a send opportunity");
    assert_eq!(busy.code, AmError::BUSY);
    cabinet.frame();
    // No authenticated campaign/DB exists in this cabinet: the scheduler cannot send, but a queue-drained
    // condition must not hold the handover indefinitely.
    cabinet.apm.start_app(&id, version, true).expect("idle SendPlayLog allows handover with queued records");
    assert_eq!(cabinet.apm.state(), 1);
}
