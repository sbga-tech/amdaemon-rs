use std::io::Read as _;
use std::net::Ipv4Addr;

use crate::config::AmConfig;
use flate2::read::DeflateDecoder;

use super::*;
use crate::mock::SimBackend;
use crate::module::EventQueue;
use backend::Clock as _;
use backend::mock::tls::{Script, SimTls};
use backend::tls::TlsProvider as _;

fn http_reply(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

fn link() -> AuthLink {
    AuthLink {
        done: false,
        good: true,
        server: Some(Ipv4Addr::LOCALHOST),
        tenpo: Some(Ipv4Addr::new(10, 1, 2, 3)),
        line_byte: 2,
        router_mode: 1,
        identity: Identity {
            keychip: "12345678901".into(),
            board: "09876543210".into(),
            game_id: "SBZZ".into(),
            game_version: "1.00A".into(),
            function_type: 1,
        },
        accounting_clock: Some(ReportClock {
            stamp: records::Stamp { year: 2024, month: 5, day: 14, hour: 7, minute: 0, second: 0 },
            synced: true,
            server_bias: -540,
        }),
        rtc_synced: true,
        operating_mode: 1,
        ..AuthLink::default()
    }
}

/// Splits a request into its head text and the inflated body text.
fn decode(request: &[u8]) -> (String, String) {
    let split = request.windows(4).position(|window| window == b"\r\n\r\n").expect("head end");
    let head = String::from_utf8(request[..split].to_vec()).expect("ascii head");
    let mut body = String::new();
    DeflateDecoder::new(&request[split + 4..]).read_to_string(&mut body).expect("raw deflate body");
    (head, body)
}

#[test]
fn the_daily_report_sends_the_trace_log_and_schedules_the_next_day() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let tls = SimTls::new();
    tls.push_script(Script {
        reply: http_reply("result=0&requestno=0&traceerase=1&waittime=0\r\n"),
        ..Script::default()
    });
    backend.tls = Box::new(tls.clone());
    let keychip = sim.keychip.clone();

    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let link = link();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
    settle(&mut billing, &mut cx, &link, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    assert!(billing.accounting_available());

    // One TLS connection to the auth server on port 8443, with the server name and the compressed request.
    let connections = tls.connections();
    assert_eq!(connections.len(), 1);
    assert_eq!((connections[0].addr, connections[0].port), (Ipv4Addr::new(10, 9, 8, 7), 8443));
    assert_eq!(connections[0].server_name, "ib.naominet.jp");
    let (head, body) = decode(&connections[0].written);
    assert!(
        head.starts_with(
            "POST /request/ HTTP/1.1\r\nContent-Type: application/octet-stream\r\nHost: ib.naominet.jp\r\n"
        )
    );
    assert!(head.contains("\r\nConnection: close\r\n"));
    assert!(head.contains("\r\nCache-Control: no-cache\r\n"));

    let civil = crate::time::DateTime::from(sim.clock.local_now()).civil();
    let date = schedule::stamp_of_civil(crate::time::DateTime::from(sim.clock.utc_now()).civil()).digits();
    let mut lines = body.split("\r\n");
    assert_eq!(
        lines.next(),
        Some(
            format!(
                "keychipid=12345678901&functype=1&gameid=SBZZ&gamever=1.00A&boardid=09876543210&tenpoip=10.1.2.3\
                 &libalibver=1.314&datamax=7154&billingtype=0&protocolver=1.000&operatingfix=0&traceleft=0\
                 &requestno=0&datesync=1&timezone=900&date={date}&crcerrcnt=0&memrepair=0&playcnt=0\
                 &playlimit=1000&nearfull=10"
            )
            .as_str()
        )
    );
    // Power on precedes credit configuration and the space-padded Auth start message.
    let entries: Vec<&str> = lines.filter(|line| !line.is_empty()).collect();
    assert_eq!(entries.len(), 3);
    assert!(
        entries[0].starts_with("tt=1&rn=0&sn=0&") && entries[0].ends_with("&me=Power on 12345678901 SBZZ 1.00A "),
        "{}",
        entries[0]
    );
    assert!(entries[1].starts_with("tt=2&rn=1&sn=1&"), "{}", entries[1]);
    assert!(
        entries[1].ends_with(
            "&cct=1&cst=0&cop=1&cr0=2&cr1=3&cba=4&ccr=5&cc0=6&cc1=7&cc2=8&cc3=9&cc4=10&cc5=11&cc6=12&cc7=13"
        ),
        "{}",
        entries[1]
    );
    assert!(
        entries[2].starts_with("tt=1&rn=2&sn=2&") && entries[2].ends_with("&me=Auth start                      "),
        "{}",
        entries[2]
    );
    assert!(entries.iter().all(|entry| entry.contains(&format!("&dt={date}&"))), "{entries:?}");

    // `traceerase=1`: the acknowledged entries are gone; the erase note and "Auth OK" are the new log.
    let log = keychip.trace_records();
    assert_eq!(log.len(), 2);
    assert!(log.iter().all(|record| record[0] & 0x7F == 1));
    assert!(log.iter().all(|record| record[56..60] == [0; 4]));
    assert!(String::from_utf8_lossy(&log[0][7..39]).starts_with("EraseTD 12345678901 SBZZ 1.00A"));
    assert!(String::from_utf8_lossy(&log[1][7..39]).starts_with("Auth OK"));

    // Startup loading re-applies the seeded 07:00 schedule after ARInitialize's reset.
    let delay = schedule::default_delay_s(Ipv4Addr::new(10, 1, 2, 3), "SBZZ");
    let expected = schedule::next_fg_time(civil, 7, 0, delay).expect("valid month") - schedule::seconds_of(civil);
    assert_eq!(i64::from(billing.reporter.seconds_until(schedule::seconds_of(civil))), expected);
    let report_time = reporter::load_report_time_from(&*cx.backend.fs).expect("last_pras.log");
    assert_eq!(
        (report_time.year + 1900, report_time.mon + 1, report_time.mday),
        (
            i32::from(schedule::stamp_of_civil(civil).year),
            i32::from(schedule::stamp_of_civil(civil).month),
            i32::from(schedule::stamp_of_civil(civil).day)
        )
    );
    assert!(cx.backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf").exists());
    let timestamp = std::fs::read(cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log")).expect("timestamp bytes");
    assert!(timestamp.ends_with(b"\r\n"));
    assert!(tls.open().peer_chain().is_empty());
}

#[test]
fn a_restore_requested_by_the_settings_file_is_reported_as_memrepair() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let tls = SimTls::new();
    tls.push_script(Script {
        reply: http_reply("result=0&requestno=0&traceerase=0&waittime=0\r\n"),
        ..Script::default()
    });
    backend.tls = Box::new(tls.clone());
    let keychip = sim.keychip.clone();
    let settings = backend.fs.map(r"C:\Users\AppUser\temp\alib.conf");
    std::fs::create_dir_all(settings.parent().expect("temp dir")).expect("create the temp dir");
    std::fs::write(&settings, "is_restored=0\n").expect("settings file");

    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let link = link();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &link, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);

    assert_eq!(keychip.restore_count(), 1);
    let marker = cx.backend.fs.map(r"C:\Users\AppUser\temp\is_restored.conf");
    assert_eq!(std::fs::read_to_string(marker).expect("is_restored.conf"), "is_restored=1\r\n");
    let (_, body) = decode(&tls.connections()[0].written);
    let query = body.split("\r\n").next().expect("query line");
    assert!(query.contains("&crcerrcnt=0&memrepair=1&playcnt=0&"), "{query}");
}

#[test]
fn a_credit_runs_through_start_play_and_end_and_counts_one_play() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let tls = SimTls::new();
    tls.push_script(Script { reply: http_reply("result=0&requestno=0&waittime=0\r\n"), ..Script::default() });
    backend.tls = Box::new(tls);
    let keychip = sim.keychip.clone();

    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let link = link();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &link, &mut shared);
    let slot = billing.begin_accounting(0, 1, 1).expect("credit accepted");
    for _ in 0..100 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    billing.end_accounting(0, 1, 1, 1, slot).expect("credit ended");
    for _ in 0..100 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    assert_eq!(keychip.play_count(), 1);
    let log = keychip.trace_records();
    let plays: Vec<_> = log.iter().filter(|record| record[0] & 0x7F == 0).collect();
    assert_eq!(plays.len(), 2);
    assert_eq!(&plays[0][17..21], &0u32.to_le_bytes());
    assert_eq!(&plays[1][17..21], &1u32.to_le_bytes());
    assert!(plays.iter().all(|record| record[56..60] == [0; 4]));
    assert_eq!(billing.queued_requests(), 0);
}

#[test]
fn counted_credit_edges_cache_returned_counts_without_status_device_reads() {
    use crate::platform::keychip::ioctl;

    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let tls = SimTls::new();
    tls.push_script(Script { reply: http_reply("result=0&requestno=0&waittime=0\r\n"), ..Script::default() });
    backend.tls = Box::new(tls);
    let keychip = sim.keychip.clone();
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let link = link();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &link, &mut shared);
    // After validation, status checks must not depend on another successful counter read.
    keychip.fail_ioctl(ioctl::GET_PLAY_COUNT, 5);
    keychip.fail_ioctl(ioctl::GET_PLAYLIMIT, 5);
    keychip.fail_ioctl(ioctl::BILLING_MODE, 5);
    let handle = billing.start_credit(0, 1001, 7, 1).expect("counted start accepted");
    for _ in 0..100 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    assert_eq!(keychip.play_count(), 1);
    billing.end_credit(handle, 1001, 3, 1).expect("counted end accepted");
    for _ in 0..100 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    assert_eq!(billing.phase(), Phase::Idle);
    assert_eq!(keychip.play_count(), 2);
    let log = keychip.trace_records();
    let plays: Vec<_> = log.iter().filter(|record| record[0] & 0x7F == 0).collect();
    assert_eq!(plays.len(), 2);
    assert_eq!(&plays[0][17..21], &1u32.to_le_bytes());
    assert_eq!(&plays[1][17..21], &2u32.to_le_bytes());
    assert_eq!((plays[0][31], plays[1][31]), (7, 3));
    assert!(plays.iter().all(|record| record[56..60] == [0; 4]));
}

#[test]
fn initialization_append_and_counter_failures_stop_without_report_markers() {
    use crate::platform::keychip::ioctl;

    for failed in [ioctl::PUT_TRACE_DATA, ioctl::GET_PLAYLIMIT, ioctl::BILLING_MODE, ioctl::GET_PLAY_COUNT] {
        let root = tempfile::tempdir().expect("temp dir");
        let (mut backend, sim) = SimBackend::new(root.path());
        let mut config = AmConfig::default();
        config.allnet_accounting.mode = 1;
        let mut events = EventQueue::default();
        let mut billing = Billing::default();
        let link = link();
        let nvram = crate::nvram::NvramContext::new();
        let mut cx =
            Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
        let mut shared = ready_shared(&mut cx);
        billing.initialize(&mut cx);
        sim.keychip.fail_ioctl(failed, 5);
        billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
        for _ in 0..30 {
            frame(&mut billing, &mut cx, &link, &mut shared);
        }
        assert_eq!(billing.phase(), Phase::Fatal, "ioctl={failed:#x}");
        assert_eq!(billing.error_cell().get(), Some((949, 0)));
        assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log").exists());
        assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf").exists());
    }
}

#[test]
fn failed_logical_or_physical_erase_cannot_commit_report_completion() {
    use crate::platform::keychip::ioctl;

    for failed in [ioctl::TD_LOGICAL_ERASE, ioctl::TD_ERASE_USED_SECTOR] {
        let root = tempfile::tempdir().expect("temp dir");
        let (mut backend, sim) = SimBackend::new(root.path());
        sim.keychip.fail_ioctl(failed, 5);
        let tls = SimTls::new();
        tls.push_script(Script {
            reply: http_reply("result=0&requestno=0&traceerase=1&waittime=0\r\n"),
            ..Script::default()
        });
        backend.tls = Box::new(tls);
        let mut config = AmConfig::default();
        config.allnet_accounting.mode = 1;
        let mut events = EventQueue::default();
        let mut billing = Billing::default();
        let link = link();
        let nvram = crate::nvram::NvramContext::new();
        let mut cx =
            Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
        let mut shared = ready_shared(&mut cx);
        billing.initialize(&mut cx);
        billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
        let start = std::time::Instant::now();
        while billing.phase() != Phase::Fatal {
            frame(&mut billing, &mut cx, &link, &mut shared);
            assert!(start.elapsed() < std::time::Duration::from_secs(10), "ioctl={failed:#x}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(billing.error_cell().get(), Some((949, 0)));
        assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log").exists());
        assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf").exists());
    }
}

#[test]
fn final_append_failure_keeps_last_report_but_not_first_report_marker() {
    use crate::platform::keychip::{ioctl, last_error};

    for (failure, completed) in [(5, false), (last_error::NO_TRACE, true)] {
        let root = tempfile::tempdir().expect("temp dir");
        let (mut backend, sim) = SimBackend::new(root.path());
        let keychip = sim.keychip.clone();
        let tls = SimTls::new();
        tls.push_script(Script {
            reply: http_reply("result=0&requestno=0&traceerase=0&waittime=0\r\n"),
            ..Script::default()
        });
        backend.tls = Box::new(tls.clone());
        let mut config = AmConfig::default();
        config.allnet_accounting.mode = 1;
        let mut events = EventQueue::default();
        let mut billing = Billing::default();
        let link = link();
        let nvram = crate::nvram::NvramContext::new();
        let mut cx =
            Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
        let mut shared = ready_shared(&mut cx);
        billing.initialize(&mut cx);
        billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
        let start = std::time::Instant::now();
        while tls.connections().is_empty() {
            frame(&mut billing, &mut cx, &link, &mut shared);
            assert!(start.elapsed() < std::time::Duration::from_secs(10), "report start");
        }
        // All request records were appended/read before starting the worker; the next put is Auth OK.
        keychip.fail_ioctl(ioctl::PUT_TRACE_DATA, failure);
        while !matches!(billing.phase(), Phase::Idle | Phase::Fatal) {
            frame(&mut billing, &mut cx, &link, &mut shared);
            assert!(start.elapsed() < std::time::Duration::from_secs(10), "report completion");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(billing.phase(), if completed { Phase::Idle } else { Phase::Fatal });
        assert!(cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log").exists());
        assert_eq!(cx.backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf").exists(), completed);
        if !completed {
            assert_eq!(billing.error_cell().get(), Some((949, 0)));
        }
    }
}

#[test]
fn foreground_key_handshake_is_a_nonblocking_gate_before_counter_trace_or_network_io() {
    use crate::platform::keychip::ioctl;
    use backend::keychip::Property;

    for (flag, key_failure, pending, expected) in
        [(0x05, false, false, Some((8113, -7))), (0x25, true, false, Some((949, -2))), (0x25, false, true, None)]
    {
        let root = tempfile::tempdir().expect("temp dir");
        let (mut backend, sim) = SimBackend::new(root.path());
        sim.keychip.set_property("systemFlag", Property::Dword(flag));
        if key_failure {
            sim.keychip.fail_ioctl(ioctl::GET_SIGNATURE_PUB_KEY, 5);
        }
        let tls = SimTls::new();
        backend.tls = Box::new(tls.clone());
        let mut config = AmConfig::default();
        config.allnet_accounting.mode = 1;
        let mut events = EventQueue::default();
        let nvram = crate::nvram::NvramContext::new();
        let mut cx =
            Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
        let mut shared = ready_shared(&mut cx);
        let initial = sim.keychip.requests().len();
        if pending {
            sim.keychip.set_latency(u32::MAX);
        }
        let mut billing = Billing::default();
        billing.initialize(&mut cx);
        billing.set_credit_configuration([1; 15]);
        for _ in 0..100 {
            frame(&mut billing, &mut cx, &link(), &mut shared);
        }
        match expected {
            Some((error, status)) => {
                assert_eq!(billing.phase(), Phase::Fatal);
                assert_eq!(billing.error_cell().get(), Some((error, 0)));
                assert_eq!(billing.reporter.status(), status);
            }
            None => {
                assert_eq!(billing.phase(), Phase::Initialize);
                assert_eq!(billing.reporter.status(), 5);
            }
        }
        let requests = sim.keychip.requests();
        assert!(!requests[initial..].contains(&ioctl::GET_PLAYLIMIT));
        assert!(!requests[initial..].contains(&ioctl::PUT_TRACE_DATA));
        assert!(sim.keychip.trace_records().is_empty());
        assert!(tls.connections().is_empty());
    }
}

type CapturedRequest = (u32, Vec<u8>, usize);

struct BillingProbe {
    inner: crate::mock::SimKeychip,
    requests: std::rc::Rc<std::cell::RefCell<Vec<CapturedRequest>>>,
    opens: std::rc::Rc<std::cell::Cell<u32>>,
    code: u32,
}

impl backend::keychip::KeychipDriver for BillingProbe {
    fn open(&mut self) -> Result<(), backend::keychip::OpenError> {
        self.opens.set(self.opens.get() + 1);
        self.inner.open()
    }
    fn close(&mut self) {
        self.inner.close();
    }
    fn submit(&mut self, request: backend::keychip::Request) -> Result<(), backend::keychip::SubmitError> {
        self.code = request.code;
        self.requests.borrow_mut().push((request.code, request.input.clone(), request.output.len()));
        self.inner.submit(request)
    }
    fn poll(&mut self) -> backend::keychip::Poll {
        let mut poll = self.inner.poll();
        if self.code == crate::platform::keychip::ioctl::TD_GET_FREE_LOG_NUM
            && let backend::keychip::Poll::Done(Ok(reply)) = &mut poll
        {
            reply.output[..4].copy_from_slice(&0u32.to_le_bytes());
        }
        poll
    }
    fn property(&mut self, name: &str) -> Result<backend::keychip::Property, backend::keychip::PropertyError> {
        self.inner.property(name)
    }
    fn duplicate(&self) -> Box<dyn backend::keychip::KeychipDriver> {
        panic!("accounting must borrow the initialized platform driver");
    }
}

#[test]
fn accounting_trace_reads_preserve_live_capacity_and_free_query_and_platform_readiness() {
    use crate::platform::keychip::{KeychipError, ioctl};
    use backend::keychip::Request;

    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let requests = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let opens = std::rc::Rc::new(std::cell::Cell::new(0));
    backend.keychip = Box::new(BillingProbe {
        inner: sim.keychip.clone(),
        requests: requests.clone(),
        opens: opens.clone(),
        code: 0,
    });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    for _ in 0..101 {
        shared
            .link
            .issue(
                cx.backend.keychip.as_mut(),
                Request { code: ioctl::PUT_TRACE_DATA, input: vec![0; 60], output: Vec::new() },
            )
            .expect("append issue");
        shared.link.update(cx.backend.keychip.as_mut(), 0).expect("append frame");
        assert!(matches!(shared.link.poll_request(), std::task::Poll::Ready(Ok(_))));
    }
    let mut dongle = driver::DriverDongle::default();
    let mut records = None;
    for _ in 0..100 {
        shared.link.update(cx.backend.keychip.as_mut(), 0).expect("trace frame");
        dongle.update(&mut shared.link, cx.backend.keychip.as_mut());
        match dongle.trace_records() {
            Ok(value) => {
                records = Some(value);
                break;
            }
            Err(KeychipError::Busy) => {}
            Err(error) => panic!("trace read: {error:?}"),
        }
    }
    assert_eq!(records.expect("read-all completion").len(), 101);
    let reads: Vec<_> =
        requests.borrow().iter().filter(|request| request.0 == ioctl::GET_TRACE_DATA).cloned().collect();
    assert_eq!(
        reads,
        vec![
            (ioctl::GET_TRACE_DATA, vec![0, 0, 0, 0, 100, 0, 0, 0], 429240),
            (ioctl::GET_TRACE_DATA, vec![100, 0, 0, 0, 1, 0, 0, 0], 6000)
        ]
    );
    sim.keychip.fail_ioctl(ioctl::TD_GET_LOG_NUM, 5);
    sim.keychip.fail_ioctl(ioctl::GET_TRACE_DATA, 5);
    let mut free = None;
    for _ in 0..20 {
        shared.link.update(cx.backend.keychip.as_mut(), 0).expect("capacity frame");
        dongle.update(&mut shared.link, cx.backend.keychip.as_mut());
        match dongle.free_log_num() {
            Ok(value) => {
                free = Some(value);
                break;
            }
            Err(KeychipError::Busy) => {}
            Err(error) => panic!("independent free query: {error:?}"),
        }
    }
    assert_eq!(free, Some(0), "device-advertised free count wins over decoded trace length");
    let before_loss = requests.borrow().len();
    sim.keychip.set_available(false);
    let health_time = cx.clock.tick_ms() + 10_000;
    shared.link.update(cx.backend.keychip.as_mut(), health_time).expect("health issue");
    shared.link.update(cx.backend.keychip.as_mut(), health_time).expect("health completion");
    dongle.update(&mut shared.link, cx.backend.keychip.as_mut());
    assert_eq!(dongle.free_log_num(), Err(KeychipError::NotReady));
    assert_eq!(requests.borrow().len(), before_loss + 1, "only platform health traffic after readiness loss");
    assert_eq!(opens.get(), 1);
}

#[test]
fn test_initialization_persists_test_in_before_credit_configuration() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let keychip = sim.keychip.clone();
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let mut link = link();
    link.test_mode = true;
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    for _ in 0..30 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    assert_eq!(billing.phase(), Phase::TestMode);
    let records = keychip.trace_records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0][0] & 0x7F, 1);
    assert_eq!(&records[0][7..40], b"Test in 12345678901 SBZZ 1.00A   ");
    assert_eq!(records[1][0] & 0x7F, 2);
    assert_eq!(&records[1][7..22], &[0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    assert!(records.iter().all(|record| record[56..60] == [0; 4]));
}

#[test]
fn required_temp_opens_fail_even_with_an_existing_history_file() {
    for filename in ["cacert.pem", "play_history.csv"] {
        let root = tempfile::tempdir().expect("temp dir");
        let (mut backend, sim) = SimBackend::new(root.path());
        let failed_path = backend.fs.map(&format!(r"C:\Users\AppUser\temp\{filename}"));
        std::fs::create_dir_all(failed_path.parent().expect("temp path")).expect("temp directory");
        let history = backend.fs.map(r"C:\Users\AppUser\temp\play_history.csv");
        std::fs::write(&history, b"existing history").expect("existing file");
        let mut fs = backend::mock::SimFs::new(root.path());
        fs.set_open_error(failed_path, 5);
        backend.fs = Box::new(fs);
        let mut config = AmConfig::default();
        config.allnet_accounting.mode = 1;
        let mut events = EventQueue::default();
        let mut billing = Billing::default();
        let nvram = crate::nvram::NvramContext::new();
        let mut cx =
            Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
        let mut shared = ready_shared(&mut cx);
        billing.initialize(&mut cx);
        billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
        for _ in 0..30 {
            frame(&mut billing, &mut cx, &link(), &mut shared);
        }
        assert_eq!(billing.phase(), Phase::Fatal, "required {filename} open");
        assert_eq!(billing.error_cell().get(), Some((800, 0)));
        assert_eq!(std::fs::read(&history).expect("history is not truncated"), b"existing history");
        if filename == "play_history.csv" {
            let seed = std::fs::read(cx.backend.fs.map(r"C:\Users\AppUser\temp\cacert.pem")).expect("CA seed");
            assert_eq!(seed.len(), 2048);
            assert!(seed[..2047].iter().all(|&byte| byte == 0));
            assert_eq!(seed[2047], b'\n');
        }
    }
}

#[test]
fn a_per_report_ca_open_failure_stops_before_connect() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    let start = std::time::Instant::now();
    while billing.reporter.status() != reporter::ar_status::WAIT_START {
        frame(&mut billing, &mut cx, &link(), &mut shared);
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "initialization completes before injection");
    }
    let mut fs = backend::mock::SimFs::new(root.path());
    fs.set_open_error(cx.backend.fs.map(r"C:\Users\AppUser\temp\cacert.pem"), 5);
    cx.backend.fs = Box::new(fs);
    for _ in 0..200 {
        frame(&mut billing, &mut cx, &link(), &mut shared);
    }
    assert_eq!(billing.reporter.status(), -802);
    assert!(sim.tls.connections().is_empty());
    assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf").exists());
}

#[test]
fn settings_overrides_reach_wire_schedule_and_persist_near_full_changes() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let settings = backend.fs.map(r"C:\Users\AppUser\temp\alib.conf");
    std::fs::create_dir_all(settings.parent().expect("temp dir")).expect("temp directory");
    std::fs::write(&settings, b"accounting-report.host=custom.test\r\naccounting-report.start-time=0915\r\naccounting-report.delay-time=17\r\naccounting-report.near-full=0\r\nis_restored=1\r\n").expect("override file");
    sim.tls.push_script(Script { reply: http_reply("result=0&requestno=0&waittime=0\r\n"), ..Script::default() });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let mut link = link();
    link.operating_mode = 2;
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &link, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    let connections = sim.tls.connections();
    assert_eq!(connections[0].server_name, "custom.test");
    let (head, _) = decode(&connections[0].written);
    assert!(head.contains("\r\nHost: custom.test\r\n"));
    assert!(!billing.reporter.near_full_enabled);
    let civil = crate::time::DateTime::from(sim.clock.local_now()).civil();
    let expected = schedule::next_fg_time(civil, 9, 15, 17).expect("schedule") - schedule::seconds_of(civil);
    assert_eq!(i64::from(billing.reporter.seconds_until(schedule::seconds_of(civil))), expected);
    billing.set_near_full(&mut cx, true).expect("eligible near-full change");
    assert!(billing.reporter.near_full_enabled);
    assert_eq!(std::fs::read(settings).expect("saved settings"), b"accounting-report.host=custom.test\r\naccounting-report.start-time=0915\r\naccounting-report.delay-time=17\r\naccounting-report.near-full=1\r\nis_restored=1\r\n");
}

#[test]
fn file_facades_scan_only_consumed_crt_text_records_and_timestamp_prefix() {
    let root = tempfile::tempdir().expect("temp dir");
    let (backend, _) = SimBackend::new(root.path());
    let history = backend.fs.map(r"C:\Users\AppUser\temp\play_history.csv");
    let timestamp = backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log");
    std::fs::create_dir_all(history.parent().expect("temp dir")).expect("temp directory");
    std::fs::write(&history, b"2024 5/12 \t2024 4/11\r\n2024 3/10\x1a\xffignored").expect("history file");
    assert_eq!(reporter::load_play_history_from(&*backend.fs), Some([(2024, 5, 12), (2024, 4, 11), (2024, 3, 10)]));
    std::fs::write(&history, b"2024105/12 202404/11 202403/10").expect("three-digit month");
    assert_eq!(reporter::load_play_history_from(&*backend.fs), None);
    std::fs::write(&timestamp, b"2024/1/2 3:4:5      \xffignored").expect("short fields with trailing non-UTF-8");
    let time = reporter::load_report_time_from(&*backend.fs).expect("six timestamp fields");
    assert_eq!((time.year, time.mon, time.mday, time.hour, time.min, time.sec), (124, 0, 2, 3, 4, 5));
    std::fs::write(&timestamp, b"2024-01-02 03:04:05").expect("wrong delimiters");
    assert!(reporter::load_report_time_from(&*backend.fs).is_none());
}

#[test]
fn result_three_waits_for_rtc_seconds_without_blocking_frames() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    sim.tls.push_script(Script { reply: http_reply("result=3&requestno=0&waittime=30\r\n"), ..Script::default() });
    sim.tls.push_script(Script { reply: http_reply("result=0&requestno=0&waittime=0\r\n"), ..Script::default() });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let mut link = link();
    link.continuous_seconds = Some(100);
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    let started = std::time::Instant::now();
    while sim.tls.connections().is_empty() {
        frame(&mut billing, &mut cx, &link, &mut shared);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        std::thread::yield_now();
    }
    for _ in 0..100 {
        frame(&mut billing, &mut cx, &link, &mut shared);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(sim.tls.connections().len(), 1);
    assert_eq!(billing.reporter.status(), reporter::ar_status::BUSY);
    // Advancing local/tick time does not authorize reconnect while the RTC callback value is unchanged.
    sim.clock.advance_ms(60_000);
    link.continuous_seconds = Some(129);
    for _ in 0..20 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    assert_eq!(sim.tls.connections().len(), 1);
    link.continuous_seconds = Some(130);
    settle(&mut billing, &mut cx, &link, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    assert_eq!(sim.tls.connections().len(), 2);
}

#[test]
fn result_six_waits_then_reconnects_without_resending_acknowledged_records() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    sim.tls.push_script(Script {
        reply: http_reply("result=0&requestno=0&traceerase=1&linelimit=1&waittime=0\r\n"),
        ..Script::default()
    });
    sim.tls.push_script(Script { reply: http_reply("result=6&requestno=0&waittime=30\r\n"), ..Script::default() });
    sim.tls.push_script(Script { reply: http_reply("result=0&requestno=1&waittime=0\r\n"), ..Script::default() });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let mut link = link();
    link.continuous_seconds = Some(100);
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &link, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    assert_eq!(sim.tls.connections().len(), 1);
    sim.clock.advance_ms(86_400_000);
    let start = std::time::Instant::now();
    while sim.tls.connections().len() < 2 {
        frame(&mut billing, &mut cx, &link, &mut shared);
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "next daily report");
        std::thread::yield_now();
    }
    for _ in 0..100 {
        frame(&mut billing, &mut cx, &link, &mut shared);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(sim.tls.connections().len(), 2);
    link.continuous_seconds = Some(129);
    for _ in 0..20 {
        frame(&mut billing, &mut cx, &link, &mut shared);
    }
    assert_eq!(sim.tls.connections().len(), 2);
    link.continuous_seconds = Some(130);
    settle(&mut billing, &mut cx, &link, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    let connections = sim.tls.connections();
    assert_eq!(connections.len(), 3);
    let (_, body) = decode(&connections[2].written);
    assert!(body.split("\r\n").next().expect("query").contains("&requestno=1&"));
}

/// Advances frames, pausing so the report worker can finish, until billing is idle or the wait gives up.
fn settle(billing: &mut Billing, cx: &mut Cx<'_>, link: &AuthLink, shared: &mut Shared) {
    let start = std::time::Instant::now();
    while billing.phase() != Phase::Idle {
        frame(billing, cx, link, shared);
        if start.elapsed() > std::time::Duration::from_secs(10) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn facade_cancellation_skips_empty_slots_and_reuses_slots_after_success() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let tls = SimTls::new();
    tls.push_script(Script {
        reply: http_reply("result=0&requestno=0&traceerase=1&waittime=0\r\n"),
        ..Script::default()
    });
    backend.tls = Box::new(tls);
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut allnet = super::super::Allnet::new();
    let link = link();
    let mut shared = ready_shared(&mut cx);
    allnet.billing.initialize(&mut cx);
    allnet.billing.set_credit_configuration([1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
    settle(&mut allnet.billing, &mut cx, &link, &mut shared);

    // An alw credit need not have a facade slot. Empty facade cancellation must leave it usable.
    let lower = allnet.billing.start_credit(0, 0, 1, 1).expect("lower-level credit");
    for _ in 0..30 {
        frame(&mut allnet.billing, &mut cx, &link, &mut shared);
    }
    allnet.cancel_credit();
    allnet.billing.end_credit(lower, 0, 1, 1).expect("no facade slot means no lower-level cancellation");

    let slot = allnet.billing.begin_accounting(0, 0, 0).expect("facade credit");
    assert_eq!(slot, 0);
    allnet.cancel_credit();
    let stale = allnet.billing.end_accounting(0, 0, 0, 1, slot).expect_err("cancelled player is no longer playing");
    assert_eq!(stale.code, AmError::NOT_INITIALIZED);
    assert_eq!(allnet.billing.begin_accounting(1, 0, 0).expect("new facade credit"), 0);
}

#[test]
fn unavailable_accounting_dns_skips_first_report_without_a_fatal() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let tls = SimTls::new();
    backend.tls = Box::new(tls.clone());
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let mut auth = link();
    auth.done = true;
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    shared.dns = backend::dns::DnsTickets::new(&backend::Threads, std::sync::Arc::new(backend::mock::dns::SimDns::new()), b"12345678901")
        .expect("unresolved DNS worker");
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    let mut saw_busy = false;
    let mut saw_finished = false;
    for _ in 0..500 {
        frame(&mut billing, &mut cx, &auth, &mut shared);
        saw_busy |= billing.reporter.status() == reporter::ar_status::BUSY;
        saw_finished |= billing.reporter.status() == reporter::ar_status::FINISHED;
        if matches!(billing.phase(), Phase::Idle | Phase::Fatal) {
            break;
        }
    }
    assert!(saw_busy && saw_finished, "a skipped report still exposes BUSY before FINISHED");
    assert_eq!(billing.phase(), Phase::Idle);
    assert_eq!(billing.error_cell().get(), None);
    assert!(tls.connections().is_empty());
    assert!(cx.backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf").exists());
    assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log").exists());
}

struct Shared {
    link: crate::platform::keychip::Link,
    dns: backend::dns::DnsTickets,
}

fn ready_shared(cx: &mut Cx<'_>) -> Shared {
    let mut link = crate::platform::keychip::Link::default();
    link.init(cx.backend.keychip.as_mut()).expect("platform opens the only handle");
    for _ in 0..100 {
        if link.setup_keychip(cx.backend.keychip.as_mut(), cx.clock.tick_ms()).expect("platform setup")
            == crate::platform::keychip::SetupPoll::Done
        {
            let dns = backend::mock::dns::SimDns::new();
            dns.set_host("ib.naominet.jp", Some(Ipv4Addr::new(10, 9, 8, 7)));
            let dns = backend::dns::DnsTickets::new(&backend::Threads, std::sync::Arc::new(dns), b"12345678901").expect("DNS worker");
            return Shared { link, dns };
        }
    }
    panic!("platform setup did not finish");
}

fn frame(billing: &mut Billing, cx: &mut Cx<'_>, auth: &AuthLink, shared: &mut Shared) {
    let _ = shared.link.update(cx.backend.keychip.as_mut(), cx.clock.tick_ms());
    shared.dns.update(cx.clock.tick_ms());
    // Ordinary auth completes after discovery in report fixtures; the skip regression completes early.
    let mut auth = auth.clone();
    if let Some(clock) = &mut auth.accounting_clock {
        clock.stamp = schedule::stamp_of_civil(crate::time::DateTime::from(cx.clock.utc_now()).civil());
    }
    auth.done |= billing.dns_proc() == DnsProc::Complete;
    billing.update(cx, &auth, &mut shared.link, Some(&mut shared.dns));
    std::thread::sleep(std::time::Duration::from_millis(1));
}

#[test]
fn background_reports_obey_interval_and_log_count_and_persist_their_own_time() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    sim.tls.push_script(Script {
        reply: http_reply("result=0&requestno=0&fixinterval=1&fixlogcnt=1\r\n"),
        ..Script::default()
    });
    sim.tls.push_script(Script { reply: http_reply("result=0&requestno=0&traceerase=1\r\n"), ..Script::default() });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let auth = link();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &auth, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    let foreground_path = cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log");
    let background_path = cx.backend.fs.map(r"C:\Users\AppUser\temp\last_shime.log");
    let foreground_time = std::fs::read(&foreground_path).expect("foreground completion");
    assert!(!background_path.exists());
    let now = schedule::seconds_of(crate::time::DateTime::from(sim.clock.local_now()).civil());
    let delay = billing.background_reporter.seconds_until(now);
    assert!(delay >= 60);
    sim.clock.advance_ms(u64::from(delay - 1) * 1000);
    for _ in 0..20 {
        frame(&mut billing, &mut cx, &auth, &mut shared);
    }
    assert_eq!(sim.tls.connections().len(), 1);
    sim.clock.advance_ms(1000);
    let started = std::time::Instant::now();
    while !background_path.exists() {
        frame(&mut billing, &mut cx, &auth, &mut shared);
        assert_eq!(billing.error_cell().get(), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }
    for _ in 0..30 {
        frame(&mut billing, &mut cx, &auth, &mut shared);
    }
    let connections = sim.tls.connections();
    assert_eq!(connections.len(), 2);
    let (_, body) = decode(&connections[1].written);
    assert!(body.lines().next().expect("query").contains("&operatingfix=1&"));
    assert!(!body.contains("Shime start") && !body.contains("Auth retry"));
    assert!(sim.keychip.trace_records().is_empty(), "normal BG does not append EraseTD/Auth OK");
    let local = crate::time::DateTime::from(sim.clock.local_now()).civil();
    assert_eq!(
        std::fs::read(&background_path).expect("background completion"),
        format!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02}\r\n",
            local.year, local.month, local.day, local.hour, local.minute, local.second
        )
        .as_bytes()
    );
    assert_eq!(std::fs::read(&foreground_path).expect("foreground unchanged"), foreground_time);
    let delay = billing.background_reporter.seconds_until(schedule::seconds_of(local));
    sim.clock.advance_ms(u64::from(delay + 1) * 1000);
    for _ in 0..50 {
        frame(&mut billing, &mut cx, &auth, &mut shared);
    }
    assert_eq!(sim.tls.connections().len(), 2, "empty log does not meet BG log-count threshold");
    assert_eq!(billing.phase(), Phase::Idle);
}

#[test]
fn skipped_first_report_is_retried_by_background_in_the_auth_role() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let marker = backend.fs.map(r"C:\Users\AppUser\temp\first_ar.conf");
    std::fs::create_dir_all(marker.parent().expect("temp parent")).expect("temp directory");
    std::fs::write(marker, b"").expect("previous first report");
    sim.tls.push_script(Script { reply: http_reply("result=0&requestno=0&traceerase=1\r\n"), ..Script::default() });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let auth = link();
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &auth, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    assert!(sim.tls.connections().is_empty());
    assert!(billing.report_coordination.first_skipped);
    assert_eq!(
        billing
            .background_reporter
            .seconds_until(schedule::seconds_of(crate::time::DateTime::from(sim.clock.local_now()).civil())),
        10
    );
    sim.clock.advance_ms(10_000);
    let path = cx.backend.fs.map(r"C:\Users\AppUser\temp\last_shime.log");
    let started = std::time::Instant::now();
    while !path.exists() {
        frame(&mut billing, &mut cx, &auth, &mut shared);
        assert_eq!(billing.error_cell().get(), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }
    for _ in 0..30 {
        frame(&mut billing, &mut cx, &auth, &mut shared);
    }
    let connections = sim.tls.connections();
    assert_eq!(connections.len(), 1);
    let (_, body) = decode(&connections[0].written);
    assert!(body.contains("&operatingfix=1&"));
    assert!(body.contains("&me=Auth retry"));
    assert!(
        sim.keychip
            .trace_records()
            .iter()
            .any(|record| records::render(record, 0).is_some_and(|line| line.contains("&me=Auth OK")))
    );
    assert!(!billing.report_coordination.first_skipped);
    assert!(!cx.backend.fs.map(r"C:\Users\AppUser\temp\last_pras.log").exists());
}

fn wire_job() -> report::ReportJob {
    report::ReportJob {
        role: report::Role::Foreground,
        first_skipped: false,
        identity: link().identity,
        server: Ipv4Addr::LOCALHOST,
        tenpo: None,
        host: "ib.naominet.jp".into(),
        ca_pem: Some(Vec::new()),
        counters: driver::Counters { play_count: 0, play_limit: 100, near_full: 1, billing_type: 0 },
        records: Vec::new(),
        line_limit: 1,
        mem_repair: 0,
        serial: 0,
    }
}

#[test]
fn each_batch_rereads_rtc_date_validity_and_server_bias() {
    let tls = SimTls::new();
    tls.push_script(Script { reply: http_reply("result=6&requestno=0&waittime=0\r\n"), ..Script::default() });
    tls.push_script(Script { reply: http_reply("result=0&requestno=1\r\n"), ..Script::default() });
    let mut job = wire_job();
    let stamp = link().accounting_clock.expect("clock").stamp;
    job.records = vec![
        records::message_record(&job.identity, stamp, true, "one"),
        records::message_record(&job.identity, stamp, true, "two"),
    ];
    let mut reads = 0;
    let mut session = super::link::ReportLink::new(tls.open());
    let outcome = report::run_report(
        &job,
        &mut session,
        || {
            reads += 1;
            let time = schedule::seconds_of(crate::time::CivilTime {
                year: 2024,
                month: 5,
                day: 14,
                hour: 16,
                minute: 0,
                second: 0,
            });
            let clock = report::ReportClock::from_server(
                time + i64::from(reads - 1),
                reads == 1,
                if reads == 1 { -540 } else { 0 },
            )
            .expect("RTC conversion");
            Ok(report::ReportState { clock, term_valid: false, operating_mode: 1 })
        },
        |_, session| {
            session.close();
            true
        },
    );
    assert_eq!(outcome.status, reporter::ar_status::FINISHED);
    assert_eq!(outcome.acknowledged, 2);
    assert_eq!(reads, 2);
    let connections = tls.connections();
    let (_, first) = decode(&connections[0].written);
    let (_, second) = decode(&connections[1].written);
    assert!(first.contains("&datesync=1&timezone=900&date=20240514070000&"), "{first}");
    assert!(second.contains("&datesync=0&timezone=000&date=20240514160001&"), "{second}");
}

#[test]
fn certificate_date_branch_uses_rtc_sync_term_valid_and_native_mode() {
    for (synced, term_valid, operating_mode, status, term_date_error) in [
        (false, true, 2, 3, false),
        (true, false, 1, 3, true),
        (true, true, 1, -11, false),
        (true, false, 2, -11, false),
    ] {
        let tls = SimTls::new();
        tls.push_script(Script { connect_error: Some(backend::tls::TlsError::CertificateDate), ..Script::default() });
        let mut session = super::link::ReportLink::new(tls.open());
        let mut clock = link().accounting_clock.expect("clock");
        clock.synced = synced;
        let outcome = report::run_report(
            &wire_job(),
            &mut session,
            || Ok(report::ReportState { clock, term_valid, operating_mode }),
            |_, _| panic!("date error cannot wait"),
        );
        assert_eq!((outcome.status, outcome.term_date_error), (status, term_date_error));
        assert_eq!(outcome.messages, if status == 3 { vec!["error auth term"] } else { Vec::new() });
    }
    let tls = SimTls::new();
    tls.push_script(Script { connect_error: Some(backend::tls::TlsError::CertificateDate), ..Script::default() });
    let mut session = super::link::ReportLink::new(tls.open());
    let mut reads = 0;
    let outcome = report::run_report(
        &wire_job(),
        &mut session,
        || {
            reads += 1;
            if reads == 1 {
                Ok(report::ReportState {
                    clock: link().accounting_clock.expect("clock"),
                    term_valid: false,
                    operating_mode: 1,
                })
            } else {
                Err(-9)
            }
        },
        |_, _| panic!("date error cannot wait"),
    );
    assert_eq!(outcome.status, -801);
    assert!(outcome.messages.is_empty());
}

#[test]
fn synchronization_clock_jumps_recalculate_the_foreground_deadline() {
    let root = tempfile::tempdir().expect("temp dir");
    let (mut backend, sim) = SimBackend::new(root.path());
    let settings = backend.fs.map(r"C:\Users\AppUser\temp\alib.conf");
    std::fs::create_dir_all(settings.parent().expect("temp parent")).expect("temp directory");
    std::fs::write(settings, b"accounting-report.start-time=0700\r\naccounting-report.delay-time=0\r\n")
        .expect("settings");
    sim.tls.push_script(Script { reply: http_reply("result=0&requestno=0\r\n"), ..Script::default() });
    let mut config = AmConfig::default();
    config.allnet_accounting.mode = 1;
    let mut events = EventQueue::default();
    let mut billing = Billing::default();
    let mut auth = link();
    auth.rtc_synced = false;
    auth.accounting_clock.as_mut().expect("clock").synced = false;
    let nvram = crate::nvram::NvramContext::new();
    let mut cx = Cx { backend: &mut backend, clock: &sim.clock, events: &mut events, config: &config, nvram: &nvram };
    let mut shared = ready_shared(&mut cx);
    billing.initialize(&mut cx);
    billing.set_credit_configuration([0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    settle(&mut billing, &mut cx, &auth, &mut shared);
    assert_eq!(billing.phase(), Phase::Idle);
    sim.clock.advance_ms(2 * 86_400_000);
    auth.rtc_synced = true;
    auth.accounting_clock.as_mut().expect("clock").synced = true;
    frame(&mut billing, &mut cx, &auth, &mut shared);
    let now = crate::time::DateTime::from(sim.clock.local_now()).civil();
    assert_eq!(
        i64::from(billing.reporter.seconds_until(schedule::seconds_of(now))),
        schedule::next_fg_time(now, 7, 0, 0).expect("schedule") - schedule::seconds_of(now)
    );
    assert_eq!(sim.tls.connections().len(), 1, "forward sync jump reschedules rather than uploading overdue FG");
    let backwards = backend::mock::SimClock::with_wall_times(
        backend::WallTime { year: 2024, month: 5, day: 14, hour: 14, minute: 0, second: 0 },
        backend::WallTime { year: 2024, month: 5, day: 14, hour: 5, minute: 0, second: 0 },
    );
    cx.clock = &backwards;
    auth.rtc_synced = false;
    auth.accounting_clock.as_mut().expect("clock").synced = false;
    frame(&mut billing, &mut cx, &auth, &mut shared);
    let now = crate::time::DateTime::from(backwards.local_now()).civil();
    assert_eq!(
        i64::from(billing.reporter.seconds_until(schedule::seconds_of(now))),
        schedule::next_fg_time(now, 7, 0, 0).expect("schedule") - schedule::seconds_of(now)
    );
    assert_eq!(sim.tls.connections().len(), 1);
}
