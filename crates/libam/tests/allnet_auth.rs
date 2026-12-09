//! A complete ALL.Net authentication (Auth 1.0 over a broadband line) against the simulated server, seen through
//! the `AuthPort` (`spec/libam/allnet.md` parts 3 to 5).

use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::Arc;

use backend::Clock;
use backend::mock::tls::{Responder, Script};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use libam::Libam;
use libam::allnet::AuthPort;
use libam::config::{AllnetAuthConfig, WideStr};
use libam::interface::{AmInterface, CabinetAppConfig, LibamEvent, LibamwConfig};
use libam::mock::{SIMULATED_RESOURCE_PATH, SimBackend};
use tempfile::TempDir;

const TENPO: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);

struct Cabinet {
    interface: Box<dyn AmInterface>,
    auth: Box<dyn AuthPort>,
    sim: SimBackend,
    accounting_mode: u32,
    _root: TempDir,
}

impl Cabinet {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let (backend, sim) = SimBackend::new(root.path());
        // These fixtures exercise ordinary LAN discovery; the default simulated cabinet is title mode.
        sim.keychip.set_property("systemFlag", backend::keychip::Property::Dword(0x24));
        let libam = Libam::new(backend);
        Self { interface: libam.interface(), auth: libam.auth(), sim, accounting_mode: 0, _root: root }
    }

    fn start(&mut self, config: &AllnetAuthConfig) {
        self.interface.initialize(&LibamwConfig::default()).expect("initialize");
        for _ in 0..20 {
            let events = self.interface.execute();
            if events.iter().any(|event| matches!(event, LibamEvent::LoadCabinetType(_))) {
                break;
            }
        }
        let mut app = CabinetAppConfig::default();
        app.am.common.resource.resource_path = WideStr::new(SIMULATED_RESOURCE_PATH).expect("resource path");
        app.am.common.resource.language = WideStr::new("en").expect("language");
        app.am.allnet_auth = config.clone();
        app.am.allnet_accounting.mode = self.accounting_mode;
        if self.accounting_mode != 0 {
            app.am.common.max_player = 1;
        }
        self.interface.load_cabinet_type_result(true, app);
    }

    /// One 200 ms frame. The auth DNS, ICMP and transport work runs on real worker threads while the simulated
    /// clock jumps ahead, so each frame also gives those workers real time; otherwise a loaded test run can expire
    /// simulated stage deadlines before a worker has even been scheduled.
    fn frame(&mut self) {
        self.interface.execute();
        self.sim.clock.advance_ms(200);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }

    /// Runs frames of 200 ms until the authentication is good.
    fn run_until_good(&mut self) {
        let mut fatal = None;
        for _ in 0..400 {
            for event in self.interface.execute() {
                if let LibamEvent::FatalError(error) = event
                    && error.number != 0
                {
                    fatal = Some(error.number);
                }
            }
            if !self.auth.is_good() {
                self.sim.clock.advance_ms(200);
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
            if self.auth.is_good() {
                return;
            }
        }
        panic!(
            "authentication did not finish: fatal={fatal:?}, line={}, dns={:?}, tls={:?}",
            self.auth.line_mask(),
            self.sim.dns.resolved(),
            self.sim.tls.connections()
        );
    }
}

/// The text of a power-on request: the compressed body behind the header.
fn request_text(request: &[u8]) -> (String, String) {
    let split = request.windows(4).position(|window| window == b"\r\n\r\n").expect("header end");
    let header = String::from_utf8_lossy(&request[..split]).into_owned();
    let body = std::str::from_utf8(&request[split + 4..]).expect("base64 body");
    let packed = STANDARD.decode(body).expect("base64");
    let mut text = String::new();
    ZlibDecoder::new(packed.as_slice()).read_to_string(&mut text).expect("zlib");
    (header, text)
}

/// The server's answer: echoes the request token, UTC 07:00 in the zone +0900.
fn answer(request: &[u8]) -> Vec<u8> {
    let (_, text) = request_text(request);
    let token = text.split('&').find_map(|pair| pair.strip_prefix("token=")).expect("token").trim_end();
    let body = format!(
        "stat=1&uri=http://naominet.jp/&host=naominet.jp&place_id=1234&name=Test%20Shop%F0%9F%90%A7&nickname=Shop%23Second&region0=-7\
         &region_name0=Tokyo&region_name1=&region_name2=&region_name3=&country=JPN&allnet_id=4294967295\
         &client_timezone=+0900&utc_time=2024-05-14T07:00:00Z&setting=&res_ver=3&token={token}&\r\n"
    );
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body.as_bytes()).expect("deflate");
    let packed = STANDARD.encode(encoder.finish().expect("deflate"));
    format!("HTTP/1.0 200 OK\r\nPragma: DFI\r\nContent-Length: {}\r\n\r\n{packed}\r\n", packed.len() + 2).into_bytes()
}

#[test]
fn power_on_exchange_authenticates_and_publishes_the_answer() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("bbrouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
    cabinet.sim.dns.set_host("dslrouter.loc", Some(TENPO));
    cabinet.sim.icmp.set_hops(TENPO, Some(2));
    cabinet.sim.adapters.set_local(Ipv4Addr::new(192, 168, 1, 10));
    cabinet.sim.tls.push_script(Script { responder: Some(Responder(Arc::new(answer))), ..Script::default() });

    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
    assert!(!cabinet.auth.is_good(), "nothing is authenticated before the first frames");
    cabinet.run_until_good();

    assert!(!cabinet.sim.dns.resolved().iter().any(|name| name == "dslrouter.loc"), "bbrouter success skips DSL");
    assert!(cabinet.sim.icmp.traced().contains(&Ipv4Addr::new(192, 168, 0, 1)), "gateway is traced before auth");
    let connections = cabinet.sim.tls.connections();
    assert_eq!(connections.len(), 1, "one power-on connection: {connections:?}");
    let connection = &connections[0];
    assert_eq!((connection.addr, connection.port, connection.tls), (SERVER, 80, false));
    let (header, text) = request_text(&connection.written);
    assert!(header.starts_with("POST /sys/servlet/PowerOn HTTP/1.0\r\n"), "header: {header}");
    assert!(header.contains("\r\nPragma: DFI\r\n") && header.contains("Host: naominet.jp\r\n"), "header: {header}");
    let (query, token) = text.rsplit_once("&token=").expect("token field");
    // The identity is the simulated keychip (game id `SDAA`, id `A63E-01E12345678`) as the flow publishes it;
    // the application image gives no version.
    assert_eq!(
        query,
        "game_id=SDAA&ver=0.00&serial=A63E01E1234&ip=10.1.0.1&firm_ver=60001&boot_ver=0000&encode=UTF-8&format_ver=3&hops=2"
    );
    assert!(token.trim_end().parse::<u32>().is_ok(), "numeric token: {token:?}");

    assert!(cabinet.auth.is_good());
    assert_eq!(cabinet.auth.line_mask(), 2, "broadband line");
    let location = cabinet.auth.location().expect("location");
    assert_eq!(location.id, 0x1234);
    assert!(location.develop, "the allnet_id sign bit marks development locations");
    assert_eq!(location.region_code, -7);
    for (index, expected) in ["Shop", "Second"].into_iter().enumerate() {
        let nickname = location.nicknames[index].expect("nickname line");
        let end = nickname.iter().position(|&unit| unit == 0).expect("terminator");
        assert_eq!(String::from_utf16(&nickname[..end]).expect("strict UTF-16"), expected);
    }
    let name: Vec<u16> = location.name.expect("shop name").iter().copied().take_while(|&unit| unit != 0).collect();
    assert_eq!(String::from_utf16(&name).expect("strict UTF-16"), "Test Shop🐧");
    let time = cabinet.auth.time().expect("authentication time");
    assert!(time.valid);
    assert_eq!(
        time.to_datetime(),
        Some(libam::time::DateTime(
            libam::time::DateTime::from(cabinet.sim.clock.local_now()).0 / 1_000_000 * 1_000_000
        ))
    );
    assert!(cabinet.auth.text().is_none(), "Auth 1.0 has no auth_data text");
}

#[test]
fn rejected_wan_addresses_retry_until_an_accepted_answer() {
    for rejected in [Ipv4Addr::new(0, 1, 2, 3), Ipv4Addr::LOCALHOST, Ipv4Addr::new(240, 1, 2, 3)] {
        let mut cabinet = Cabinet::new();
        cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
        cabinet.sim.dns.set_host("bbrouter.loc", Some(TENPO));
        cabinet.sim.dns.set_host("naominet.jp", Some(rejected));
        cabinet.sim.icmp.set_hops(TENPO, Some(2));
        cabinet.sim.tls.push_script(Script { responder: Some(Responder(Arc::new(answer))), ..Script::default() });
        cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
        for _ in 0..300 {
            cabinet.frame();
        }
        assert!(cabinet.sim.dns.resolved().iter().any(|name| name == "naominet.jp"), "WAN resolve was reached");
        assert!(cabinet.sim.tls.connections().is_empty(), "rejected {rejected} must never receive power-on");
        cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
        cabinet.run_until_good();
        assert_eq!(cabinet.sim.tls.connections()[0].addr, SERVER);
    }
}

#[test]
fn broadband_success_with_a_different_address_still_skips_dsl() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("bbrouter.loc", Some(Ipv4Addr::new(10, 1, 0, 2)));
    cabinet.sim.dns.set_host("dslrouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
    cabinet.sim.icmp.set_hops(TENPO, Some(2));
    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2 | 8, ..AllnetAuthConfig::default() });
    for _ in 0..300 {
        cabinet.frame();
    }
    assert!(cabinet.sim.icmp.traced().contains(&TENPO), "LAN classification and router tracing were reached");
    assert_eq!(cabinet.auth.line_mask(), 0, "the facade omits the unsupported tenporouter-only bit1");
    assert!(!cabinet.sim.dns.resolved().iter().any(|name| name == "dslrouter.loc"));
    assert!(cabinet.sim.tls.connections().is_empty(), "unsupported line1 must remain offline");
}

#[test]
fn absent_route_delays_gateway_then_proceeds_after_the_bounded_wait() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.adapters.set_route_ready(false);
    cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("bbrouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
    cabinet.sim.icmp.set_hops(TENPO, Some(2));
    cabinet.sim.tls.push_script(Script { responder: Some(Responder(Arc::new(answer))), ..Script::default() });
    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
    for _ in 0..50 {
        cabinet.frame();
    }
    assert!(!cabinet.sim.icmp.traced().contains(&Ipv4Addr::new(192, 168, 0, 1)), "route wait precedes gateway ICMP");
    assert!(cabinet.sim.tls.connections().is_empty());
    cabinet.run_until_good();
    assert!(
        cabinet.sim.icmp.traced().contains(&Ipv4Addr::new(192, 168, 0, 1)),
        "20-second timeout still probes gateway"
    );
}

#[test]
fn renewal_with_unknown_hops_retraces_before_regenerating_power_on() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("bbrouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
    cabinet.sim.icmp.set_hops(TENPO, None);
    for _ in 0..2 {
        cabinet.sim.tls.push_script(Script { responder: Some(Responder(Arc::new(answer))), ..Script::default() });
    }
    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
    cabinet.run_until_good();
    let first = cabinet.sim.tls.connections();
    assert!(request_text(&first[0].written).1.contains("&hops=0&"));
    cabinet.sim.icmp.set_hops(TENPO, Some(3));
    cabinet.sim.clock.advance_ms(86_400_000);
    for _ in 0..400 {
        cabinet.frame();
        let connections = cabinet.sim.tls.connections();
        if connections.len() == 2 && connections[1].written.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let (_, text) = request_text(&connections[1].written);
            assert!(text.contains("&hops=3&"), "renewed request: {text}");
            return;
        }
    }
    panic!("renewed power-on was not sent");
}

#[test]
fn incomplete_http_answer_does_not_authenticate_or_publish_metadata() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("bbrouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
    cabinet.sim.icmp.set_hops(TENPO, Some(2));
    cabinet.sim.adapters.set_local(Ipv4Addr::new(192, 168, 1, 10));
    cabinet.sim.tls.push_script(Script {
        responder: Some(Responder(Arc::new(|request| {
            let raw = answer(request);
            let split = raw.windows(4).position(|part| part == b"\r\n\r\n").expect("HTTP separator");
            let body = &raw[split + 4..];
            let mut reply = format!(
                "HTTP/1.0 200 OK\r\nPragma: DFI\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\n\r\n",
                body.len() + 1
            )
            .into_bytes();
            reply.extend_from_slice(body);
            reply
        }))),
        ..Script::default()
    });
    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
    for _ in 0..400 {
        cabinet.frame();
    }
    assert!(!cabinet.auth.is_good(), "an EOF before Content-Length must not authenticate");
    assert!(cabinet.auth.location().is_none());
    assert_eq!(cabinet.sim.tls.connections().len(), 1, "one rejected truncated answer");
}

#[test]
fn receive_timeout_retries_the_exact_cached_power_on_request() {
    let mut cabinet = Cabinet::new();
    cabinet.sim.dns.set_host("tenporouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("bbrouter.loc", Some(TENPO));
    cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
    cabinet.sim.icmp.set_hops(TENPO, Some(2));
    cabinet.sim.adapters.set_local(Ipv4Addr::new(192, 168, 1, 10));
    cabinet.sim.tls.push_script(Script { read_error: Some(backend::tls::TlsError::Timeout), ..Script::default() });
    cabinet.sim.tls.push_script(Script { responder: Some(Responder(Arc::new(answer))), ..Script::default() });
    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
    for _ in 0..400 {
        cabinet.frame();
    }
    assert!(!cabinet.auth.is_good(), "a timed-out exchange must not authenticate");
    assert!(cabinet.auth.location().is_none());
    assert_eq!(cabinet.sim.tls.connections().len(), 1, "first power-on exchange completed before retry wait");
    cabinet.sim.clock.advance_ms(400_000);
    cabinet.run_until_good();
    let connections = cabinet.sim.tls.connections();
    assert_eq!(connections.len(), 2, "one timed-out answer and one retry");
    assert!(!connections[0].written.is_empty());
    assert_eq!(connections[0].written, connections[1].written, "cached power-on/token bytes survive a retry");
    assert!(cabinet.auth.is_good());
}

#[test]
fn title_activation_rewrites_the_exact_exclusive_trust_file() {
    use backend::Fs;
    use backend::mock::fs::SimFs;
    use libam::allnet::abex::{Mode, Session};
    use libam::allnet::client::Abex;
    use sha2::{Digest, Sha256};

    let root = tempfile::tempdir().expect("temporary directory");
    let fs = SimFs::new(root.path());
    let session = Session {
        mode: Mode::Title,
        game_id: "TEST".to_owned(),
        version: "1.00".to_owned(),
        serial: "A69E01A0000".to_owned(),
        client_ip: TENPO,
        server_ip: SERVER,
        server_ip2: SERVER,
        hops: 1,
        auth_data: None,
        encode: "UTF-8",
    };
    let mut client = Abex::default();
    client.init(session.clone(), 1, 0, 0).expect("title initialization");
    client.stage_title_certificate(&fs);
    let path = fs.map(r"C:\Users\AppUser\temp\server.crt");
    let certificate = std::fs::read(&path).expect("title trust file");
    assert_eq!(certificate.len(), 787);
    assert_eq!(certificate.last(), Some(&0));
    let pem = std::str::from_utf8(&certificate[..786]).expect("embedded PEM");
    let encoded: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    let der = STANDARD.decode(encoded).expect("embedded certificate DER");
    assert_eq!(
        &Sha256::digest(der)[..],
        &[
            0x72, 0x00, 0x36, 0x7d, 0x92, 0xad, 0xb7, 0xd2, 0xdc, 0x5a, 0x80, 0x55, 0x25, 0x48, 0xf2, 0x1f, 0x14, 0xef,
            0x32, 0xdf, 0x90, 0xd3, 0xbf, 0x0c, 0x6e, 0x82, 0xee, 0xf0, 0xf3, 0x76, 0x77, 0xc1
        ]
    );
    std::fs::write(&path, b"stale certificate").expect("stale trust file");
    client.init(session, 1, 0, 0).expect("title re-initialization");
    client.stage_title_certificate(&fs);
    assert_eq!(std::fs::read(path).expect("rewritten title trust file"), certificate);
}

/// A network-boundary session whose reads wait for the peer's next bytes, including an explicit EOF.
struct ChannelSession(std::sync::mpsc::Receiver<Vec<u8>>);

impl backend::tls::AllnetTls for ChannelSession {
    fn connect(
        &mut self,
        _: Ipv4Addr,
        _: u16,
        _: backend::tls::TlsOptions<'_>,
        _: std::time::Duration,
    ) -> Result<(), backend::tls::TlsError> {
        Ok(())
    }

    fn connect_plain(&mut self, _: Ipv4Addr, _: u16, _: std::time::Duration) -> Result<(), backend::tls::TlsError> {
        Ok(())
    }

    fn set_io_timeout(&mut self, timeout: std::time::Duration) -> Result<(), backend::tls::TlsError> {
        if timeout.is_zero() {
            return Err(backend::tls::TlsError::Timeout);
        }
        Ok(())
    }

    fn write(&mut self, _: &[u8]) -> Result<(), backend::tls::TlsError> {
        Ok(())
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, backend::tls::TlsError> {
        let Ok(bytes) = self.0.recv() else { return Ok(0) };
        assert!(bytes.len() <= out.len(), "fixture chunk capacity");
        out[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }

    fn peer_chain(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn trust_anchors(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn trust_store(&self) -> Option<Arc<openssl::x509::store::X509Store>> {
        None
    }

    fn close(&mut self) {}
}

fn channel_exchange() -> (libam::allnet::exchange::Exchange, std::sync::mpsc::Sender<Vec<u8>>) {
    use libam::allnet::exchange::{Exchange, Target};
    let (sender, receiver) = std::sync::mpsc::channel();
    let target = Target { addr: SERVER, port: 80, tls: false, server_name: String::new(), ca: None, ocsp: false };
    let mut exchange = Exchange::new(&backend::Threads, Box::new(ChannelSession(receiver)), target, Vec::new());
    for _ in 0..2 {
        assert!(matches!(poll_exchange(&mut exchange, 0), libam::allnet::exchange::Poll::Advanced));
    }
    (exchange, sender)
}

fn poll_exchange(exchange: &mut libam::allnet::exchange::Exchange, tick: u64) -> libam::allnet::exchange::Poll {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let result = exchange.step(tick);
        if !matches!(result, libam::allnet::exchange::Poll::Pending) {
            return result;
        }
        assert!(std::time::Instant::now() < deadline, "worker must make progress");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[test]
fn framed_http_completes_before_eof_only_without_connection_close() {
    use libam::allnet::exchange::{Poll, parse_http};
    for (header, body, requires_eof) in [
        ("Content-Length: 3\r\n", "abc", false),
        ("Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\n\r\n", false),
        ("Connection: Close\r\nContent-Length: 3\r\n", "abc", true),
        ("Connection: Close\r\nTransfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\n\r\n", true),
        ("", "abc", true),
    ] {
        let (mut exchange, peer) = channel_exchange();
        assert!(matches!(exchange.step(10), Poll::Pending), "read submission cannot wait for the peer");
        assert!(matches!(exchange.step(10), Poll::Pending), "pending read cannot block the next frame");
        peer.send(format!("HTTP/1.1 200 OK\r\n{header}\r\n{body}").into_bytes()).expect("peer response");
        if requires_eof {
            for _ in 0..20 {
                assert!(matches!(exchange.step(10), Poll::Pending), "{header:?} still requires EOF");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            drop(peer);
        }
        let Poll::Done(raw) = poll_exchange(&mut exchange, 10) else { panic!("framed reply must finish") };
        assert_eq!(parse_http(&raw).expect("native HTTP answer").body, b"abc");
        exchange.close();
    }
}

#[test]
fn partial_http_reads_do_not_extend_the_receive_stage_deadline() {
    use libam::allnet::exchange::Poll;
    let (mut exchange, peer) = channel_exchange();
    assert!(matches!(exchange.step(100), Poll::Pending));
    peer.send(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na".to_vec()).expect("first body byte");
    for _ in 0..20 {
        assert!(matches!(exchange.step(30_100), Poll::Pending));
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    peer.send(b"b".to_vec()).expect("slow trickle");
    for _ in 0..20 {
        assert!(matches!(exchange.step(60_100), Poll::Pending), "the exact deadline remains pending");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(matches!(exchange.step(60_101), Poll::Failed(backend::tls::TlsError::Timeout)));
    drop(peer);
}

#[test]
fn auth_dns_worker_preserves_ticket_backoff_jitter_lifetime_and_tick_wrap() {
    use backend::dns::{DnsTickets, TicketResult};
    use std::sync::{Mutex, mpsc};
    use std::time::{Duration, Instant};

    // The controlled resolver is the network boundary. It cannot finish until the test replies,
    // so a blocking frame lookup would deadlock before the first request can be observed.
    #[derive(Debug)]
    struct Resolver {
        requests: mpsc::Sender<String>,
        replies: Mutex<mpsc::Receiver<Option<Ipv4Addr>>>,
    }
    impl backend::Dns for Resolver {
        fn lookup_a(&self, host: &str, _: Option<Duration>) -> Option<Ipv4Addr> {
            self.requests.send(host.to_owned()).expect("record query");
            self.replies.lock().expect("resolver lock").recv().expect("controlled reply")
        }
    }
    fn drain_failure(dns: &mut DnsTickets, replies: &mpsc::Sender<Option<Ipv4Addr>>, tick: u64) {
        replies.send(None).expect("failed network reply");
        // A following literal completes on the same worker without adding another network lookup.
        // Its result proves the earlier completion has reached the frame, with no sleep-based race.
        let fence = dns.queue("10.1.0.2", tick, 0).expect("completion fence");
        let deadline = Instant::now() + Duration::from_secs(2);
        while dns.result(fence) == TicketResult::Pending {
            dns.update(tick);
            assert!(Instant::now() < deadline, "worker completion");
            std::thread::yield_now();
        }
        assert_eq!(dns.result(fence), TicketResult::Address(Ipv4Addr::new(10, 1, 0, 2)));
        dns.release(fence);
    }

    let (record, requests) = mpsc::channel();
    let (replies, response) = mpsc::channel();
    let resolver = Arc::new(Resolver { requests: record, replies: Mutex::new(response) });
    let mut dns = DnsTickets::new(&backend::Threads, resolver, b"AAAAAAA1234").expect("worker");
    let mut tick = u64::from(u32::MAX) - 1000;
    let ticket = dns.queue("failed.loc", tick, -1).expect("unlimited ticket");
    dns.update(tick);
    assert_eq!(requests.recv_timeout(Duration::from_secs(2)).expect("initial attempt"), "failed.loc");
    drain_failure(&mut dns, &replies, tick);
    for delay in [60_000 + 6 * 1234, 120_000, 240_000, 480_000, 900_000, 900_000] {
        tick += delay;
        dns.update(tick);
        assert!(matches!(requests.try_recv(), Err(mpsc::TryRecvError::Empty)), "strict deadline does not retry");
        assert_eq!(dns.result(ticket), TicketResult::Pending);
        tick += 1;
        dns.update(tick);
        assert_eq!(requests.recv_timeout(Duration::from_secs(2)).expect("scheduled retry"), "failed.loc");
        drain_failure(&mut dns, &replies, tick);
    }
    dns.release(ticket);

    for lifetime in [0, 10_000] {
        let ticket = dns.queue("one.loc", tick, lifetime).expect("finite ticket");
        dns.update(tick);
        assert_eq!(requests.recv_timeout(Duration::from_secs(2)).expect("finite initial attempt"), "one.loc");
        drain_failure(&mut dns, &replies, tick);
        tick += 10_001;
        dns.update(tick);
        assert_eq!(dns.result(ticket), TicketResult::Timeout);
        dns.release(ticket);
    }
    tick += 1_000_000;
    dns.update(tick);
    assert!(matches!(requests.try_recv(), Err(mpsc::TryRecvError::Empty)), "expired/released tickets never retry");
}

#[test]
fn mapped_allnet_test_file_injects_the_native_network_error_before_dns() {
    use backend::Fs as _;
    let mut cabinet = Cabinet::new();
    let resource = cabinet.sim.root.join("r/res/error.en.json");
    let mut errors: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&resource).expect("seeded error resource")).expect("error table");
    errors.push(serde_json::json!({
        "number": 8001, "sub": 0, "reset": "shutdown", "message": "Network link error", "tag": ""
    }));
    std::fs::write(resource, serde_json::to_vec(&errors).expect("expanded error table")).expect("error resource");
    let path = backend::mock::SimFs::new(cabinet.sim.root.clone()).map(r"d:\alw_test.txt");
    std::fs::create_dir_all(path.parent().expect("mapped parent")).expect("test file directory");
    std::fs::write(&path, b"service prefix error=8001 trailing text\r\n").expect("service test input");
    cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
    let mut injected = false;
    for _ in 0..300 {
        for event in cabinet.interface.execute() {
            if let LibamEvent::FatalError(error) = event
                && error.number != 0
            {
                assert_eq!(error.number, 8001);
                injected = true;
            }
        }
        cabinet.sim.clock.advance_ms(200);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(injected, "the mapped optional file must change the published error");
    assert!(cabinet.sim.dns.resolved().is_empty(), "fatal LinkUp suppresses subsequent vendor DNS frames");
    assert!(cabinet.sim.tls.connections().is_empty());
}

#[test]
fn title_location_and_authentication_clock_records_reach_accounting_in_order() {
    for (location, tenpo) in [("0xa010203", "10.1.2.3"), ("not-an-address", "255.255.255.255")] {
        let mut cabinet = Cabinet::new();
        cabinet.accounting_mode = 1;
        cabinet.sim.keychip.set_property("systemFlag", backend::keychip::Property::Dword(0x34));
        cabinet.sim.keychip.set_latency(2);
        cabinet.sim.dns.set_host("at.sys-all.net", Some(SERVER));
        cabinet.sim.dns.set_host("naominet.jp", Some(SERVER));
        let accounting_server = Ipv4Addr::new(10, 9, 8, 7);
        cabinet.sim.dns.set_host("ib.naominet.jp", Some(accounting_server));
        cabinet.sim.tls.push_script(Script {
            responder: Some(Responder(Arc::new(move |request| {
                let split = request.windows(4).position(|bytes| bytes == b"\r\n\r\n").expect("title header");
                let text = std::str::from_utf8(&request[split + 4..]).expect("plain title body");
                let token = text.split('&').find_map(|pair| pair.strip_prefix("token=")).expect("token").trim_end();
                let body = format!(
                    "result=1&title_uri=http://title/&title_host=title&place_id=1234&allnet_id=1&location_ip={location}\
                     &client_timezone=+0900&utc_time=2024-05-14T07:00:00Z&res_ver=5&token={token}&\r\n"
                );
                format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
            }))),
            ..Script::default()
        });
        let report_reply = "result=0&requestno=0&traceerase=0&waittime=0\r\n";
        cabinet.sim.tls.push_script(Script {
            reply: format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{report_reply}", report_reply.len())
                .into_bytes(),
            ..Script::default()
        });
        cabinet.start(&AllnetAuthConfig { enable: true, support_line: 2, ..AllnetAuthConfig::default() });
        cabinet.run_until_good();
        for _ in 0..800 {
            cabinet.frame();
            if cabinet.sim.keychip.trace_records().iter().any(|record| &record[7..18] == b"Sys Auth OK") {
                break;
            }
        }
        let log = cabinet.sim.keychip.trace_records();
        let messages: Vec<String> = log
            .iter()
            .filter(|record| record[0] & 0x7F == 1)
            .map(|record| String::from_utf8_lossy(&record[7..39]).trim_end().to_owned())
            .collect();
        // Queued messages wait during the report; its acknowledged prefix may already be logically erased.
        for _ in 0..800 {
            cabinet.frame();
        }
        let connections = cabinet.sim.tls.connections();
        assert_eq!(connections[0].addr, SERVER);
        let report = connections.iter().find(|connection| connection.addr == accounting_server);
        assert!(report.is_some(), "inet_addr({location})={tenpo} is published without validation");
        if let Some(report) = report {
            let split = report.written.windows(4).position(|bytes| bytes == b"\r\n\r\n").expect("accounting header");
            let mut body = String::new();
            flate2::read::DeflateDecoder::new(&report.written[split + 4..])
                .read_to_string(&mut body)
                .expect("accounting deflate");
            assert!(body.contains(&format!("&tenpoip={tenpo}&")), "title venue reaches report: {body}");
            let records: Vec<_> =
                body.lines().filter(|line| line.contains("&me=Clock ") || line.contains("&me=Sys Auth OK")).collect();
            let persisted: Vec<_> = messages
                .iter()
                .filter(|message| message.starts_with("Clock ") || message.as_str() == "Sys Auth OK")
                .collect();
            assert_eq!(records.len() + persisted.len(), 3, "each auth record is uploaded or remains queued: {body}");
            let order: Vec<_> = records
                .iter()
                .map(|record| record.contains("&me=Sys Auth OK"))
                .chain(persisted.iter().map(|message| message.as_str() == "Sys Auth OK"))
                .collect();
            assert_eq!(order, [false, false, true], "two RTC records precede system authentication");
            assert!(
                records.iter().all(|record| record.contains("&me=Clock ")),
                "the busy reporter defers the remaining auth FIFO: {body}"
            );
        }
    }
}
