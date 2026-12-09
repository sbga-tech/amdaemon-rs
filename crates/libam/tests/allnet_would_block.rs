use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use backend::mock::fs::SimFs;
use backend::mock::tls::{Responder, Script, SimConnection, SimTls};
use backend::tls::{AllnetTls, TlsError, TlsOptions, TlsProvider, TrustStore, VerificationTime};
use backend::{Handle, Step, Task, Turn, Worker, Workers};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use libam::allnet::abex::{Mode, Response, Session};
use libam::allnet::client::{Abex, Pump, stat};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
const EPOCH: i64 = 1_715_644_800;
const FRAME: u64 = 10;
const LIMIT: u64 = 80_000;

fn session() -> Session {
    Session {
        mode: Mode::Plain,
        game_id: "SDAA".to_owned(),
        version: "1.00".to_owned(),
        serial: "A63E01E1234".to_owned(),
        client_ip: CLIENT,
        server_ip: SERVER,
        server_ip2: SERVER,
        hops: 2,
        auth_data: None,
        encode: "UTF-8",
    }
}

fn answer(request: &[u8]) -> Vec<u8> {
    let split = request.windows(4).position(|window| window == b"\r\n\r\n").expect("header end");
    let body = if request.starts_with(b"POST /sys/servlet/DownloadOrder") {
        "stat=1&uri=http://naominet.jp/title/&\r\n".to_owned()
    } else {
        let packed = STANDARD
            .decode(std::str::from_utf8(&request[split + 4..]).expect("base64 body").trim_end())
            .expect("base64");
        let mut text = String::new();
        ZlibDecoder::new(packed.as_slice()).read_to_string(&mut text).expect("zlib body");
        let token = text.split('&').find_map(|pair| pair.strip_prefix("token=")).expect("token").trim_end();
        format!(
            "stat=1&uri=http://naominet.jp/&host=naominet.jp&place_id=1234&name=Test%20Shop&nickname=Shop&region0=-7\
             &region_name0=Tokyo&region_name1=&region_name2=&region_name3=&country=JPN&allnet_id=1\
             &client_timezone=+0900&utc_time=2024-05-14T07:00:00Z&setting=&res_ver=3&token={token}&\r\n"
        )
    };
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body.as_bytes()).expect("deflate");
    let packed = STANDARD.encode(encoder.finish().expect("deflate"));
    format!("HTTP/1.0 200 OK\r\nPragma: DFI\r\nContent-Length: {}\r\n\r\n{packed}\r\n", packed.len() + 2).into_bytes()
}

#[derive(Debug, Clone, Copy)]
enum Pace {
    Slow(u32),
    Silent,
}

struct Waiting {
    inner: Box<dyn AllnetTls>,
    pace: Pace,
    left: u32,
    answered: Arc<AtomicUsize>,
}

impl Waiting {
    fn ready(&mut self, read: bool) -> Result<(), TlsError> {
        if self.left > 0 || (read && matches!(self.pace, Pace::Silent)) {
            self.left = self.left.saturating_sub(1);
            self.answered.fetch_add(1, Ordering::Relaxed);
            return Err(TlsError::WouldBlock);
        }
        self.left = match self.pace {
            Pace::Slow(stalls) => stalls,
            Pace::Silent => 0,
        };
        Ok(())
    }
}

impl AllnetTls for Waiting {
    fn connect(
        &mut self,
        addr: Ipv4Addr,
        port: u16,
        options: TlsOptions<'_>,
        timeout: Duration,
    ) -> Result<(), TlsError> {
        self.ready(false)?;
        self.inner.connect(addr, port, options, timeout)
    }

    fn connect_plain(&mut self, addr: Ipv4Addr, port: u16, timeout: Duration) -> Result<(), TlsError> {
        self.ready(false)?;
        self.inner.connect_plain(addr, port, timeout)
    }

    fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), TlsError> {
        self.inner.set_io_timeout(timeout)
    }

    fn write(&mut self, data: &[u8]) -> Result<(), TlsError> {
        self.ready(false)?;
        self.inner.write(data)
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        self.ready(true)?;
        self.inner.read(buf)
    }

    fn peer_chain(&self) -> Vec<Vec<u8>> {
        self.inner.peer_chain()
    }

    fn trust_anchors(&self) -> Vec<Vec<u8>> {
        self.inner.trust_anchors()
    }

    fn trust_store(&self) -> Option<Arc<TrustStore>> {
        self.inner.trust_store()
    }

    fn close(&mut self) {
        self.inner.close();
    }
}

struct Provider {
    sim: SimTls,
    pace: Pace,
    answered: Arc<AtomicUsize>,
}

impl TlsProvider for Provider {
    fn open(&self) -> Box<dyn AllnetTls> {
        let left = match self.pace {
            Pace::Slow(stalls) => stalls,
            Pace::Silent => 0,
        };
        Box::new(Waiting { inner: self.sim.open(), pace: self.pace, left, answered: Arc::clone(&self.answered) })
    }

    fn trust_anchors(&self) -> Option<Vec<Vec<u8>>> {
        self.sim.trust_anchors()
    }

    fn verification_time(&self) -> Arc<dyn VerificationTime> {
        self.sim.verification_time()
    }

    fn set_verification_time(&mut self, source: Arc<dyn VerificationTime>) {
        self.sim.set_verification_time(source);
    }
}

#[derive(Default)]
struct StepRunner {
    clock: AtomicU64,
    tasks: Mutex<Vec<(Box<dyn Task>, Duration)>>,
}

impl std::fmt::Debug for StepRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StepRunner")
    }
}

#[derive(Debug)]
struct Detached;

impl Handle for Detached {
    fn stop(self: Box<Self>) {}

    fn detach(self: Box<Self>) {}
}

impl Workers for StepRunner {
    fn start(&self, _name: &str, task: Box<dyn Task>) -> std::io::Result<Worker> {
        self.tasks.lock().unwrap().push((task, Duration::ZERO));
        Ok(Worker::new(Box::new(Detached)))
    }

    fn now(&self) -> Duration {
        Duration::from_millis(self.clock.load(Ordering::Relaxed))
    }

    fn turn(&self) {
        let now = self.now();
        let mut tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        tasks.retain_mut(|(task, due)| {
            if *due > now {
                return true;
            }
            match task.step(Turn { now, blocking: false }) {
                Step::Done => false,
                Step::Wait(pause) => {
                    *due = now + pause;
                    true
                }
            }
        });
        self.tasks.lock().unwrap().append(&mut tasks);
    }
}

struct Cabinet {
    abex: Abex,
    sim: SimTls,
    provider: Provider,
    fs: SimFs,
    stepper: Option<Arc<StepRunner>>,
    tick: u64,
    _root: tempfile::TempDir,
}

impl Cabinet {
    fn new(stepper: Option<Arc<StepRunner>>, pace: Pace) -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let sim = SimTls::new();
        for _ in 0..2 {
            sim.push_script(Script { responder: Some(Responder(Arc::new(answer))), ..Script::default() });
        }
        let provider = Provider { sim: sim.clone(), pace, answered: Arc::default() };
        let mut abex = Abex::default();
        abex.init(session(), 1, EPOCH, 0).expect("initialization");
        Self { abex, sim, provider, fs: SimFs::new(root.path()), stepper, tick: 0, _root: root }
    }

    fn frame(&mut self) {
        self.tick += FRAME;
        let threads = backend::Threads;
        let workers: &dyn Workers = match &self.stepper {
            Some(runner) => runner.as_ref(),
            None => &threads,
        };
        self.abex.pump(&Pump { tls: &self.provider, workers, fs: &self.fs, tick: self.tick, epoch: EPOCH });
        match &self.stepper {
            Some(runner) => {
                runner.clock.fetch_add(FRAME, Ordering::Relaxed);
                runner.turn();
            }
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    }

    fn run_until(&mut self, state: i32) {
        while self.abex.state() != state {
            assert!(self.tick < LIMIT, "state {} instead of {state}", self.abex.state());
            self.frame();
        }
    }
}

struct Outcome {
    connections: Vec<SimConnection>,
    power_on: Response,
    download_order: Response,
    stalls: usize,
}

fn exchange(stepper: Option<Arc<StepRunner>>, pace: Pace) -> Outcome {
    let mut cabinet = Cabinet::new(stepper, pace);
    assert_eq!(cabinet.abex.start(), 0);
    cabinet.run_until(stat::AUTH_OK);
    let power_on = cabinet.abex.response().cloned().expect("power-on answer");
    assert_eq!(cabinet.abex.start_dl(), 0);
    cabinet.run_until(stat::DLINSTR_OK);
    let download_order = cabinet.abex.dl_response().cloned().expect("download order answer");
    Outcome {
        connections: cabinet.sim.connections(),
        power_on,
        download_order,
        stalls: cabinet.provider.answered.load(Ordering::Relaxed),
    }
}

#[test]
fn a_power_on_and_a_download_order_complete_on_a_stepping_runner_with_the_same_requests_and_results() {
    let blocking = exchange(None, Pace::Slow(0));
    assert_eq!(blocking.stalls, 0);
    assert_eq!(blocking.connections.len(), 2);
    for pace in [Pace::Slow(1), Pace::Slow(7)] {
        let stepped = exchange(Some(Arc::default()), pace);
        assert!(stepped.stalls > 0, "{pace:?} answered would-block");
        assert_eq!(stepped.connections, blocking.connections, "{pace:?}");
        assert_eq!(stepped.power_on, blocking.power_on, "{pace:?}");
        assert_eq!(stepped.download_order, blocking.download_order, "{pace:?}");
    }
    assert_eq!(blocking.download_order.dl_uri(), b"http://naominet.jp/title/");
}

#[test]
fn a_would_block_session_also_completes_on_the_thread_runner() {
    let blocking = exchange(None, Pace::Slow(0));
    let waiting = exchange(None, Pace::Slow(3));
    assert!(waiting.stalls > 0);
    assert_eq!(waiting.connections, blocking.connections);
    assert_eq!(waiting.power_on, blocking.power_on);
    assert_eq!(waiting.download_order, blocking.download_order);
}

#[test]
fn a_session_that_never_answers_ends_in_the_exchanges_own_timeout() {
    let mut cabinet = Cabinet::new(Some(Arc::default()), Pace::Silent);
    assert_eq!(cabinet.abex.start(), 0);
    while cabinet.tick < 59_000 {
        cabinet.frame();
        assert_eq!(cabinet.abex.state(), stat::AUTH_BUSY, "tick {}", cabinet.tick);
    }
    while cabinet.tick < 62_000 && cabinet.abex.state() == stat::AUTH_BUSY {
        cabinet.frame();
    }
    assert_eq!(cabinet.abex.state(), stat::AUTH_TIMEOUT);
    assert_eq!(cabinet.abex.last_failure_timeout(), Some(true));
    assert_eq!(cabinet.sim.connections().len(), 1);
    assert!(!cabinet.sim.connections()[0].written.is_empty(), "the request left before the silence");
}
