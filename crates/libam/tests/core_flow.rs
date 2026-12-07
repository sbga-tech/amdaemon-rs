//! The main flow through the public ports on the simulated backend (`spec/libam/core.md` M, C).

use std::cell::RefCell;
use std::fs;
use std::rc::Rc;

use backend::mock::SimRegistry;
use backend::system::{ComputerName, PrivilegeError, PrivilegeStage};
use backend::video::VideoSession;
use backend::{DisplayRequest, KeyMode, RawRegValue, RegValue, Registry, VideoDriver, VideoError};
use libam::Libam;
use libam::config::WideStr;
use libam::core::Core;
use libam::interface::{AmInterface, CabinetAppConfig, LibamEvent, LibamwConfig};
use libam::mock::SimBackend;
use libam::module::Cx;
use libam::sequence::ProcessState;
use tempfile::TempDir;

/// A libam on the simulated healthy cabinet, with an English error resource set under `R:\res`.
struct Cabinet {
    libam: Libam,
    interface: Box<dyn AmInterface>,
    registry: SimRegistry,
    _root: TempDir,
}

impl Cabinet {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let (backend, sim) = SimBackend::new(root.path());
        let resources = root.path().join("r").join("res");
        fs::create_dir_all(&resources).expect("resource directory");
        let errors = r#"[{"number": 23, "sub": 1, "reset": "operation", "message": "Coin jam", "tag": ""}]"#;
        fs::write(resources.join("error.en.json"), errors).expect("error resource");
        fs::write(resources.join("warning.en.json"), "[]").expect("warning resource");
        let libam = Libam::new(backend);
        let interface = libam.interface();
        Self { libam, interface, registry: sim.registry, _root: root }
    }

    fn initialize(&mut self) -> Vec<LibamEvent> {
        self.interface.initialize(&LibamwConfig::default()).expect("initialize")
    }

    /// Executes frames until `LoadCabinetType` arrives and returns every event seen, the request included.
    fn run_to_cabinet_request(&mut self) -> Vec<LibamEvent> {
        let mut seen = Vec::new();
        for _ in 0..20 {
            let events = self.interface.execute();
            let requested = events.iter().any(|event| matches!(event, LibamEvent::LoadCabinetType(_)));
            seen.extend(events);
            if requested {
                return seen;
            }
        }
        panic!("no LoadCabinetType request: {seen:?}");
    }

    /// Executes `frames` frames and returns every event.
    fn run(&mut self, frames: usize) -> Vec<LibamEvent> {
        (0..frames).flat_map(|_| self.interface.execute()).collect()
    }
}

/// The configuration a daemon answers with: the defaults plus the resource folder the error manager needs.
fn valid_config() -> CabinetAppConfig {
    let mut config = CabinetAppConfig::default();
    config.am.common.resource.resource_path = WideStr::new(r"R:\res").expect("resource path");
    config.am.common.resource.language = WideStr::new("en").expect("language");
    config
}

fn change_states(events: &[LibamEvent]) -> Vec<u32> {
    events
        .iter()
        .filter_map(|event| match event {
            LibamEvent::ChangeState(ProcessState(state)) => Some(*state),
            _ => None,
        })
        .collect()
}

fn fatal_errors(events: &[LibamEvent]) -> Vec<u16> {
    events
        .iter()
        .filter_map(|event| match event {
            LibamEvent::FatalError(error) if error.number != 0 => Some(error.number),
            _ => None,
        })
        .collect()
}

#[test]
fn initialize_twice_reports_code_two() {
    let mut cabinet = Cabinet::new();
    let events = cabinet.initialize();
    assert_eq!(change_states(&events), [1]);
    let error = cabinet.interface.initialize(&LibamwConfig::default()).expect_err("second initialize");
    assert_eq!(error.code, 2);
    cabinet.interface.finalize();
    cabinet.initialize();
}

#[test]
fn default_config_reaches_operating_and_all_ready() {
    let mut cabinet = Cabinet::new();
    cabinet.initialize();
    cabinet.run_to_cabinet_request();
    cabinet.interface.load_cabinet_type_result(true, valid_config());
    let events = cabinet.run(20);
    assert!(fatal_errors(&events).is_empty(), "unexpected errors: {events:?}");
    assert_eq!(change_states(&events), [3], "allReady moves the sequence to advertise: {events:?}");
    assert!(cabinet.interface.is_develop().is_ok());
}

#[test]
fn invalid_config_raises_4104_once() {
    let mut cabinet = Cabinet::new();
    cabinet.initialize();
    cabinet.run_to_cabinet_request();
    let mut config = valid_config();
    config.am.common.max_player = 9;
    cabinet.interface.load_cabinet_type_result(true, config);
    let events = cabinet.run(20);
    assert_eq!(fatal_errors(&events), [4104], "{events:?}");
    cabinet.libam.error().set(23, 1);
    assert!(fatal_errors(&cabinet.interface.execute()).is_empty(), "a later error is dropped while 4104 is current");
}

#[test]
fn refused_config_raises_4104() {
    let mut cabinet = Cabinet::new();
    cabinet.initialize();
    cabinet.run_to_cabinet_request();
    cabinet.interface.load_cabinet_type_result(false, CabinetAppConfig::default());
    let events = cabinet.run(20);
    assert_eq!(fatal_errors(&events), [4104], "{events:?}");
}

#[test]
fn missing_platform_id_bails_out_silently() {
    let mut cabinet = Cabinet::new();
    cabinet.registry.set(r"System\SEGA\SystemProperty\Static", "PlatformId", RegValue::Text(String::new()));
    let events = cabinet.initialize();
    assert!(events.is_empty());
    assert!(cabinet.run(10).is_empty(), "the main flow never starts");
}

#[test]
fn acp_platform_prefix_passes_gate_but_oversized_raw_payload_does_not() {
    let key = r"System\SEGA\SystemProperty\Static";
    let mut cabinet = Cabinet::new();
    cabinet.registry.set(key, "PlatformId", RegValue::Text("éBC1".into()));
    cabinet.initialize();
    assert!(cabinet.run_to_cabinet_request().iter().any(|event| matches!(event, LibamEvent::LoadCabinetType(_))));

    for (size, last_byte) in [(514, 0), (512, 1), (513, 0)] {
        let mut cabinet = Cabinet::new();
        let mut raw = RegValue::Text("ABC1".into()).to_raw();
        raw.bytes.resize(size, 0);
        *raw.bytes.last_mut().unwrap() = last_byte;
        cabinet.registry.set_raw(key, "PlatformId", raw);
        assert!(cabinet.initialize().is_empty());
        assert!(cabinet.run(10).is_empty());
    }
}

#[test]
fn os_version_cache_accepts_untyped_ansi_bytes_and_survives_value_removal() {
    let mut cabinet = Cabinet::new();
    let key = r"SYSTEM\SEGA\SYSTEMPROPERTY";
    cabinet.registry.set_raw(key, "OSVersion", RawRegValue { kind: 3, bytes: b"6_1_7601\0".to_vec() });
    cabinet.initialize();
    cabinet.run_to_cabinet_request();
    cabinet.registry.remove(key, "OSVersion");
    cabinet.interface.finalize();
    cabinet.initialize();
    cabinet.run_to_cabinet_request();
    cabinet.interface.load_cabinet_type_result(true, valid_config());
    let events = cabinet.run(20);
    assert!(!fatal_errors(&events).contains(&901), "{events:?}");
}

#[test]
fn events_raised_between_frames_come_back_from_the_next_execute() {
    let mut cabinet = Cabinet::new();
    cabinet.initialize();
    cabinet.run_to_cabinet_request();
    cabinet.interface.load_cabinet_type_result(true, valid_config());
    cabinet.run(20);
    cabinet.libam.error().set(23, 1);
    let events = cabinet.interface.execute();
    assert_eq!(fatal_errors(&events), [23], "{events:?}");
    assert!(cabinet.interface.execute().is_empty(), "delivered once");
}

/// A driver-boundary fault injector; the public Link still handles real request/completion state.
#[derive(Default)]
struct FaultKeychip {
    inner: libam::mock::SimKeychip,
    submit_error: Option<backend::keychip::SubmitError>,
    short_geometry: bool,
    reported_count: Option<usize>,
    request_code: u32,
    initial_output: Vec<u8>,
    initial_input: Vec<u8>,
}

impl backend::keychip::KeychipDriver for FaultKeychip {
    fn open(&mut self) -> Result<(), backend::keychip::OpenError> {
        self.inner.open()
    }

    fn close(&mut self) {
        self.inner.close();
    }

    fn submit(&mut self, request: backend::keychip::Request) -> Result<(), backend::keychip::SubmitError> {
        if let Some(error) = self.submit_error {
            return Err(error);
        }
        self.request_code = request.code;
        self.initial_output.clone_from(&request.output);
        self.initial_input.clone_from(&request.input);
        self.inner.submit(request)
    }

    fn poll(&mut self) -> backend::keychip::Poll {
        let mut result = self.inner.poll();
        if let backend::keychip::Poll::Done(Ok(reply)) = &mut result {
            if self.short_geometry && self.request_code == libam::platform::keychip::ioctl::GEOMETRY_NVRAM {
                reply.output.clone_from(&self.initial_output);
                reply.transferred = 0;
            } else if let Some(count) = self.reported_count {
                reply.transferred = count;
            }
        }
        result
    }

    fn property(&mut self, name: &str) -> Result<backend::keychip::Property, backend::keychip::PropertyError> {
        self.inner.property(name)
    }

    fn duplicate(&self) -> Box<dyn backend::keychip::KeychipDriver> {
        self.inner.duplicate()
    }
}

fn ready_keychip(driver: &mut dyn backend::keychip::KeychipDriver) -> libam::platform::keychip::Link {
    let mut link = libam::platform::keychip::Link::default();
    link.init(driver).expect("driver opens");
    for frame in 0..20 {
        if link.setup_keychip(driver, frame * 16).expect("setup") == libam::platform::keychip::SetupPoll::Done {
            return link;
        }
    }
    panic!("keychip setup did not complete");
}

#[test]
fn keychip_requests_complete_across_frames_without_losing_busy_or_the_result() {
    use backend::keychip::Request;
    use libam::platform::keychip::{KeychipError, ioctl};
    use std::task::Poll;

    let mut driver = libam::mock::SimKeychip::new();
    let mut link = ready_keychip(&mut driver);
    driver.set_play_count(37);
    driver.set_latency(2);
    let request = || Request { code: ioctl::GET_PLAY_COUNT, input: Vec::new(), output: vec![0; 4] };
    link.issue(&mut driver, request()).expect("issue never waits");
    assert_eq!(link.poll_request(), Poll::Pending, "even immediate submission does not consume a completion");
    assert_eq!(link.issue(&mut driver, request()), Err(KeychipError::Busy));
    for frame in 1..=2 {
        link.update(&mut driver, frame * 16).expect("frame returns while pending");
        assert_eq!(link.poll_request(), Poll::Pending);
    }
    link.update(&mut driver, 48).expect("completion frame");
    assert_eq!(link.issue(&mut driver, request()), Err(KeychipError::Busy), "the latched reply still owns the slot");
    link.update(&mut driver, 64).expect("unconsumed completion survives later updates");
    assert_eq!(link.poll_request(), Poll::Ready(Ok(37u32.to_le_bytes().to_vec())));
    assert_eq!(link.poll_request(), Poll::Ready(Err(KeychipError::Failed)), "completion is consumed once");
    link.issue(&mut driver, request()).expect("a consumed slot accepts the next request");
    for frame in 5..=7 {
        link.update(&mut driver, frame * 16).expect("completion frame");
    }
    assert_eq!(link.poll_request(), Poll::Ready(Ok(37u32.to_le_bytes().to_vec())));

    driver.set_latency(u32::MAX);
    link.issue(&mut driver, request()).expect("issue indefinitely pending request");
    for frame in 5..100 {
        link.update(&mut driver, frame * 16).expect("a never-completing device must not stall the frame");
        assert_eq!(link.poll_request(), Poll::Pending);
    }
    link.exit(&mut driver).expect("close pending request");
}

#[test]
fn keychip_ordinary_failures_are_minus_sixteen_but_special_mappings_stay_distinct() {
    use backend::keychip::SubmitError;
    use libam::platform::keychip::{KeychipError, ioctl, last_error};

    let mut driver = FaultKeychip::default();
    let mut link = ready_keychip(&mut driver);
    driver.submit_error = Some(SubmitError::Failed(5));
    assert_eq!(
        raw_request(&mut link, &mut driver, ioctl::GET_PLAY_COUNT, vec![], 4)
            .expect_err("ordinary submit error")
            .code(),
        -16
    );
    driver.submit_error = Some(SubmitError::InvalidFunction);
    assert_eq!(
        raw_request(&mut link, &mut driver, ioctl::GET_PLAY_COUNT, vec![], 4).expect_err("unsupported submit").code(),
        -1
    );
    driver.submit_error = None;
    driver.inner.fail_ioctl(ioctl::GET_PLAY_COUNT, 5);
    assert_eq!(
        raw_request(&mut link, &mut driver, ioctl::GET_PLAY_COUNT, vec![], 4)
            .expect_err("ordinary completion error")
            .code(),
        -16
    );
    driver.inner.fail_ioctl(ioctl::AUTH_START, 5);
    link.issue_auth_start(&mut driver).expect("Auth submission does not wait");
    link.update(&mut driver, 16).expect("Auth completion frame");
    assert_eq!(link.poll_auth(), std::task::Poll::Ready(Err(KeychipError::RequestFailed)));
    driver.inner.fail_ioctl(ioctl::GET_PLAYLIMIT, last_error::BILLING_SIGNATURE);
    assert_eq!(raw_request(&mut link, &mut driver, ioctl::GET_PLAYLIMIT, vec![], 4), Err(KeychipError::Signature));
    driver.inner.fail_ioctl(ioctl::PUT_TRACE_DATA, last_error::NO_TRACE);
    assert_eq!(
        raw_request(&mut link, &mut driver, ioctl::PUT_TRACE_DATA, vec![0; 60], 0),
        Err(KeychipError::TraceWrite)
    );
    driver.inner.fail_ioctl(ioctl::GET_TRACE_DATA, last_error::NO_TRACE);
    assert_eq!(
        raw_request(&mut link, &mut driver, ioctl::GET_TRACE_DATA, vec![0, 0, 0, 0, 1, 0, 0, 0], 429240),
        Err(KeychipError::NoTraceData)
    );
    driver.inner.fail_ioctl(ioctl::SET_IV, 5);
    assert_eq!(
        raw_request(&mut link, &mut driver, ioctl::SET_IV, vec![], 0).expect_err("simple crypto status mapping").code(),
        -1
    );
}

#[test]
fn keychip_short_success_keeps_scratch_and_only_variable_reads_use_the_count() {
    let mut driver = FaultKeychip { short_geometry: true, ..FaultKeychip::default() };
    let mut link = ready_keychip(&mut driver);
    assert_eq!(link.nvram_geometry(), (1, 0), "zero-byte geometry completion retains the availability dword");
    driver.short_geometry = false;
    driver.reported_count = Some(0);
    driver.inner.set_play_count(91);
    assert_eq!(
        raw_request(&mut link, &mut driver, libam::platform::keychip::ioctl::GET_PLAY_COUNT, vec![], 4),
        Ok(91u32.to_le_bytes().to_vec()),
        "successful scalar output is not truncated by its reported count"
    );
    link.issue_auth_start(&mut driver).expect("Auth submission");
    link.update(&mut driver, 16).expect("Auth completion frame");
    assert_eq!(
        link.poll_auth(),
        std::task::Poll::Ready(Ok(b"start".to_vec())),
        "Auth uses its retained embedded length"
    );
    link.issue_auth_packet(&mut driver, b"x").expect("shorter packet");
    assert_eq!(driver.initial_input.len(), 258);
    assert_eq!(&driver.initial_input[..7], b"\x01\0xtart", "AuthStart output tail survives shorter input");
    link.update(&mut driver, 32).expect("packet completion");
    assert!(matches!(link.poll_auth(), std::task::Poll::Ready(Ok(_))));
    link.issue_auth_packet(&mut driver, b"y").expect("next shorter packet");
    assert_eq!(&driver.initial_input[..7], b"\x01\0ytart", "packet reply must not replace input scratch");
    link.update(&mut driver, 48).expect("packet completion");
    assert!(matches!(link.poll_auth(), std::task::Poll::Ready(Ok(_))));
    assert_eq!(
        raw_request(&mut link, &mut driver, libam::platform::keychip::ioctl::GET_CA_CERTIFICATION, vec![], 1024),
        Ok(Vec::new()),
        "variable-size reads use the reported count"
    );
}

fn raw_request(
    link: &mut libam::platform::keychip::Link,
    driver: &mut dyn backend::keychip::KeychipDriver,
    code: u32,
    input: Vec<u8>,
    capacity: usize,
) -> Result<Vec<u8>, libam::platform::keychip::KeychipError> {
    link.issue(driver, backend::keychip::Request { code, input, output: vec![0; capacity] })?;
    for _ in 0..100 {
        link.update(driver, 0)?;
        if let std::task::Poll::Ready(result) = link.poll_request() {
            return result;
        }
    }
    panic!("test request never completed");
}

#[test]
fn resource_probe_size_is_process_fatal_for_json_and_dll() {
    const CHILD_SIZE: &str = "AMDAEMON_RS_RESOURCE_PROBE_SIZE";
    const CHILD_EXT: &str = "AMDAEMON_RS_RESOURCE_PROBE_EXTENSION";
    if let Ok(size) = std::env::var(CHILD_SIZE) {
        let size: usize = size.parse().expect("child size");
        let extension = std::env::var(CHILD_EXT).expect("child extension");
        let mut cabinet = Cabinet::new();
        let mut bytes = vec![b' '; size];
        bytes[..2].copy_from_slice(b"[]");
        fs::write(cabinet._root.path().join("r/res").join(format!("error.en.{extension}")), bytes).expect("candidate");
        cabinet.initialize();
        cabinet.run_to_cabinet_request();
        cabinet.interface.load_cabinet_type_result(true, valid_config());
        let events = cabinet.run(20);
        assert!(size < 65536, "a full probe must not return");
        assert!(fatal_errors(&events).is_empty(), "small candidate must load");
        return;
    }
    for extension in ["json", "dll"] {
        for size in [65535, 65536, 65537] {
            let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", "resource_probe_size_is_process_fatal_for_json_and_dll"])
                .env(CHILD_SIZE, size.to_string())
                .env(CHILD_EXT, extension)
                .output()
                .expect("probe subprocess");
            if size < 65536 {
                assert!(output.status.success(), "{extension}/{size}: {output:?}");
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    assert_eq!(output.status.signal(), Some(6), "{extension}/{size}: {output:?}");
                }
                #[cfg(all(windows, target_arch = "x86_64"))]
                assert_eq!(output.status.code(), Some(0xC0000409u32 as i32), "{extension}/{size}: {output:?}");
            }
        }
    }
}

fn update_platform(core: &mut Core) {
    core.platform.update(&mut Cx {
        backend: &mut core.backend,
        clock: &*core.clock,
        events: &mut core.events,
        config: &core.config,
        nvram: &core.nvram,
    });
}

#[test]
fn board_snapshot_survives_refresh_but_not_record_release() {
    let root = tempfile::tempdir().expect("temporary directory");
    let (backend, sim) = SimBackend::new(root.path());
    let mut core = Core::new(backend);
    core.platform.initialize(&mut core.backend, &mut core.nvram);
    update_platform(&mut core);
    let original = core.platform.board_serial().expect("valid board");

    sim.system.state.borrow_mut().computer_name = None;
    core.platform.refresh();
    update_platform(&mut core);
    assert_eq!(core.platform.board_serial(), Some(original));
    assert!(core.platform.error_cell().is_empty());

    sim.system.state.borrow_mut().computer_name = Some("ABCD01234567891".into());
    core.platform.terminate(&mut core.nvram);
    core.platform.initialize(&mut core.backend, &mut core.nvram);
    update_platform(&mut core);
    assert_ne!(core.platform.board_serial(), Some(original));
}

#[test]
fn ansi_byte_gate_is_independent_of_serial_decoding_and_failed_loads_retry() {
    let root = tempfile::tempdir().expect("temporary directory");
    let (backend, sim) = SimBackend::new(root.path());
    let mut core = Core::new(backend);
    let mut raw = ComputerName::from("ABCD01234567890");
    raw.bytes[13..15].copy_from_slice(&[0x82, 0xA0]);
    sim.system.state.borrow_mut().computer_name = Some(raw);
    core.platform.initialize(&mut core.backend, &mut core.nvram);
    update_platform(&mut core);
    assert!(core.platform.board_serial().is_none());
    assert!(core.platform.error_cell().is_empty(), "15 ANSI bytes load even when serial parsing fails");

    sim.system.state.borrow_mut().computer_name = Some("ABCD01234567890".into());
    core.platform.refresh();
    update_platform(&mut core);
    assert!(core.platform.board_serial().is_none(), "even an invalid serial retains its successful raw snapshot");

    core.platform.terminate(&mut core.nvram);
    sim.system.state.borrow_mut().computer_name = Some("short".into());
    core.platform.initialize(&mut core.backend, &mut core.nvram);
    update_platform(&mut core);
    assert_eq!(core.platform.error_cell().get(), Some((87, 0)));
    sim.system.state.borrow_mut().computer_name = Some("ABCD01234567890".into());
    core.platform.refresh();
    update_platform(&mut core);
    assert!(core.platform.board_serial().is_some(), "an unsuccessful record load is retried after refresh");
    assert!(core.platform.error_cell().is_empty());
}

#[test]
fn privilege_failure_skips_reboot_wait_but_request_failure_does_not() {
    let root = tempfile::tempdir().expect("temporary directory");
    let (backend, sim) = SimBackend::new(root.path());
    let libam = Libam::new(backend);
    let before = libam.process().local_now();
    sim.system.state.borrow_mut().reboot_preparation_failure =
        Some(PrivilegeError { stage: PrivilegeStage::AdjustTokenPrivileges, error: 5 });
    libam.common().reboot();
    assert_eq!(libam.process().local_now(), before);
    sim.system.state.borrow_mut().reboot_preparation_failure = None;
    sim.system.state.borrow_mut().fail = true;
    libam.common().reboot();
    assert_eq!(libam.process().local_now().0 - before.0, 20_000_000);
}

struct ExitReadsSettings {
    registry: SimRegistry,
    observed: Rc<RefCell<Option<RegValue>>>,
    result: u32,
}

impl VideoDriver for ExitReadsSettings {
    fn begin(&mut self, _library: &str) -> Result<Box<dyn VideoSession>, VideoError> {
        Ok(Box::new(Self { registry: self.registry.clone(), observed: self.observed.clone(), result: self.result }))
    }
}

impl VideoSession for ExitReadsSettings {
    fn command(&mut self, _request: &DisplayRequest) -> Result<u32, VideoError> {
        Ok(self.result)
    }

    fn close(mut self: Box<Self>) {
        *self.observed.borrow_mut() = self
            .registry
            .read(r"System\Sega\SystemProperty\sgsetdisplaysetting\CurrentSetting", KeyMode::Open, "monitor_setting_1")
            .ok();
    }
}

#[test]
fn display_exit_observes_committed_settings_for_every_commit_result() {
    for result in [0, 8, 9, 10, 11, 12] {
        let root = tempfile::tempdir().expect("temporary directory");
        let (mut backend, sim) = SimBackend::new(root.path());
        let observed = Rc::new(RefCell::new(None));
        sim.registry.set(r"System\Sega\SystemProperty\amVideo", "name", RegValue::Text("display.dll".into()));
        backend.video =
            Box::new(ExitReadsSettings { registry: sim.registry.clone(), observed: observed.clone(), result });
        let mut core = Core::new(backend);
        core.config.video.enable = true;
        core.config.video.resolution.width = 1920;
        core.config.video.resolution.height = 1080;
        core.config.video.angle = 90;
        let mut cx = Cx {
            backend: &mut core.backend,
            clock: &*core.clock,
            events: &mut core.events,
            config: &core.config,
            nvram: &core.nvram,
        };
        core.video.initialize(&mut cx);
        core.video.update(&mut cx);
        assert_eq!(*observed.borrow(), Some(RegValue::Text("1920x1080_90".into())), "DLL result {result}");
    }
}
