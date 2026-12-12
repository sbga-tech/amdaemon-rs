//! Driver tests over the simulated reader: card flows, firmware updates, timeouts.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::rc::Rc;
use std::time::Duration;

use backend::serial::{SerialPort, SerialPorts, SerialSettings};

use super::lites::descramble;
use super::wire::cmd;
use super::*;
use crate::aime::code::access_code;
use crate::mock::devices::{SIM_CARD_NAME, SIM_CARD_VALUE, SIM_LED_VERSION, SimAimeReader, SimCard};
use crate::mock::serial::SimSerial;

const COM: u16 = 3;
const IDM: [u8; 8] = [0x01, 0x2E, 0x4F, 0x55, 0x66, 0x77, 0x88, 0x99];

struct Rig {
    sim: SimAimeReader,
    ports: ReaderPorts,
    reader: Reader,
    now: u64,
}

impl Rig {
    fn new() -> Self {
        Self::with(SimSerial::new())
    }

    fn with(serial: SimSerial) -> Self {
        Self::with_transport(serial.clone(), Rc::new(serial))
    }

    fn with_transport(serial: SimSerial, transport: Rc<dyn SerialPorts>) -> Self {
        let sim = serial.aime_reader(COM);
        let ports = ReaderPorts::new(transport, false);
        assert_eq!(ports.open(&[u32::from(COM)]), vec![COM]);
        let reader = ports.bind(u32::from(COM), ReaderConfig::default()).expect("port context");
        Self { sim, ports, reader, now: 1000 }
    }

    /// Steps `f` every 20 ms until it stops answering `Running` (`pending` says so).
    fn run<T>(&mut self, mut step: impl FnMut(&mut Reader, u64) -> T, running: impl Fn(&T) -> bool) -> T {
        for _ in 0..2000 {
            self.now += 20;
            let result = step(&mut self.reader, self.now);
            if !running(&result) {
                return result;
            }
        }
        panic!("stepper did not finish");
    }

    fn init(&mut self) -> InitStep {
        self.run(|reader, now| reader.init_step(now), |step| *step == InitStep::Running)
    }

    fn scan(&mut self, filter: u8, timeout_ms: u64) -> (PollStep, ScanResult) {
        self.reader.start_polling(filter, timeout_ms, self.now);
        let step = self.run(|reader, now| reader.poll_step(now), |step| *step == PollStep::Running);
        (step, self.reader.scan())
    }

    fn commands(&self) -> Vec<u8> {
        self.sim.requests().iter().map(|entry| entry.request.cmd).collect()
    }
}

#[test]
fn init_identifies_the_reader_and_loads_both_keys() {
    let mut rig = Rig::new();
    assert_eq!(rig.init(), InitStep::Done);
    let info = rig.reader.info();
    assert_eq!(info.generation, 1);
    assert_eq!(info.fw_kind, 2);
    assert_eq!(info.fw_version, "TN32MSEC003S F/W Ver1.2");
    assert_eq!(info.hw_version, "TN32MSEC003S H/W Ver3.0");
    assert!(info.led_present);
    assert_eq!(info.led_board_name, "15084");
    assert_eq!(info.led_fw_version, SIM_LED_VERSION);
    assert_eq!(rig.commands(), [0x62, 0x30, 0x32, 0xF5, 0xF0, 0x54, 0x50]);
    let requests = rig.sim.requests();
    assert_eq!(requests[5].request.payload, b"WCCFv2");
    assert_eq!(requests[6].request.payload, [0x60, 0x90, 0xD0, 0x06, 0x32, 0xF5]);
}

#[test]
fn init_without_led_board_goes_on_and_keeps_the_default_name() {
    let serial = SimSerial::new();
    serial.aime_reader(COM).remove_led_board();
    let mut rig = Rig::with(serial);
    assert_eq!(rig.init(), InitStep::Done);
    let info = rig.reader.info();
    assert!(!info.led_present);
    assert_eq!(info.led_board_name, "No LED Board");
    assert!(rig.reader.set_led_colour([1, 2, 3]).is_ok());
    assert!(!rig.commands().contains(&cmd::LED_COLOUR));
}

#[test]
fn a_dead_reader_fails_init_with_a_unit_error() {
    let serial = SimSerial::new();
    serial.aime_reader(COM).silence();
    let mut rig = Rig::with(serial);
    assert_eq!(rig.init(), InitStep::Failed);
    assert!(rig.reader.unit_error());
    rig.reader.clear_unit_error();
    assert!(!rig.reader.unit_error());
}

#[test]
fn aime_card_is_read_through_key_b() {
    let mut rig = Rig::new();
    let code = [0x03, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78];
    rig.sim.place_aime_card(code);
    assert_eq!(rig.init(), InitStep::Done);
    let (step, scan) = rig.scan(0x03, 0);
    assert_eq!(step, PollStep::Finished);
    assert_eq!(scan.card_count, 1);
    assert_eq!(scan.auth_kind, 1);
    let card = &scan.cards[0];
    assert_eq!((card.kind, card.valid), (CardKind::Mifare, true));
    assert_eq!(card.uid, [0x04, 0xD0, 0xE0, 0x11]);
    assert_eq!(card.access_code, code);
    assert_eq!(card.name, SIM_CARD_NAME);
    assert_eq!(card.value, SIM_CARD_VALUE);
    let commands = rig.commands();
    assert_eq!(commands[7..], [0x40, 0x42, 0x43, 0x55, 0x52, 0x52, 0x52, 0x41]);
    let requests = rig.sim.requests();
    assert_eq!(requests[7].request.payload, [0x03]);
    assert_eq!(requests[9].request.payload, [0x04, 0xD0, 0xE0, 0x11]);
    assert_eq!(requests[10].request.payload, [0x04, 0xD0, 0xE0, 0x11, 0x03]);
    assert_eq!(requests[13].request.payload, [0x04, 0xD0, 0xE0, 0x11, 0x02]);
}

#[test]
fn banapass_falls_back_to_key_a_and_decodes_block_1() {
    let mut rig = Rig::new();
    rig.sim.place_card(SimCard::Banapass { uid: [1, 2, 3, 4], value: 12_345_678, slot: 2 });
    assert_eq!(rig.init(), InitStep::Done);
    let (step, scan) = rig.scan(0x03, 0);
    assert_eq!(step, PollStep::Finished);
    assert_eq!(scan.auth_kind, 2);
    assert_eq!(scan.cards[0].access_code, access_code(12_345_678, 2));
    assert!(scan.cards[0].valid);
    // Key B was refused, the card was selected again and key A worked.
    assert_eq!(rig.commands()[7..], [0x40, 0x42, 0x43, 0x55, 0x42, 0x43, 0x51, 0x52, 0x52, 0x41]);
}

#[test]
fn an_empty_field_with_a_time_limit_ends_with_no_card() {
    let mut rig = Rig::new();
    assert_eq!(rig.init(), InitStep::Done);
    let (step, scan) = rig.scan(0x03, 600);
    assert_eq!(step, PollStep::Finished);
    assert_eq!(scan.card_count, 0);
    // The reader was polled again after the empty scans.
    assert!(rig.commands().iter().filter(|&&command| command == 0x40).count() > 1);
}

#[test]
fn removing_the_card_between_scans_is_seen() {
    let mut rig = Rig::new();
    rig.sim.place_aime_card([0x01; 10]);
    assert_eq!(rig.init(), InitStep::Done);
    assert_eq!(rig.scan(0x03, 0).1.card_count, 1);
    rig.sim.remove_card();
    assert_eq!(rig.scan(0x03, 300).1.card_count, 0);
}

#[test]
fn a_stop_request_ends_an_untimed_scan() {
    let mut rig = Rig::new();
    assert_eq!(rig.init(), InitStep::Done);
    rig.reader.start_polling(0x03, 0, rig.now);
    for _ in 0..30 {
        rig.now += 20;
        assert_eq!(rig.reader.poll_step(rig.now), PollStep::Running);
    }
    rig.reader.request_stop();
    let step = rig.run(|reader, now| reader.poll_step(now), |step| *step == PollStep::Running);
    assert_eq!(step, PollStep::Stopped);
}

#[test]
fn felica_lite_authenticates_with_the_mac_and_reads_the_banapass_block() {
    let mut rig = Rig::new();
    rig.sim.place_card(SimCard::FeliCaLite { idm: IDM, value: 2_000_000, slot: 5 });
    assert_eq!(rig.init(), InitStep::Done);
    let (step, scan) = rig.scan(0x02, 0);
    assert_eq!(step, PollStep::Finished);
    assert_eq!(scan.felica_error, 0);
    assert_eq!(scan.felica_kind, Some(FelicaKind::Lite));
    let card = &scan.cards[0];
    assert_eq!(card.kind, CardKind::FeliCa);
    assert_eq!(card.idm_pmm[..8], IDM);
    assert_eq!(card.access_code, access_code(2_000_000, 5));
    let commands = rig.commands();
    assert_eq!(commands[7..], [0x40, 0x42, 0x41, 0x71, 0x71, 0x71, 0x71, 0x71]);
    let frames: Vec<_> = rig
        .sim
        .requests()
        .into_iter()
        .filter(|entry| entry.request.cmd == 0x71)
        .map(|entry| entry.request.payload)
        .collect();
    // Every through frame starts with the IDm; then `len code ...`.
    assert!(frames.iter().all(|frame| frame[..8] == IDM));
    assert_eq!(frames[0][8..], [0x06, 0x00, 0xFF, 0xFF, 0x01, 0x0F]);
    assert_eq!(frames[1][8..10], [0x10, 0x06]);
    assert_eq!(frames[1][18..], [0x01, 0x0B, 0x00, 0x01, 0x80, 0x82]);
    assert_eq!(frames[2][8..10], [0x20, 0x08]);
    assert_eq!(frames[2].len(), 8 + 0x20);
    assert_eq!(frames[3][8..10], [0x12, 0x06]);
    assert_eq!(frames[4][18..], [0x01, 0x0B, 0x00, 0x01, 0x80, 0x0D]);
}

#[test]
fn felica_standard_is_read_from_block_0() {
    let mut rig = Rig::new();
    rig.sim.place_card(SimCard::FeliCaStandard { idm: IDM, value: 77, slot: 1 });
    assert_eq!(rig.init(), InitStep::Done);
    let (step, scan) = rig.scan(0x02, 0);
    assert_eq!(step, PollStep::Finished);
    assert_eq!(scan.felica_kind, Some(FelicaKind::Standard));
    assert_eq!(scan.auth_kind, 2);
    assert_eq!(scan.cards[0].access_code, access_code(77, 1));
    assert_eq!(rig.commands()[7..], [0x40, 0x42, 0x41, 0x71, 0x71]);
}

#[test]
fn felica_lite_s_keeps_the_descrambled_value_and_no_local_code() {
    let mut rig = Rig::new();
    let block0: [u8; 16] = std::array::from_fn(|index| (index * 17) as u8);
    rig.sim.place_card(SimCard::FeliCaLiteS { idm: IDM, block0 });
    assert_eq!(rig.init(), InitStep::Done);
    let (step, scan) = rig.scan(0x02, 0);
    assert_eq!(step, PollStep::Finished);
    assert_eq!(scan.felica_kind, Some(FelicaKind::LiteS));
    let lite_s = &scan.cards[0].lite_s;
    let (value, nibble) = descramble(&block0);
    assert_eq!((lite_s.value, lite_s.nibble), (value, nibble));
    assert_eq!(lite_s.blocks[1], [0x86; 16]);
    assert_eq!(lite_s.block91, [0x91; 8]);
    assert_eq!(lite_s.rc, rig.sim_rc_of_last_write());
    assert_eq!(scan.cards[0].access_code, [0; 10]);
}

impl Rig {
    /// The random challenge of the last `0x08` write the sim saw.
    fn sim_rc_of_last_write(&self) -> [u8; 16] {
        let requests = self.sim.requests();
        let write = requests
            .iter()
            .rev()
            .find(|entry| entry.request.cmd == 0x71 && entry.request.payload.get(9) == Some(&0x08))
            .expect("a write frame");
        write.request.payload[8 + 16..].try_into().expect("16 bytes")
    }
}

/// An Intel-HEX file of `lines` records, first generation layout: HW string at image offset 104, FW string after it.
fn hex_file(hw: &str, fw: &str, lines: usize) -> Vec<u8> {
    assert!(lines >= 10, "the version strings sit at image offset 104");
    let mut image = vec![0u8; lines * 16];
    image[104..104 + hw.len()].copy_from_slice(hw.as_bytes());
    image[105 + hw.len()..105 + hw.len() + fw.len()].copy_from_slice(fw.as_bytes());
    let mut text = String::new();
    for (index, chunk) in image.chunks(16).enumerate() {
        let mut record = vec![chunk.len() as u8, (index >> 4) as u8, (index << 4) as u8, 0];
        record.extend_from_slice(chunk);
        let sum = record.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte));
        record.push(sum.wrapping_neg());
        text.push(':');
        text.extend(record.iter().map(|byte| format!("{byte:02X}")));
        text.push('\n');
    }
    text.into_bytes()
}

fn drive_firmware(rig: &mut Rig) -> FirmwareStep {
    rig.run(|reader, now| reader.firmware_step(now), |step| *step == FirmwareStep::Running)
}

#[test]
fn first_generation_firmware_is_sent_line_by_line_when_the_versions_differ() {
    let mut rig = Rig::new();
    let files =
        FirmwareFiles { hex: Some(hex_file("TN32MSEC003S H/W Ver3.0", "F/W Ver1.3", 12)), ..Default::default() };
    rig.reader.load_firmware(&files, false).expect("valid files");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Done);
    assert_eq!(
        rig.commands(),
        [0x62, 0x30, 0x32, 0x60, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61]
    );
    let lines: Vec<String> =
        String::from_utf8(files.hex.expect("hex")).expect("ascii").lines().map(str::to_owned).collect();
    let sent: Vec<String> = rig
        .sim
        .requests()
        .iter()
        .filter(|entry| entry.request.cmd == 0x61)
        .map(|entry| String::from_utf8(entry.request.payload.clone()).expect("ascii"))
        .collect();
    assert_eq!(sent, lines);
    assert_eq!(rig.reader.firmware_progress(), (12, 12));
}

#[test]
fn first_generation_firmware_that_matches_is_left_alone() {
    let mut rig = Rig::new();
    let files = FirmwareFiles {
        hex: Some(hex_file("TN32MSEC003S H/W Ver3.0", "TN32MSEC003S F/W Ver1.2", 10)),
        ..Default::default()
    };
    rig.reader.load_firmware(&files, false).expect("valid files");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Done);
    assert_eq!(rig.commands(), [0x62, 0x30, 0x32]);
}

fn image(version: u8) -> Vec<u8> {
    let mut image = vec![0u8; 12288];
    image[12285] = version;
    image
}

#[test]
fn second_generation_reader_with_the_same_version_byte_needs_no_update() {
    let serial = SimSerial::new();
    serial.aime_reader(COM).set_generation(2);
    let mut rig = Rig::with(serial);
    let files =
        FirmwareFiles { bin_gen2: Some(image(0x94)), hex: Some(hex_file("A H/W", "B", 10)), ..Default::default() };
    rig.reader.load_firmware(&files, true).expect("valid files");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::AlreadyNew);
}

#[test]
fn second_generation_image_goes_out_in_48_blocks() {
    let serial = SimSerial::new();
    serial.aime_reader(COM).set_generation(2);
    let mut rig = Rig::with(serial);
    let mut bin = image(0x95);
    bin[..256].fill(0xA5);
    let files = FirmwareFiles { bin_gen2: Some(bin), hex: Some(hex_file("A H/W", "B", 10)), ..Default::default() };
    rig.reader.load_firmware(&files, true).expect("valid files");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Done);
    let blocks: Vec<_> = rig
        .sim
        .requests()
        .into_iter()
        .filter(|entry| entry.request.cmd == 0x64)
        .map(|entry| entry.request.payload)
        .collect();
    assert_eq!(blocks.len(), 48);
    assert!(blocks.iter().all(|block| block.len() == 256));
    assert_eq!(blocks[0], [0xA5; 256]);
    assert_eq!(rig.reader.firmware_progress().1, 48);
}

#[test]
fn firmware_files_are_validated() {
    let mut rig = Rig::new();
    assert_eq!(rig.reader.load_firmware(&FirmwareFiles::default(), false), Err(FirmwareFileError::Missing));
    let short = FirmwareFiles { bin_gen2: Some(vec![0; 100]), ..Default::default() };
    assert_eq!(rig.reader.load_firmware(&short, false), Err(FirmwareFileError::BadImage));
    let mut hex = hex_file("A", "B", 10);
    let last = hex.len() - 3;
    hex[last] = b'0';
    let broken = FirmwareFiles { hex: Some(hex), ..Default::default() };
    assert_eq!(rig.reader.load_firmware(&broken, false), Err(FirmwareFileError::BadHex));
}

#[test]
fn led_firmware_is_updated_when_the_board_version_differs() {
    let mut rig = Rig::new();
    let lines = hex_file("x", "y", 10);
    rig.reader.load_led_firmware("837_15084_1_02.hex", &lines, false).expect("valid");
    let step = rig.run(|reader, now| reader.led_firmware_step(now), |step| *step == LedFirmwareStep::Running);
    assert_eq!(step, LedFirmwareStep::Done);
    let mut expected = vec![0xF5, 0xF0, 0xF4];
    expected.extend([0xF3; 10]);
    assert_eq!(rig.commands(), expected);
    assert_eq!(rig.sim.requests()[3].request.payload[0], b':');
    assert_eq!(rig.reader.info().led_fw_version, 0x12);
}

#[test]
fn led_firmware_that_is_current_is_not_sent() {
    let mut rig = Rig::new();
    rig.reader.load_led_firmware("837_15084_1_01.hex", &hex_file("x", "y", 10), false).expect("valid");
    let step = rig.run(|reader, now| reader.led_firmware_step(now), |step| *step == LedFirmwareStep::Running);
    assert_eq!(step, LedFirmwareStep::Done);
    assert_eq!(rig.commands(), [0xF5, 0xF0]);
}

#[test]
fn led_commands_carry_the_board_and_the_colour() {
    let mut rig = Rig::new();
    assert_eq!(rig.init(), InitStep::Done);
    rig.reader.set_led_pattern(5).expect("queued");
    rig.ports.tick(rig.now + 20);
    let requests = rig.sim.requests();
    let led = requests.last().expect("a request");
    assert_eq!((led.request.cmd, led.request.dst), (0x81, 0x08));
    assert_eq!(led.request.payload, [0x00, 0x96, 0xFF]);
    // The cancelled state drops colours but not "all off".
    rig.reader.cancel_led();
    rig.reader.set_led_colour([9, 9, 9]).expect("dropped");
    rig.ports.tick(rig.now + 40);
    assert_eq!(rig.sim.requests().len(), requests.len());
    rig.reader.set_led_colour([0, 0, 0]).expect("queued");
    rig.ports.tick(rig.now + 60);
    assert_eq!(rig.sim.requests().last().map(|entry| entry.request.payload.clone()), Some(vec![0, 0, 0]));
}

#[test]
fn cancelling_leds_flushes_pending_colours_until_polling_resumes() {
    let mut rig = Rig::new();
    assert_eq!(rig.init(), InitStep::Done);
    rig.reader.set_led_colour([255, 0, 0]).unwrap();
    rig.reader.set_led_colour([0, 0, 255]).unwrap();
    rig.reader.cancel_led();
    rig.ports.tick(rig.now + 20);
    rig.ports.tick(rig.now + 40);
    assert!(!rig.commands().contains(&cmd::LED_COLOUR));
    rig.reader.start_polling(3, 5_000, rig.now + 60);
    rig.reader.set_led_colour([0, 255, 0]).unwrap();
    rig.ports.tick(rig.now + 80);
    rig.ports.tick(rig.now + 100);
    assert_eq!(rig.sim.led_colour(), [0, 255, 0]);
}

#[test]
fn contested_ports_still_create_bindable_contexts() {
    let serial = SimSerial::new();
    serial.aime_reader(7).fail_open();
    let ports = ReaderPorts::new(Rc::new(serial), true);
    assert_eq!(ports.open(&[3, 1007, 7, 1003]), vec![3, 7]);
    assert!(ports.bind(1007, ReaderConfig::default()).is_some());
    assert!(ports.bind(1003, ReaderConfig::default()).is_some());
    assert_eq!(ports.close(), 0);
}

/// Programs only the external serial-device replies; the production driver and manager remain real.
#[derive(Debug, Default)]
struct Script {
    replies: HashMap<u8, VecDeque<(u8, Vec<u8>)>>,
    requests: Vec<wire::Request>,
}

#[derive(Debug, Clone)]
struct ScriptSerial {
    serial: SimSerial,
    script: Rc<RefCell<Script>>,
}

impl ScriptSerial {
    fn new(serial: SimSerial) -> Self {
        Self { serial, script: Rc::default() }
    }

    fn reply(&self, command: u8, status: u8, payload: Vec<u8>) {
        self.script.borrow_mut().replies.entry(command).or_default().push_back((status, payload));
    }

    fn rig(&self) -> Rig {
        Rig::with_transport(self.serial.clone(), Rc::new(self.clone()))
    }
}

impl SerialPorts for ScriptSerial {
    fn open(&self, com: u16, settings: &SerialSettings) -> io::Result<Box<dyn SerialPort>> {
        assert_eq!(settings.write_timeout, Duration::ZERO);
        Ok(Box::new(ScriptPort {
            line: self.serial.open(com, settings)?,
            script: Rc::clone(&self.script),
            assembler: wire::RequestAssembler::default(),
            pending: VecDeque::new(),
        }))
    }
}

#[derive(Debug)]
struct ScriptPort {
    line: Box<dyn SerialPort>,
    script: Rc<RefCell<Script>>,
    assembler: wire::RequestAssembler,
    pending: VecDeque<u8>,
}

impl SerialPort for ScriptPort {
    fn bytes_to_read(&mut self) -> io::Result<usize> {
        Ok(self.pending.len() + self.line.bytes_to_read()?)
    }

    fn bytes_to_write(&mut self) -> io::Result<usize> {
        self.line.bytes_to_write()
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            return self.line.read(buf);
        }
        let count = buf.len().min(self.pending.len());
        for (slot, byte) in buf.iter_mut().zip(self.pending.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let request = self.assembler.push(data).pop().expect("complete request");
        let reply = {
            let mut script = self.script.borrow_mut();
            script.requests.push(request.clone());
            script.replies.get_mut(&request.cmd).and_then(VecDeque::pop_front)
        };
        if let Some((status, payload)) = reply {
            let mut frame = vec![
                wire::SYNC,
                (payload.len() + 6) as u8,
                request.dst,
                request.seq,
                request.cmd,
                status,
                payload.len() as u8,
            ];
            frame.extend(payload);
            frame.push(wire::checksum(&frame[1..]));
            self.pending.extend(wire::stuff(&frame));
            Ok(())
        } else {
            self.line.write(data)
        }
    }

    fn drain(&mut self, timeout: Duration) -> io::Result<bool> {
        assert_eq!(timeout, Duration::MAX, "synchronous writes have no drain cutoff");
        self.line.drain(timeout)
    }

    fn purge(&mut self) -> io::Result<()> {
        self.pending.clear();
        self.line.purge()
    }
}

#[test]
fn context_survives_contention_and_releases_ownership_between_reader_and_led_work() {
    let serial = SimSerial::new();
    serial.aime_reader(COM);
    let settings = SerialSettings { baud: 38400, ..Default::default() };
    let competing_owner = serial.open(COM, &settings).expect("external owner");
    let mut rig = Rig::with(serial.clone());
    drop(competing_owner);
    assert_eq!(rig.init(), InitStep::Done);
    assert!(serial.open(COM, &settings).is_err());
    rig.now += 2101;
    rig.ports.tick(rig.now);
    drop(serial.open(COM, &settings).expect("reader hold released"));
    rig.reader.set_led_colour([1, 2, 3]).expect("queued after physical close");
    rig.now += 20;
    rig.ports.tick(rig.now);
    assert!(serial.open(COM, &settings).is_err());
    rig.ports.tick(rig.now + 351);
    drop(serial.open(COM, &settings).expect("LED hold released"));
    assert_eq!(rig.sim.requests().last().map(|entry| entry.request.payload.as_slice()), Some(&[1, 2, 3][..]));
}

#[test]
fn identity_recognition_preserves_exact_prefix_version_and_led_presence_rules() {
    let scripted = ScriptSerial::new(SimSerial::new());
    scripted.reply(cmd::GET_FW_VERSION, 0, vec![0x9A]);
    scripted.reply(cmd::GET_HW_VERSION, 0, b"TN32MSEC003S H/W".to_vec());
    scripted.reply(cmd::LED_BOARD_INFO, 0, vec![b'A'; 63]);
    let mut rig = scripted.rig();
    assert_eq!(rig.init(), InitStep::Done);
    let info = rig.reader.info();
    assert_eq!(info.generation, 0);
    assert_eq!(info.fw_version, "9a");
    assert!(!info.led_present);
    assert_eq!(info.led_fw_version, 0);

    let scripted = ScriptSerial::new(SimSerial::new());
    scripted.reply(cmd::LED_BOARD_INFO, 0, vec![b'L', 0xFF]);
    let mut rig = scripted.rig();
    assert_eq!(rig.init(), InitStep::Done);
    let info = rig.reader.info();
    let request = scripted
        .script
        .borrow()
        .requests
        .iter()
        .find(|request| request.cmd == cmd::LED_BOARD_INFO)
        .expect("board request")
        .clone();
    let checksum = wire::checksum(&[8, request.dst, request.seq, cmd::LED_BOARD_INFO, 0, 2, b'L', 0xFF]);
    assert!(info.led_present);
    assert_eq!(info.led_board_name, "L");
    assert_eq!(info.led_fw_version, checksum);
}

#[test]
fn binary_completion_status_not_image_size_controls_transfer() {
    let serial = SimSerial::new();
    serial.aime_reader(COM).set_generation(2);
    let scripted = ScriptSerial::new(serial);
    for _ in 0..48 {
        scripted.reply(cmd::BIN_BLOCK, 0, Vec::new());
    }
    scripted.reply(cmd::BIN_BLOCK, 8, Vec::new());
    let mut rig = scripted.rig();
    let mut next_image = image(0x96);
    next_image[..256].fill(0xA5);
    rig.reader
        .load_firmware(
            &FirmwareFiles { bin_gen2: Some(image(0x95)), bin_gen3: Some(next_image), ..Default::default() },
            true,
        )
        .expect("two images");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Done);
    let script = scripted.script.borrow();
    let blocks: Vec<_> = script.requests.iter().filter(|request| request.cmd == cmd::BIN_BLOCK).collect();
    assert_eq!(blocks.len(), 49);
    assert_eq!(blocks[48].payload, [0xA5; 256]);
    assert_eq!(rig.reader.firmware_progress(), (48, 48));
}

#[test]
fn a_new_firmware_load_resets_the_guard_but_restarting_the_same_update_does_not() {
    let scripted = ScriptSerial::new(SimSerial::new());
    scripted.reply(cmd::HEX_DATA, 2, Vec::new());
    scripted.reply(cmd::HEX_DATA, 2, Vec::new());
    let mut rig = scripted.rig();
    let files =
        FirmwareFiles { hex: Some(hex_file("TN32MSEC003S H/W Ver3.0", "F/W Ver1.3", 12)), ..Default::default() };
    rig.reader.load_firmware(&files, false).expect("valid update");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Failed);
    assert_eq!(scripted.script.borrow().requests.iter().filter(|request| request.cmd == cmd::HEX_DATA).count(), 2);
    rig.reader.load_firmware(&files, false).expect("new update");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Done);
}

#[test]
fn firmware_loaders_ignore_suffixes_after_the_native_data_limits() {
    let mut rig = Rig::new();
    let mut hex = hex_file("TN32MSEC003S H/W Ver3.0", "F/W Ver1.3", 350);
    hex.extend_from_slice(b"not an Intel HEX record\n");
    let mut bin = image(0x95);
    bin.extend_from_slice(b"unused suffix");
    rig.reader
        .load_firmware(&FirmwareFiles { hex: Some(hex), bin_gen2: Some(bin), ..Default::default() }, true)
        .expect("native loaders inspect only their bounded prefix");
    assert_eq!(drive_firmware(&mut rig), FirmwareStep::Done);
    assert_eq!(rig.reader.firmware_progress(), (350, 350));
}

#[test]
fn mifare_block_two_family_replaces_the_key_b_authentication_kind() {
    for (first, expected, valid) in [(0x01, 1, true), (0x21, 0, true), (0x31, 2, false)] {
        let mut rig = Rig::new();
        let mut code = [0x11; 10];
        code[0] = first;
        rig.sim.place_aime_card(code);
        assert_eq!(rig.init(), InitStep::Done);
        let (step, card) = rig.scan(3, 1000);
        assert_eq!(step, PollStep::Finished);
        assert_eq!(card.auth_kind, expected);
        assert_eq!(card.cards[0].valid, valid);
    }
}

#[test]
fn felica_status_three_invalidates_physical_reader_readiness_before_retry_delivery() {
    let scripted = ScriptSerial::new(SimSerial::new());
    scripted.reply(cmd::FELICA_THROUGH, 3, Vec::new());
    let mut rig = scripted.rig();
    rig.sim.place_card(SimCard::FeliCaLite { idm: IDM, value: 2_000_000, slot: 5 });
    assert_eq!(rig.init(), InitStep::Done);
    let commands = rig.ports.unit_commands(rig.reader.id(), UnitSlot::default()).expect("bound reader");
    assert!(commands.usable());
    let (step, _) = rig.scan(2, 1000);
    assert_eq!(step, PollStep::Finished);
    assert!(!commands.usable());
    assert_eq!(rig.init(), InitStep::Done);
    assert!(commands.usable());
}
