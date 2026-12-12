//! The reader manager core (`spec/libam/aime.md` E.2, D.6): per-port command queue with one outstanding command,
//! response routing, timeouts and lazy exclusive COM ownership. Contexts survive contention; acquisition happens
//! at send time and the receive cycle releases idle ownership after the reader/LED hold interval.

use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;

use super::wire::{self, Assembler, Response, cmd};
use super::{Card, CardKind, FollowUp, ReaderConfig, ReaderInfo, SendError};
use backend::{SerialPort, SerialPorts, SerialSettings};

/// Queue capacity (`add` fails above 29 queued entries).
const QUEUE_MAX: usize = 30;
/// A sent head command that did not complete within this time clears the queue (D.6.2 slot deadline).
const SLOT_TIMEOUT_MS: u64 = 1950;
/// Failed send attempts before the port's queue is failed ("Data Send Retry Error", D.6 send retry).
const SEND_ATTEMPTS: u8 = 4;
/// Least time between two send attempts.
const SEND_RETRY_MS: u64 = 16;

/// A frame waiting for or in flight on a port.
struct Queued {
    frame: Vec<u8>,
    cmd: u8,
    /// Wire unit of the frame (`dst`, minus 8 for the extension board commands).
    unit: u8,
    /// Unit slot that waits for the response; `None` for LED frames (fire and forget).
    owner: Option<usize>,
    sent_at: Option<u64>,
}

/// One COM port (`0x41E0` byte port context).
struct Port {
    com: u16,
    /// Physical ownership is independent of the persistent port context.
    line: Option<Box<dyn SerialPort>>,
    asm: Assembler,
    seq: u8,
    queue: VecDeque<Queued>,
    led_cancelled: bool,
    last_activity: u64,
    hold_ms: u64,
    /// Failed attempts at sending the head so far.
    failed_sends: u8,
    /// No send attempt before this time.
    retry_at: u64,
}

/// The state of one reader unit (`cAiMeNFCRW`, E.3.1).
pub(super) struct Unit {
    pub id: u32,
    pub port: usize,
    /// Wire unit address (`unit & 7`).
    pub addr: u8,
    pub config: ReaderConfig,
    /// Driver active (`+308`): commands other than LED colours are refused when clear.
    pub active: bool,
    /// Reader initialised (`+311`).
    pub initialised: bool,
    /// Unit error (`+305`).
    pub unit_error: bool,
    /// Stop requested (`+310`).
    pub stop: bool,
    /// rw flag bit of the port (`+16856`).
    pub rw: bool,
    /// Response of the command in flight, delivered by the pump.
    pub response: Option<Response>,
    /// A command of this unit is queued or outstanding.
    pub pending: bool,
    /// Response timer duration armed for the next send (`+41908`).
    pub timer_ms: u32,
    /// Response deadline (`+344`), set when the armed command is sent.
    pub deadline: u64,
    /// The timer is running (`+41907`).
    pub timer_armed: bool,
    /// A failed enqueue arms an immediate timeout ("SEND COMMAND FAULT").
    pub forced_expiry: bool,
    /// Pseudo-random state for the FeliCa Lite challenge.
    pub rng: u64,
    pub info: ReaderInfo,

    // init sequence (`[324]`)
    pub init_state: u8,

    // polling (`[328]` and friends)
    pub seq: u8,
    pub filter: u8,
    pub amiibo_mode: bool,
    pub polling_started: bool,
    pub poll_again: bool,
    pub start_time: u64,
    pub restart_at: u64,
    pub scan_deadline: u64,
    pub has_time_limit: bool,
    pub post_stop_deadline: u64,
    pub detect_retry: u8,
    pub retry_counter: u8,
    pub key_index: u8,
    pub auth_kind: u8,
    pub card_count: u32,
    pub current: usize,
    pub cards: [Card; 2],
    pub block1: [u8; 16],
    pub follow_up: Option<FollowUp>,
    /// FeliCa step to run once polling stopped (`[41948]`): the first SEQ of the flow, 0 for none.
    pub felica_follow: u8,
    pub felica_class: u8,
    pub felica_error: u32,
    pub felica_retry: u8,
    pub mobile_os: u8,
    pub rc: [u8; 16],
    /// The FeliCa Lite ID block 0x82 (`+41930`).
    pub id_block: [u8; 16],

    // firmware (`[316]`, `[320]`)
    pub fw_state: u8,
    pub led_state: u8,
    pub force: bool,
    pub hex_lines: Vec<String>,
    pub file_hw: String,
    pub file_fw: String,
    pub images: [Option<Vec<u8>>; 2],
    pub file_names: [String; 3],
    /// File version bytes `[41300 + generation]`: LED/gen 1 at 1, gen 2 at 2, gen 3 at 3.
    pub file_version: [u8; 4],
    pub fw_index: u32,
    pub fw_restarted: bool,
    pub sleep_until: u64,
}

impl Unit {
    fn new(id: u32, port: usize, config: ReaderConfig, seed: u64) -> Self {
        Self {
            id,
            port,
            addr: ((id / 1000) & 7) as u8,
            config,
            active: true,
            initialised: false,
            unit_error: false,
            stop: false,
            rw: false,
            response: None,
            pending: false,
            timer_ms: 0,
            deadline: 0,
            timer_armed: false,
            forced_expiry: false,
            rng: seed | 1,
            info: ReaderInfo { led_board_name: "No LED Board".into(), ..ReaderInfo::default() },
            init_state: 0,
            seq: 0,
            filter: 0,
            amiibo_mode: false,
            polling_started: false,
            poll_again: false,
            start_time: 0,
            restart_at: 0,
            scan_deadline: 0,
            has_time_limit: false,
            post_stop_deadline: 0,
            detect_retry: 0,
            retry_counter: 0,
            key_index: 0,
            auth_kind: 0,
            card_count: 0,
            current: 0,
            cards: [blank_card(), blank_card()],
            block1: [0; 16],
            follow_up: None,
            felica_follow: 0,
            felica_class: 0,
            felica_error: 0,
            felica_retry: 0,
            mobile_os: 0,
            rc: [0; 16],
            id_block: [0; 16],
            fw_state: 0,
            led_state: 0,
            force: false,
            hex_lines: Vec::new(),
            file_hw: String::new(),
            file_fw: String::new(),
            images: [None, None],
            file_names: Default::default(),
            file_version: [0xFF; 4],
            fw_index: 0,
            fw_restarted: false,
            sleep_until: 0,
        }
    }

    /// Arms the response timer for the next command (`0x14034B5A0`).
    pub fn arm(&mut self, ms: u32) {
        self.timer_ms = ms;
        self.timer_armed = false;
        self.forced_expiry = false;
    }

    /// The armed timer ran out (`0x140348850`).
    pub fn expired(&self, now: u64) -> bool {
        self.forced_expiry || (self.timer_armed && now > self.deadline)
    }

    /// The next pseudo-random byte (xorshift64*).
    pub fn random_byte(&mut self) -> u8 {
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        (self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
    }
}

/// A fresh card record (`kind` 4 = detect failure is the initial value in the original; the stepper resets it).
pub(super) fn blank_card() -> Card {
    Card { name: [b' '; 4], kind: CardKind::None, ..Card::default() }
}

/// The reader manager.
pub(super) struct Hub {
    serial: Rc<dyn SerialPorts>,
    baud: u32,
    ports: Vec<Port>,
    pub units: Vec<Unit>,
    /// A command was sent since the manager was created (`byte_1409CFD48`).
    pub any_sent: bool,
}

impl Hub {
    pub fn new(serial: Rc<dyn SerialPorts>, high_baud: bool) -> Self {
        Self {
            serial,
            baud: if high_baud { 115_200 } else { 38_400 },
            ports: Vec::new(),
            units: Vec::new(),
            any_sent: false,
        }
    }

    /// 8N1, no flow control, DTR asserted, no native write timeout (`spec/libam/aime.md` D.2).
    fn settings(&self) -> SerialSettings {
        SerialSettings { baud: self.baud, dtr: true, ..SerialSettings::default() }
    }

    /// Creates unopened contexts for the distinct COM numbers; binding never depends on physical acquisition.
    pub fn open(&mut self, ids: &[u32]) -> Vec<u16> {
        let mut created = Vec::new();
        for id in ids {
            let com = (id % 1000) as u16;
            if self.ports.iter().any(|port| port.com == com) {
                continue;
            }
            self.ports.push(Port {
                com,
                line: None,
                asm: Assembler::default(),
                seq: 0,
                queue: VecDeque::new(),
                led_cancelled: false,
                last_activity: 0,
                hold_ms: 0,
                failed_sends: 0,
                retry_at: 0,
            });
            created.push(com);
        }
        created
    }

    /// Binds (or rebinds) the unit of `id`; `None` only when no context exists for its COM number.
    pub fn bind(&mut self, id: u32, mut config: ReaderConfig) -> Option<usize> {
        let com = (id % 1000) as u16;
        let port = self.ports.iter().position(|port| port.com == com)?;
        config.command_timeout_ms = config.command_timeout_ms.clamp(1000, 1900);
        config.board_timeout_ms = config.board_timeout_ms.max(2000);
        let seed = u64::from(id).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let unit = Unit::new(id, port, config, seed);
        match self.units.iter().position(|unit| unit.id == id) {
            Some(index) => {
                let rng = self.units[index].rng;
                self.units[index] = Unit { rng, ..unit };
                Some(index)
            }
            None => {
                self.units.push(unit);
                Some(self.units.len() - 1)
            }
        }
    }

    /// Closes every port (`0x140344440`); the original's bit mask is 0 for a clean close.
    pub fn close(&mut self) -> u32 {
        self.ports.clear();
        self.units.clear();
        0
    }

    pub(super) fn port_idle(&self, u: usize) -> bool {
        self.ports[self.units[u].port].line.is_none()
    }

    pub(super) fn cancel_led(&mut self, u: usize) {
        let port = &mut self.ports[self.units[u].port];
        if !port.led_cancelled {
            port.queue.retain(|entry| !matches!(entry.cmd, 0x80 | cmd::LED_COLOUR));
            port.led_cancelled = true;
        }
    }

    pub(super) fn resume_led(&mut self, u: usize) {
        self.ports[self.units[u].port].led_cancelled = false;
    }

    /// Queues a request of unit `u` (`0x140349510`). Commands from `0x80` take the extension board selector from the
    /// first payload byte (`0xFF` -> `0x18`).
    pub fn send(&mut self, u: usize, command: u8, payload: &[u8]) -> Result<(), SendError> {
        let unit = &self.units[u];
        if !unit.active && command != cmd::LED_COLOUR {
            return Err(SendError::Inactive);
        }
        let (dst, body) = if command >= 0x80 {
            let selector = payload.first().copied().unwrap_or(0xFF);
            (if selector == 0xFF { 0x18 } else { wire::dst_for(command, selector) }, payload.get(1..).unwrap_or(&[]))
        } else {
            (unit.addr, payload)
        };
        let wire_unit = if command >= 0x80 { dst - 8 } else { dst };
        // 0x80 / 0x81 / 0x82 are LED frames: no reply is awaited. Only the colour frames replace a queued twin.
        let fire_and_forget = matches!(command, 0x80..=0x82);
        let led = command == 0x80 || command == cmd::LED_COLOUR;
        let owner = (!fire_and_forget).then_some(u);
        let port = &mut self.ports[unit.port];
        if command == cmd::LED_COLOUR && port.led_cancelled && body != [0; 3] {
            return Ok(());
        }
        port.seq = port.seq.wrapping_add(1);
        let frame = wire::stuff(&wire::request(dst, port.seq, command, body));
        self.any_sent = true;
        if port.queue.len() >= QUEUE_MAX {
            return Err(SendError::QueueFull);
        }
        if led
            && let Some(entry) = port
                .queue
                .iter_mut()
                .skip(1)
                .find(|entry| entry.cmd == command && entry.unit == wire_unit && entry.sent_at.is_none())
        {
            entry.frame = frame;
            return Ok(());
        }
        port.queue.push_back(Queued { frame, cmd: command, unit: wire_unit, owner, sent_at: None });
        if owner.is_some() {
            self.units[u].pending = true;
        }
        Ok(())
    }

    /// Sends with the response timer armed to `ms`; a refused send arms an immediate timeout.
    pub fn send_armed(&mut self, u: usize, ms: u32, command: u8, payload: &[u8]) {
        self.units[u].arm(ms);
        if self.send(u, command, payload).is_err() {
            self.units[u].forced_expiry = true;
        }
    }

    /// Takes the pending response when it answers `command`.
    pub fn take_response(&mut self, u: usize, command: u8) -> Option<Response> {
        let unit = &mut self.units[u];
        if unit.response.as_ref().is_some_and(|response| response.cmd == command) { unit.response.take() } else { None }
    }

    /// Removes the queued or outstanding entries of `command` for unit `u` (`0x140347230`).
    pub fn clear_command(&mut self, u: usize, command: u8) {
        let port = self.units[u].port;
        self.ports[port].queue.retain(|entry| !(entry.owner == Some(u) && entry.cmd == command));
        self.units[u].pending = self.ports[port].queue.iter().any(|entry| entry.owner == Some(u));
    }

    /// Drops everything queued for unit `u` and the unit's rw flag.
    pub fn clear_unit(&mut self, u: usize) {
        let port = self.units[u].port;
        self.ports[port].queue.retain(|entry| entry.owner != Some(u));
        let unit = &mut self.units[u];
        unit.pending = false;
        unit.rw = false;
    }

    /// Every sequencer step refreshes the activity latch, even if its rw flag was already set.
    pub(super) fn touch_reader(&mut self, u: usize, now: u64) {
        let unit = &mut self.units[u];
        unit.rw = true;
        self.ports[unit.port].last_activity = now;
    }

    /// One manager cycle for every context, including those waiting to acquire the physical port.
    pub fn pump(&mut self, now: u64) {
        for index in 0..self.ports.len() {
            self.pump_port(index, now);
        }
    }

    fn pump_port(&mut self, index: usize, now: u64) {
        // An LED head that was sent is popped on the next scan.
        while self.ports[index].queue.front().is_some_and(|head| head.owner.is_none() && head.sent_at.is_some()) {
            self.ports[index].queue.pop_front();
        }
        self.send_head(index, now);
        self.receive(index, now);
        self.time_out(index, now);
        self.release_idle(index, now);
    }

    /// Sends the head (`dataSend`): at most 4 failed attempts 16 ms apart, then the queue fails. The original makes
    /// them on its COM-port thread, so the frame never waits; here each pump makes at most one attempt.
    fn send_head(&mut self, index: usize, now: u64) {
        if self.ports[index].queue.front().is_none_or(|head| head.sent_at.is_some()) || now < self.ports[index].retry_at
        {
            return;
        }
        let settings = self.settings();
        let port = &mut self.ports[index];
        if port.line.is_none() {
            port.line = self.serial.open(port.com, &settings).ok();
        }
        let sent = match (port.line.as_mut(), port.queue.front()) {
            (Some(line), Some(head)) => write_frame(line.as_mut(), &head.frame).is_ok(),
            _ => false,
        };
        if !sent {
            port.failed_sends += 1;
            port.retry_at = now + SEND_RETRY_MS;
            if port.failed_sends >= SEND_ATTEMPTS {
                self.fail_port(index);
            }
            return;
        }
        port.failed_sends = 0;
        if let Some(head) = port.queue.front_mut() {
            head.sent_at = Some(now);
            port.last_activity = now;
            port.hold_ms = if matches!(head.cmd, 0x80 | 0x81) { 350 } else { 2100 };
            if let Some(owner) = head.owner {
                let unit = &mut self.units[owner];
                unit.deadline = now + u64::from(unit.timer_ms);
                unit.timer_armed = true;
            }
        }
    }

    /// An idle receive cycle clears stale rw flags before releasing the exclusive handle. Queued work and
    /// outstanding commands keep ownership; an rw transition or received bytes restarts the hold interval.
    fn release_idle(&mut self, index: usize, now: u64) {
        let port = &mut self.ports[index];
        if port.line.is_none() || !port.queue.is_empty() || now <= port.last_activity + port.hold_ms {
            return;
        }
        for unit in self.units.iter_mut().filter(|unit| unit.port == index) {
            unit.rw = false;
        }
        port.line = None;
        port.asm = Assembler::default();
    }

    fn receive(&mut self, index: usize, now: u64) {
        if self.ports[index].queue.front().is_none_or(|head| head.owner.is_none() || head.sent_at.is_none()) {
            return;
        }
        let mut line = self.ports[index].line.take();
        let mut responses = Vec::new();
        let mut failed = false;
        if let Some(port) = line.as_mut() {
            loop {
                let waiting = match port.bytes_to_read() {
                    Ok(count) => count,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                };
                if waiting == 0 {
                    break;
                }
                let mut buf = vec![0u8; waiting.min(512)];
                match port.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => {
                        self.ports[index].last_activity = now;
                        responses.extend(self.ports[index].asm.push(&buf[..count]));
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
        }
        self.ports[index].line = line;
        if failed {
            self.fail_port(index);
            return;
        }
        for response in responses {
            self.dispatch(index, response, now);
        }
    }

    /// Accepts a response when it answers the sent head (cmd and unit match), else drops it ("DIFFICULT COMMAND").
    fn dispatch(&mut self, index: usize, response: Response, now: u64) {
        let port = &mut self.ports[index];
        let Some(head) = port.queue.front() else { return };
        let unit_of_response = if response.cmd >= 0x80 { response.dst.wrapping_sub(8) } else { response.dst };
        if head.sent_at.is_none() || head.cmd != response.cmd || head.unit != unit_of_response {
            return;
        }
        let Some(owner) = head.owner else { return };
        port.queue.pop_front();
        if response.status == 3 {
            self.reset_port(index, owner, now);
        }
        let unit = &mut self.units[owner];
        unit.pending = false;
        unit.response = Some(response);
    }

    /// Status 3 recreates an unopened transport before command-specific handling. Only the responding reader's
    /// initialised flag is cleared; other units sharing its persistent queue remain bound.
    fn reset_port(&mut self, index: usize, owner: usize, now: u64) {
        let port = &mut self.ports[index];
        port.line = None;
        port.asm = Assembler::default();
        port.last_activity = now;
        self.units[owner].initialised = false;
    }

    /// The sent head did not complete within the slot deadline: every waiting unit gets the error flag and the queue
    /// is cleared (there is no resend, D.6.2).
    fn time_out(&mut self, index: usize, now: u64) {
        let port = &self.ports[index];
        let Some(head) = port.queue.front() else { return };
        let late = head.owner.is_some() && head.sent_at.is_some_and(|sent| now > sent + SLOT_TIMEOUT_MS);
        if late {
            self.fail_port(index);
        }
    }

    /// Clears the queue of a port and flags all waiting units.
    fn fail_port(&mut self, index: usize) {
        let port = &mut self.ports[index];
        port.failed_sends = 0;
        port.retry_at = 0;
        for entry in port.queue.drain(..) {
            if let Some(owner) = entry.owner {
                let unit = &mut self.units[owner];
                unit.unit_error = true;
                unit.forced_expiry = true;
                unit.pending = false;
                unit.rw = false;
            }
        }
    }
}

/// The printable ASCII of a block, anything else as a space (`rec+16`).
pub(super) fn printable(bytes: &[u8]) -> [u8; 4] {
    let mut name = [b' '; 4];
    for (slot, &byte) in name.iter_mut().zip(bytes) {
        if (0x20..0x7F).contains(&byte) {
            *slot = byte;
        }
    }
    name
}

/// Waits for native write completion without adding a separate one-second drain deadline. The command response
/// timer is independent and is armed only after this completes.
fn write_frame(port: &mut dyn SerialPort, frame: &[u8]) -> std::io::Result<()> {
    port.write(frame)?;
    while !port.drain(Duration::MAX)? {}
    Ok(())
}
