//! Board switches and deferred LED opcodes (`spec/client/io.md` §4).
//!
//! The staging and generation rules are specific to this wire protocol; schema views and the shared snapshot
//! implementation provide the byte handling rather than another serialization layer.

use amdaemon_proto::schema::board_io::ClientBoardIo;
use amdaemon_proto::schema::image::ServerMirror;

use crate::Client;
use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::received::received;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut};

#[derive(Debug)]
pub(crate) struct BoardIoCtrl {
    snapshot: BlockSnapshot,
    pub(crate) desired: [bool; 2],
    initialized: [bool; 2],
    dirty: [bool; 2],
}

impl BoardIoCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientBoardIo @ 0x1A1C),
            desired: [false; 2],
            initialized: [false; 2],
            dirty: [false; 2],
        }
    }

    pub(crate) fn set_led(&mut self, index: usize, on: bool, force: bool) -> Result<(), Error> {
        let desired = self.desired.get_mut(index).ok_or_else(|| Error::logic("LED index is out of range"))?;
        if force || !self.initialized[index] || *desired != on {
            *desired = on;
            self.dirty[index] = true;
        }
        Ok(())
    }
}

impl Controller for BoardIoCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }

    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.desired = [false; 2];
        self.initialized = [false; 2];
        self.dirty = [false; 2];
        let mut block = snapshot_mut!(ClientBoardIo, self.snapshot);
        let mut request = block.led_request_mut();
        request.generation_mut().set(0).expect("an integer accepts every value");
        request.commands_mut().set(&[0; 2]).expect("the command array has two elements");
    }

    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, board_io).led_response().generation();
        let mut block = snapshot_mut!(ClientBoardIo, self.snapshot);
        let mut request = block.led_request_mut();
        if request.generation() <= response && self.dirty.iter().any(|&dirty| dirty) {
            let generation = request.generation().max(response).wrapping_add(1);
            request.generation_mut().set(generation).expect("an integer accepts every value");
            let commands: [u8; 2] = std::array::from_fn(|index| {
                if !self.dirty[index] {
                    0
                } else if self.desired[index] {
                    1
                } else {
                    2
                }
            });
            request.commands_mut().set(&commands).expect("the command array has two elements");
            for (initialized, dirty) in self.initialized.iter_mut().zip(self.dirty) {
                *initialized |= dirty;
            }
            self.dirty = [false; 2];
        }
        self.snapshot.restore(io.client);
    }

    fn after_exchange(&mut self, _: &mut Io<'_>) {}
    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

/// Board switches from ServerData and locally staged LEDs.
#[derive(Debug)]
pub struct BoardIO<'a> {
    client: &'a mut Client,
}

impl Client {
    /// Board switches and LEDs.
    pub fn board_io(&mut self) -> BoardIO<'_> {
        BoardIO { client: self }
    }
}

impl BoardIO<'_> {
    /// Number of board DIP switches.
    pub const DIP_SWITCH_COUNT: usize = 8;
    /// Number of board push switches.
    pub const PUSH_SWITCH_COUNT: usize = 2;
    /// Number of independently staged board LEDs.
    pub const BOARD_LED_COUNT: usize = 2;

    /// Returns the board DIP-switch bitfield from ServerData.
    pub fn dip_switch_bits(&self) -> u8 {
        received!(self.client.server(), board_io).dip_switch_bits()
    }
    /// Returns the application DIP-switch value published in ServerData.
    pub fn dip_switch_app_value(&self) -> u8 {
        received!(self.client.server(), board_io).dip_switch_app_value()
    }
    /// Returns the board push-switch bitfield from ServerData.
    pub fn push_switch_bits(&self) -> u8 {
        received!(self.client.server(), board_io).push_switch_bits()
    }

    /// A DIP switch. The original returning-hook fallback is false.
    pub fn is_dip_switch_on(&self, index: usize) -> bool {
        crate::error::or(self.try_is_dip_switch_on(index), false)
    }

    pub fn try_is_dip_switch_on(&self, index: usize) -> Result<bool, Error> {
        if index >= Self::DIP_SWITCH_COUNT {
            return Err(Error::logic("DIP switch index is out of range"));
        }
        Ok(self.dip_switch_bits() & (1 << index) != 0)
    }

    /// A push switch. The original returning-hook fallback is false.
    pub fn is_push_switch_on(&self, index: usize) -> bool {
        crate::error::or(self.try_is_push_switch_on(index), false)
    }

    pub fn try_is_push_switch_on(&self, index: usize) -> Result<bool, Error> {
        if index >= Self::PUSH_SWITCH_COUNT {
            return Err(Error::logic("push switch index is out of range"));
        }
        Ok(self.push_switch_bits() & (1 << index) != 0)
    }

    /// Stages an LED; the original returning-hook fallback makes no change.
    pub fn set_led_state(&mut self, index: usize, on: bool, force: bool) -> () {
        crate::error::or(self.try_set_led_state(index, on, force), ())
    }

    pub fn try_set_led_state(&mut self, index: usize, on: bool, force: bool) -> Result<(), Error> {
        self.client.controllers.board_io.set_led(index, on, force)
    }

    /// Desired LED state, not hardware readback. The original returning-hook fallback is false.
    pub fn is_current_led_state_on(&self, index: usize) -> bool {
        crate::error::or(self.try_is_current_led_state_on(index), false)
    }

    pub fn try_is_current_led_state_on(&self, index: usize) -> Result<bool, Error> {
        self.client
            .controllers
            .board_io
            .desired
            .get(index)
            .copied()
            .ok_or_else(|| Error::logic("LED index is out of range"))
    }

    /// Returns the two locally desired LED states, including unsent changes.
    pub fn current_led_state_bits(&self) -> u8 {
        let desired = self.client.controllers.board_io.desired;
        u8::from(desired[0]) | (u8::from(desired[1]) << 1)
    }
}
