//! USBIO SVIO inputs and merged output requests (`spec/client/io.md` §6).
//! General/PWM equality gates and unique-command tail preservation are protocol-specific. The existing schema
//! views, snapshots and executor do the byte handling and request lifecycle.

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::jvs::SwitchUnitRef;
use amdaemon_proto::schema::usb_io::{
    ClientOutputInfo, ClientUsbIo, NODE_CAPACITY, OUTPUT_INFO_SIZE, ServerUsbIoNodeRef,
};
use widestring::U16CStr;

use crate::Client;
use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::payload::{Info, payload_mut};
use crate::received::received_io;
use crate::request::{Executor, RequestState};
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut};

type Payload = Info<OUTPUT_INFO_SIZE>;

#[derive(Debug)]
struct Node {
    executor: Executor<Payload>,
    general: u64,
    general_initialized: bool,
    duties: [u8; 8],
    pwm_initialized: bool,
    uniques: [[u8; 62]; 9],
}
impl Default for Node {
    fn default() -> Self {
        Self {
            executor: Executor::default(),
            general: 0,
            general_initialized: false,
            duties: [0; 8],
            pwm_initialized: false,
            uniques: [[0; 62]; 9],
        }
    }
}
impl Node {
    fn stage(&mut self, write: impl FnOnce(&mut Payload)) -> RequestState {
        if let Some(pending) = self.executor.pending_mut().back_mut() {
            write(&mut pending.info);
            return pending.state();
        }
        let mut payload = Payload::default();
        write(&mut payload);
        self.executor.enqueue(0, payload)
    }
}

pub(crate) struct UsbIoCtrl {
    snapshot: BlockSnapshot,
    nodes: Vec<Node>,
    detect_counter: u32,
    detect_hook: Option<Box<dyn FnMut(u32)>>,
}
impl std::fmt::Debug for UsbIoCtrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsbIoCtrl")
            .field("nodes", &self.nodes)
            .field("detect_counter", &self.detect_counter)
            .finish_non_exhaustive()
    }
}
impl UsbIoCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientUsbIo @ 0x218),
            nodes: Vec::new(),
            detect_counter: 0,
            detect_hook: None,
        }
    }
    fn node(&self, index: usize) -> Result<&Node, Error> {
        self.nodes.get(index).ok_or_else(|| Error::logic("USBIO node index is out of range"))
    }
    fn node_mut(&mut self, index: usize) -> Result<&mut Node, Error> {
        self.nodes.get_mut(index).ok_or_else(|| Error::logic("USBIO node index is out of range"))
    }
    fn sync(&mut self, io: &Io<'_>, auto_zero: bool) {
        let server = received_io!(io.server_io, usb_io);
        self.nodes.resize_with((server.node_count() as usize).min(NODE_CAPACITY), Node::default);
        for (index, node) in self.nodes.iter_mut().enumerate() {
            let Some(info) = server.nodes().get(index).map(|node| node.output_info()) else { break };
            if auto_zero && info.auto_output_zero() {
                node.general = 0;
                node.general_initialized = false;
                node.duties = [0; 8];
                node.pwm_initialized = false;
            }
        }
    }
    pub(crate) fn current_bits(&self, index: usize) -> Result<u64, Error> {
        Ok(self.node(index)?.general)
    }
    pub(crate) fn current_duties(&self, index: usize) -> Result<&[u8; 8], Error> {
        Ok(&self.node(index)?.duties)
    }
    pub(crate) fn set_bits(&mut self, index: usize, bits: u64, force: bool) -> Result<RequestState, Error> {
        let node = self.node_mut(index)?;
        if node.general_initialized && node.general == bits && !force {
            return Ok(RequestState::empty());
        }
        node.general = bits;
        node.general_initialized = true;
        Ok(node.stage(|payload| {
            let mut info = payload_mut!(ClientOutputInfo, payload);
            let mut general = info.general_mut();
            general.requested_mut().set(true).expect("a boolean is valid");
            general.bits_mut().set(bits).expect("an integer accepts every value");
        }))
    }
    pub(crate) fn set_duties(&mut self, index: usize, duties: &[u8], force: bool) -> Result<RequestState, Error> {
        let node = self.node_mut(index)?;
        if duties.len() > 8 {
            return Err(Error::logic("PWM slot count exceeds the wire buffer"));
        }
        if node.pwm_initialized && node.duties[..duties.len()] == *duties && !force {
            return Ok(RequestState::empty());
        }
        node.duties[..duties.len()].copy_from_slice(duties);
        node.pwm_initialized = true;
        let all = node.duties;
        Ok(node.stage(|payload| {
            let mut info = payload_mut!(ClientOutputInfo, payload);
            let mut pwm = info.pwm_mut();
            pwm.requested_mut().set(true).expect("a boolean is valid");
            pwm.duties_mut().set(&all).expect("the duty array has eight bytes");
        }))
    }
    pub(crate) fn set_duty(&mut self, index: usize, slot: usize, duty: u8, force: bool) -> Result<RequestState, Error> {
        let node = self.node(index)?;
        if slot >= 8 {
            return Err(Error::logic("PWM slot index exceeds the wire buffer"));
        }
        let mut duties = node.duties;
        duties[slot] = duty;
        self.set_duties(index, &duties, force)
    }
    fn set_unique(&mut self, index: usize, slot: usize, data: &[u8]) -> Result<RequestState, Error> {
        let node = self.node_mut(index)?;
        if data.len() > 62 {
            return Err(Error::logic("unique output data size is out of range"));
        }
        node.uniques[slot][..data.len()].copy_from_slice(data);
        let all = node.uniques[slot];
        Ok(node.stage(|payload| {
            let mut info = payload_mut!(ClientOutputInfo, payload);
            let mut uniques = info.uniques_mut();
            let mut unique = uniques.get_mut(slot).expect("a configured command selects one of nine slots");
            unique.requested_mut().set(true).expect("a boolean is valid");
            unique.data_mut().set(&all).expect("a unique payload has 62 bytes");
        }))
    }
}
impl Controller for UsbIoCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
        self.sync(io, true);
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        for node in &mut self.nodes {
            node.executor.reset();
            node.general = 0;
            node.general_initialized = false;
            node.duties = [0; 8];
            node.pwm_initialized = false;
            node.uniques = [[0; 62]; 9];
        }
        let mut block = snapshot_mut!(ClientUsbIo, self.snapshot);
        let mut nodes = block.nodes_mut();
        for index in 0..self.nodes.len() {
            let Some(mut request) = nodes.get_mut(index) else { break };
            request.generation_mut().set(0).expect("an integer accepts every value");
            request.task_mut().set(0).expect("an integer accepts every value");
        }
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received_io!(io.server_io, usb_io);
        let changed = self.detect_counter != server.detect_counter();
        if changed {
            self.detect_counter = server.detect_counter();
            *io.devices_changed = true;
            if let Some(hook) = &mut self.detect_hook {
                hook(self.detect_counter);
            }
        }
        let mut block = snapshot_mut!(ClientUsbIo, self.snapshot);
        let mut nodes = block.nodes_mut();
        for (index, node) in self.nodes.iter_mut().enumerate() {
            let Some(response) = server.nodes().get(index).map(|node| node.response()) else { break };
            let Some(mut request) = nodes.get_mut(index) else { break };
            if let Some(sent) = node.executor.try_send(request.generation(), response.generation()) {
                request.generation_mut().set(sent.generation).expect("an integer accepts every value");
                request.task_mut().set(0).expect("an integer accepts every value");
                request.info_mut().set(&sent.request.info.0).expect("the payload has the info length");
            }
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let server = received_io!(io.server_io, usb_io);
        let block = crate::snapshot::snapshot_ref!(ClientUsbIo, self.snapshot);
        for (index, node) in self.nodes.iter_mut().enumerate() {
            let Some(response) = server.nodes().get(index).map(|node| node.response()) else { break };
            let Some(request) = block.nodes().get(index) else { break };
            node.executor.try_complete(request.generation(), response.generation(), response.succeeded());
        }
    }
    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

fn node(client: &Client, index: usize) -> Result<ServerUsbIoNodeRef<'_>, Error> {
    client.controllers.usb_io.node(index)?;
    received_io!(client.server_io(), usb_io)
        .nodes()
        .get(index)
        .ok_or_else(|| Error::logic("USBIO node index is out of range"))
}

/// USBIO bus facade.
#[derive(Debug)]
pub struct UsbIO<'a> {
    client: &'a mut Client,
}
/// One USBIO node and its child inputs/outputs.
#[derive(Debug)]
pub struct UsbIONode<'a> {
    client: &'a mut Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIOSwitchInput<'a> {
    client: &'a Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIOAnalogInput<'a> {
    client: &'a Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIORotaryInput<'a> {
    client: &'a Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIOUniqueInput<'a> {
    client: &'a Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIOGeneralOutput<'a> {
    client: &'a mut Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIOPwmOutput<'a> {
    client: &'a mut Client,
    index: usize,
}
#[derive(Debug)]
pub struct UsbIOUniqueOutput<'a> {
    client: &'a mut Client,
    index: usize,
}

impl Client {
    /// Borrows the USBIO bus facade.
    pub fn usb_io(&mut self) -> UsbIO<'_> {
        UsbIO { client: self }
    }
}
impl UsbIO<'_> {
    /// Whether at least one node or port is currently published.
    pub fn is_available(&self) -> bool {
        self.node_count() != 0
    }
    /// Returns the node count cached from ServerIO at activation, bounded by the wire array capacity.
    pub fn node_count(&self) -> usize {
        self.client.controllers.usb_io.nodes.len()
    }
    /// The original returning-hook fallback binds node -1.
    pub fn node(&mut self, index: usize) -> UsbIONode<'_> {
        let index = crate::error::or(node(self.client, index).map(|_| index), usize::MAX);
        UsbIONode { client: self.client, index }
    }

    pub fn try_node(&mut self, index: usize) -> Result<UsbIONode<'_>, Error> {
        node(self.client, index)?;
        Ok(UsbIONode { client: self.client, index })
    }
    /// Called when the detect counter changes in the pre-exchange stage.
    pub fn set_detect_hook(&mut self, hook: Option<Box<dyn FnMut(u32)>>) {
        self.client.controllers.usb_io.detect_hook = hook;
    }
}
impl UsbIONode<'_> {
    /// The original returning-hook fallback is an empty UTF-16 string.
    pub fn board_number(&self) -> &U16CStr {
        crate::error::or(self.try_board_number(), widestring::u16cstr!(""))
    }

    pub fn try_board_number(&self) -> Result<&U16CStr, Error> {
        Ok(node(self.client, self.index)?.name())
    }
    /// The original returning-hook fallback is an empty UTF-16 string.
    pub fn custom_chip_number(&self) -> &U16CStr {
        crate::error::or(self.try_custom_chip_number(), widestring::u16cstr!(""))
    }

    pub fn try_custom_chip_number(&self) -> Result<&U16CStr, Error> {
        Ok(node(self.client, self.index)?.code())
    }
    /// The original returning-hook fallback is zero.
    pub fn firm_revision(&self) -> u8 {
        crate::error::or(self.try_firm_revision(), 0)
    }

    pub fn try_firm_revision(&self) -> Result<u8, Error> {
        Ok(node(self.client, self.index)?.revision())
    }
    /// Borrows this node's switch inputs from ServerIO.
    pub fn switch_input(&self) -> UsbIOSwitchInput<'_> {
        UsbIOSwitchInput { client: self.client, index: self.index }
    }
    /// Borrows this node's analog inputs from ServerIO.
    pub fn analog_input(&self) -> UsbIOAnalogInput<'_> {
        UsbIOAnalogInput { client: self.client, index: self.index }
    }
    /// Borrows this node's rotary inputs from ServerIO.
    pub fn rotary_input(&self) -> UsbIORotaryInput<'_> {
        UsbIORotaryInput { client: self.client, index: self.index }
    }
    /// Borrows this node's unique-command input from ServerIO.
    pub fn unique_input(&self) -> UsbIOUniqueInput<'_> {
        UsbIOUniqueInput { client: self.client, index: self.index }
    }
    /// Borrows this node's locally staged general output.
    pub fn general_output(&mut self) -> UsbIOGeneralOutput<'_> {
        UsbIOGeneralOutput { client: self.client, index: self.index }
    }
    /// Borrows this node's locally staged PWM output.
    pub fn pwm_output(&mut self) -> UsbIOPwmOutput<'_> {
        UsbIOPwmOutput { client: self.client, index: self.index }
    }
    /// Borrows this node's locally staged unique-command output.
    pub fn unique_output(&mut self) -> UsbIOUniqueOutput<'_> {
        UsbIOUniqueOutput { client: self.client, index: self.index }
    }
    /// The original returning-hook fallback is zero.
    pub fn coin_slot_count(&self) -> u32 {
        crate::error::or(self.try_coin_slot_count(), 0)
    }

    pub fn try_coin_slot_count(&self) -> Result<u32, Error> {
        Ok(node(self.client, self.index)?.unique_input().reported_count())
    }
    /// The original returning-hook fallback is zero.
    pub fn coin_value(&self, slot: usize) -> u16 {
        crate::error::or(self.try_coin_value(slot), 0)
    }

    pub fn try_coin_value(&self, slot: usize) -> Result<u16, Error> {
        let input = node(self.client, self.index)?.unique_input();
        if slot >= input.reported_count() as usize {
            return Err(Error::logic("coin slot index is out of range"));
        }
        input
            .descriptors()
            .get(slot)
            .map(|descriptor| descriptor.code())
            .ok_or_else(|| Error::logic("coin slot index is out of range"))
    }
    /// Descriptor condition bytes (the two flags followed by reserved/padding). The original returning-hook
    /// fallback is a static empty condition.
    pub fn coin_condition(&self, slot: usize) -> UsbIOCoinCondition {
        crate::error::or(self.try_coin_condition(slot), UsbIOCoinCondition { flag0: false, flag1: false, reserved: 0 })
    }

    pub fn try_coin_condition(&self, slot: usize) -> Result<UsbIOCoinCondition, Error> {
        let input = node(self.client, self.index)?.unique_input();
        if slot >= input.reported_count() as usize {
            return Err(Error::logic("coin slot index is out of range"));
        }
        let descriptor =
            input.descriptors().get(slot).ok_or_else(|| Error::logic("coin slot index is out of range"))?;
        Ok(UsbIOCoinCondition {
            flag0: descriptor.flag0(),
            flag1: descriptor.flag1(),
            reserved: descriptor.reserved_04(),
        })
    }
}

/// The published condition bytes of a USBIO coin descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbIOCoinCondition {
    /// First condition flag published for the coin descriptor.
    pub flag0: bool,
    /// Second condition flag published for the coin descriptor.
    pub flag1: bool,
    /// Reserved condition byte, preserved without interpretation.
    pub reserved: u8,
}

impl UsbIOSwitchInput<'_> {
    /// Number of addressable switch bits per player.
    pub const PLAYER_BIT_COUNT: usize = 64;
    fn system(&self, test: bool) -> Result<SwitchUnitRef<'_>, Error> {
        let input = node(self.client, self.index)?.switch_input();
        Ok(if test { input.test() } else { input.tilt() })
    }
    fn player(&self, player: usize, bit: usize) -> Result<SwitchUnitRef<'_>, Error> {
        let input = node(self.client, self.index)?.switch_input();
        if player >= input.player_count() as usize {
            return Err(Error::logic("player index is out of range"));
        }
        let row = input.players().get(player).ok_or_else(|| Error::logic("player index is out of range"))?;
        row.units().get(bit).ok_or_else(|| Error::logic("player bit index is out of range"))
    }
    /// The original returning-hook fallback is false.
    pub fn is_test_on(&self) -> bool {
        crate::error::or(self.try_is_test_on(), false)
    }

    pub fn try_is_test_on(&self) -> Result<bool, Error> {
        Ok(self.system(true)?.on())
    }
    /// The original returning-hook fallback is false.
    pub fn is_tilt_on(&self) -> bool {
        crate::error::or(self.try_is_tilt_on(), false)
    }

    pub fn try_is_tilt_on(&self) -> Result<bool, Error> {
        Ok(self.system(false)?.on())
    }
    /// Absolute edge counter; the original returning-hook fallback is zero.
    pub fn test_flip_count(&self, on: bool) -> u8 {
        crate::error::or(self.try_test_flip_count(on), 0)
    }

    pub fn try_test_flip_count(&self, on: bool) -> Result<u8, Error> {
        let unit = self.system(true)?;
        Ok(if on { unit.count_to_on() } else { unit.count_to_off() })
    }
    /// Absolute edge counter; the original returning-hook fallback is zero.
    pub fn tilt_flip_count(&self, on: bool) -> u8 {
        crate::error::or(self.try_tilt_flip_count(on), 0)
    }

    pub fn try_tilt_flip_count(&self, on: bool) -> Result<u8, Error> {
        let unit = self.system(false)?;
        Ok(if on { unit.count_to_on() } else { unit.count_to_off() })
    }
    /// The original returning-hook fallback is zero.
    pub fn player_count(&self) -> u32 {
        crate::error::or(self.try_player_count(), 0)
    }

    pub fn try_player_count(&self) -> Result<u32, Error> {
        Ok(node(self.client, self.index)?.switch_input().player_count())
    }
    /// The original returning-hook fallback is zero.
    pub fn player_bits(&self, player: usize) -> u64 {
        crate::error::or(self.try_player_bits(player), 0)
    }

    pub fn try_player_bits(&self, player: usize) -> Result<u64, Error> {
        let input = node(self.client, self.index)?.switch_input();
        if player >= input.player_count() as usize {
            return Err(Error::logic("player index is out of range"));
        }
        let row = input.players().get(player).ok_or_else(|| Error::logic("player index is out of range"))?;
        Ok(row.units().iter().enumerate().fold(0, |bits, (index, unit)| bits | (u64::from(unit.on()) << index)))
    }
    /// The original returning-hook fallback is false.
    pub fn is_player_on(&self, player: usize, bit: usize) -> bool {
        crate::error::or(self.try_is_player_on(player, bit), false)
    }

    pub fn try_is_player_on(&self, player: usize, bit: usize) -> Result<bool, Error> {
        Ok(self.player(player, bit)?.on())
    }
    /// Absolute edge counter; the original returning-hook fallback is zero.
    pub fn player_flip_count(&self, player: usize, bit: usize, on: bool) -> u8 {
        crate::error::or(self.try_player_flip_count(player, bit, on), 0)
    }

    pub fn try_player_flip_count(&self, player: usize, bit: usize, on: bool) -> Result<u8, Error> {
        let unit = self.player(player, bit)?;
        Ok(if on { unit.count_to_on() } else { unit.count_to_off() })
    }
}
impl UsbIOAnalogInput<'_> {
    /// The original returning-hook fallback is zero.
    pub fn channel_count(&self) -> u32 {
        crate::error::or(self.try_channel_count(), 0)
    }

    pub fn try_channel_count(&self) -> Result<u32, Error> {
        Ok(node(self.client, self.index)?.analog_input().channel_count())
    }
    /// The original returning-hook fallback is zero.
    pub fn valid_bit_count(&self) -> u16 {
        crate::error::or(self.try_valid_bit_count(), 0)
    }

    pub fn try_valid_bit_count(&self) -> Result<u16, Error> {
        Ok(node(self.client, self.index)?.analog_input().valid_bit_count())
    }
    /// Raw u16, not scaled. The original returning-hook fallback is zero.
    pub fn value(&self, channel: usize) -> u16 {
        crate::error::or(self.try_value(channel), 0)
    }

    pub fn try_value(&self, channel: usize) -> Result<u16, Error> {
        let input = node(self.client, self.index)?.analog_input();
        if channel >= input.channel_count() as usize {
            return Err(Error::logic("channel index is out of range"));
        }
        input.values().get(channel).ok_or_else(|| Error::logic("channel index is out of range"))
    }
}
impl UsbIORotaryInput<'_> {
    /// The original returning-hook fallback is zero.
    pub fn channel_count(&self) -> u32 {
        crate::error::or(self.try_channel_count(), 0)
    }

    pub fn try_channel_count(&self) -> Result<u32, Error> {
        Ok(node(self.client, self.index)?.rotary_input().channel_count())
    }
    /// Raw u16 position. The original returning-hook fallback is zero.
    pub fn value(&self, channel: usize) -> u16 {
        crate::error::or(self.try_value(channel), 0)
    }

    pub fn try_value(&self, channel: usize) -> Result<u16, Error> {
        let input = node(self.client, self.index)?.rotary_input();
        if channel >= input.channel_count() as usize {
            return Err(Error::logic("channel index is out of range"));
        }
        input.values().get(channel).ok_or_else(|| Error::logic("channel index is out of range"))
    }
}
impl UsbIOUniqueInput<'_> {
    /// Size in bytes of the published unique-input payload.
    pub const RAW_SIZE: usize = 29;
    /// The original returning-hook fallback is false.
    pub fn is_supported(&self, command: u8) -> bool {
        crate::error::or(self.try_is_supported(command), false)
    }

    pub fn try_is_supported(&self, command: u8) -> Result<bool, Error> {
        let input = node(self.client, self.index)?.unique_input();
        Ok(command != 0 && input.commands().contains(&command))
    }
    /// A parsed TLV payload, None if supported but absent/malformed. Length is the returned slice length. The
    /// original returning-hook fallback is null/size zero.
    pub fn get(&self, command: u8) -> Option<&[u8]> {
        crate::error::or(self.try_get(command), None)
    }

    pub fn try_get(&self, command: u8) -> Result<Option<&[u8]>, Error> {
        if !self.try_is_supported(command)? {
            return Err(Error::logic("unique input command is not supported"));
        }
        let raw = self.try_raw()?;
        let mut at = 0;
        while at + 2 <= raw.len() {
            let code = raw[at];
            let length = raw[at + 1] as usize;
            if code == 0 || at + 2 + length > raw.len() {
                break;
            }
            if code == command {
                return Ok(Some(&raw[at + 2..at + 2 + length]));
            }
            at += 2 + length;
        }
        Ok(None)
    }
    /// The original returning-hook fallback is null.
    pub fn raw(&self) -> &[u8; 29] {
        crate::error::or(self.try_raw(), &[0; 29])
    }

    pub fn try_raw(&self) -> Result<&[u8; 29], Error> {
        Ok(node(self.client, self.index)?.unique_input().data())
    }
}
impl UsbIOGeneralOutput<'_> {
    /// Number of addressable general-output bits.
    pub const BIT_COUNT: usize = 64;
    /// Equal initialized values coalesce to an empty handle unless forced. The original validation fallback is
    /// an empty RequestState.
    pub fn set_bits(&mut self, bits: u64, force: bool) -> RequestState {
        crate::error::or(self.try_set_bits(bits, force), RequestState::empty())
    }

    pub fn try_set_bits(&mut self, bits: u64, force: bool) -> Result<RequestState, Error> {
        self.client.controllers.usb_io.set_bits(self.index, bits, force)
    }
    /// The original validation fallback is an empty RequestState.
    pub fn set_bit(&mut self, bit: usize, on: bool, force: bool) -> RequestState {
        crate::error::or(self.try_set_bit(bit, on, force), RequestState::empty())
    }

    pub fn try_set_bit(&mut self, bit: usize, on: bool, force: bool) -> Result<RequestState, Error> {
        if bit >= 64 {
            return Err(Error::logic("bit index is out of range"));
        }
        let current = self.try_current_bits()?;
        self.try_set_bits(if on { current | (1 << bit) } else { current & !(1 << bit) }, force)
    }
    /// The original validation fallback is an empty RequestState.
    pub fn reset_bits(&mut self, force: bool) -> RequestState {
        crate::error::or(self.try_reset_bits(force), RequestState::empty())
    }

    pub fn try_reset_bits(&mut self, force: bool) -> Result<RequestState, Error> {
        self.try_set_bits(0, force)
    }
    /// Local desired mask. The original returning-hook fallback is zero.
    pub fn current_bits(&self) -> u64 {
        crate::error::or(self.try_current_bits(), 0)
    }

    pub fn try_current_bits(&self) -> Result<u64, Error> {
        self.client.controllers.usb_io.current_bits(self.index)
    }
}
impl UsbIOPwmOutput<'_> {
    /// The original returning-hook fallback is zero.
    pub fn slot_count(&self) -> u32 {
        crate::error::or(self.try_slot_count(), 0)
    }

    pub fn try_slot_count(&self) -> Result<u32, Error> {
        Ok(node(self.client, self.index)?.output_info().pwm_slot_count())
    }
    /// Stages a prefix, preserving other duties. Safe slices cannot be null even when empty. The original
    /// validation fallback is an empty RequestState.
    pub fn set_duties(&mut self, duties: &[u8], force: bool) -> RequestState {
        crate::error::or(self.try_set_duties(duties, force), RequestState::empty())
    }

    pub fn try_set_duties(&mut self, duties: &[u8], force: bool) -> Result<RequestState, Error> {
        if duties.len() > self.try_slot_count()? as usize {
            return Err(Error::logic("PWM slot count is out of range"));
        }
        self.client.controllers.usb_io.set_duties(self.index, duties, force)
    }
    /// The original validation fallback is an empty RequestState.
    pub fn set_duty(&mut self, slot: usize, duty: u8, force: bool) -> RequestState {
        crate::error::or(self.try_set_duty(slot, duty, force), RequestState::empty())
    }

    pub fn try_set_duty(&mut self, slot: usize, duty: u8, force: bool) -> Result<RequestState, Error> {
        if slot >= self.try_slot_count()? as usize {
            return Err(Error::logic("PWM slot index is out of range"));
        }
        self.client.controllers.usb_io.set_duty(self.index, slot, duty, force)
    }
    /// The original validation fallback is an empty RequestState.
    pub fn reset_duties(&mut self, force: bool) -> RequestState {
        crate::error::or(self.try_reset_duties(force), RequestState::empty())
    }

    pub fn try_reset_duties(&mut self, force: bool) -> Result<RequestState, Error> {
        let count = self.try_slot_count()? as usize;
        if count > 8 {
            return Err(Error::logic("published PWM slot count exceeds the wire buffer"));
        }
        self.try_set_duties(&[0; 8][..count], force)
    }
    /// Local eight-byte desired buffer. The original returning-hook fallback is null.
    pub fn current_duties(&self) -> &[u8; 8] {
        crate::error::or(self.try_current_duties(), &[0; 8])
    }

    pub fn try_current_duties(&self) -> Result<&[u8; 8], Error> {
        self.client.controllers.usb_io.current_duties(self.index)
    }
    /// The original returning-hook fallback is zero.
    pub fn current_duty(&self, slot: usize) -> u8 {
        crate::error::or(self.try_current_duty(slot), 0)
    }

    pub fn try_current_duty(&self, slot: usize) -> Result<u8, Error> {
        if slot >= self.try_slot_count()? as usize {
            return Err(Error::logic("PWM slot index is out of range"));
        }
        self.try_current_duties()?.get(slot).copied().ok_or_else(|| Error::logic("PWM slot index is out of range"))
    }
}
impl UsbIOUniqueOutput<'_> {
    /// Maximum payload length of one unique output command.
    pub const MAX_DATA_SIZE: usize = 62;
    /// The original returning-hook fallback is false.
    pub fn is_supported(&self, command: u8) -> bool {
        crate::error::or(self.try_is_supported(command), false)
    }

    pub fn try_is_supported(&self, command: u8) -> Result<bool, Error> {
        let output = node(self.client, self.index)?.output_info();
        Ok(command != 0 && output.unique_commands().contains(&command))
    }
    /// Always queues accepted data; tail bytes are preserved. Empty slices represent null/size zero. The
    /// original validation fallback is an empty RequestState.
    pub fn set(&mut self, command: u8, data: &[u8]) -> RequestState {
        crate::error::or(self.try_set(command, data), RequestState::empty())
    }

    pub fn try_set(&mut self, command: u8, data: &[u8]) -> Result<RequestState, Error> {
        let slot = self.command_slot(command)?;
        self.client.controllers.usb_io.set_unique(self.index, slot, data)
    }
    /// Local complete 62-byte buffer. The original returning-hook fallback is null.
    pub fn current(&self, command: u8) -> &[u8; 62] {
        crate::error::or(self.try_current(command), &[0; 62])
    }

    pub fn try_current(&self, command: u8) -> Result<&[u8; 62], Error> {
        let slot = self.command_slot(command)?;
        Ok(&self.client.controllers.usb_io.node(self.index)?.uniques[slot])
    }
    fn command_slot(&self, command: u8) -> Result<usize, Error> {
        let info = node(self.client, self.index)?.output_info();
        if command != 0
            && let Some(slot) = info.unique_commands().iter().position(|&entry| entry == command)
        {
            return Ok(slot);
        }
        Err(Error::logic("unique output command is not supported"))
    }
}
