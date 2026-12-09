//! JVS direct SVIO inputs and deferred general output (`spec/client/io.md` §5).
//! The generation-gated output staging is protocol-specific; no request executor or synthetic success flag is
//! associated with JVS output.

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::jvs::{ClientJvs, ServerJvsNodeRef, SwitchUnitRef};

use crate::Client;
use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::received::received_io;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut};

pub(crate) struct JvsCtrl {
    snapshot: BlockSnapshot,
    pub(crate) desired: [u64; 4],
    initialized: [bool; 4],
    dirty: [bool; 4],
    detect_counter: u32,
    detect_hook: Option<Box<dyn FnMut(u32)>>,
}

impl std::fmt::Debug for JvsCtrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JvsCtrl")
            .field("desired", &self.desired)
            .field("dirty", &self.dirty)
            .field("detect_counter", &self.detect_counter)
            .finish_non_exhaustive()
    }
}

impl JvsCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientJvs @ 0xB78),
            desired: [0; 4],
            initialized: [false; 4],
            dirty: [false; 4],
            detect_counter: 0,
            detect_hook: None,
        }
    }

    pub(crate) fn set_bits(&mut self, node: usize, bits: u64, force: bool) -> Result<(), Error> {
        let desired = self.desired.get_mut(node).ok_or_else(|| Error::logic("JVS node index is out of range"))?;
        if force || !self.initialized[node] || *desired != bits {
            *desired = bits;
            self.dirty[node] = true;
        }
        Ok(())
    }

    fn auto_zero(&mut self, io: &Io<'_>) {
        let server = received_io!(io.server_io, jvs);
        for (index, node) in server.nodes().iter().take(server.node_count() as usize).enumerate() {
            if node.auto_output_zero() {
                self.desired[index] = 0;
                self.initialized[index] = false;
                self.dirty[index] = false;
            }
        }
    }
}

impl Controller for JvsCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
        self.auto_zero(io);
    }

    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.desired = [0; 4];
        self.dirty = [false; 4];
        self.initialized = [false; 4];
        self.snapshot.bytes_mut().fill(0);
    }

    fn before_exchange(&mut self, io: &mut Io<'_>) {
        let server = received_io!(io.server_io, jvs);
        if self.detect_counter != server.detect_counter() {
            self.detect_counter = server.detect_counter();
            *io.devices_changed = true;
            if let Some(hook) = &mut self.detect_hook {
                hook(self.detect_counter);
            }
        }
        let mut block = snapshot_mut!(ClientJvs, self.snapshot);
        let mut nodes = block.nodes_mut();
        for index in 0..server.node_count() as usize {
            let Some(response) = server.nodes().get(index) else { break };
            let Some(mut request) = nodes.get_mut(index) else { break };
            if self.dirty[index] && request.generation() <= response.generation() {
                let generation = request.generation().max(response.generation()).wrapping_add(1);
                request.generation_mut().set(generation).expect("an integer accepts every value");
                request.task_mut().set(0).expect("an integer accepts every value");
                request.info_mut().set(&self.desired[index].to_le_bytes()).expect("the mask has eight bytes");
                self.initialized[index] = true;
                self.dirty[index] = false;
            }
        }
        self.snapshot.restore(io.client);
    }

    fn after_exchange(&mut self, _: &mut Io<'_>) {}
    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

fn node(client: &Client, index: usize) -> Result<ServerJvsNodeRef<'_>, Error> {
    let server = received_io!(client.server_io(), jvs);
    if index >= server.node_count() as usize {
        return Err(Error::logic("JVS node index is out of range"));
    }
    server.nodes().get(index).ok_or_else(|| Error::logic("JVS node index is out of range"))
}

/// JVS bus facade.
#[derive(Debug)]
pub struct Jvs<'a> {
    client: &'a mut Client,
}
/// One currently detected JVS node.
#[derive(Debug)]
pub struct JvsNode<'a> {
    client: &'a mut Client,
    index: usize,
}
/// Absolute switch levels and wrapping edge counters (not frame deltas).
#[derive(Debug)]
pub struct JvsSwitchInput<'a> {
    client: &'a Client,
    index: usize,
}
/// Raw analog channels.
#[derive(Debug)]
pub struct JvsAnalogInput<'a> {
    client: &'a Client,
    index: usize,
}
/// Raw rotary positions.
#[derive(Debug)]
pub struct JvsRotaryInput<'a> {
    client: &'a Client,
    index: usize,
}
/// Desired general-output bits.
#[derive(Debug)]
pub struct JvsGeneralOutput<'a> {
    client: &'a mut Client,
    index: usize,
}

impl Client {
    /// Borrows the JVS bus facade.
    pub fn jvs(&mut self) -> Jvs<'_> {
        Jvs { client: self }
    }
}

impl Jvs<'_> {
    /// Whether at least one node or port is currently published.
    pub fn is_available(&self) -> bool {
        self.node_count() != 0
    }
    /// Returns the node count published in ServerIO.
    pub fn node_count(&self) -> usize {
        received_io!(self.client.server_io(), jvs).node_count() as usize
    }
    /// The original returning-hook fallback binds a node with index -1.
    pub fn node(&mut self, index: usize) -> JvsNode<'_> {
        let index = crate::error::or(node(self.client, index).map(|_| index), usize::MAX);
        JvsNode { client: self.client, index }
    }

    pub fn try_node(&mut self, index: usize) -> Result<JvsNode<'_>, Error> {
        node(self.client, index)?;
        Ok(JvsNode { client: self.client, index })
    }
    /// Replaces the detection-counter callback; called in the pre-exchange detection stage.
    pub fn set_detect_hook(&mut self, hook: Option<Box<dyn FnMut(u32)>>) {
        self.client.controllers.jvs.detect_hook = hook;
    }
}

impl JvsNode<'_> {
    /// Borrows this node's switch inputs from ServerIO.
    pub fn switch_input(&self) -> JvsSwitchInput<'_> {
        JvsSwitchInput { client: self.client, index: self.index }
    }
    /// Borrows this node's analog inputs from ServerIO.
    pub fn analog_input(&self) -> JvsAnalogInput<'_> {
        JvsAnalogInput { client: self.client, index: self.index }
    }
    /// Borrows this node's rotary inputs from ServerIO.
    pub fn rotary_input(&self) -> JvsRotaryInput<'_> {
        JvsRotaryInput { client: self.client, index: self.index }
    }
    /// Borrows this node's locally staged general output.
    pub fn general_output(&mut self) -> JvsGeneralOutput<'_> {
        JvsGeneralOutput { client: self.client, index: self.index }
    }
}

impl JvsSwitchInput<'_> {
    /// Number of addressable JVS system switch bits.
    pub const SYSTEM_BIT_COUNT: usize = 8;
    /// Number of addressable switch bits per player.
    pub const PLAYER_BIT_COUNT: usize = 64;

    fn system(&self, bit: usize) -> Result<SwitchUnitRef<'_>, Error> {
        let switches = node(self.client, self.index)?.switch_input();
        switches.systems().get(bit).ok_or_else(|| Error::logic("system bit index is out of range"))
    }
    fn player(&self, player: usize, bit: usize) -> Result<SwitchUnitRef<'_>, Error> {
        let switches = node(self.client, self.index)?.switch_input();
        if player >= switches.player_count() as usize {
            return Err(Error::logic("player index is out of range"));
        }
        let row = switches.players().get(player).ok_or_else(|| Error::logic("player index is out of range"))?;
        row.units().get(bit).ok_or_else(|| Error::logic("player bit index is out of range"))
    }
    /// The original returning-hook fallback is zero.
    pub fn system_bits(&self) -> u16 {
        crate::error::or(self.try_system_bits(), 0)
    }

    pub fn try_system_bits(&self) -> Result<u16, Error> {
        Ok(node(self.client, self.index)?
            .switch_input()
            .systems()
            .iter()
            .enumerate()
            .fold(0, |bits, (index, unit)| bits | (u16::from(unit.on()) << index)))
    }
    /// The original returning-hook fallback is false.
    pub fn is_system_on(&self, bit: usize) -> bool {
        crate::error::or(self.try_is_system_on(bit), false)
    }

    pub fn try_is_system_on(&self, bit: usize) -> Result<bool, Error> {
        Ok(self.system(bit)?.on())
    }
    /// Absolute u8 counter. The original returning-hook fallback is zero.
    pub fn system_flip_count(&self, bit: usize, on: bool) -> u8 {
        crate::error::or(self.try_system_flip_count(bit, on), 0)
    }

    pub fn try_system_flip_count(&self, bit: usize, on: bool) -> Result<u8, Error> {
        let unit = self.system(bit)?;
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
        let switches = node(self.client, self.index)?.switch_input();
        if player >= switches.player_count() as usize {
            return Err(Error::logic("player index is out of range"));
        }
        let row = switches.players().get(player).ok_or_else(|| Error::logic("player index is out of range"))?;
        Ok(row.units().iter().enumerate().fold(0, |bits, (index, unit)| bits | (u64::from(unit.on()) << index)))
    }
    /// The original returning-hook fallback is false.
    pub fn is_player_on(&self, player: usize, bit: usize) -> bool {
        crate::error::or(self.try_is_player_on(player, bit), false)
    }

    pub fn try_is_player_on(&self, player: usize, bit: usize) -> Result<bool, Error> {
        Ok(self.player(player, bit)?.on())
    }
    /// Absolute u8 counter. The original returning-hook fallback is zero.
    pub fn player_flip_count(&self, player: usize, bit: usize, on: bool) -> u8 {
        crate::error::or(self.try_player_flip_count(player, bit, on), 0)
    }

    pub fn try_player_flip_count(&self, player: usize, bit: usize, on: bool) -> Result<u8, Error> {
        let unit = self.player(player, bit)?;
        Ok(if on { unit.count_to_on() } else { unit.count_to_off() })
    }
}

impl JvsAnalogInput<'_> {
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
    /// Raw u16, without logical-input scaling. The original returning-hook fallback is zero.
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
impl JvsRotaryInput<'_> {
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
impl JvsGeneralOutput<'_> {
    /// Number of addressable general-output bits.
    pub const BIT_COUNT: usize = 64;
    /// Stages a full mask. The original returning-hook fallback makes no change.
    pub fn set_bits(&mut self, bits: u64, force: bool) -> () {
        crate::error::or(self.try_set_bits(bits, force), ())
    }

    pub fn try_set_bits(&mut self, bits: u64, force: bool) -> Result<(), Error> {
        node(self.client, self.index)?;
        self.client.controllers.jvs.set_bits(self.index, bits, force)
    }
    /// The original returning-hook fallback makes no change.
    pub fn set_bit(&mut self, bit: usize, on: bool, force: bool) -> () {
        crate::error::or(self.try_set_bit(bit, on, force), ())
    }

    pub fn try_set_bit(&mut self, bit: usize, on: bool, force: bool) -> Result<(), Error> {
        if bit >= Self::BIT_COUNT {
            return Err(Error::logic("bit index is out of range"));
        }
        let bits = self.try_current_bits()?;
        self.try_set_bits(if on { bits | (1 << bit) } else { bits & !(1 << bit) }, force)
    }
    /// Stages zero. The original returning-hook fallback makes no change.
    pub fn reset_bits(&mut self, force: bool) -> () {
        crate::error::or(self.try_reset_bits(force), ())
    }

    pub fn try_reset_bits(&mut self, force: bool) -> Result<(), Error> {
        self.try_set_bits(0, force)
    }
    /// Desired mask, not readback. The original returning-hook fallback is zero.
    pub fn current_bits(&self) -> u64 {
        crate::error::or(self.try_current_bits(), 0)
    }

    pub fn try_current_bits(&self) -> Result<u64, Error> {
        node(self.client, self.index)?;
        Ok(self.client.controllers.jvs.desired[self.index])
    }
}
