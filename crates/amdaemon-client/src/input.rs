//! Input relations, sampled values and the `Input`/`InputUnit` facades.
//!
//! The controller copies relation identifiers because the received `ServerData` mirror can be replaced on every
//! IPC exchange. Hardware is sampled after an exchange; facade reads never consume or mutate that sample.

use std::cell::RefCell;
use std::rc::Rc;

use amdaemon_proto::schema::board_io::ServerBoardIoRef;
use amdaemon_proto::schema::can::ServerCanRef;
use amdaemon_proto::schema::image::{ServerIoMirror, ServerMirror};
use amdaemon_proto::schema::input::{CanInfo, InputDeviceType, InputInfo, SYSTEM_PLAYER, ServerInputRef};
use amdaemon_proto::schema::jvs::ServerJvsRef;
use amdaemon_proto::schema::usb_io::ServerUsbIoRef;
use widestring::U16Str;

use crate::can::AckCache;
use crate::client::Client;
use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::io_id::{
    Id, SYSTEM_SELECTOR, bound_id, check_endpoints, copy_id, id_to_u16, player_selector, selector_index,
    validate_endpoints,
};
use crate::received::{received, received_io};

#[derive(Debug, Clone, Copy, Default)]
struct Sample {
    value: i64,
    direct: i64,
    flip_on: Option<i64>,
    flip_off: Option<i64>,
    counter_on: Option<u8>,
    counter_off: Option<u8>,
    counter_supported: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct InputState {
    value: i64,
    direct: i64,
    delta: i64,
    min: i64,
    max: i64,
    flip_on: i64,
    flip_off: i64,
    previous_on: Option<u8>,
    previous_off: Option<u8>,
    has_sample: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InputRoute {
    kind: InputDeviceType,
    index: usize,
    info: InputInfo,
    min: i64,
    max: i64,
}

#[derive(Debug, Clone)]
struct InputBinding {
    id: Id,
    routes: Vec<InputRoute>,
    bucket_count: usize,
    state: InputState,
}

#[derive(Debug)]
pub(crate) struct InputCtrl {
    bindings: [Vec<InputBinding>; 9],
    can_acks: Rc<RefCell<AckCache>>,
    cleared: bool,
}

impl InputCtrl {
    pub(crate) fn new(setup: &Setup<'_>) -> Self {
        Self {
            bindings: std::array::from_fn(|_| Vec::new()),
            can_acks: Rc::clone(&setup.shared.can_acks),
            cleared: true,
        }
    }

    fn rebuild(&mut self, server: ServerInputRef<'_>, can: ServerCanRef<'_>, server_io: &ServerIoMirror) {
        let jvs = received_io!(server_io, jvs);
        let usb = received_io!(server_io, usb_io);
        self.bindings = std::array::from_fn(|selector| {
            let set = if selector == 0 {
                server.system()
            } else {
                server.players().get(selector - 1).expect("player selector below schema capacity")
            };
            let mut bindings: Vec<InputBinding> = Vec::new();
            for relation in set.relations().iter().take(set.count() as usize) {
                let id = Id::from_received(relation.id());
                let route = canonicalize_route(InputRoute {
                    kind: relation.device().kind(),
                    index: relation.device().index() as usize,
                    info: relation.device().info().copy_into(),
                    min: 0,
                    max: 0,
                });
                let accepted = valid_input_route(route, &jvs, &usb, &can);
                let route = if accepted {
                    let (min, max) = route_bounds(route, &jvs, &usb);
                    InputRoute { min, max, ..route }
                } else {
                    route
                };
                if let Some(binding) = bindings.iter_mut().find(|binding| binding.id == id) {
                    if accepted {
                        insert_route(&mut binding.routes, &mut binding.bucket_count, route);
                    }
                } else {
                    let mut routes = Vec::new();
                    let mut bucket_count = 8;
                    if accepted {
                        insert_route(&mut routes, &mut bucket_count, route);
                    }
                    let state = if self.cleared {
                        InputState::default()
                    } else {
                        self.bindings[selector]
                            .iter()
                            .find(|binding| binding.id == id)
                            .map_or_else(InputState::default, |binding| binding.state)
                    };
                    bindings.push(InputBinding { id, routes, bucket_count, state });
                }
            }
            bindings
        });
        self.cleared = false;
    }

    fn binding(&self, selector: u16, id: &U16Str) -> Result<&InputBinding, Error> {
        let id = Id::from_user(id)?;
        self.bindings
            .get(selector_index(selector))
            .and_then(|bindings| bindings.iter().find(|binding| binding.id == id))
            .ok_or_else(|| Error::logic("id is not found"))
    }

    fn exists(&self, selector: u16, id: &U16Str) -> bool {
        let Ok(id) = Id::from_user(id) else { return false };
        self.bindings
            .get(selector_index(selector))
            .is_some_and(|bindings| bindings.iter().any(|binding| binding.id == id))
    }

    fn value(&self, selector: u16, id: &U16Str) -> Result<i64, Error> {
        Ok(self.binding(selector, id)?.state.value)
    }

    fn delta(&self, selector: u16, id: &U16Str) -> Result<i64, Error> {
        Ok(self.binding(selector, id)?.state.delta)
    }

    fn direct_value(&self, selector: u16, id: &U16Str) -> Result<i64, Error> {
        Ok(self.binding(selector, id)?.state.direct)
    }

    fn flip_delta(&self, selector: u16, id: &U16Str, on: bool) -> Result<i64, Error> {
        Ok(if on { self.binding(selector, id)?.state.flip_on } else { self.binding(selector, id)?.state.flip_off })
    }

    fn min_value(&self, selector: u16, id: &U16Str) -> Result<i64, Error> {
        Ok(self.binding(selector, id)?.state.min)
    }

    fn max_value(&self, selector: u16, id: &U16Str) -> Result<i64, Error> {
        Ok(self.binding(selector, id)?.state.max)
    }

    fn sample(&mut self, io: &Io<'_>) {
        let board = received!(io.server, board_io);
        let jvs = received_io!(io.server_io, jvs);
        let usb = received_io!(io.server_io, usb_io);
        let can_acks = self.can_acks.borrow();
        for bindings in &mut self.bindings {
            for binding in bindings {
                let old = binding.state;
                let mut value = 0;
                let mut direct = 0;
                let mut min = 0;
                let mut max = 1;
                let mut previous_on = old.previous_on;
                let mut previous_off = old.previous_off;
                let mut counter_delta = None;
                let mut processed = false;
                for route in &binding.routes {
                    if is_switch(route.kind) && value != 0 && direct != 0 {
                        continue;
                    }
                    let sample = sample_route(route, &board, &jvs, &usb, &can_acks, old);
                    if is_switch(route.kind) {
                        value |= sample.value;
                        direct |= sample.direct;
                        processed = true;
                        if sample.counter_supported {
                            counter_delta = sample.flip_on.zip(sample.flip_off);
                        }
                        if sample.counter_on.is_some() {
                            previous_on = sample.counter_on;
                        }
                        if sample.counter_off.is_some() {
                            previous_off = sample.counter_off;
                        }
                    } else {
                        value = sample.value;
                        direct = sample.direct;
                        min = route.min;
                        max = route.max;
                        processed = true;
                    }
                }
                let (flip_on, flip_off) =
                    if binding.routes.len() == 1 { counter_delta.unwrap_or((-1, -1)) } else { (-1, -1) };
                binding.state = InputState {
                    value,
                    direct,
                    delta: value.wrapping_sub(old.value),
                    min,
                    max,
                    flip_on,
                    flip_off,
                    previous_on,
                    previous_off,
                    has_sample: processed,
                };
            }
        }
    }
}

impl Controller for InputCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        self.cleared |= first;
        let server = received!(io.server, input);
        let can = received!(io.server, can);
        self.rebuild(server, can, io.server_io);
    }

    fn reset(&mut self, _: &mut Io<'_>) {
        self.cleared = true;
        for bindings in &mut self.bindings {
            for binding in bindings {
                binding.state.delta = 0;
            }
        }
    }

    fn before_exchange(&mut self, _: &mut Io<'_>) {}
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        self.sample(io);
    }
    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

fn is_system_player(player: u8) -> bool {
    player >= 128
}

fn canonicalize_route(mut route: InputRoute) -> InputRoute {
    match &mut route.info {
        InputInfo::JvsSwitch(info) if is_system_player(info.player) => info.player = SYSTEM_PLAYER,
        InputInfo::UsbSwitch(info) if is_system_player(info.player) => info.player = SYSTEM_PLAYER,
        InputInfo::JvsAnalog(info) | InputInfo::JvsRotary(info) => info.player = 0,
        InputInfo::UsbAnalog(info) | InputInfo::UsbRotary(info) => info.player = 0,
        _ => {}
    }
    route
}

fn route_hash(route: InputRoute) -> usize {
    (u32::from(route.kind as u16) | ((route.index as u32) << 16)) as usize
}

fn same_descriptor(left: InputRoute, right: InputRoute) -> bool {
    left.kind == right.kind && left.index == right.index && left.info == right.info
}

fn insert_route(routes: &mut Vec<InputRoute>, bucket_count: &mut usize, route: InputRoute) {
    if routes.iter().copied().any(|existing| same_descriptor(existing, route)) {
        return;
    }
    if routes.len() + 1 > *bucket_count {
        *bucket_count = if *bucket_count < 512 { *bucket_count * 8 } else { *bucket_count * 2 };
        let old = std::mem::take(routes);
        for route in old {
            insert_route_without_growth(routes, *bucket_count, route);
        }
    }
    insert_route_without_growth(routes, *bucket_count, route);
}

fn insert_route_without_growth(routes: &mut Vec<InputRoute>, bucket_count: usize, route: InputRoute) {
    let bucket = route_hash(route) % bucket_count;
    let position = routes.iter().position(|existing| route_hash(*existing) % bucket_count == bucket);
    if let Some(position) = position {
        routes.insert(position, route);
    } else {
        routes.push(route);
    }
}

fn valid_input_route(
    route: InputRoute,
    jvs: &ServerJvsRef<'_>,
    usb: &ServerUsbIoRef<'_>,
    can: &ServerCanRef<'_>,
) -> bool {
    match (route.kind, route.info) {
        (InputDeviceType::PushSwitch, InputInfo::PushSwitch) => route.index < 2,
        (InputDeviceType::JvsSwitch, InputInfo::JvsSwitch(info)) => {
            let Some(node) = jvs.nodes().get(usize::from(info.node)) else {
                return false;
            };
            if usize::from(info.node) >= jvs.node_count() as usize {
                return false;
            }
            if is_system_player(info.player) {
                route.index < 8
            } else {
                usize::from(info.player) < node.switch_input().player_count() as usize
                    && usize::from(info.player) < 4
                    && route.index < 64
            }
        }
        (InputDeviceType::JvsAnalog, InputInfo::JvsAnalog(info)) => {
            let Some(node) = jvs.nodes().get(usize::from(info.node)) else {
                return false;
            };
            usize::from(info.node) < jvs.node_count() as usize
                && route.index < node.analog_input().channel_count() as usize
        }
        (InputDeviceType::JvsRotary, InputInfo::JvsRotary(info)) => {
            let Some(node) = jvs.nodes().get(usize::from(info.node)) else {
                return false;
            };
            usize::from(info.node) < jvs.node_count() as usize
                && route.index < node.rotary_input().channel_count() as usize
        }
        (InputDeviceType::UsbSwitch, InputInfo::UsbSwitch(info)) => {
            let Some(node) = usb.nodes().get(usize::from(info.node)) else {
                return false;
            };
            if usize::from(info.node) >= usb.node_count() as usize {
                return false;
            }
            if is_system_player(info.player) {
                route.index < 2
            } else {
                usize::from(info.player) < node.switch_input().player_count() as usize
                    && usize::from(info.player) < 2
                    && route.index < 64
            }
        }
        (InputDeviceType::UsbAnalog, InputInfo::UsbAnalog(info)) => {
            let Some(node) = usb.nodes().get(usize::from(info.node)) else {
                return false;
            };
            usize::from(info.node) < usb.node_count() as usize
                && route.index < node.analog_input().channel_count() as usize
        }
        (InputDeviceType::UsbRotary, InputInfo::UsbRotary(info)) => {
            let Some(node) = usb.nodes().get(usize::from(info.node)) else {
                return false;
            };
            usize::from(info.node) < usb.node_count() as usize
                && route.index < node.rotary_input().channel_count() as usize
        }
        (InputDeviceType::CanSwitch, InputInfo::CanSwitch(info)) => {
            can.ports().get(usize::from(info.port)).is_some_and(|port| {
                usize::from(info.port) < can.port_count() as usize
                    && usize::from(info.target) < port.target_count() as usize
                    && route.index < 32
            })
        }
        (InputDeviceType::CanAnalog, InputInfo::CanAnalog(info)) => {
            can.ports().get(usize::from(info.port)).is_some_and(|port| {
                usize::from(info.port) < can.port_count() as usize
                    && usize::from(info.target) < port.target_count() as usize
                    && route.index < 8
            })
        }
        (InputDeviceType::CanRotary, InputInfo::CanRotary(info)) => {
            can.ports().get(usize::from(info.port)).is_some_and(|port| {
                usize::from(info.port) < can.port_count() as usize
                    && usize::from(info.target) < port.target_count() as usize
                    && route.index < 4
            })
        }
        _ => false,
    }
}

fn analog_max(valid_bits: u16) -> i64 {
    let bits = valid_bits as u8;
    if bits >= 64 { -1 } else { i64::from_ne_bytes(((1_u64 << bits) - 1).to_ne_bytes()) }
}

fn route_bounds(route: InputRoute, jvs: &ServerJvsRef<'_>, usb: &ServerUsbIoRef<'_>) -> (i64, i64) {
    match (route.kind, route.info) {
        (
            InputDeviceType::PushSwitch
            | InputDeviceType::JvsSwitch
            | InputDeviceType::UsbSwitch
            | InputDeviceType::CanSwitch,
            _,
        ) => (0, 1),
        (InputDeviceType::JvsAnalog, InputInfo::JvsAnalog(info)) => (
            1,
            jvs.nodes().get(usize::from(info.node)).map_or(0, |node| analog_max(node.analog_input().valid_bit_count())),
        ),
        (InputDeviceType::UsbAnalog, InputInfo::UsbAnalog(info)) => (
            1,
            usb.nodes().get(usize::from(info.node)).map_or(0, |node| analog_max(node.analog_input().valid_bit_count())),
        ),
        (InputDeviceType::CanAnalog, _) => (1, 16_383),
        (InputDeviceType::JvsRotary | InputDeviceType::UsbRotary | InputDeviceType::CanRotary, _) => (-32_768, 32_768),
        _ => (0, 0),
    }
}

fn is_switch(kind: InputDeviceType) -> bool {
    matches!(
        kind,
        InputDeviceType::PushSwitch
            | InputDeviceType::JvsSwitch
            | InputDeviceType::UsbSwitch
            | InputDeviceType::CanSwitch
    )
}

fn analog_value(raw: u16, valid_bits: u16) -> i64 {
    let shift = 16_u32.wrapping_sub(u32::from(valid_bits));
    i64::from(u32::from(raw).wrapping_shr(shift).max(1))
}

fn rotary_delta(previous: Option<u16>, raw: u16) -> i64 {
    let Some(previous) = previous else { return 0 };
    let mut delta = i64::from(raw) - i64::from(previous);
    if delta < -32_768 {
        delta += 65_536;
    }
    if delta > 32_768 {
        delta -= 65_536;
    }
    delta
}

fn sample_route(
    route: &InputRoute,
    board: &ServerBoardIoRef<'_>,
    jvs: &ServerJvsRef<'_>,
    usb: &ServerUsbIoRef<'_>,
    can_acks: &AckCache,
    previous: InputState,
) -> Sample {
    let previous_direct = previous.has_sample.then_some(previous.direct);
    let previous_on = previous.previous_on;
    let previous_off = previous.previous_off;
    match (route.kind, route.info) {
        (InputDeviceType::PushSwitch, InputInfo::PushSwitch) => {
            let on = route.index < 2 && board.push_switch_bits() & (1 << route.index) != 0;
            Sample { value: i64::from(on), direct: i64::from(on), ..Sample::default() }
        }
        (InputDeviceType::JvsSwitch, InputInfo::JvsSwitch(info)) => {
            if usize::from(info.node) >= jvs.node_count() as usize {
                return Sample::default();
            }
            let Some(node) = jvs.nodes().get(usize::from(info.node)) else { return Sample::default() };
            if is_system_player(info.player) {
                let Some(unit) = node.switch_input().systems().get(route.index) else { return Sample::default() };
                switch_sample(unit.on(), unit.count_to_on(), unit.count_to_off(), previous_on, previous_off)
            } else if usize::from(info.player) < node.switch_input().player_count() as usize {
                let Some(unit) = node
                    .switch_input()
                    .players()
                    .get(usize::from(info.player))
                    .and_then(|row| row.units().get(route.index))
                else {
                    return Sample::default();
                };
                switch_sample(unit.on(), unit.count_to_on(), unit.count_to_off(), previous_on, previous_off)
            } else {
                Sample::default()
            }
        }
        (InputDeviceType::UsbSwitch, InputInfo::UsbSwitch(info)) => {
            if usize::from(info.node) >= usb.node_count() as usize {
                return Sample::default();
            }
            let Some(node) = usb.nodes().get(usize::from(info.node)) else { return Sample::default() };
            if is_system_player(info.player) {
                let (on, count_on, count_off) = match route.index {
                    0 => (
                        node.switch_input().tilt().on(),
                        node.switch_input().tilt().count_to_on(),
                        node.switch_input().tilt().count_to_off(),
                    ),
                    1 => (
                        node.switch_input().test().on(),
                        node.switch_input().test().count_to_on(),
                        node.switch_input().test().count_to_off(),
                    ),
                    _ => return Sample::default(),
                };
                switch_sample(on, count_on, count_off, previous_on, previous_off)
            } else if usize::from(info.player) < node.switch_input().player_count() as usize {
                let Some(unit) = node
                    .switch_input()
                    .players()
                    .get(usize::from(info.player))
                    .and_then(|row| row.units().get(route.index))
                else {
                    return Sample::default();
                };
                switch_sample(unit.on(), unit.count_to_on(), unit.count_to_off(), previous_on, previous_off)
            } else {
                Sample::default()
            }
        }
        (InputDeviceType::JvsAnalog, InputInfo::JvsAnalog(info)) => {
            if usize::from(info.node) >= jvs.node_count() as usize {
                return Sample::default();
            }
            let Some(node) = jvs.nodes().get(usize::from(info.node)) else { return Sample::default() };
            let input = node.analog_input();
            if route.index >= input.channel_count() as usize {
                return Sample::default();
            }
            let raw = input.values().get(route.index).unwrap_or(0);
            Sample { value: analog_value(raw, input.valid_bit_count()), direct: i64::from(raw), ..Sample::default() }
        }
        (InputDeviceType::UsbAnalog, InputInfo::UsbAnalog(info)) => {
            if usize::from(info.node) >= usb.node_count() as usize {
                return Sample::default();
            }
            let Some(node) = usb.nodes().get(usize::from(info.node)) else { return Sample::default() };
            let input = node.analog_input();
            if route.index >= input.channel_count() as usize {
                return Sample::default();
            }
            let raw = input.values().get(route.index).unwrap_or(0);
            Sample { value: analog_value(raw, input.valid_bit_count()), direct: i64::from(raw), ..Sample::default() }
        }
        (InputDeviceType::JvsRotary, InputInfo::JvsRotary(info)) => {
            if usize::from(info.node) >= jvs.node_count() as usize {
                return Sample::default();
            }
            let Some(node) = jvs.nodes().get(usize::from(info.node)) else { return Sample::default() };
            let input = node.rotary_input();
            if route.index >= input.channel_count() as usize {
                return Sample::default();
            }
            let raw = input.values().get(route.index).unwrap_or(0);
            let value = rotary_delta(previous_direct.and_then(|value| u16::try_from(value).ok()), raw);
            Sample { value, direct: i64::from(raw), ..Sample::default() }
        }
        (InputDeviceType::UsbRotary, InputInfo::UsbRotary(info)) => {
            if usize::from(info.node) >= usb.node_count() as usize {
                return Sample::default();
            }
            let Some(node) = usb.nodes().get(usize::from(info.node)) else { return Sample::default() };
            let input = node.rotary_input();
            if route.index >= input.channel_count() as usize {
                return Sample::default();
            }
            let raw = input.values().get(route.index).unwrap_or(0);
            let value = rotary_delta(previous_direct.and_then(|value| u16::try_from(value).ok()), raw);
            Sample { value, direct: i64::from(raw), ..Sample::default() }
        }
        (InputDeviceType::CanSwitch, InputInfo::CanSwitch(info)) => {
            can_switch(route.index, info, can_acks, previous_direct)
        }
        (InputDeviceType::CanAnalog, InputInfo::CanAnalog(info)) => {
            can_analog(route.index, info, can_acks, previous_direct)
        }
        (InputDeviceType::CanRotary, InputInfo::CanRotary(info)) => {
            can_rotary(route.index, info, can_acks, previous_direct)
        }
        _ => Sample::default(),
    }
}

fn switch_sample(on: bool, count_on: u8, count_off: u8, previous_on: Option<u8>, previous_off: Option<u8>) -> Sample {
    let flip_on = previous_on.map_or(0, |previous| count_on.wrapping_sub(previous) as i64);
    let flip_off = previous_off.map_or(0, |previous| count_off.wrapping_sub(previous) as i64);
    Sample {
        value: i64::from(on),
        direct: i64::from(on),
        flip_on: Some(flip_on),
        flip_off: Some(flip_off),
        counter_on: Some(count_on),
        counter_off: Some(count_off),
        counter_supported: true,
    }
}

fn can_switch(index: usize, info: CanInfo, cache: &AckCache, previous_direct: Option<i64>) -> Sample {
    let Some(ack) = cache.get(usize::from(info.port), usize::from(info.target), 0xD0) else {
        let Some(direct) = previous_direct else {
            return Sample::default();
        };
        return Sample { value: i64::from(direct != 0), direct, ..Sample::default() };
    };
    if ack.error != 0 || ack.size < 4 || index >= 32 {
        return previous_direct.map_or_else(Sample::default, |direct| Sample {
            value: i64::from(direct != 0),
            direct,
            ..Sample::default()
        });
    }
    let on = ack.data[index / 8] & (1 << (index % 8)) != 0;
    Sample { value: i64::from(on), direct: i64::from(on), ..Sample::default() }
}

fn can_analog(index: usize, info: CanInfo, cache: &AckCache, previous_direct: Option<i64>) -> Sample {
    let command = if index < 4 { 0xD2 } else { 0xD3 };
    let Some(ack) = cache.get(usize::from(info.port), usize::from(info.target), command) else {
        return can_analog_fallback(previous_direct);
    };
    if ack.error != 0 || ack.size < 8 || index >= 8 {
        return can_analog_fallback(previous_direct);
    }
    let offset = (index % 4) * 2;
    let raw = u16::from_be_bytes([ack.data[offset], ack.data[offset + 1]]);
    Sample { value: i64::from(raw >> 2).max(1), direct: i64::from(raw), ..Sample::default() }
}

fn can_analog_fallback(previous_direct: Option<i64>) -> Sample {
    let Some(direct) = previous_direct else {
        return Sample::default();
    };
    Sample { value: (direct >> 2).max(1), direct, ..Sample::default() }
}

fn can_rotary(index: usize, info: CanInfo, cache: &AckCache, previous_direct: Option<i64>) -> Sample {
    let Some(ack) = cache.get(usize::from(info.port), usize::from(info.target), 0xD4) else {
        return can_rotary_fallback(previous_direct);
    };
    if ack.error != 0 || ack.size < 8 || index >= 4 {
        return can_rotary_fallback(previous_direct);
    }
    let offset = index * 2;
    let raw = u16::from_be_bytes([ack.data[offset], ack.data[offset + 1]]);
    let value = rotary_delta(previous_direct.and_then(|value| u16::try_from(value).ok()), raw);
    Sample { value, direct: i64::from(raw), ..Sample::default() }
}

fn can_rotary_fallback(previous_direct: Option<i64>) -> Sample {
    let Some(direct) = previous_direct else {
        return Sample::default();
    };
    Sample { value: 0, direct, ..Sample::default() }
}

/// The game-side input facade.
#[derive(Debug)]
pub struct Input<'a> {
    client: &'a mut Client,
}

impl Client {
    /// Returns the input facade.
    pub fn input(&mut self) -> Input<'_> {
        Input { client: self }
    }
}

impl Input<'_> {
    /// The system-wide input unit.
    pub fn system(&mut self) -> InputUnit<'_> {
        InputUnit { client: self.client, selector: SYSTEM_SELECTOR }
    }

    /// The number of published players.
    pub fn player_count(&self) -> u32 {
        self.client.player_count()
    }

    /// Selects one published player.
    /// The original returning-hook fallback binds player selector -1.
    pub fn player(&mut self, index: u32) -> InputUnit<'_> {
        let selector = crate::error::or(player_selector(self.client.player_count(), index), SYSTEM_SELECTOR);
        InputUnit { client: self.client, selector }
    }

    pub fn try_player(&mut self, index: u32) -> Result<InputUnit<'_>, Error> {
        let selector = player_selector(self.client.player_count(), index)?;
        Ok(InputUnit { client: self.client, selector })
    }

    /// Tests whether an ID is present in the selected system relation set.
    pub fn exists(&self, id: &U16Str) -> bool {
        self.client.controllers.input.exists(SYSTEM_SELECTOR, id)
    }
    /// Returns the processed system value.
    /// The original returning-hook fallback is zero.
    pub fn value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_value(id), 0)
    }

    pub fn try_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.value(SYSTEM_SELECTOR, id)
    }
    /// Returns the processed value delta from the latest sample.
    /// The original returning-hook fallback is zero.
    pub fn delta(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_delta(id), 0)
    }

    pub fn try_delta(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.delta(SYSTEM_SELECTOR, id)
    }
    /// Returns the raw system value.
    /// The original returning-hook fallback is zero.
    pub fn direct_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_direct_value(id), 0)
    }

    pub fn try_direct_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.direct_value(SYSTEM_SELECTOR, id)
    }
    /// Returns the selected edge-counter delta.
    /// The original returning-hook fallback is -1.
    pub fn switch_flip_delta(&self, id: &U16Str, on: bool) -> i64 {
        crate::error::or(self.try_switch_flip_delta(id, on), -1)
    }

    pub fn try_switch_flip_delta(&self, id: &U16Str, on: bool) -> Result<i64, Error> {
        self.client.controllers.input.flip_delta(SYSTEM_SELECTOR, id, on)
    }
    /// Returns the cached minimum.
    /// The original returning-hook fallback is zero.
    pub fn min_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_min_value(id), 0)
    }

    pub fn try_min_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.min_value(SYSTEM_SELECTOR, id)
    }
    /// Returns the cached maximum.
    /// The original returning-hook fallback is zero.
    pub fn max_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_max_value(id), 0)
    }

    pub fn try_max_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.max_value(SYSTEM_SELECTOR, id)
    }
    /// Binds a switch facade to a system ID.
    pub fn switch_input(&mut self, id: &U16Str) -> SwitchInput<'_> {
        SwitchInput { unit: InputUnit { client: self.client, selector: SYSTEM_SELECTOR }, id: bound_id(id) }
    }

    pub fn try_switch_input(&mut self, id: &U16Str) -> Result<SwitchInput<'_>, Error> {
        Ok(SwitchInput { unit: InputUnit { client: self.client, selector: SYSTEM_SELECTOR }, id: copy_id(id)? })
    }
    /// Binds an analog facade to a system ID.
    /// If the original exception hook returns, non-finite endpoint values remain stored.
    pub fn analog_input(&mut self, id: &U16Str, min_value: f64, max_value: f64) -> AnalogInput<'_> {
        check_endpoints(min_value, max_value);
        AnalogInput {
            unit: InputUnit { client: self.client, selector: SYSTEM_SELECTOR },
            id: bound_id(id),
            min_value,
            max_value,
        }
    }

    pub fn try_analog_input(&mut self, id: &U16Str, min_value: f64, max_value: f64) -> Result<AnalogInput<'_>, Error> {
        validate_endpoints(min_value, max_value)?;
        Ok(AnalogInput {
            unit: InputUnit { client: self.client, selector: SYSTEM_SELECTOR },
            id: copy_id(id)?,
            min_value,
            max_value,
        })
    }
}

/// One system or player input relation set.
#[derive(Debug)]
pub struct InputUnit<'a> {
    client: &'a mut Client,
    selector: u16,
}

impl InputUnit<'_> {
    /// Tests whether the ID is present in this relation set.
    pub fn exists(&self, id: &U16Str) -> bool {
        self.client.controllers.input.exists(self.selector, id)
    }
    /// Returns the processed value.
    /// The original returning-hook fallback is zero.
    pub fn value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_value(id), 0)
    }

    pub fn try_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.value(self.selector, id)
    }
    /// Returns the processed value delta.
    /// The original returning-hook fallback is zero.
    pub fn delta(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_delta(id), 0)
    }

    pub fn try_delta(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.delta(self.selector, id)
    }
    /// Returns the raw value.
    /// The original returning-hook fallback is zero.
    pub fn direct_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_direct_value(id), 0)
    }

    pub fn try_direct_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.direct_value(self.selector, id)
    }
    /// Returns the selected edge-counter delta.
    /// The original returning-hook fallback is -1.
    pub fn switch_flip_delta(&self, id: &U16Str, on: bool) -> i64 {
        crate::error::or(self.try_switch_flip_delta(id, on), -1)
    }

    pub fn try_switch_flip_delta(&self, id: &U16Str, on: bool) -> Result<i64, Error> {
        self.client.controllers.input.flip_delta(self.selector, id, on)
    }
    /// Returns the cached minimum.
    /// The original returning-hook fallback is zero.
    pub fn min_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_min_value(id), 0)
    }

    pub fn try_min_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.min_value(self.selector, id)
    }
    /// Returns the cached maximum.
    /// The original returning-hook fallback is zero.
    pub fn max_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_max_value(id), 0)
    }

    pub fn try_max_value(&self, id: &U16Str) -> Result<i64, Error> {
        self.client.controllers.input.max_value(self.selector, id)
    }
    /// Binds a switch facade.
    pub fn switch_input(&mut self, id: &U16Str) -> SwitchInput<'_> {
        let selector = self.selector;
        SwitchInput { unit: InputUnit { client: self.client, selector }, id: bound_id(id) }
    }

    pub fn try_switch_input(&mut self, id: &U16Str) -> Result<SwitchInput<'_>, Error> {
        let selector = self.selector;
        Ok(SwitchInput { unit: InputUnit { client: self.client, selector }, id: copy_id(id)? })
    }
    /// Binds an analog facade.
    /// If the original exception hook returns, non-finite endpoint values remain stored.
    pub fn analog_input(&mut self, id: &U16Str, min_value: f64, max_value: f64) -> AnalogInput<'_> {
        check_endpoints(min_value, max_value);
        let selector = self.selector;
        AnalogInput { unit: InputUnit { client: self.client, selector }, id: bound_id(id), min_value, max_value }
    }

    pub fn try_analog_input(&mut self, id: &U16Str, min_value: f64, max_value: f64) -> Result<AnalogInput<'_>, Error> {
        validate_endpoints(min_value, max_value)?;
        let selector = self.selector;
        Ok(AnalogInput { unit: InputUnit { client: self.client, selector }, id: copy_id(id)?, min_value, max_value })
    }
}

/// Boolean input helpers for one bound input ID.
#[derive(Debug)]
pub struct SwitchInput<'a> {
    unit: InputUnit<'a>,
    id: Id,
}

impl SwitchInput<'_> {
    /// Whether the current level is on.
    pub fn is_on(&self) -> bool {
        self.unit.value_id(self.id).is_ok_and(|value| value != 0)
    }
    /// Whether the processed value rose in the latest sample.
    pub fn is_on_now(&self) -> bool {
        self.unit.delta_id(self.id).is_ok_and(|delta| delta > 0)
    }
    /// Whether the processed value fell in the latest sample.
    pub fn is_off_now(&self) -> bool {
        self.unit.delta_id(self.id).is_ok_and(|delta| delta < 0)
    }
    /// Whether a rising edge counter advanced.
    pub fn has_on_now(&self) -> bool {
        self.unit.flip_id(self.id, true) > 0
    }
    /// Whether a falling edge counter advanced.
    pub fn has_off_now(&self) -> bool {
        self.unit.flip_id(self.id, false) > 0
    }
    /// Whether either edge counter advanced.
    pub fn has_flip_now(&self) -> bool {
        self.has_on_now() || self.has_off_now()
    }
    /// Whether the processed value changed.
    pub fn is_flip_now(&self) -> bool {
        self.unit.delta_id(self.id).is_ok_and(|delta| delta != 0)
    }
    /// The selected counter delta, or `-1` when unsupported.
    pub fn flip_delta(&self, on: bool) -> i64 {
        self.unit.flip_id(self.id, on)
    }
}

/// Analog input scaling facade.
#[derive(Debug)]
pub struct AnalogInput<'a> {
    unit: InputUnit<'a>,
    id: Id,
    min_value: f64,
    max_value: f64,
}

impl AnalogInput<'_> {
    /// Returns the value scaled to the configured endpoint interval.
    pub fn value(&self) -> f64 {
        let source = self.unit.value_id(self.id).unwrap_or(0) as f64;
        let source_min = self.unit.min_id(self.id) as f64;
        let source_max = self.unit.max_id(self.id) as f64;
        if source_min == source_max {
            return self.min_value;
        }
        self.min_value + (source - source_min) * (self.max_value - self.min_value) / (source_max - source_min)
    }
    /// Returns the sampled delta scaled to the configured endpoint interval.
    pub fn delta(&self) -> f64 {
        let delta = self.unit.delta_id(self.id).unwrap_or(0) as f64;
        let source_span = (self.unit.max_id(self.id) - self.unit.min_id(self.id)) as f64;
        if source_span == 0.0 {
            return 0.0;
        }
        delta * (self.max_value - self.min_value) / source_span
    }
    /// The lower constructor-bound endpoint, not the native input minimum.
    pub fn min_value(&self) -> f64 {
        self.min_value
    }
    /// The upper constructor-bound endpoint, not the native input maximum.
    pub fn max_value(&self) -> f64 {
        self.max_value
    }
}

impl InputUnit<'_> {
    fn value_id(&self, id: Id) -> Result<i64, Error> {
        self.client.controllers.input.binding(self.selector, id_to_u16(&id)).map(|binding| binding.state.value)
    }
    fn delta_id(&self, id: Id) -> Result<i64, Error> {
        self.client.controllers.input.binding(self.selector, id_to_u16(&id)).map(|binding| binding.state.delta)
    }
    fn flip_id(&self, id: Id, on: bool) -> i64 {
        self.client
            .controllers
            .input
            .binding(self.selector, id_to_u16(&id))
            .map_or(-1, |binding| if on { binding.state.flip_on } else { binding.state.flip_off })
    }
    fn min_id(&self, id: Id) -> i64 {
        self.client.controllers.input.binding(self.selector, id_to_u16(&id)).map_or(0, |binding| binding.state.min)
    }
    fn max_id(&self, id: Id) -> i64 {
        self.client.controllers.input.binding(self.selector, id_to_u16(&id)).map_or(0, |binding| binding.state.max)
    }
}
