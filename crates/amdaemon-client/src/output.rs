//! Output relations and the `Output`/`OutputUnit` facades.
//!
//! Output setters stage values in the physical controllers. The output controller owns only relation resolution; it
//! deliberately does not create a second request protocol or duplicate physical-controller state.

use amdaemon_proto::schema::can::ServerCanRef;
use amdaemon_proto::schema::can::{MAX_FRAME_DATA, MAX_TARGETS};
use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::jvs::ServerJvsRef;
use amdaemon_proto::schema::output::{OutputDeviceType, OutputInfo};
use amdaemon_proto::schema::usb_io::PWM_SLOTS;
use amdaemon_proto::schema::usb_io::ServerUsbIoRef;
use widestring::U16Str;

use crate::client::Client;
use crate::controller::{Controller, Io, Setup};
use crate::error::Error;
use crate::io_id::{
    Id, SYSTEM_SELECTOR, bound_id, check_endpoints, copy_id, id_to_u16, player_selector, selector_index,
    validate_endpoints,
};
use crate::received::{received, received_io};

#[derive(Debug, Clone, Copy)]
struct OutputRoute {
    kind: OutputDeviceType,
    index: usize,
    count: usize,
    info: OutputInfo,
}

#[derive(Debug, Clone, Copy)]
struct OutputBinding {
    id: Id,
    route: OutputRoute,
    min: i64,
    max: i64,
    active: bool,
}

#[derive(Debug)]
pub(crate) struct OutputCtrl {
    bindings: [Vec<OutputBinding>; 9],
}

impl OutputCtrl {
    pub(crate) fn new(_: &Setup<'_>) -> Self {
        Self { bindings: std::array::from_fn(|_| Vec::new()) }
    }

    fn rebuild(&mut self, io: &Io<'_>) {
        let server = received!(io.server, output);
        let can = received!(io.server, can);
        let jvs = received_io!(io.server_io, jvs);
        let usb = received_io!(io.server_io, usb_io);
        for bindings in &mut self.bindings {
            for binding in bindings {
                binding.active = false;
            }
        }
        for (selector, bindings) in self.bindings.iter_mut().enumerate() {
            let set = if selector == 0 {
                server.system()
            } else {
                server.players().get(selector - 1).expect("player selector below schema capacity")
            };
            for relation in set.relations().iter().take(set.count() as usize) {
                let id = Id::from_received(relation.id());
                let device = relation.device();
                let route = OutputRoute {
                    kind: device.kind(),
                    index: device.index() as usize,
                    count: device.count() as usize,
                    info: device.info().copy_into(),
                };
                if !valid_output_route(route, &can, &jvs, &usb) {
                    continue;
                }
                let Some((min, max)) = route_min_max(route) else { continue };
                if let Some(binding) = bindings.iter_mut().find(|binding| binding.id == id) {
                    binding.route = route;
                    binding.min = min;
                    binding.max = max;
                    binding.active = true;
                } else {
                    bindings.push(OutputBinding { id, route, min, max, active: true });
                }
            }
        }
    }

    fn binding(&self, selector: u16, id: &U16Str) -> Result<&OutputBinding, Error> {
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
}

impl Controller for OutputCtrl {
    fn activate(&mut self, io: &mut Io<'_>, _: bool) {
        self.rebuild(io);
    }
    fn reset(&mut self, _: &mut Io<'_>) {
        for bindings in &mut self.bindings {
            for binding in bindings {
                binding.active = false;
            }
        }
    }
    fn before_exchange(&mut self, _: &mut Io<'_>) {}
    fn after_exchange(&mut self, _: &mut Io<'_>) {}
    fn keeps_pumping(&self, _: &ServerMirror) -> bool {
        false
    }
}

fn width(route: OutputRoute, total_bits: usize) -> Option<usize> {
    if total_bits > 64 || route.index >= total_bits || route.index >= 64 {
        return None;
    }
    let width = if route.count == 0 { total_bits - route.index } else { route.count };
    (width <= total_bits - route.index).then_some(width)
}

fn mask(width: usize) -> u64 {
    if width >= 64 { u64::MAX } else { (1_u64 << width) - 1 }
}

fn i64_bits(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

fn u64_bits(value: i64) -> u64 {
    u64::from_ne_bytes(value.to_ne_bytes())
}

fn valid_output_route(
    route: OutputRoute,
    can: &ServerCanRef<'_>,
    jvs: &ServerJvsRef<'_>,
    usb: &ServerUsbIoRef<'_>,
) -> bool {
    match route.kind {
        OutputDeviceType::Led => route.index < 2,
        OutputDeviceType::JvsGeneral => {
            let OutputInfo::JvsGeneral(info) = route.info else {
                return false;
            };
            usize::from(info.node) < jvs.node_count() as usize && width(route, 64).is_some()
        }
        OutputDeviceType::UsbGeneral => {
            let OutputInfo::UsbGeneral(info) = route.info else {
                return false;
            };
            usize::from(info.node) < usb.node_count() as usize && width(route, 64).is_some()
        }
        OutputDeviceType::UsbPwm => {
            let OutputInfo::UsbPwm(info) = route.info else {
                return false;
            };
            let Some(node) = usb.nodes().get(usize::from(info.node)) else {
                return false;
            };
            usize::from(info.node) < usb.node_count() as usize
                && route.index < PWM_SLOTS
                && route.index < node.output_info().pwm_slot_count() as usize
        }
        OutputDeviceType::CanRequest => {
            let OutputInfo::CanRequest(info) = route.info else {
                return false;
            };
            let Some(port) = can.ports().get(usize::from(info.port)) else {
                return false;
            };
            usize::from(info.port) < can.port_count() as usize
                && usize::from(info.target) < MAX_TARGETS
                && usize::from(info.data_size) <= MAX_FRAME_DATA
                && usize::from(info.target) < port.target_count() as usize
                && width(route, usize::from(info.data_size) * 8).is_some()
        }
        OutputDeviceType::Invalid => false,
    }
}

fn route_min_max(route: OutputRoute) -> Option<(i64, i64)> {
    match route.kind {
        OutputDeviceType::Led => (route.index < 2).then_some((0, 1)),
        OutputDeviceType::JvsGeneral | OutputDeviceType::UsbGeneral => {
            width(route, 64).map(|width| (0, i64_bits(mask(width))))
        }
        OutputDeviceType::CanRequest => {
            let OutputInfo::CanRequest(info) = route.info else {
                return None;
            };
            width(route, usize::from(info.data_size) * 8).map(|width| (0, i64_bits(mask(width))))
        }
        OutputDeviceType::UsbPwm => (route.index < 8).then_some((0, 255)),
        OutputDeviceType::Invalid => None,
    }
}

/// The game-side output facade.
#[derive(Debug)]
pub struct Output<'a> {
    client: &'a mut Client,
}

impl Client {
    /// Returns the output facade.
    pub fn output(&mut self) -> Output<'_> {
        Output { client: self }
    }
}

impl Output<'_> {
    /// The system-wide output unit.
    pub fn system(&mut self) -> OutputUnit<'_> {
        OutputUnit { client: self.client, selector: SYSTEM_SELECTOR }
    }
    /// The number of published players.
    pub fn player_count(&self) -> u32 {
        self.client.player_count()
    }
    /// Selects one published player.
    /// The original returning-hook fallback binds player selector -1.
    pub fn player(&mut self, index: u32) -> OutputUnit<'_> {
        let selector = crate::error::or(player_selector(self.client.player_count(), index), SYSTEM_SELECTOR);
        OutputUnit { client: self.client, selector }
    }

    pub fn try_player(&mut self, index: u32) -> Result<OutputUnit<'_>, Error> {
        let selector = player_selector(self.client.player_count(), index)?;
        Ok(OutputUnit { client: self.client, selector })
    }
    /// Tests whether a system output ID exists.
    pub fn exists(&self, id: &U16Str) -> bool {
        self.client.controllers.output.exists(SYSTEM_SELECTOR, id)
    }
    /// Sets a system output value.
    /// The original returning-hook fallback makes no change.
    pub fn set_value(&mut self, id: &U16Str, value: i64, force: bool) -> () {
        crate::error::or(self.try_set_value(id, value, force), ())
    }

    pub fn try_set_value(&mut self, id: &U16Str, value: i64, force: bool) -> Result<(), Error> {
        set_value(self.client, SYSTEM_SELECTOR, id, value, force)
    }
    /// Returns the current staged system value.
    /// The original returning-hook fallback is zero.
    pub fn current_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_current_value(id), 0)
    }

    pub fn try_current_value(&self, id: &U16Str) -> Result<i64, Error> {
        current_value(self.client, SYSTEM_SELECTOR, id)
    }
    /// Returns the system output minimum.
    /// The original returning-hook fallback is zero.
    pub fn min_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_min_value(id), 0)
    }

    pub fn try_min_value(&self, id: &U16Str) -> Result<i64, Error> {
        min_value(self.client, SYSTEM_SELECTOR, id)
    }
    /// Returns the system output maximum.
    /// The original returning-hook fallback is zero.
    pub fn max_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_max_value(id), 0)
    }

    pub fn try_max_value(&self, id: &U16Str) -> Result<i64, Error> {
        max_value(self.client, SYSTEM_SELECTOR, id)
    }
    /// Binds a switch output.
    pub fn switch_output(&mut self, id: &U16Str) -> SwitchOutput<'_> {
        SwitchOutput { unit: OutputUnit { client: self.client, selector: SYSTEM_SELECTOR }, id: bound_id(id) }
    }

    pub fn try_switch_output(&mut self, id: &U16Str) -> Result<SwitchOutput<'_>, Error> {
        bind_switch(self.client, SYSTEM_SELECTOR, id)
    }
    /// Binds an analog output with endpoint values.
    /// If the original exception hook returns, non-finite endpoint values remain stored.
    pub fn analog_output(&mut self, id: &U16Str, min_value: f64, max_value: f64) -> AnalogOutput<'_> {
        check_endpoints(min_value, max_value);
        AnalogOutput {
            unit: OutputUnit { client: self.client, selector: SYSTEM_SELECTOR },
            id: bound_id(id),
            min_value,
            max_value,
        }
    }

    pub fn try_analog_output(
        &mut self,
        id: &U16Str,
        min_value: f64,
        max_value: f64,
    ) -> Result<AnalogOutput<'_>, Error> {
        validate_endpoints(min_value, max_value)?;
        Ok(AnalogOutput {
            unit: OutputUnit { client: self.client, selector: SYSTEM_SELECTOR },
            id: copy_id(id)?,
            min_value,
            max_value,
        })
    }
}

/// One system or player output relation set.
#[derive(Debug)]
pub struct OutputUnit<'a> {
    client: &'a mut Client,
    selector: u16,
}

impl OutputUnit<'_> {
    /// Tests whether an output ID exists.
    pub fn exists(&self, id: &U16Str) -> bool {
        self.client.controllers.output.exists(self.selector, id)
    }
    /// Sets an output value, discarding lower-level request handles.
    /// The original returning-hook fallback makes no change.
    pub fn set_value(&mut self, id: &U16Str, value: i64, force: bool) -> () {
        crate::error::or(self.try_set_value(id, value, force), ())
    }

    pub fn try_set_value(&mut self, id: &U16Str, value: i64, force: bool) -> Result<(), Error> {
        set_value(self.client, self.selector, id, value, force)
    }
    /// Returns the locally staged value.
    /// The original returning-hook fallback is zero.
    pub fn current_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_current_value(id), 0)
    }

    pub fn try_current_value(&self, id: &U16Str) -> Result<i64, Error> {
        current_value(self.client, self.selector, id)
    }
    /// Returns the typed minimum.
    /// The original returning-hook fallback is zero.
    pub fn min_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_min_value(id), 0)
    }

    pub fn try_min_value(&self, id: &U16Str) -> Result<i64, Error> {
        min_value(self.client, self.selector, id)
    }
    /// Returns the typed maximum.
    /// The original returning-hook fallback is zero.
    pub fn max_value(&self, id: &U16Str) -> i64 {
        crate::error::or(self.try_max_value(id), 0)
    }

    pub fn try_max_value(&self, id: &U16Str) -> Result<i64, Error> {
        max_value(self.client, self.selector, id)
    }
    /// Binds a switch output.
    pub fn switch_output(&mut self, id: &U16Str) -> SwitchOutput<'_> {
        SwitchOutput { unit: OutputUnit { client: self.client, selector: self.selector }, id: bound_id(id) }
    }

    pub fn try_switch_output(&mut self, id: &U16Str) -> Result<SwitchOutput<'_>, Error> {
        bind_switch(self.client, self.selector, id)
    }
    /// Binds an analog output.
    /// If the original exception hook returns, non-finite endpoint values remain stored.
    pub fn analog_output(&mut self, id: &U16Str, min_value: f64, max_value: f64) -> AnalogOutput<'_> {
        check_endpoints(min_value, max_value);
        let selector = self.selector;
        AnalogOutput { unit: OutputUnit { client: self.client, selector }, id: bound_id(id), min_value, max_value }
    }

    pub fn try_analog_output(
        &mut self,
        id: &U16Str,
        min_value: f64,
        max_value: f64,
    ) -> Result<AnalogOutput<'_>, Error> {
        validate_endpoints(min_value, max_value)?;
        let selector = self.selector;
        Ok(AnalogOutput { unit: OutputUnit { client: self.client, selector }, id: copy_id(id)?, min_value, max_value })
    }
}

fn bind_switch<'a>(client: &'a mut Client, selector: u16, id: &U16Str) -> Result<SwitchOutput<'a>, Error> {
    Ok(SwitchOutput { unit: OutputUnit { client, selector }, id: copy_id(id)? })
}

fn min_value(client: &Client, selector: u16, id: &U16Str) -> Result<i64, Error> {
    Ok(client.controllers.output.binding(selector, id)?.min)
}

fn max_value(client: &Client, selector: u16, id: &U16Str) -> Result<i64, Error> {
    Ok(client.controllers.output.binding(selector, id)?.max)
}

fn current_value(client: &Client, selector: u16, id: &U16Str) -> Result<i64, Error> {
    let binding = client.controllers.output.binding(selector, id)?;
    if !binding.active {
        return Ok(binding.min);
    }
    current_route(client, binding.route)
}

fn set_value(client: &mut Client, selector: u16, id: &U16Str, value: i64, force: bool) -> Result<(), Error> {
    let binding = *client.controllers.output.binding(selector, id)?;
    if value < binding.min || value > binding.max {
        return Err(Error::logic("value is out of range"));
    }
    if !binding.active {
        return Ok(());
    }
    set_route(client, binding.route, value, force)
}

fn current_route(client: &Client, route: OutputRoute) -> Result<i64, Error> {
    match route.kind {
        OutputDeviceType::Led => {
            let value = client
                .controllers
                .board_io
                .desired
                .get(route.index)
                .copied()
                .ok_or_else(|| Error::logic("LED index is out of range"))?;
            Ok(i64::from(value))
        }
        OutputDeviceType::JvsGeneral => {
            let OutputInfo::JvsGeneral(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let bits = client
                .controllers
                .jvs
                .desired
                .get(usize::from(info.node))
                .copied()
                .ok_or_else(|| Error::logic("nodeIndex is out of range"))?;
            let width = width(route, 64).ok_or_else(|| Error::logic("output bit range is invalid"))?;
            Ok(i64_bits((bits >> route.index) & mask(width)))
        }
        OutputDeviceType::UsbGeneral => {
            let OutputInfo::UsbGeneral(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let bits = client.controllers.usb_io.current_bits(usize::from(info.node))?;
            let width = width(route, 64).ok_or_else(|| Error::logic("output bit range is invalid"))?;
            Ok(i64_bits((bits >> route.index) & mask(width)))
        }
        OutputDeviceType::UsbPwm => {
            let OutputInfo::UsbPwm(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let duties = client.controllers.usb_io.current_duties(usize::from(info.node))?;
            duties.get(route.index).copied().map(i64::from).ok_or_else(|| Error::logic("slotIndex is out of range"))
        }
        OutputDeviceType::CanRequest => {
            let OutputInfo::CanRequest(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let data = client
                .controllers
                .can
                .last_sent_data(usize::from(info.port), usize::from(info.target), info.command)?
                .unwrap_or(&[]);
            let mut whole = [0; 8];
            whole[..data.len().min(8)].copy_from_slice(&data[..data.len().min(8)]);
            let width = width(route, usize::from(info.data_size) * 8)
                .ok_or_else(|| Error::logic("output bit range is invalid"))?;
            Ok(i64_bits((u64::from_le_bytes(whole) >> route.index) & mask(width)))
        }
        OutputDeviceType::Invalid => Err(Error::logic("output relation is invalid")),
    }
}

fn set_route(client: &mut Client, route: OutputRoute, value: i64, force: bool) -> Result<(), Error> {
    match route.kind {
        OutputDeviceType::Led => {
            client.controllers.board_io.set_led(route.index, value != 0, force)?;
        }
        OutputDeviceType::JvsGeneral => {
            let OutputInfo::JvsGeneral(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let current = client
                .controllers
                .jvs
                .desired
                .get(usize::from(info.node))
                .copied()
                .ok_or_else(|| Error::logic("nodeIndex is out of range"))?;
            let width = width(route, 64).ok_or_else(|| Error::logic("output bit range is invalid"))?;
            let field = mask(width) << route.index;
            let next = (current & !field) | ((u64_bits(value) & mask(width)) << route.index);
            client.controllers.jvs.set_bits(usize::from(info.node), next, force)?;
        }
        OutputDeviceType::UsbGeneral => {
            let OutputInfo::UsbGeneral(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let current = client.controllers.usb_io.current_bits(usize::from(info.node))?;
            let width = width(route, 64).ok_or_else(|| Error::logic("output bit range is invalid"))?;
            let field = mask(width) << route.index;
            let next = (current & !field) | ((u64_bits(value) & mask(width)) << route.index);
            let _ = client.controllers.usb_io.set_bits(usize::from(info.node), next, force)?;
        }
        OutputDeviceType::UsbPwm => {
            let OutputInfo::UsbPwm(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let _ = client.controllers.usb_io.set_duty(usize::from(info.node), route.index, value as u8, force)?;
        }
        OutputDeviceType::CanRequest => {
            let OutputInfo::CanRequest(info) = route.info else {
                return Err(Error::logic("output relation is invalid"));
            };
            let width = width(route, usize::from(info.data_size) * 8)
                .ok_or_else(|| Error::logic("output bit range is invalid"))?;
            let current = current_route(client, route)?;
            let whole = (u64_bits(current) & !((mask(width)) << route.index))
                | ((u64_bits(value) & mask(width)) << route.index);
            let data_size = usize::from(info.data_size);
            let bytes = whole.to_le_bytes();
            let _ = client.controllers.can.send(
                usize::from(info.port),
                usize::from(info.target),
                info.command,
                &bytes[..data_size],
                15,
            )?;
        }
        OutputDeviceType::Invalid => return Err(Error::logic("output relation is invalid")),
    }
    Ok(())
}

/// Bit-indexed output facade.
#[derive(Debug)]
pub struct SwitchOutput<'a> {
    unit: OutputUnit<'a>,
    id: Id,
}

impl SwitchOutput<'_> {
    /// Sets one bit in the logical output field.
    /// The original returning-hook fallback makes no change.
    pub fn set(&mut self, bit_index: usize, on: bool, force: bool) -> () {
        crate::error::or(self.try_set(bit_index, on, force), ())
    }

    pub fn try_set(&mut self, bit_index: usize, on: bool, force: bool) -> Result<(), Error> {
        if bit_index >= 64 {
            return Err(Error::logic("bitIndex is out of range"));
        }
        if !self.unit.exists_id(self.id) {
            return Ok(());
        }
        let current = self.unit.current_value_id(self.id)?;
        let value = if on { u64_bits(current) | (1 << bit_index) } else { u64_bits(current) & !(1 << bit_index) };
        self.unit.set_value_id(self.id, i64_bits(value), force)
    }
    /// Clears one bit in the logical output field.
    pub fn reset(&mut self, bit_index: usize, force: bool) -> () {
        crate::error::or(self.try_reset(bit_index, force), ())
    }

    pub fn try_reset(&mut self, bit_index: usize, force: bool) -> Result<(), Error> {
        self.try_set(bit_index, false, force)
    }
    /// Tests one native bit of the current logical value.
    pub fn is_current_on(&self, bit_index: usize) -> bool {
        self.unit.current_value_id(self.id).is_ok_and(|value| u64_bits(value) & (1 << (bit_index % 64)) != 0)
    }
}

/// Endpoint-scaled analog output facade.
#[derive(Debug)]
pub struct AnalogOutput<'a> {
    unit: OutputUnit<'a>,
    id: Id,
    min_value: f64,
    max_value: f64,
}

impl AnalogOutput<'_> {
    /// Sets the endpoint-scaled value.
    pub fn set_value(&mut self, value: f64, force: bool) -> () {
        crate::error::or(self.try_set_value(value, force), ())
    }

    pub fn try_set_value(&mut self, value: f64, force: bool) -> Result<(), Error> {
        if self.unit.exists_id(self.id) {
            let native_min = self.unit.min_id(self.id);
            let native_max = self.unit.max_id(self.id);
            let native = if self.min_value == self.max_value {
                native_min
            } else {
                let min = native_min as i32;
                let span = (native_max as i32).wrapping_sub(min);
                let result =
                    f64::from(min) + f64::from(span) * (value - self.min_value) / (self.max_value - self.min_value);
                // CVTTSD2SI returns the integer-indefinite value for NaN and out-of-range input.
                let integer =
                    if (-2_147_483_648.0..2_147_483_648.0).contains(&result) { result as i32 } else { i32::MIN };
                i64::from(integer as u32)
            };
            self.unit.set_value_id(self.id, native, force)?;
        }
        Ok(())
    }
    /// Returns the endpoint-scaled current value.
    pub fn current_value(&self) -> f64 {
        if !self.unit.exists_id(self.id) {
            return self.min_value;
        }
        let native_min = self.unit.min_id(self.id);
        let native_max = self.unit.max_id(self.id);
        if native_min == native_max {
            return self.min_value;
        }
        let current = self.unit.current_value_id(self.id).unwrap_or(native_min);
        let min = native_min as i32;
        let numerator = (current as i32).wrapping_sub(min);
        let denominator = (native_max as i32).wrapping_sub(min);
        self.min_value + f64::from(numerator) * (self.max_value - self.min_value) / f64::from(denominator)
    }
    /// The lower constructor-bound endpoint, not the native device minimum.
    pub fn min_value(&self) -> f64 {
        self.min_value
    }
    /// The upper constructor-bound endpoint, not the native device maximum.
    pub fn max_value(&self) -> f64 {
        self.max_value
    }
}

impl OutputUnit<'_> {
    fn exists_id(&self, id: Id) -> bool {
        self.client.controllers.output.binding(self.selector, id_to_u16(&id)).is_ok()
    }
    fn current_value_id(&self, id: Id) -> Result<i64, Error> {
        current_value(self.client, self.selector, id_to_u16(&id))
    }
    fn min_id(&self, id: Id) -> i64 {
        min_value(self.client, self.selector, id_to_u16(&id)).unwrap_or(0)
    }
    fn max_id(&self, id: Id) -> i64 {
        max_value(self.client, self.selector, id_to_u16(&id)).unwrap_or(0)
    }
    fn set_value_id(&mut self, id: Id, value: i64, force: bool) -> Result<(), Error> {
        set_value(self.client, self.selector, id_to_u16(&id), value, force)
    }
}
