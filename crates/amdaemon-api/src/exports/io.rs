//! Native IO exports: logical input/output, BoardIO, CAN, JVS and USBIO.
//!
//! Facades are stable indexed handles; requests retain the original per-object slots. All data movement uses
//! the existing ABI readers and client facades. Copy-out lengths and returning-hook continuations follow
//! `spec/client/io.md` and the original DLL's `copyBytes` helper (`0x18001C890`).

use std::ffi::c_void;

use amdaemon_client::{Client, Error, RequestState};
use widestring::{U16Str, u16cstr, u16str};

use crate::abi;
use crate::state;

const INVALID: u32 = u32::MAX;

fn object<T>(
    handle: *const c_void,
    kind: &'static str,
    fallback: T,
    operation: impl FnOnce(&mut Client, [u32; 3]) -> Result<T, Error>,
) -> T {
    state::with(|api| {
        let result = api
            .handles
            .decode(handle, kind)
            .ok_or_else(|| Error::logic("invalid IO object handle"))
            .and_then(|indices| operation(&mut api.client, indices));
        api.or_raise(result, fallback)
    })
}

fn child(handle: *const c_void, parent: &'static str, kind: &'static str) -> *mut c_void {
    state::with(|api| {
        let indices = api.handles.decode(handle, parent).unwrap_or([INVALID; 3]);
        api.handles.get(kind, indices)
    })
}

fn request(
    handle: *const c_void,
    kind: &'static str,
    slot: &'static str,
    command: Option<u8>,
    operation: impl FnOnce(&mut Client, [u32; 3]) -> Result<RequestState, Error>,
) -> *mut c_void {
    state::with(|api| {
        let Some(mut indices) = api.handles.decode(handle, kind) else {
            api.raise(Error::logic("invalid IO object handle"));
            return std::ptr::null_mut();
        };
        let result = operation(&mut api.client, indices);
        match result {
            Ok(state) => {
                if let Some(command) = command {
                    indices[2] = u32::from(command);
                }
                api.request_handle(slot, indices, state)
            }
            Err(error) => {
                api.raise(error);
                std::ptr::null_mut()
            }
        }
    })
}

/// Constructs the original zero-initialized ID even when its constructor reports an error.
/// # Safety
/// The pointer is null or a NUL-terminated UTF-16 string valid during the export call.
unsafe fn id<'a>(value: *const u16) -> &'a U16Str {
    // SAFETY: the export caller guarantees the string's validity.
    let value = unsafe { abi::text(value) };
    state::with(|api| match value {
        None => {
            api.raise(Error::logic("IO ID is null"));
            u16str!("")
        }
        Some(value) if value.len() >= 24 => {
            api.raise(Error::logic("IO ID exceeds 23 UTF-16 code units"));
            u16str!("")
        }
        Some(value) => value,
    })
}

fn endpoints(min: f64, max: f64) {
    state::with(|api| {
        if !min.is_finite() {
            api.raise(Error::logic("minValue is infinity or NaN"));
        }
        if !max.is_finite() {
            api.raise(Error::logic("maxValue is infinity or NaN"));
        }
    });
}

fn copy_bytes(source: &[u8], dest: Option<&mut [u8]>, size: i32) -> Result<i32, Error> {
    let size = usize::try_from(size).map_err(|_| Error::logic("destSize is less than zero"))?;
    if size < source.len() {
        return Err(Error::logic("destSize is not enough"));
    }
    if source.is_empty() {
        return Ok(0);
    }
    let dest = dest.ok_or_else(|| Error::logic("destination is null"))?;
    dest[..source.len()].copy_from_slice(source);
    Ok(source.len() as i32)
}

fn source_bytes(data: Option<&[u8]>, size: i32, max: usize) -> Result<&[u8], Error> {
    if data.is_none() && size != 0 {
        return Err(Error::logic("data is null but dataSize is not zero"));
    }
    let size = usize::try_from(size).map_err(|_| Error::logic("dataSize is out of range"))?;
    if size > max {
        return Err(Error::logic("dataSize is out of range"));
    }
    Ok(data.unwrap_or(&[]))
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_BoardLedCount_get() -> i32 {
    2
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_DipSwitchCount_get() -> i32 {
    8
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_PushSwitchCount_get() -> i32 {
    2
}

#[unsafe(no_mangle)]
pub extern "C" fn InputId_MaxSize_get() -> i32 {
    24
}

#[unsafe(no_mangle)]
pub extern "C" fn OutputId_MaxSize_get() -> i32 {
    24
}

#[unsafe(no_mangle)]
pub extern "C" fn DefaultCanPacketPriority_get() -> u8 {
    15
}

#[unsafe(no_mangle)]
pub extern "C" fn MaxCanPacketDataSize_get() -> i32 {
    8
}

#[unsafe(no_mangle)]
pub extern "C" fn MaxCanPacketPriority_get() -> u8 {
    15
}

#[unsafe(no_mangle)]
pub extern "C" fn JvsGeneralOutput_MaxBitCount_get() -> i32 {
    64
}

#[unsafe(no_mangle)]
pub extern "C" fn JvsSwitchInput_MaxPlayerBitCount_get() -> i32 {
    64
}

#[unsafe(no_mangle)]
pub extern "C" fn JvsSwitchInput_MaxSystemBitCount_get() -> i32 {
    8
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIOGeneralOutput_MaxBitCount_get() -> i32 {
    64
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIOSwitchInput_MaxPlayerBitCount_get() -> i32 {
    64
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIOUniqueInput_RawDataSize_get() -> i32 {
    29
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIOUniqueOutput_MaxDataSize_get() -> i32 {
    62
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_getCurrentLedStateBits() -> u16 {
    state::with(|api| u16::from(api.client.board_io().current_led_state_bits()))
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_getDipSwitchAppValue() -> u16 {
    state::with(|api| u16::from(api.client.board_io().dip_switch_app_value()))
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_getDipSwitchBits() -> u16 {
    state::with(|api| u16::from(api.client.board_io().dip_switch_bits()))
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_getPushSwitchBits() -> u16 {
    state::with(|api| u16::from(api.client.board_io().push_switch_bits()))
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_isCurrentLedStateOn(index: i32) -> bool {
    state::with(|api| {
        let result = api.client.board_io().try_is_current_led_state_on(index as usize);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_isDipSwitchOn(index: i32) -> bool {
    state::with(|api| {
        let result = api.client.board_io().try_is_dip_switch_on(index as usize);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_isPushSwitchOn(index: i32) -> bool {
    state::with(|api| {
        let result = api.client.board_io().try_is_push_switch_on(index as usize);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn BoardIO_setLedState(index: i32, on: u8, force_update: u8) {
    state::with(|api| {
        let result = api.client.board_io().try_set_led_state(index as usize, abi::flag(on), abi::flag(force_update));
        api.or_raise(result, ())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbDevice_getLastReconnectResult() -> i32 {
    state::with(|api| api.client.usb_device().last_reconnect_result() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbDevice_isReconnectBusy() -> bool {
    state::with(|api| api.client.usb_device().is_reconnect_busy())
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbDevice_startReconnect(vendor_id: u16, product_id: u16) -> bool {
    state::with(|api| {
        let result = api.client.usb_device().try_start_reconnect(vendor_id, product_id);
        api.or_raise(result, false)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Can_isAvailable() -> bool {
    state::with(|api| api.client.can().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Can_getPortCount() -> i32 {
    state::with(|api| api.client.can().port_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Can_getPort(port_index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.can().try_port(port_index as usize).map(|_| port_index as u32);
        let index = api.or_raise(result, INVALID);
        api.handles.get("CanPort", [index, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Jvs_isAvailable() -> bool {
    state::with(|api| api.client.jvs().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn Jvs_getNodeCount() -> i32 {
    state::with(|api| api.client.jvs().node_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Jvs_getNode(node_index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.jvs().try_node(node_index as usize).map(|_| node_index as u32);
        let index = api.or_raise(result, INVALID);
        api.handles.get("JvsNode", [index, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIO_isAvailable() -> bool {
    state::with(|api| api.client.usb_io().is_available())
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIO_getNodeCount() -> i32 {
    state::with(|api| api.client.usb_io().node_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn UsbIO_getNode(node_index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.usb_io().try_node(node_index as usize).map(|_| node_index as u32);
        let index = api.or_raise(result, INVALID);
        api.handles.get("UsbIONode", [index, 0, 0])
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsNode_getSwitchInput(node: *const c_void) -> *mut c_void {
    child(node, "JvsNode", "JvsSwitchInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsNode_getAnalogInput(node: *const c_void) -> *mut c_void {
    child(node, "JvsNode", "JvsAnalogInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsNode_getRotaryInput(node: *const c_void) -> *mut c_void {
    child(node, "JvsNode", "JvsRotaryInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsNode_getGeneralOutput(node: *const c_void) -> *mut c_void {
    child(node, "JvsNode", "JvsGeneralOutput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getSwitchInput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIOSwitchInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getAnalogInput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIOAnalogInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getRotaryInput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIORotaryInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getUniqueInput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIOUniqueInput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getGeneralOutput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIOGeneralOutput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getPwmOutput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIOPwmOutput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIONode_getUniqueOutput(node: *const c_void) -> *mut c_void {
    child(node, "UsbIONode", "UsbIOUniqueOutput")
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_getPlayerCount(input: *const c_void) -> i32 {
    object(input, "JvsSwitchInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_player_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_getPlayerBits(input: *const c_void, player_index: i32) -> u64 {
    object(input, "JvsSwitchInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_player_bits(player_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_isPlayerOn(input: *const c_void, player_index: i32, bit_index: i32) -> bool {
    object(input, "JvsSwitchInput", false, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_is_player_on(player_index as usize, bit_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_getPlayerFlipCount(
    input: *const c_void,
    player_index: i32,
    bit_index: i32,
    to_on: u8,
) -> u8 {
    object(input, "JvsSwitchInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_player_flip_count(player_index as usize, bit_index as usize, abi::flag(to_on))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsAnalogInput_getChannelCount(input: *const c_void) -> i32 {
    object(input, "JvsAnalogInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.analog_input().try_channel_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsAnalogInput_getValidBitCount(input: *const c_void) -> i32 {
    object(input, "JvsAnalogInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.analog_input().try_valid_bit_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsAnalogInput_getValue(input: *const c_void, channel_index: i32) -> u16 {
    object(input, "JvsAnalogInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.analog_input().try_value(channel_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsRotaryInput_getChannelCount(input: *const c_void) -> i32 {
    object(input, "JvsRotaryInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.rotary_input().try_channel_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsRotaryInput_getValue(input: *const c_void, channel_index: i32) -> u16 {
    object(input, "JvsRotaryInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.rotary_input().try_value(channel_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsGeneralOutput_getCurrentBits(output: *const c_void) -> u64 {
    object(output, "JvsGeneralOutput", 0, |client, indices| {
        let mut bus = client.jvs();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_current_bits()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsGeneralOutput_setBits(output: *const c_void, bits: u64, force_update: u8) {
    object(output, "JvsGeneralOutput", (), |client, indices| {
        let mut bus = client.jvs();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_set_bits(bits, abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsGeneralOutput_setBit(output: *const c_void, bit_index: i32, on: u8, force_update: u8) {
    object(output, "JvsGeneralOutput", (), |client, indices| {
        let mut bus = client.jvs();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_set_bit(bit_index as usize, abi::flag(on), abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsGeneralOutput_resetBits(output: *const c_void, force_update: u8) {
    object(output, "JvsGeneralOutput", (), |client, indices| {
        let mut bus = client.jvs();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_reset_bits(abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_getPlayerCount(input: *const c_void) -> i32 {
    object(input, "UsbIOSwitchInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_player_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_getPlayerBits(input: *const c_void, player_index: i32) -> u64 {
    object(input, "UsbIOSwitchInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_player_bits(player_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_isPlayerOn(input: *const c_void, player_index: i32, bit_index: i32) -> bool {
    object(input, "UsbIOSwitchInput", false, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_is_player_on(player_index as usize, bit_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_getPlayerFlipCount(
    input: *const c_void,
    player_index: i32,
    bit_index: i32,
    to_on: u8,
) -> u8 {
    object(input, "UsbIOSwitchInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_player_flip_count(player_index as usize, bit_index as usize, abi::flag(to_on))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOAnalogInput_getChannelCount(input: *const c_void) -> i32 {
    object(input, "UsbIOAnalogInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.analog_input().try_channel_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOAnalogInput_getValidBitCount(input: *const c_void) -> i32 {
    object(input, "UsbIOAnalogInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.analog_input().try_valid_bit_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOAnalogInput_getValue(input: *const c_void, channel_index: i32) -> u16 {
    object(input, "UsbIOAnalogInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.analog_input().try_value(channel_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIORotaryInput_getChannelCount(input: *const c_void) -> i32 {
    object(input, "UsbIORotaryInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.rotary_input().try_channel_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIORotaryInput_getValue(input: *const c_void, channel_index: i32) -> u16 {
    object(input, "UsbIORotaryInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.rotary_input().try_value(channel_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOGeneralOutput_getCurrentBits(output: *const c_void) -> u64 {
    object(output, "UsbIOGeneralOutput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_current_bits()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOGeneralOutput_setBits(output: *const c_void, bits: u64, force_update: u8) -> *mut c_void {
    request(output, "UsbIOGeneralOutput", "UsbIOGeneralRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_set_bits(bits, abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOGeneralOutput_setBit(
    output: *const c_void,
    bit_index: i32,
    on: u8,
    force_update: u8,
) -> *mut c_void {
    request(output, "UsbIOGeneralOutput", "UsbIOGeneralRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_set_bit(bit_index as usize, abi::flag(on), abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOGeneralOutput_resetBits(output: *const c_void, force_update: u8) -> *mut c_void {
    request(output, "UsbIOGeneralOutput", "UsbIOGeneralRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.general_output().try_reset_bits(abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_getSystemBits(input: *const c_void) -> u16 {
    object(input, "JvsSwitchInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_system_bits()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_isSystemOn(input: *const c_void, bit_index: i32) -> bool {
    object(input, "JvsSwitchInput", false, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_is_system_on(bit_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn JvsSwitchInput_getSystemFlipCount(input: *const c_void, bit_index: i32, to_on: u8) -> u8 {
    object(input, "JvsSwitchInput", 0, |client, indices| {
        let mut bus = client.jvs();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_system_flip_count(bit_index as usize, abi::flag(to_on))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_isTestOn(input: *const c_void) -> bool {
    object(input, "UsbIOSwitchInput", false, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_is_test_on()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_isTiltOn(input: *const c_void) -> bool {
    object(input, "UsbIOSwitchInput", false, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_is_tilt_on()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_getTestFlipCount(input: *const c_void, to_on: u8) -> u8 {
    object(input, "UsbIOSwitchInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_test_flip_count(abi::flag(to_on))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOSwitchInput_getTiltFlipCount(input: *const c_void, to_on: u8) -> u8 {
    object(input, "UsbIOSwitchInput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.switch_input().try_tilt_flip_count(abi::flag(to_on))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOPwmOutput_getSlotCount(output: *const c_void) -> i32 {
    object(output, "UsbIOPwmOutput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.pwm_output().try_slot_count().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOPwmOutput_getCurrentDuty(output: *const c_void, slot_index: i32) -> u8 {
    object(output, "UsbIOPwmOutput", 0, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.pwm_output().try_current_duty(slot_index as usize)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOPwmOutput_setDuty(
    output: *const c_void,
    slot_index: i32,
    duty: u8,
    force_update: u8,
) -> *mut c_void {
    request(output, "UsbIOPwmOutput", "UsbIOPwmRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.pwm_output().try_set_duty(slot_index as usize, duty, abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOPwmOutput_resetDuties(output: *const c_void, force_update: u8) -> *mut c_void {
    request(output, "UsbIOPwmOutput", "UsbIOPwmRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.pwm_output().try_reset_duties(abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueInput_isSupported(input: *const c_void, command: u8) -> bool {
    object(input, "UsbIOUniqueInput", false, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.unique_input().try_is_supported(command)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueOutput_isSupported(output: *const c_void, command: u8) -> bool {
    object(output, "UsbIOUniqueOutput", false, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        node.unique_output().try_is_supported(command)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueInput_get_dataSize(input: *const c_void, command: u8) -> i32 {
    object(input, "UsbIOUniqueInput", -1, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        node.unique_input().try_get(command).map(|data| data.map_or(-1, |data| data.len() as i32))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueInput_get(input: *const c_void, command: u8, dest: *mut u8, dest_size: i32) -> i32 {
    // SAFETY: the caller provides a writable buffer of dest_size bytes.
    let dest = unsafe { abi::bytes_mut(dest, dest_size) };
    object(input, "UsbIOUniqueInput", -1, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        let input = node.unique_input();
        match input.try_get(command)? {
            Some(data) => copy_bytes(data, dest, dest_size),
            None => Ok(-1),
        }
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueInput_getRaw(input: *const c_void, dest: *mut u8, dest_size: i32) -> i32 {
    // SAFETY: the caller provides a writable buffer of dest_size bytes.
    let dest = unsafe { abi::bytes_mut(dest, dest_size) };
    object(input, "UsbIOUniqueInput", -1, |client, indices| {
        let mut bus = client.usb_io();
        let node = bus.try_node(indices[0] as usize)?;
        let input = node.unique_input();
        copy_bytes(input.try_raw()?, dest, dest_size)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueOutput_getCurrent(
    output: *const c_void,
    command: u8,
    dest: *mut u8,
    dest_size: i32,
) -> i32 {
    if dest_size < 0 {
        state::with(|api| api.raise(Error::logic("destSize is less than zero")));
        return -1;
    }
    // SAFETY: the caller provides a writable buffer of dest_size bytes.
    let dest = unsafe { abi::bytes_mut(dest, dest_size) };
    object(output, "UsbIOUniqueOutput", -1, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        let output = node.unique_output();
        let source = output.try_current(command)?;
        copy_bytes(&source[..(dest_size as usize).min(62)], dest, dest_size)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOPwmOutput_getCurrentDuties(output: *const c_void, dest: *mut u8, dest_size: i32) -> i32 {
    if dest_size < 0 {
        state::with(|api| api.raise(Error::logic("destSize is less than zero")));
        return -1;
    }
    // SAFETY: the caller provides a writable buffer of dest_size bytes.
    let dest = unsafe { abi::bytes_mut(dest, dest_size) };
    object(output, "UsbIOPwmOutput", -1, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        let output = node.pwm_output();
        let count = (output.try_slot_count()? as usize).min(dest_size as usize);
        let source = output
            .try_current_duties()?
            .get(..count)
            .ok_or_else(|| Error::logic("published PWM count exceeds buffer"))?;
        copy_bytes(source, dest, dest_size)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOPwmOutput_setDuties(
    output: *const c_void,
    duties: *const u8,
    slot_count: i32,
    force_update: u8,
) -> *mut c_void {
    // SAFETY: the caller provides a readable buffer of slot_count bytes.
    let duties = unsafe { abi::bytes(duties, slot_count) };
    request(output, "UsbIOPwmOutput", "UsbIOPwmRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        let duties = duties.ok_or_else(|| Error::logic("duties is null or slotCount is out of range"))?;
        node.pwm_output().try_set_duties(duties, abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn UsbIOUniqueOutput_set(
    output: *const c_void,
    command: u8,
    data: *const u8,
    data_size: i32,
) -> *mut c_void {
    // SAFETY: the caller provides a readable buffer of data_size bytes.
    let data = unsafe { abi::bytes(data, data_size) };
    request(output, "UsbIOUniqueOutput", "UsbIOUniqueRequest", None, |client, indices| {
        let mut bus = client.usb_io();
        let mut node = bus.try_node(indices[0] as usize)?;
        let data = source_bytes(data, data_size, 62)?;
        node.unique_output().try_set(command, data)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanPort_getTargetCount(port: *const c_void) -> i32 {
    object(port, "CanPort", 0, |client, indices| {
        let mut bus = client.can();
        bus.try_port(indices[0] as usize)?.try_target_count().map(|count| count as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanPort_getTarget(port: *const c_void, target_index: i32) -> *mut c_void {
    state::with(|api| {
        let indices = api.handles.decode(port, "CanPort").unwrap_or([INVALID; 3]);
        let mut bus = api.client.can();
        let result = (|| {
            let mut port = bus.try_port(indices[0] as usize)?;
            port.try_target(target_index as usize).map(|_| [indices[0], target_index as u32, 0])
        })();
        let indices = api.or_raise(result, [INVALID, INVALID, 0]);
        api.handles.get("CanTarget", indices)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTarget_getAck(target: *const c_void, command: u8) -> *mut c_void {
    state::with(|api| {
        let mut indices = api.handles.decode(target, "CanTarget").unwrap_or([INVALID; 3]);
        indices[2] = u32::from(command);
        api.handles.get("CanAck", indices)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTarget_getProperty(target: *const c_void) -> *mut c_void {
    state::with(|api| {
        let indices = api.handles.decode(target, "CanTarget").unwrap_or([INVALID; 3]);
        let result = (|| {
            let mut bus = api.client.can();
            let mut port = bus.try_port(indices[0] as usize)?;
            let target = port.try_target(indices[1] as usize)?;
            target.try_property().map(|_| ())
        })();
        let valid = api.or_raise(result.map(|_| true), false);
        api.handles.get("CanProperty", if valid { indices } else { [INVALID; 3] })
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTarget_send(
    target: *const c_void,
    command: u8,
    data: *const u8,
    data_size: i32,
    priority: u8,
) -> *mut c_void {
    // SAFETY: the caller provides a readable buffer of data_size bytes.
    let data = unsafe { abi::bytes(data, data_size) };
    request(target, "CanTarget", "CanSendRequest", Some(command), |client, indices| {
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let mut target = port.try_target(indices[1] as usize)?;

        let data = source_bytes(data, data_size, 8)?;
        target.try_send(command, data, priority)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_valid(property: *const c_void) -> bool {
    object(property, "CanProperty", false, |client, indices| {
        if indices[0] == INVALID {
            return Ok(false);
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.valid())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_getId(property: *const c_void) -> u16 {
    object(property, "CanProperty", 0, |client, indices| {
        if indices[0] == INVALID {
            return Ok(0);
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.id() as u16)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_getFirmRevision(property: *const c_void) -> u16 {
    object(property, "CanProperty", 0, |client, indices| {
        if indices[0] == INVALID {
            return Ok(0);
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.firm_revision() as u16)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_getFirmSum(property: *const c_void) -> u16 {
    object(property, "CanProperty", 0, |client, indices| {
        if indices[0] == INVALID {
            return Ok(0);
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.firm_sum())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_getType(property: *const c_void) -> i32 {
    object(property, "CanProperty", 0, |client, indices| {
        if indices[0] == INVALID {
            return Ok(0);
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.target_type() as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_getProduct(property: *const c_void) -> *const u16 {
    object(property, "CanProperty", u16cstr!("").as_ptr(), |client, indices| {
        if indices[0] == INVALID {
            return Ok(u16cstr!("").as_ptr());
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.product().as_ptr())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanTargetProperty_getCustomChip(property: *const c_void) -> *const u16 {
    object(property, "CanProperty", u16cstr!("").as_ptr(), |client, indices| {
        if indices[0] == INVALID {
            return Ok(u16cstr!("").as_ptr());
        }
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        Ok(target.try_property()?.custom_chip().as_ptr())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanAck_exists(ack: *const c_void) -> bool {
    object(ack, "CanAck", false, |client, indices| {
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        target.ack(indices[2] as u8).try_exists()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanAck_isError(ack: *const c_void) -> bool {
    object(ack, "CanAck", false, |client, indices| {
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        target.ack(indices[2] as u8).try_is_error()
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanAck_getDataSize(ack: *const c_void) -> i32 {
    object(ack, "CanAck", 0, |client, indices| {
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        target.ack(indices[2] as u8).try_data_size().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanAck_getErrorReport(ack: *const c_void) -> i32 {
    object(ack, "CanAck", 0, |client, indices| {
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        target.ack(indices[2] as u8).try_error_report().map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanAck_getCommand(ack: *const c_void) -> u8 {
    state::with(|api| api.handles.decode(ack, "CanAck").map_or(0, |indices| indices[2] as u8))
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn CanAck_getData(ack: *const c_void, dest: *mut u8, dest_size: i32) -> i32 {
    // SAFETY: the caller provides a writable buffer of dest_size bytes.
    let dest = unsafe { abi::bytes_mut(dest, dest_size) };
    object(ack, "CanAck", -1, |client, indices| {
        let mut bus = client.can();
        let mut port = bus.try_port(indices[0] as usize)?;
        let target = port.try_target(indices[1] as usize)?;
        let ack = target.ack(indices[2] as u8);
        match ack.try_data()? {
            Some(data) => copy_bytes(&data, dest, dest_size),
            None => Ok(-1),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Input_getPlayerCount() -> i32 {
    state::with(|api| api.client.input().player_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Input_getSystem() -> *mut c_void {
    state::with(|api| api.handles.get("InputUnit", [INVALID, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Input_getPlayer(player_index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.input().try_player(player_index as u32).map(|_| player_index as u32);
        let selector = api.or_raise(result, INVALID);
        api.handles.get("InputUnit", [selector, 0, 0])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Output_getPlayerCount() -> i32 {
    state::with(|api| api.client.output().player_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Output_getSystem() -> *mut c_void {
    state::with(|api| api.handles.get("OutputUnit", [INVALID, 0, 0]))
}

#[unsafe(no_mangle)]
pub extern "C" fn Output_getPlayer(player_index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.output().try_player(player_index as u32).map(|_| player_index as u32);
        let selector = api.or_raise(result, INVALID);
        api.handles.get("OutputUnit", [selector, 0, 0])
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_exists(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.exists(id))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_getValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", 0, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_getDelta(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", 0, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_delta(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_getDirectValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", 0, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_direct_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_getMinValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", 0, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_min_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_getMaxValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", 0, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_max_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn InputUnit_getSwitchFlipDelta(unit: *const c_void, id_value: *const u16, to_on: u8) -> i32 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", -1, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_switch_flip_delta(id, abi::flag(to_on)).map(|value| value as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OutputUnit_exists(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", false, |client, indices| {
        let mut facade = client.output();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.exists(id))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OutputUnit_getCurrentValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", 0, |client, indices| {
        let mut facade = client.output();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_current_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OutputUnit_getMinValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", 0, |client, indices| {
        let mut facade = client.output();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_min_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OutputUnit_getMaxValue(unit: *const c_void, id_value: *const u16) -> i64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", 0, |client, indices| {
        let mut facade = client.output();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_max_value(id)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OutputUnit_setValue(unit: *const c_void, id_value: *const u16, value: i64, force_update: u8) {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", (), |client, indices| {
        let mut facade = client.output();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_set_value(id, value, abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_isOn(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.is_on())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_isOnNow(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.is_on_now())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_isOffNow(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.is_off_now())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_isFlipNow(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.is_flip_now())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_hasOnNow(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.has_on_now())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_hasOffNow(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.has_off_now())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_hasFlipNow(unit: *const c_void, id_value: *const u16) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", false, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.has_flip_now())
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchInput_getFlipDelta(unit: *const c_void, id_value: *const u16, to_on: u8) -> i32 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "InputUnit", -1, |client, indices| {
        let mut facade = client.input();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_input(id)?.flip_delta(abi::flag(to_on)) as i32)
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchOutput_set(
    unit: *const c_void,
    id_value: *const u16,
    bit_index: i32,
    on: u8,
    force_update: u8,
) {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", (), |client, indices| {
        let mut facade = client.output();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_switch_output(id)?.try_set(bit_index as usize, abi::flag(on), abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchOutput_reset(
    unit: *const c_void,
    id_value: *const u16,
    bit_index: i32,
    force_update: u8,
) {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", (), |client, indices| {
        let mut facade = client.output();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        unit.try_switch_output(id)?.try_reset(bit_index as usize, abi::flag(force_update))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SwitchOutput_isCurrentOn(unit: *const c_void, id_value: *const u16, bit_index: i32) -> bool {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    object(unit, "OutputUnit", false, |client, indices| {
        let mut facade = client.output();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        Ok(unit.try_switch_output(id)?.is_current_on(bit_index as usize))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AnalogInput_getValue(
    unit: *const c_void,
    id_value: *const u16,
    min_value: f64,
    max_value: f64,
) -> f64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    endpoints(min_value, max_value);
    object(unit, "InputUnit", min_value, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        if !unit.exists(id) {
            return Ok(min_value);
        }
        let value = unit.try_value(id)? as f64;
        let min = unit.try_min_value(id)? as f64;
        let max = unit.try_max_value(id)? as f64;
        Ok(if min == max { min_value } else { min_value + (value - min) * (max_value - min_value) / (max - min) })
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AnalogInput_getDelta(
    unit: *const c_void,
    id_value: *const u16,
    min_value: f64,
    max_value: f64,
) -> f64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    endpoints(min_value, max_value);
    object(unit, "InputUnit", 0.0, |client, indices| {
        let mut facade = client.input();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        if !unit.exists(id) {
            return Ok(0.0);
        }
        let delta = unit.try_delta(id)? as f64;
        let min = unit.try_min_value(id)? as f64;
        let max = unit.try_max_value(id)? as f64;
        Ok(if min == max { 0.0 } else { delta * (max_value - min_value) / (max - min) })
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AnalogOutput_getCurrentValue(
    unit: *const c_void,
    id_value: *const u16,
    min_value: f64,
    max_value: f64,
) -> f64 {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    endpoints(min_value, max_value);
    object(unit, "OutputUnit", min_value, |client, indices| {
        let mut facade = client.output();
        let unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        if !unit.exists(id) {
            return Ok(min_value);
        }
        let min = unit.try_min_value(id)?;
        let max = unit.try_max_value(id)?;
        if min == max {
            return Ok(min_value);
        }
        let current = unit.try_current_value(id)?;
        let numerator = (current as i32).wrapping_sub(min as i32);
        let denominator = (max as i32).wrapping_sub(min as i32);
        Ok(min_value + f64::from(numerator) * (max_value - min_value) / f64::from(denominator))
    })
}

/// # Safety
/// Pointer arguments must be valid for their declared string or buffer lengths; handles come from this DLL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn AnalogOutput_setValue(
    unit: *const c_void,
    id_value: *const u16,
    min_value: f64,
    max_value: f64,
    value: f64,
    force_update: u8,
) {
    // SAFETY: the caller guarantees a valid NUL-terminated UTF-16 string or null.
    let id = unsafe { id(id_value) };
    endpoints(min_value, max_value);
    object(unit, "OutputUnit", (), |client, indices| {
        let mut facade = client.output();
        let mut unit = if indices[0] == INVALID { facade.system() } else { facade.try_player(indices[0])? };
        if !unit.exists(id) {
            return Ok(());
        }
        let min = unit.try_min_value(id)?;
        let max = unit.try_max_value(id)?;
        let native = if min_value == max_value {
            min
        } else {
            let span = (max as i32).wrapping_sub(min as i32);
            let scaled = f64::from(min as i32) + f64::from(span) * (value - min_value) / (max_value - min_value);
            // The original CVTTSD2SI produces integer-indefinite for NaN or overflow.
            let integer = if (-2_147_483_648.0..2_147_483_648.0).contains(&scaled) { scaled as i32 } else { i32::MIN };
            i64::from(integer as u32)
        };
        unit.try_set_value(id, native, abi::flag(force_update))
    })
}
