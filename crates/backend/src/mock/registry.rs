//! Simulated HKLM registry retaining native type and raw byte size. Its lifetime is the simulated process,
//! including the OSVersion cache shared by all clones. ANSI reads model the cabinet's CP_ACP, code page 932, with
//! Win32's default `?` for a character it lacks.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::{
    KeyMode, RawRegValue, RegValue, Registry, RegistryError, RegistryGuard, RegistryOptions, RegistryValueGuard,
};

#[derive(Debug, Default)]
struct SimRegistryState {
    keys: HashMap<String, HashMap<String, RawRegValue>>,
    volatile: Vec<String>,
    fail_writes: bool,
    os_version: [u8; 12],
}

/// In-memory registry shared between libam's backend and the test that inspects it.
#[derive(Debug, Clone, Default)]
pub struct SimRegistry {
    state: Rc<RefCell<SimRegistryState>>,
}

impl SimRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a typed value, creating the key.
    pub fn set(&self, key: &str, name: &str, value: RegValue) {
        self.set_raw(key, name, value.to_raw());
    }

    /// Stores exact type/payload bytes, including malformed strings and trailing data.
    pub fn set_raw(&self, key: &str, name: &str, value: RawRegValue) {
        self.state
            .borrow_mut()
            .keys
            .entry(key.to_ascii_lowercase())
            .or_default()
            .insert(name.to_ascii_lowercase(), value);
    }

    /// The normalized value as libam left it.
    pub fn get(&self, key: &str, name: &str) -> Option<RegValue> {
        self.state.borrow().keys.get(&key.to_ascii_lowercase())?.get(&name.to_ascii_lowercase())?.clone().decode().ok()
    }

    /// Deletes a value.
    pub fn remove(&self, key: &str, name: &str) {
        if let Some(values) = self.state.borrow_mut().keys.get_mut(&key.to_ascii_lowercase()) {
            values.remove(&name.to_ascii_lowercase());
        }
    }

    /// Whether libam created the key volatile.
    pub fn is_volatile(&self, key: &str) -> bool {
        self.state.borrow().volatile.contains(&key.to_ascii_lowercase())
    }

    /// Makes every write fail.
    pub fn fail_writes(&self, fail: bool) {
        self.state.borrow_mut().fail_writes = fail;
    }
}

/// `RegQueryValueExA`'s conversion of string data into `output`, including the NUL.
fn ansi(units: &[u16], output: &mut [u8]) -> Result<usize, RegistryError> {
    let end = units.iter().position(|&unit| unit == 0).ok_or(RegistryError::Failed(87))?;
    let text = String::from_utf16_lossy(&units[..end]);
    let mut encoder = encoding_rs::SHIFT_JIS.new_encoder();
    let mut bytes = Vec::with_capacity(text.len() * 2);
    let mut rest = text.as_str();
    let mut chunk = [0; 64];
    loop {
        let (result, read, written) = encoder.encode_from_utf8_without_replacement(rest, &mut chunk, true);
        bytes.extend_from_slice(&chunk[..written]);
        rest = &rest[read..];
        match result {
            encoding_rs::EncoderResult::InputEmpty => break,
            encoding_rs::EncoderResult::OutputFull => {}
            encoding_rs::EncoderResult::Unmappable(_) => bytes.push(b'?'),
        }
    }
    let target = output.get_mut(..=bytes.len()).ok_or(RegistryError::TooLarge)?;
    target[..bytes.len()].copy_from_slice(&bytes);
    target[bytes.len()] = 0;
    Ok(target.len())
}

impl Registry for SimRegistry {
    fn query_raw(
        &mut self,
        key: &str,
        options: RegistryOptions,
        name: &str,
        expected_type: Option<u32>,
        capacity_bytes: usize,
    ) -> Result<RawRegValue, RegistryError> {
        let lower = key.to_ascii_lowercase();
        let mut state = self.state.borrow_mut();
        if !state.keys.contains_key(&lower) {
            if options.mode == KeyMode::CreateVolatile {
                state.keys.insert(lower.clone(), HashMap::new());
                state.volatile.push(lower);
            }
            return Err(RegistryError::NotFound);
        }
        let raw = state.keys[&lower].get(&name.to_ascii_lowercase()).ok_or(RegistryError::NotFound)?;
        raw.check(expected_type, capacity_bytes)?;
        Ok(raw.clone())
    }

    fn os_version(&mut self) -> [u8; 12] {
        let mut state = self.state.borrow_mut();
        if state.os_version[0] == 0
            && let Some(raw) = state.keys.get(r"system\sega\systemproperty").and_then(|key| key.get("osversion"))
        {
            let mut buffer = [0; 12];
            if matches!(raw.kind, 1 | 2 | 7) {
                let mut units = raw.wide_units();
                if !units.contains(&0) {
                    units.push(0);
                }
                if ansi(&units, &mut buffer).is_ok() {
                    state.os_version = buffer;
                }
            } else if raw.bytes.len() <= buffer.len() {
                buffer[..raw.bytes.len()].copy_from_slice(&raw.bytes);
                state.os_version = buffer;
            }
        }
        state.os_version
    }

    fn guard_value(
        &mut self,
        _key: &str,
        _name: &str,
        _guard: RegistryGuard,
    ) -> Result<RegistryValueGuard, RegistryError> {
        Ok(RegistryValueGuard::default())
    }

    fn open_virtual_backing(&mut self) -> Result<(), RegistryError> {
        Ok(())
    }

    fn write(&mut self, key: &str, mode: KeyMode, name: &str, value: &RegValue) -> Result<(), RegistryError> {
        let lower = key.to_ascii_lowercase();
        let mut state = self.state.borrow_mut();
        if state.fail_writes {
            return Err(RegistryError::Failed(5));
        }
        if !state.keys.contains_key(&lower) {
            if mode == KeyMode::Open {
                return Err(RegistryError::NotFound);
            }
            state.keys.insert(lower.clone(), HashMap::new());
            state.volatile.push(lower.clone());
        }
        if let Some(values) = state.keys.get_mut(&lower) {
            values.insert(name.to_ascii_lowercase(), value.to_raw());
        }
        Ok(())
    }
}
