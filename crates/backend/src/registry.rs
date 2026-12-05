//! HKLM registry access: amy wrappers have independent metadata/data guards, while the OS-version and
//! e-money wrappers query directly. Raw values retain byte counts until each caller's bound is checked.

use crate::Unsupported;

/// A registry value as libam reads and writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    /// `REG_DWORD`.
    Dword(u32),
    /// `REG_QWORD`.
    Qword(u64),
    /// `REG_SZ`.
    Text(String),
    /// `REG_BINARY`.
    Binary(Vec<u8>),
    /// `REG_MULTI_SZ`: the strings without the list terminator.
    MultiText(Vec<String>),
}

/// The unnormalized registry type and payload, including odd bytes and trailing NULs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRegValue {
    /// Win32 registry type number.
    pub kind: u32,
    /// Payload exactly as returned by the registry.
    pub bytes: Vec<u8>,
}

impl RegValue {
    /// Encodes the native payload; string terminators are included in its byte size.
    pub fn to_raw(&self) -> RawRegValue {
        let (kind, bytes) = match self {
            Self::Dword(value) => (4, value.to_le_bytes().to_vec()),
            Self::Qword(value) => (11, value.to_le_bytes().to_vec()),
            Self::Text(text) => (1, text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()),
            Self::Binary(bytes) => (3, bytes.clone()),
            Self::MultiText(strings) => (
                7,
                strings
                    .iter()
                    .flat_map(|text| text.encode_utf16().chain([0]))
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            ),
        };
        RawRegValue { kind, bytes }
    }
}

impl RawRegValue {
    /// Checks type and raw byte capacity before a data query or string normalization.
    pub fn check(&self, expected_type: Option<u32>, capacity_bytes: usize) -> Result<(), RegistryError> {
        if expected_type.is_some_and(|kind| kind != self.kind) {
            return Err(RegistryError::WrongType);
        }
        if self.bytes.len() > capacity_bytes {
            return Err(RegistryError::TooLarge);
        }
        Ok(())
    }

    /// Complete UTF-16 units of the payload. An odd byte still contributes to raw capacity checks.
    pub fn wide_units(&self) -> Vec<u16> {
        self.bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect()
    }

    /// Bounded native string units before Unicode normalization. Amy checks the final complete WCHAR,
    /// not the first embedded NUL, and requires whole-WCHAR room to append a missing terminator.
    pub fn string_units(&self, capacity_bytes: usize, guard: RegistryGuard) -> Result<Vec<u16>, RegistryError> {
        self.check(Some(1), capacity_bytes)?;
        let mut units = self.wide_units();
        if matches!(guard, RegistryGuard::Amy { .. })
            && (capacity_bytes < 2 || (units.last() != Some(&0) && (capacity_bytes - self.bytes.len()) / 2 < 1))
        {
            return Err(RegistryError::TooLarge);
        }
        if units.last() != Some(&0) {
            units.push(0);
        }
        Ok(units)
    }

    /// Decodes a checked payload. Native integer reads accept shorter, zero-padded payloads.
    pub fn decode(self) -> Result<RegValue, RegistryError> {
        match self.kind {
            4 => {
                let mut bytes = [0; 4];
                bytes.get_mut(..self.bytes.len()).ok_or(RegistryError::TooLarge)?.copy_from_slice(&self.bytes);
                Ok(RegValue::Dword(u32::from_le_bytes(bytes)))
            }
            11 => {
                let mut bytes = [0; 8];
                bytes.get_mut(..self.bytes.len()).ok_or(RegistryError::TooLarge)?.copy_from_slice(&self.bytes);
                Ok(RegValue::Qword(u64::from_le_bytes(bytes)))
            }
            1 => {
                let units = self.wide_units();
                let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
                Ok(RegValue::Text(String::from_utf16_lossy(&units[..end])))
            }
            3 => Ok(RegValue::Binary(self.bytes)),
            7 => {
                let units = self.wide_units();
                Ok(RegValue::MultiText(
                    units
                        .split(|&unit| unit == 0)
                        .take_while(|part| !part.is_empty())
                        .map(String::from_utf16_lossy)
                        .collect(),
                ))
            }
            _ => Err(RegistryError::WrongType),
        }
    }
}

/// How a key is opened, independently of its desired access mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    /// `RegOpenKeyExW`: fails when the key does not exist.
    Open,
    /// `RegCreateKeyExW` with `REG_OPTION_VOLATILE`.
    CreateVolatile,
}

/// Desired registry access, including on a create-volatile read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryAccess {
    /// `KEY_READ` (0x20019).
    Read,
    /// `KEY_WRITE` (0x20006).
    Write,
    /// `KEY_READ | KEY_WRITE` (0x2001F).
    ReadWrite,
}

/// Value synchronization policy of this specific wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryGuard {
    /// Independently acquire the amy value mutex for metadata and data, each with retries + 1 attempts.
    Amy { retries: u32 },
    /// Direct Win32 queries, with neither amy named mutex nor contention retries.
    Direct,
}

/// An owned amy value guard; dropping releases its native mutex. A direct operation has no handle.
/// This concrete token lets virtual registry providers share native locking without a heap allocation.
#[derive(Debug, Default)]
pub struct RegistryValueGuard {
    #[cfg(windows)]
    pub(crate) handle: Option<std::os::windows::io::OwnedHandle>,
}

/// Open mode, access and synchronization are independent operation properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryOptions {
    /// Existing-key or volatile-create mode.
    pub mode: KeyMode,
    /// Desired access even when the operation only reads.
    pub access: RegistryAccess,
    /// Per-operation synchronization and retry count.
    pub guard: RegistryGuard,
}

impl RegistryOptions {
    /// The ordinary libam wrapper policy. AMFS has retry 100; Static remains read-only on creation.
    pub fn read(key: &str, mode: KeyMode, name: &str) -> Self {
        let access = if mode == KeyMode::Open || key.eq_ignore_ascii_case(r"System\SEGA\SystemProperty\Static") {
            RegistryAccess::Read
        } else {
            RegistryAccess::ReadWrite
        };
        let retries =
            if key.eq_ignore_ascii_case(r"System\SEGA\SystemProperty\mount") && name.eq_ignore_ascii_case("AMFS") {
                100
            } else {
                5
            };
        Self { mode, access, guard: RegistryGuard::Amy { retries } }
    }
}

/// Why a registry access failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// Key or value does not exist.
    #[error("registry key or value not found")]
    NotFound,
    /// The value has another type than the caller reads.
    #[error("registry value has another type")]
    WrongType,
    /// Raw payload or required terminal NULs exceed the caller's byte capacity.
    #[error("registry value exceeds buffer capacity")]
    TooLarge,
    /// The guard mutex stayed busy through this operation's retry count.
    #[error("registry guard mutex busy")]
    Busy,
    /// Any other failure, with the Win32 error code; mutex creation failure is not contention.
    #[error("registry access failed with code {0}")]
    Failed(u32),
}

/// HKLM registry access. Bounds are checked on raw bytes, before text is normalized.
pub trait Registry {
    /// Reads a value with its ordinary libam wrapper policy.
    fn read(&mut self, key: &str, mode: KeyMode, name: &str) -> Result<RegValue, RegistryError> {
        self.query_raw(key, RegistryOptions::read(key, mode, name), name, None, usize::MAX)?.decode()
    }

    /// Reads raw metadata and data with separate guard acquisitions and independent retry budgets.
    fn query_raw(
        &mut self,
        key: &str,
        options: RegistryOptions,
        name: &str,
        expected_type: Option<u32>,
        capacity_bytes: usize,
    ) -> Result<RawRegValue, RegistryError>;

    /// Bounded `REG_SZ`. Amy strings require room to append a missing trailing WCHAR NUL; direct
    /// e-money reads only check the native type and raw byte capacity.
    fn read_text(
        &mut self,
        key: &str,
        options: RegistryOptions,
        name: &str,
        capacity_bytes: usize,
    ) -> Result<String, RegistryError> {
        let raw = self.query_raw(key, options, name, Some(1), capacity_bytes)?;
        let units = raw.string_units(capacity_bytes, options.guard)?;
        let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
        Ok(String::from_utf16_lossy(&units[..end]))
    }

    /// The direct, untyped `RegQueryValueExA` into the process-lifetime 12-byte OSVersion cache.
    /// Query/open status is ignored; a nonzero first byte prevents all subsequent queries.
    fn os_version(&mut self) -> [u8; 12];

    /// Acquires one amy phase guard using this operation's retries; Direct returns an empty token.
    fn guard_value(&mut self, key: &str, name: &str, guard: RegistryGuard)
    -> Result<RegistryValueGuard, RegistryError>;

    /// The open a virtual registry layered in front makes first: existing HKLM SOFTWARE with KEY_READ.
    fn open_virtual_backing(&mut self) -> Result<(), RegistryError>;

    /// Writes a value using the ordinary amy retry-5 wrapper.
    fn write(&mut self, key: &str, mode: KeyMode, name: &str, value: &RegValue) -> Result<(), RegistryError>;
}

/// No registry: every key and value is missing, nothing can be written.
impl Registry for Unsupported {
    fn query_raw(
        &mut self,
        _key: &str,
        _options: RegistryOptions,
        _name: &str,
        _expected_type: Option<u32>,
        _capacity_bytes: usize,
    ) -> Result<RawRegValue, RegistryError> {
        Err(RegistryError::NotFound)
    }

    fn os_version(&mut self) -> [u8; 12] {
        [0; 12]
    }

    fn guard_value(
        &mut self,
        _key: &str,
        _name: &str,
        guard: RegistryGuard,
    ) -> Result<RegistryValueGuard, RegistryError> {
        match guard {
            RegistryGuard::Direct => Ok(RegistryValueGuard::default()),
            RegistryGuard::Amy { .. } => Err(RegistryError::NotFound),
        }
    }

    fn open_virtual_backing(&mut self) -> Result<(), RegistryError> {
        Err(RegistryError::NotFound)
    }

    fn write(&mut self, _key: &str, _mode: KeyMode, _name: &str, _value: &RegValue) -> Result<(), RegistryError> {
        Err(RegistryError::NotFound)
    }
}
