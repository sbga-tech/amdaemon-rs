//! Windows HKLM values: `winreg` owns keys; thin `windows-sys` calls preserve the native query phases.
//!
//! `winreg::get_raw_value` retries/resizes internally, so it cannot implement the independently guarded,
//! caller-bounded metadata/data protocol. The exact amy mutex names and the untyped 12-byte ANSI cache also
//! require direct calls; no generic lock crate preserves these object names.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{GetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::System::Registry::{RegCreateKeyExW, RegQueryValueExA, RegQueryValueExW, RegSetValueExW};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, Sleep, WaitForSingleObject};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_VOLATILE};

use crate::{
    KeyMode, RawRegValue, RegValue, Registry, RegistryAccess, RegistryError, RegistryGuard, RegistryOptions,
    RegistryValueGuard,
};

const MUTEX_NAME_MAX: usize = 259;
static OS_VERSION: Mutex<[u8; 12]> = Mutex::new([0; 12]);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// The case-sensitive native name, with backslashes removed and excess prefix units discarded.
fn mutex_name(key: &str, value: &str) -> Vec<u16> {
    let mut name: Vec<u16> =
        key.encode_utf16().filter(|&unit| unit != u16::from(b'\\')).chain(value.encode_utf16()).collect();
    if name.len() > MUTEX_NAME_MAX {
        name.drain(..name.len() - MUTEX_NAME_MAX);
    }
    name.push(0);
    name
}

impl RegistryValueGuard {
    fn try_acquire(name: &[u16]) -> Result<Option<Self>, RegistryError> {
        // SAFETY: the NUL-terminated name outlives the call; default security attributes are selected.
        let raw = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if raw.is_null() {
            // SAFETY: called immediately after the failed Win32 call.
            return Err(RegistryError::Failed(unsafe { GetLastError() }));
        }
        // SAFETY: this is the sole owner of the valid CreateMutexW handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        // SAFETY: the handle is open. Only WAIT_OBJECT_0 is success, not WAIT_ABANDONED.
        let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
        let mutex = Self { handle: Some(handle) };
        Ok((wait == WAIT_OBJECT_0).then_some(mutex))
    }
}

impl Drop for RegistryValueGuard {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            // SAFETY: OwnedHandle closes after this body. Release without ownership fails harmlessly.
            unsafe { ReleaseMutex(handle.as_raw_handle()) };
        }
    }
}

fn acquire_named_guard(guard: RegistryGuard, name: &[u16]) -> Result<RegistryValueGuard, RegistryError> {
    let RegistryGuard::Amy { retries } = guard else { return Ok(RegistryValueGuard::default()) };
    for _ in 0..=retries {
        if let Some(held) = RegistryValueGuard::try_acquire(name)? {
            return Ok(held);
        }
        if retries != 0 {
            // SAFETY: Sleep(0) yields the remaining timeslice, as in the native retry loop.
            unsafe { Sleep(0) };
        }
    }
    Err(RegistryError::Busy)
}

fn acquire_guard(guard: RegistryGuard, key: &str, value: &str) -> Result<RegistryValueGuard, RegistryError> {
    let name = if guard == RegistryGuard::Direct { Vec::new() } else { mutex_name(key, value) };
    acquire_named_guard(guard, &name)
}

fn guarded<T>(
    guard: RegistryGuard,
    key: &str,
    value: &str,
    op: impl FnOnce() -> Result<T, RegistryError>,
) -> Result<T, RegistryError> {
    let _held = acquire_guard(guard, key, value)?;
    op()
}

fn status(code: u32) -> Result<(), RegistryError> {
    match code {
        0 => Ok(()),
        2 | 3 => Err(RegistryError::NotFound),
        234 => Err(RegistryError::TooLarge),
        code => Err(RegistryError::Failed(code)),
    }
}

fn open_key(key: &str, mode: KeyMode, access: RegistryAccess) -> Result<RegKey, RegistryError> {
    let access = match access {
        RegistryAccess::Read => KEY_READ,
        RegistryAccess::Write => KEY_WRITE,
        RegistryAccess::ReadWrite => KEY_READ | KEY_WRITE,
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let result = match mode {
        KeyMode::Open => hklm.open_subkey_with_flags(key, access),
        KeyMode::CreateVolatile => {
            let path = wide(key);
            let mut created = null_mut();
            match unsafe {
                RegCreateKeyExW(
                    hklm.raw_handle(),
                    path.as_ptr(),
                    0,
                    null(),
                    REG_OPTION_VOLATILE,
                    access,
                    null(),
                    &mut created,
                    null_mut(),
                )
            } {
                0 => Ok(RegKey::predef(created)),
                code => Err(std::io::Error::from_raw_os_error(code.cast_signed())),
            }
        }
    };
    result.map_err(|error| match error.raw_os_error().map(i32::cast_unsigned) {
        Some(2 | 3) => RegistryError::NotFound,
        Some(code) => RegistryError::Failed(code),
        None => RegistryError::Failed(0),
    })
}

/// Native registry; the OS-version byte cache outlives all instances and platform refreshes.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsRegistry;

#[cfg(feature = "keychip")]
impl WindowsRegistry {
    /// Keychip polling uses retry zero, separately for the metadata and data guards.
    pub(crate) fn read_once(key: &str, mode: KeyMode, name: &str) -> Result<RegValue, RegistryError> {
        Self.query_raw(
            key,
            RegistryOptions { mode, access: RegistryAccess::Read, guard: RegistryGuard::Amy { retries: 0 } },
            name,
            None,
            usize::MAX,
        )?
        .decode()
    }
}

impl Registry for WindowsRegistry {
    fn query_raw(
        &mut self,
        key: &str,
        options: RegistryOptions,
        name: &str,
        expected_type: Option<u32>,
        capacity_bytes: usize,
    ) -> Result<RawRegValue, RegistryError> {
        let handle = open_key(key, options.mode, options.access)?;
        let name_wide = wide(name);
        let lock_name = if options.guard == RegistryGuard::Direct { Vec::new() } else { mutex_name(key, name) };
        let mut kind = 0;
        let mut size = 0;
        {
            let _held = acquire_named_guard(options.guard, &lock_name)?;
            // SAFETY: the key is open, name is terminated, and metadata outputs are valid.
            status(unsafe {
                RegQueryValueExW(handle.raw_handle(), name_wide.as_ptr(), null(), &mut kind, null_mut(), &mut size)
            })?;
        }
        if expected_type.is_some_and(|expected| kind != expected) {
            return Err(RegistryError::WrongType);
        }
        let capacity = match kind {
            4 => capacity_bytes.min(4),
            11 => capacity_bytes.min(8),
            _ => capacity_bytes,
        };
        if size as usize > capacity {
            return Err(RegistryError::TooLarge);
        }
        let data_capacity = if options.guard == RegistryGuard::Direct && capacity_bytes != usize::MAX {
            u32::try_from(capacity_bytes).map_err(|_| RegistryError::TooLarge)?
        } else {
            size
        };
        let mut bytes = vec![0; data_capacity as usize];
        size = data_capacity;
        let mut data_kind = kind;
        {
            let _held = acquire_named_guard(options.guard, &lock_name)?;
            // SAFETY: the initialized allocation has the native input/output bound. Direct reads use
            // the caller's full capacity; amy data reads use the earlier metadata count and omit type.
            let type_output = if options.guard == RegistryGuard::Direct { &mut data_kind } else { null_mut() };
            status(unsafe {
                RegQueryValueExW(
                    handle.raw_handle(),
                    name_wide.as_ptr(),
                    null(),
                    type_output,
                    bytes.as_mut_ptr(),
                    &mut size,
                )
            })?;
        }
        bytes.truncate(size as usize);
        Ok(RawRegValue { kind, bytes })
    }

    fn os_version(&mut self) -> [u8; 12] {
        let mut cache = OS_VERSION.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache[0] == 0
            && let Ok(handle) = open_key(r"SYSTEM\SEGA\SYSTEMPROPERTY", KeyMode::Open, RegistryAccess::Read)
        {
            let mut kind = 0;
            let mut size = 12;
            // SAFETY: the fixed cache and outputs are valid; ANSI name is NUL-terminated. Both the
            // returned type and status are intentionally ignored, as in the original direct query.
            unsafe {
                RegQueryValueExA(
                    handle.raw_handle(),
                    c"OSVersion".as_ptr().cast(),
                    null(),
                    &mut kind,
                    cache.as_mut_ptr(),
                    &mut size,
                )
            };
        }
        *cache
    }

    fn guard_value(
        &mut self,
        key: &str,
        name: &str,
        guard: RegistryGuard,
    ) -> Result<RegistryValueGuard, RegistryError> {
        acquire_guard(guard, key, name)
    }

    fn open_virtual_backing(&mut self) -> Result<(), RegistryError> {
        open_key("SOFTWARE", KeyMode::Open, RegistryAccess::Read).map(drop)
    }

    fn write(&mut self, key: &str, mode: KeyMode, name: &str, value: &RegValue) -> Result<(), RegistryError> {
        let access = if mode == KeyMode::Open { RegistryAccess::Write } else { RegistryAccess::ReadWrite };
        let handle = open_key(key, mode, access)?;
        let name_wide = wide(name);
        let raw = value.to_raw();
        let size = u32::try_from(raw.bytes.len()).map_err(|_| RegistryError::TooLarge)?;
        guarded(RegistryGuard::Amy { retries: 5 }, key, name, || {
            // SAFETY: key, terminated name and the initialized payload remain valid throughout the call.
            status(unsafe {
                RegSetValueExW(handle.raw_handle(), name_wide.as_ptr(), 0, raw.kind, raw.bytes.as_ptr(), size)
            })
        })
    }
}
