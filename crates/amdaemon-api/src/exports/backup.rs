//! Backup exports and caller-owned record storage (`spec/client/core.md` §6).
//!
//! Descriptors are copied, but their buffers remain caller-owned. Unlike other pointer arguments, these
//! buffers are accessed by later `Core_execute`/blocking calls: Setup completion writes them and Write
//! preparation reads them. See [`Backup_setupRecords`] for the lifetime and synchronization contract.

use std::ffi::c_void;

use amdaemon_client::{Backup, BackupDevice, BackupRecord, Error, RecordBuffers, RequestState};

use crate::{abi, state};

#[derive(Debug)]
struct Buffers(Vec<(*mut u8, usize)>);

impl RecordBuffers for Buffers {
    fn load(&mut self, index: usize, data: &[u8]) {
        let (address, size) = self.0[index];
        debug_assert_eq!(size, data.len());
        // SAFETY: setup's persistent buffer contract guarantees exclusive writable storage of `size` bytes.
        unsafe { abi::load_record(address, data) };
    }

    fn save(&self, index: usize, out: &mut [u8]) {
        let (address, size) = self.0[index];
        debug_assert_eq!(size, out.len());
        // SAFETY: setup's persistent buffer contract guarantees readable storage of `size` bytes at send time.
        unsafe { abi::save_record(address, out) };
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_getMaxRecordCount() -> i32 {
    Backup::MAX_RECORD_COUNT as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_getRecordCount() -> i32 {
    state::with(|api| api.client.backup().record_count() as i32)
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_isAsync() -> bool {
    state::with(|api| api.client.backup().is_async())
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_setAsync(asynchronous: u8) {
    state::with(|api| api.client.backup().set_async(abi::flag(asynchronous)));
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_isBusy() -> bool {
    state::with(|api| api.client.backup().is_busy())
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_isSetupSucceeded() -> bool {
    state::with(|api| api.client.backup().is_setup_succeeded())
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_getRecordStatus(record_index: i32) -> i32 {
    state::with(|api| {
        let result = api.client.backup().try_record_status(record_index as usize).map(|status| status as i32);
        api.or_raise(result, -1)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_saveRecord(record_index: i32) -> *mut c_void {
    state::with(|api| {
        let result = api.client.backup().try_save_record(record_index as usize);
        let request = api.or_raise(result, RequestState::empty());
        api.request_handle("BackupSaveRecord", [0; 3], request)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_saveAllRecords() -> *mut c_void {
    state::with(|api| {
        let result = api.client.backup().try_save_all_records();
        let request = api.or_raise(result, RequestState::empty());
        api.request_handle("BackupSaveAllRecords", [0; 3], request)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn Backup_executeSave() -> bool {
    state::with(|api| {
        let result = api.client.backup().try_execute_save();
        api.or_raise(result, false)
    })
}

/// Copies the x64 descriptors (address at +0, size at +8, device at +16; stride 24), not their buffers.
///
/// # Safety
///
/// `records` is null or readable for `count * 24` bytes for this call; `game_id` is null or a valid
/// NUL-terminated UTF-16 string. Every non-null record address must designate its declared number of
/// initialized, readable and writable bytes, and remain allocated until the next accepted Setup replaces
/// these descriptors (a refused/invalid Setup does not release the previous buffers). Keep both old and
/// new buffers alive through replacement if an earlier Setup is in flight. No other thread may access
/// a buffer during library execution: later Setup completion overwrites it, and later Write preparation
/// reads it. Between library calls the caller may freely update buffer contents. No pointer is retained
/// to the descriptor array itself. These requirements also apply to zero-length descriptor arrays' non-null
/// sentinel pointer; zero-size record payloads are rejected.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Backup_setupRecords(records: *const u8, count: i32, game_id: *const u16) -> *mut c_void {
    state::with(|api| {
        let result = (|| {
            if records.is_null() {
                return Err(Error::logic("`records` is null."));
            }
            let count = usize::try_from(count).map_err(|_| Error::logic("`count` is too large."))?;
            if count > Backup::MAX_RECORD_COUNT {
                return Err(Error::logic("`count` is too large."));
            }
            // SAFETY: guaranteed by this export's caller; the client copies the game id synchronously.
            let game_id = unsafe { abi::text(game_id) };
            if game_id.is_some_and(|id| id.len() != 4) {
                return Err(Error::logic("`gameId` is invalid length."));
            }
            // SAFETY: the descriptor array is readable during this call; no payload is accessed yet.
            let bytes = unsafe { abi::bytes(records, (count * 24) as i32) }.unwrap_or(&[]);
            let mut descriptors = Vec::with_capacity(count);
            let mut buffers = Vec::with_capacity(count);
            for (index, raw) in bytes.chunks_exact(24).enumerate() {
                let address = usize::from_le_bytes(raw[..8].try_into().expect("x64 pointer width")) as *mut u8;
                let size = usize::from_le_bytes(raw[8..16].try_into().expect("x64 size width"));
                if address.is_null() || size == 0 || size > u32::MAX as usize {
                    return Err(Error::logic(format!("Invalid backup record ({index}).")));
                }
                let device = u32::from_le_bytes(raw[16..20].try_into().expect("device width"));
                let device = BackupDevice::try_from(device).map_err(|_| Error::logic("invalid backup device"))?;
                descriptors.push(BackupRecord { size: size as u32, device });
                buffers.push((address, size));
            }
            api.client.backup().try_setup_records(&descriptors, Box::new(Buffers(buffers)), game_id)
        })();
        let request = api.or_raise(result, RequestState::empty());
        api.request_handle("BackupSetupRecords", [0; 3], request)
    })
}
