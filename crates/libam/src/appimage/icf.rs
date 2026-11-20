//! The installer index file (ICF) reader (`spec/libam/storage.md` 4.10): where the file is, the three-file
//! recovery, the AES-128-CBC stream, the CRC chain, and the filtering/sorting of `amAppImageInit` (4.10.8).
//!
//! The internal result codes are the original's (4.12): `-1` generic, `+1` locked, `-3` invalid, `-5` not found,
//! `-6` corrupt, `-9` registry, `-14` too many records.

use std::io::Read;
use std::path::{Path, PathBuf};

use aes::Aes128;
use aes::cipher::{KeyIvInit, block_padding::NoPadding};

use crate::network::deliver_icf::Icf;
use crate::registry_keys::MOUNT_KEY;
use backend::fs::{FileAccess, FileDisposition, FileOpen, ShareMode};
use backend::{Backend, Fs, KeyMode, RegistryOptions};

const X: [u8; 32] = [
    0xf1, 0xdb, 0x35, 0x9d, 0x7a, 0x6e, 0x69, 0x5a, 0x52, 0x67, 0x6c, 0x3a, 0x07, 0x79, 0xba, 0x23, 0xe1, 0xca, 0x55,
    0x2b, 0x6d, 0x45, 0x09, 0x1b, 0x9f, 0x4d, 0x4f, 0x81, 0x28, 0x75, 0x1c, 0xab,
];
const Y: [u8; 32] = [
    0xff, 0x8b, 0x48, 0xa5, 0xfd, 0xd9, 0xae, 0xee, 0xe9, 0x02, 0x79, 0xcf, 0x78, 0x2f, 0xfa, 0x30, 0x25, 0x25, 0xbf,
    0xd7, 0x2d, 0x3d, 0x69, 0x92, 0xd7, 0x4e, 0xa2, 0x35, 0xfb, 0x83, 0x9a, 0x5e,
];
const Z: [u8; 32] = [
    0x8d, 0x11, 0x1c, 0x4d, 0xf2, 0xaa, 0x6c, 0x84, 0xd9, 0x64, 0xf2, 0x01, 0x2d, 0x97, 0xbd, 0x84, 0xa7, 0xe1, 0x0a,
    0x39, 0x81, 0xde, 0x13, 0x4f, 0xb0, 0x97, 0xe6, 0x90, 0xd5, 0xb4, 0x91, 0xa0,
];

/// Records a catalogue read accepts (`amAppImageInit` passes capacity 511).
const PROVIDER_CAPACITY: usize = 511;
const BLOCK: usize = 64;

/// AES key of the ICF (`0x140307D80`).
pub fn key() -> [u8; 16] {
    std::array::from_fn(|k| X[k & 31] ^ Y[(k + 10) & 31] ^ Z[(k + 20) & 31])
}

/// CBC initialisation vector of the ICF.
pub fn iv() -> [u8; 16] {
    std::array::from_fn(|j| X[(j + 16) & 31] ^ Y[(j + 26) & 31] ^ Z[(j + 4) & 31])
}

/// What an ICF record describes (record byte 4, entry `kind` of 4.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Application image.
    App,
    /// Option image.
    Option,
    /// Operating-system image.
    Os,
}

/// One 20-byte static catalogue entry (4.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// App, option or OS.
    pub kind: EntryKind,
    /// Timestamp year.
    pub year: u16,
    /// Month, 1-based.
    pub month: u8,
    /// Day of month.
    pub day: u8,
    /// Hour.
    pub hour: u8,
    /// Minute.
    pub minute: u8,
    /// Second.
    pub second: u8,
    /// Raw version (App, OS); 0 for options.
    pub version: u32,
    /// The four option-id bytes (options); zero otherwise.
    pub option_id: [u8; 4],
}

impl Entry {
    /// The sort key of `CompareFunction` (`0x1402CA0D0`).
    fn key(&self) -> u32 {
        match self.kind {
            EntryKind::Option => u32::from_le_bytes(self.option_id),
            EntryKind::App | EntryKind::Os => self.version,
        }
    }
}

/// The three static arrays after `amAppImageInit`.
#[derive(Debug, Default, Clone)]
pub struct Entries {
    /// Applications, ascending by version (at most 10).
    pub apps: Vec<Entry>,
    /// Options, ascending by id value (at most 500).
    pub options: Vec<Entry>,
    /// The installed OS image (at most 1).
    pub os: Vec<Entry>,
}

/// `amAppImageInit` (`0x1402C9C90`): reads the ICF and builds the sorted arrays. `Err` is the original's code
/// (`-5` or `-6`), which makes the catalogue context creation fail.
pub fn init(backend: &mut Backend) -> Result<Entries, i32> {
    let records = match load_records(backend) {
        Ok(records) => records,
        Err(-5) => Vec::new(),
        Err(-14) => return Err(-6),
        Err(_) => return Err(-5),
    };
    let mut entries = Entries::default();
    for record in &records {
        if record[0] != 2 || record[1] != 1 {
            continue;
        }
        let version = u32::from_le_bytes([record[0x20], record[0x21], record[0x22], record[0x23]]);
        let mut entry = Entry {
            kind: EntryKind::App,
            year: u16::from_le_bytes([record[0x24], record[0x25]]),
            month: record[0x26],
            day: record[0x27],
            hour: record[0x28],
            minute: record[0x29],
            second: record[0x2A],
            version,
            option_id: [0; 4],
        };
        match record[4] {
            0 => {
                if !entries.os.is_empty() {
                    return Err(-6);
                }
                entry.kind = EntryKind::Os;
                entries.os.push(entry);
            }
            1 => {
                if entries.apps.len() >= 10 {
                    return Err(-6);
                }
                entries.apps.push(entry);
            }
            2 => {
                if entries.options.len() >= 500 {
                    return Err(-6);
                }
                entry.kind = EntryKind::Option;
                entry.version = 0;
                entry.option_id = [record[0x20], record[0x21], record[0x22], record[0x23]];
                entries.options.push(entry);
            }
            _ => {}
        }
    }
    entries.apps.sort_by_key(Entry::key);
    entries.options.sort_by_key(Entry::key);
    Ok(entries)
}

/// The selected normal or installer-backup triple (`useB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcfSet {
    /// ICF1, ICF2 and APPDATA ICF3.
    Normal,
    /// ICFB1, ICFB2 and APPDATA ICFB3.
    Backup,
}

/// Access requested by the original loader; callers handle +1 busy differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadMode {
    /// Catalogue provider and LAN beacon (mode 2).
    ReadOnly,
    /// Delivery initialization and commit preparation (mode 1).
    ReadWrite,
}

/// Resolves the selected triple by pure concatenation, through the active VFS.
pub fn paths(backend: &mut Backend, set: IcfSet) -> Result<[PathBuf; 3], i32> {
    let amfs = mount_value(backend, "AMFS")?;
    let appdata = mount_value(backend, "APPDATA")?;
    let prefix = if set == IcfSet::Backup { "ICFB" } else { "ICF" };
    Ok([
        backend.fs.map(&format!("{amfs}{prefix}1")),
        backend.fs.map(&format!("{amfs}{prefix}2")),
        backend.fs.map(&format!("{appdata}{prefix}3")),
    ])
}

/// Shared recovery loader. Only -5/-6 recover; +1 is returned untouched, never converted to an empty catalogue.
pub fn load_triple(backend: &mut Backend, mode: LoadMode, set: IcfSet) -> Result<Icf, i32> {
    let paths = paths(backend, set)?;
    recover(backend.fs.as_ref(), &paths, mode)
}

/// Recovers a resolved triple in the original copy order, including the read-only APPDATA refresh.
pub fn recover(fs: &dyn Fs, paths: &[PathBuf; 3], mode: LoadMode) -> Result<Icf, i32> {
    let have_third = fs.metadata(&paths[2]).is_ok();
    let mut result = load_file(fs, &paths[0], mode);
    if result.is_ok() && have_third {
        let _ = fs.copy(&paths[0], &paths[2]);
    }
    if matches!(result, Err(-5 | -6)) {
        let _ = fs.copy(&paths[1], &paths[0]);
        result = load_file(fs, &paths[0], mode);
        if result.is_ok() && have_third {
            let _ = fs.copy(&paths[0], &paths[2]);
        }
    }
    if matches!(result, Err(-5 | -6)) {
        let _ = fs.copy(&paths[2], &paths[0]);
        let _ = fs.copy(&paths[2], &paths[1]);
        result = load_file(fs, &paths[0], mode);
    }
    result
}

/// The appimage provider has a smaller output capacity than the ICF pool.
fn load_records(backend: &mut Backend) -> Result<Vec<[u8; BLOCK]>, i32> {
    let icf = load_triple(backend, LoadMode::ReadOnly, IcfSet::Normal)?;
    if icf.records.len() > PROVIDER_CAPACITY {
        return Err(-14);
    }
    Ok(icf.records.into_iter().map(|record| record.0).collect())
}

/// Raw 32-byte amy mount string bound is checked before normalization; AMFS uses retry 100, APPDATA retry 5.
fn mount_value(backend: &mut Backend, name: &str) -> Result<String, i32> {
    backend
        .registry
        .read_text(MOUNT_KEY, RegistryOptions::read(MOUNT_KEY, KeyMode::CreateVolatile, name), name, 32)
        .map_err(|_| -9)
}

/// `amsIcfLoad` (`0x140309C40`): opens in the requested access mode without sharing, preserving raw error 2
/// (absent file, -5) versus 3 (absent parent, generic -1); only an absent leaf can become an empty successful
/// catalogue. Then validates only the declared complete records.
pub fn load_file(fs: &dyn Fs, path: &Path, mode: LoadMode) -> Result<Icf, i32> {
    let opened = fs.open(
        path,
        FileOpen {
            access: if mode == LoadMode::ReadWrite { FileAccess::ReadWrite } else { FileAccess::Read },
            share: ShareMode::NONE,
            disposition: FileDisposition::OpenExisting,
            write_through: false,
        },
    );
    let mut file = opened.map_err(|error| match error.raw_os_error() {
        Some(32) => 1,
        Some(2) => -5,
        _ => -1,
    })?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).map_err(|_| -1)?;
    Icf::decode_owned(data).map_err(|_| -6)
}

/// Decrypts the declared records; a short tail is ignored and an oversized valid-size count is terminal.
pub fn parse(data: Vec<u8>) -> Result<Vec<[u8; BLOCK]>, i32> {
    Icf::decode_owned(data).map(|icf| icf.records.into_iter().map(|record| record.0).collect()).map_err(|_| -6)
}

/// Encrypts a plain ICF image (a fixture writer: the installer's `0x140308B00` + `0x140308D50`): header and
/// records with recomputed `size`, `count`, `crc` and `fgCrc`.
pub fn build(records: &[[u8; BLOCK]]) -> Vec<u8> {
    use aes::cipher::BlockEncryptMut;
    let mut data = vec![0u8; BLOCK + BLOCK * records.len()];
    for (slot, record) in data[BLOCK..].chunks_exact_mut(BLOCK).zip(records) {
        slot.copy_from_slice(record);
    }
    let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let count = u32::try_from(records.len()).unwrap_or(u32::MAX);
    let fg = records.iter().filter(|r| r[0] == 2 && r[1] == 1).fold(0u32, |acc, r| acc ^ crc32fast::hash(r));
    data[4..8].copy_from_slice(&size.to_le_bytes());
    data[0x10..0x14].copy_from_slice(&count.to_le_bytes());
    data[0x20..0x24].copy_from_slice(&fg.to_le_bytes());
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&data[4..]);
    data[0..4].copy_from_slice(&hasher.finalize().to_le_bytes());
    let len = data.len();
    cbc::Encryptor::<Aes128>::new(&key().into(), &iv().into())
        .encrypt_padded_mut::<NoPadding>(&mut data, len)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

/// A 64-byte ICF record (`rec[0]` status, `rec[1]` slot, `rec[4]` kind, version or option id at `0x20`,
/// timestamp at `0x24`; 4.10.6) for fixtures.
pub fn record(status: u8, slot: u8, kind: u8, version: [u8; 4], time: (u16, u8, u8, u8, u8, u8)) -> [u8; BLOCK] {
    let mut record = [0u8; BLOCK];
    record[0] = status;
    record[1] = slot;
    record[4] = kind;
    record[0x20..0x24].copy_from_slice(&version);
    record[0x24..0x26].copy_from_slice(&time.0.to_le_bytes());
    record[0x26..0x2B].copy_from_slice(&[time.1, time.2, time.3, time.4, time.5]);
    record
}
