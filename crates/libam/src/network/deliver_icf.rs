//! The ICF catalogue's recovered AES-CBC layout and installer merge rules. The format is specific to the binary;
//! AES and CRC use the existing RustCrypto/crc32fast dependencies. Readers ignore a short trailing fragment,
//! retain the complete decoded header, and safely terminate on exhaustion of the original 512-record pool.

use super::deliver_image::{BootId, ImageError, aes_cbc_decrypt, aes_cbc_encrypt, crc32};

/// Size of the header and of every record.
const BLOCK: usize = 64;
/// Records an ICF holds at most.
pub const MAX_RECORDS: usize = 512;

/// Record status: registered, not installed.
pub const STATUS_PENDING: u8 = 1;
/// Record status: installed and verified.
pub const STATUS_INSTALLED: u8 = 2;
/// Record status: known but not present (waiting for release).
pub const STATUS_WAITING: u8 = 3;

/// One 64-byte ICF record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcfRecord(pub [u8; BLOCK]);

impl IcfRecord {
    /// A record with the given status, slot, kind, generation, version and timestamp.
    pub fn new(status: u8, slot: u8, kind: u8, generation: u8, version: u32, timestamp: [u8; 8]) -> Self {
        let mut bytes = [0u8; BLOCK];
        bytes[0] = status;
        bytes[1] = slot;
        bytes[4] = kind;
        bytes[5] = generation;
        bytes[0x20..0x24].copy_from_slice(&version.to_le_bytes());
        bytes[0x24..0x2C].copy_from_slice(&timestamp);
        Self(bytes)
    }

    /// Converts the complete decoded BootId dependency map (`0x140309690`), not the reduced filename identity.
    pub fn from_boot_id(boot: &BootId, status: u8, slot: u8) -> Self {
        let mut record = Self::new(status, slot, boot.image_type, boot.generation, boot.version, boot.timestamp);
        record.0[0x2C..0x30].copy_from_slice(&boot.word80.to_le_bytes());
        record.0[0x30..0x34].copy_from_slice(&boot.base_version.to_le_bytes());
        record.0[0x34..0x3C].copy_from_slice(&boot.base_timestamp);
        record
    }

    /// Patch generation (`+5`).
    pub fn generation(&self) -> u8 {
        self.0[5]
    }

    fn required_os(&self) -> u32 {
        u32::from_le_bytes(self.0[0x2C..0x30].try_into().expect("four bytes"))
    }

    fn base_version(&self) -> u32 {
        u32::from_le_bytes(self.0[0x30..0x34].try_into().expect("four bytes"))
    }

    /// Finder identity (`0x140309870`): unlike option duplicate detection, includes the timestamp, not the slot.
    pub fn matches_descriptor(&self, other: &Self) -> bool {
        self.kind() == other.kind()
            && self.version() == other.version()
            && self.timestamp()[..7] == other.timestamp()[..7]
    }

    /// `status` (`+0`).
    pub fn status(&self) -> u8 {
        self.0[0]
    }

    /// `slot` (`+1`): 1 foreground, 2 background.
    pub fn slot(&self) -> u8 {
        self.0[1]
    }

    /// `kind` (`+4`): 0 OS, 1 application, 2 option.
    pub fn kind(&self) -> u8 {
        self.0[4]
    }

    /// `version` (`+0x20`).
    pub fn version(&self) -> u32 {
        u32::from_le_bytes(self.0[0x20..0x24].try_into().expect("four bytes"))
    }

    /// `timestamp` (`+0x24`).
    pub fn timestamp(&self) -> [u8; 8] {
        self.0[0x24..0x2C].try_into().expect("eight bytes")
    }

    /// Sets the status.
    pub fn set_status(&mut self, status: u8) {
        self.0[0] = status;
    }

    /// Counts toward the foreground CRC (`record[0] == 2 && record[1] == 1`).
    fn is_foreground(&self) -> bool {
        self.0[0] == STATUS_INSTALLED && self.0[1] == 1
    }

    /// The identity `0x140309150`: options by slot and version, others by kind, version and timestamp bytes 0..7.
    pub fn same_image(&self, other: &Self) -> bool {
        if self.kind() == 2 && other.kind() == 2 {
            self.slot() == other.slot() && self.version() == other.version()
        } else {
            self.kind() == other.kind()
                && self.version() == other.version()
                && self.timestamp()[..7] == other.timestamp()[..7]
        }
    }
}

/// Why an ICF could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IcfError {
    /// Size, count or CRC mismatch (`-6` in the original).
    #[error("ICF is corrupt")]
    Corrupt,
    /// Catalogue cannot satisfy the recovered dependency or duplicate constraints.
    #[error("ICF image dependencies are inconsistent")]
    Invalid,
    /// No free record remains during a merge.
    #[error("ICF catalogue is full")]
    Full,
}

impl From<ImageError> for IcfError {
    fn from(_: ImageError) -> Self {
        Self::Corrupt
    }
}

/// A decoded ICF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icf {
    /// Header `gameId` (`+0x18`).
    pub game_id: [u8; 4],
    /// Header `hardwareCode` (`+0x1C`).
    pub hardware: [u8; 3],
    /// Complete loaded header; encoding changes only identity and the four recomputed fields.
    pub header: [u8; BLOCK],
    /// The records in file order.
    pub records: Vec<IcfRecord>,
}

impl Default for Icf {
    fn default() -> Self {
        Self { game_id: [0; 4], hardware: [0; 3], header: [0; BLOCK], records: Vec::new() }
    }
}

impl Icf {
    /// XOR of `crc32(record)` over the foreground records: header `fgCrc` (`+0x20`).
    pub fn foreground_crc(&self) -> u32 {
        self.records.iter().filter(|record| record.is_foreground()).fold(0, |acc, record| acc ^ crc32(&record.0))
    }

    /// Decrypts and validates the declared whole records, ignoring up to 63 trailing bytes.
    /// A valid-size header declaring more than 512 records terminates safely rather than entering recovery.
    pub fn decode(file: &[u8]) -> Result<Self, IcfError> {
        Self::decode_owned(file.to_vec())
    }

    /// The owned-file variant avoids copying a buffer already read from disk.
    pub fn decode_owned(mut file: Vec<u8>) -> Result<Self, IcfError> {
        let size = file.len();
        if size < BLOCK {
            return Err(IcfError::Corrupt);
        }
        let complete = BLOCK + ((size - BLOCK) / BLOCK) * BLOCK;
        file.truncate(complete);
        aes_cbc_decrypt(&mut file)?;
        let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().expect("four bytes"));
        let count = word(0x10) as usize;
        if word(4) as usize != size || (size - BLOCK) / BLOCK != count {
            return Err(IcfError::Corrupt);
        }
        if count > MAX_RECORDS {
            // Compatibility: the original faults on node 513 before CRC checks or backup recovery.
            // Abort preserves that terminal boundary without recreating its null write.
            std::process::abort();
        }
        if word(0) != crc32(&file[4..]) || word(0x20) != Self::fg_of(&file[BLOCK..]) {
            return Err(IcfError::Corrupt);
        }
        Ok(Self {
            game_id: file[0x18..0x1C].try_into().expect("four bytes"),
            hardware: file[0x1C..0x1F].try_into().expect("three bytes"),
            header: file[..BLOCK].try_into().expect("64 bytes"),
            records: file[BLOCK..]
                .chunks_exact(BLOCK)
                .map(|chunk| IcfRecord(chunk.try_into().expect("64 bytes")))
                .collect(),
        })
    }

    fn fg_of(records: &[u8]) -> u32 {
        records
            .chunks_exact(BLOCK)
            .filter(|record| record[0] == STATUS_INSTALLED && record[1] == 1)
            .fold(0, |acc, record| acc ^ crc32(record))
    }

    /// The encrypted file.
    pub fn encode(&self) -> Vec<u8> {
        let mut plain = vec![0u8; BLOCK + BLOCK * self.records.len()];
        plain[..BLOCK].copy_from_slice(&self.header);
        let size = u32::try_from(plain.len()).expect("at most 32 KiB");
        plain[4..8].copy_from_slice(&size.to_le_bytes());
        plain[0x10..0x14].copy_from_slice(&u32::try_from(self.records.len()).expect("small").to_le_bytes());
        plain[0x18..0x1C].copy_from_slice(&self.game_id);
        plain[0x1C..0x1F].copy_from_slice(&self.hardware);
        plain[0x20..0x24].copy_from_slice(&self.foreground_crc().to_le_bytes());
        for (index, record) in self.records.iter().enumerate() {
            plain[BLOCK * (index + 1)..BLOCK * (index + 2)].copy_from_slice(&record.0);
        }
        let crc = crc32(&plain[4..]);
        plain[0..4].copy_from_slice(&crc.to_le_bytes());
        aes_cbc_encrypt(&mut plain).expect("whole blocks");
        plain
    }

    /// Adds `record` unless an identical image is present (`0x140309150`); `false` when rejected or full.
    pub fn add(&mut self, record: IcfRecord) -> bool {
        if self.records.len() >= MAX_RECORDS
            || record.version() == record.base_version()
            || self.records.iter().any(|known| known.same_image(&record))
        {
            return false;
        }
        self.records.push(record);
        true
    }

    /// Source-driven release merge (mode 1): preserve foreground, prune withdrawn background, import by slot.
    pub fn merge(&mut self, source: &Self) -> Result<(), IcfError> {
        if self.game_id != source.game_id || self.hardware != source.hardware {
            *self = Self { game_id: source.game_id, hardware: source.hardware, ..Self::default() };
        }
        for record in source.records.iter().filter(|record| record.status() == STATUS_WAITING) {
            if !self.records.iter().any(|known| {
                known.matches_descriptor(record) && known.status() == STATUS_INSTALLED && known.slot() == record.slot()
            }) {
                return Err(IcfError::Invalid);
            }
        }
        self.records
            .retain(|record| record.slot() == 1 || source.records.iter().any(|known| known.matches_descriptor(record)));
        for record in source.records.iter().filter(|record| record.status() != STATUS_WAITING) {
            if let Some(known) = self.records.iter_mut().find(|known| known.matches_descriptor(record)) {
                if known.slot() == 2 {
                    known.0[1] = record.slot();
                }
            } else {
                if self.records.len() >= MAX_RECORDS {
                    return Err(IcfError::Full);
                }
                let mut imported = *record;
                imported.set_status(STATUS_PENDING);
                if !self.add(imported) {
                    return Err(IcfError::Invalid);
                }
            }
        }
        self.recalculate()
    }

    /// Validates patch chains, OS requirements, foreground base and duplicates before a writer can commit.
    /// Unreferenced OS records are removed as in `0x140307A80`.
    pub fn recalculate(&mut self) -> Result<(), IcfError> {
        let foreground_os = self.check_chains(1, 1)?;
        let background_os = self.check_chains(1, 2)?;
        let mut keep_os = [false; MAX_RECORDS];
        for mut version in [foreground_os, background_os] {
            for _ in 0..MAX_RECORDS {
                if version == 0 {
                    break;
                }
                let Some(index) =
                    self.records.iter().position(|record| record.kind() == 0 && record.version() == version)
                else {
                    break;
                };
                if keep_os[index] {
                    break;
                }
                keep_os[index] = true;
                version = self.records[index].base_version();
            }
        }
        let mut index = 0;
        self.records.retain(|record| {
            let keep = record.kind() != 0 || keep_os[index];
            index += 1;
            keep
        });
        self.check_chains(0, 1)?;
        self.check_chains(0, 2)?;
        if foreground_os != 0
            && !self
                .records
                .iter()
                .any(|record| record.kind() == 0 && record.slot() == 1 && record.version() == foreground_os)
        {
            return Err(IcfError::Invalid);
        }
        if background_os != 0 {
            let os = self
                .records
                .iter()
                .find(|record| record.kind() == 0 && record.version() == background_os)
                .ok_or(IcfError::Invalid)?;
            if os.slot() == 1
                && self
                    .records
                    .iter()
                    .any(|record| record.kind() == 0 && record.slot() == 2 && record.generation() == os.generation())
            {
                return Err(IcfError::Invalid);
            }
        }
        if !self.records.is_empty()
            && !self.records.iter().any(|record| record.kind() == 1 && record.slot() == 1 && record.generation() == 0)
        {
            return Err(IcfError::Invalid);
        }
        for (index, record) in self.records.iter().enumerate() {
            if self.records[index + 1..]
                .iter()
                .any(|other| record.same_image(other) || (record.kind() == 2 && record.matches_descriptor(other)))
            {
                return Err(IcfError::Invalid);
            }
        }
        Ok(())
    }

    fn check_chains(&self, kind: u8, slot: u8) -> Result<u32, IcfError> {
        for (index, record) in self.records.iter().enumerate().filter(|(_, record)| record.kind() == kind) {
            if self.records[index + 1..].iter().any(|other| {
                other.kind() == kind && record.slot() == other.slot() && record.generation() == other.generation()
            }) {
                return Err(IcfError::Invalid);
            }
        }
        let Some(mut current) = self
            .records
            .iter()
            .filter(|record| record.kind() == kind && record.slot() == slot)
            .max_by_key(|record| record.generation())
        else {
            return Ok(0);
        };
        let mut required_os = current.required_os();
        while current.generation() != 0 {
            let predecessor = |record: &&IcfRecord| {
                record.kind() == kind
                    && record.generation() == current.generation() - 1
                    && record.version() == current.base_version()
                    && record.timestamp()[..7] == current.0[0x34..0x3B]
            };
            let foreground = self.records.iter().filter(predecessor).find(|record| record.slot() == 1);
            let background = self.records.iter().filter(predecessor).find(|record| record.slot() != 1);
            current = if current.slot() == 1 {
                foreground.ok_or(IcfError::Invalid)?
            } else if let Some(background) = background {
                background
            } else {
                let foreground = foreground.ok_or(IcfError::Invalid)?;
                if self.records.iter().any(|record| {
                    record.kind() == kind && record.slot() == 2 && record.generation() == foreground.generation()
                }) {
                    return Err(IcfError::Invalid);
                }
                foreground
            };
            if required_os == 0 {
                required_os = current.required_os();
            }
        }
        Ok(required_os)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_keeps_records_and_foreground_crc() {
        let mut icf = Icf { game_id: *b"SDEZ", hardware: *b"AAV", ..Icf::default() };
        assert!(icf.add(IcfRecord::new(STATUS_INSTALLED, 1, 1, 0, 0x0001_0203, [0xE8, 7, 1, 2, 3, 4, 5, 0])));
        assert!(!icf.add(IcfRecord::new(STATUS_PENDING, 2, 1, 0, 0x0001_0203, [0xE8, 7, 1, 2, 3, 4, 5, 0])));
        assert!(icf.add(IcfRecord::new(STATUS_WAITING, 2, 1, 0, 0x0001_0204, [0xE8, 7, 2, 2, 3, 4, 5, 0])));
        let decoded = Icf::decode(&icf.encode()).unwrap();
        assert_eq!(decoded.records, icf.records);
        assert_eq!(decoded.game_id, icf.game_id);
        assert_eq!(decoded.hardware, icf.hardware);
        assert_eq!(decoded.encode(), icf.encode());
        assert_eq!(decoded.foreground_crc(), crc32(&icf.records[0].0));
    }

    #[test]
    fn a_flipped_byte_is_corrupt() {
        let icf = Icf { game_id: *b"SDEZ", hardware: *b"AAV", ..Icf::default() };
        let mut file = icf.encode();
        file[20] ^= 1;
        assert_eq!(Icf::decode(&file), Err(IcfError::Corrupt));
    }
}
