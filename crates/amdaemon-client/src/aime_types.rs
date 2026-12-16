//! Aime's raw identity values (`spec/client/aime.md` §7).
//!
//! BCD validation reuses the IPC schema. Parsing is deliberately binary-specific: ordinary BCD/string crates
//! do not implement the native UTF-16 separator-state quirk. Comparisons preserve every stored byte, including
//! unused offline-id tail bytes; no normalization or NFC policy is added.

use widestring::{U16Str, U16String};

use crate::Error;
use crate::payload::until_nul;

/// Four-byte Aime identity; raw construction does not validate or normalize it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct AimeId(pub u32);

impl AimeId {
    /// The explicit invalid identity (zero is also invalid).
    pub const INVALID: Self = Self(u32::MAX);
    /// Constructs the explicit invalid identity.
    pub const fn make_invalid() -> Self {
        Self::INVALID
    }
    /// The unmodified unsigned identity.
    pub const fn raw(self) -> u32 {
        self.0
    }
    /// Neither zero nor the explicit invalid identity.
    pub const fn valid(self) -> bool {
        self.0 != 0 && self.0 != u32::MAX
    }
}

impl From<u32> for AimeId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}
impl From<AimeId> for u32 {
    fn from(value: AimeId) -> Self {
        value.0
    }
}

/// Twenty decimal digits, stored as ten packed-BCD bytes, high nibble first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct AccessCode(pub [u8; 10]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessCodeParseError {
    StartsWithSeparator,
    EndsWithSeparator,
    ContinuousSeparators,
    InvalidCharacter,
    TooManyNumbers,
    NotEnoughDigits,
}

impl AccessCodeParseError {
    const fn message(self) -> &'static str {
        match self {
            Self::StartsWithSeparator => "the access-code source starts with a separator",
            Self::EndsWithSeparator => "the access-code source ends with a separator",
            Self::ContinuousSeparators => "the access-code source contains continuous separators",
            Self::InvalidCharacter => "the access-code source contains an invalid character",
            Self::TooManyNumbers => "the access-code source contains too many numbers",
            Self::NotEnoughDigits => "the access-code source does not contain enough digits",
        }
    }
}

impl AccessCode {
    /// Raw storage size.
    pub const SIZE: usize = 10;
    /// Number of nibbles/digits.
    pub const DIGIT_COUNT: usize = 20;
    /// Explicit invalid value; unlike zero-filled wire storage this is not valid BCD.
    pub const INVALID: Self = Self([0xFF; 10]);
    /// Raw construction, without BCD validation.
    pub const fn from_bytes(bytes: [u8; 10]) -> Self {
        Self(bytes)
    }
    /// The ten stored bytes.
    pub const fn as_bytes(&self) -> &[u8; 10] {
        &self.0
    }
    /// Constructs the explicit invalid value.
    pub const fn make_invalid() -> Self {
        Self::INVALID
    }
    /// Every nibble is decimal. All-zero storage is valid.
    pub const fn valid(self) -> bool {
        amdaemon_proto::schema::aime::AccessCode(self.0).is_valid_bcd()
    }
    /// Copies and validates raw bytes. The native returning-hook fallback preserves the supplied invalid bytes.
    pub fn make(values: [u8; 10]) -> Self {
        crate::error::or(Self::try_make(values), Self(values))
    }

    fn try_make(values: [u8; 10]) -> Result<Self, Error> {
        let code = Self(values);
        if code.valid() { Ok(code) } else { Err(Error::logic("the access-code bytes are not decimal BCD")) }
    }
    /// Parses UTF-16 through its first NUL. The native returning-hook fallback is FF×10.
    /// With no separator only ASCII space/tab are skipped. A specified separator follows the native
    /// persistent separator flag, so a second complete separator is rejected even after intervening digits.
    pub fn parse(src: &U16Str, separator: Option<&U16Str>) -> Self {
        crate::error::or(Self::try_parse(src, separator), Self([0xFF; 10]))
    }

    fn try_parse(src: &U16Str, separator: Option<&U16Str>) -> Result<Self, Error> {
        Self::parse_inner(src, separator).map_err(|error| Error::logic(error.message()))
    }
    /// Checks the exact native parser without raising an error or allocating diagnostic storage.
    pub fn can_make(src: &U16Str, separator: Option<&U16Str>) -> bool {
        Self::parse_inner(src, separator).is_ok()
    }
    fn parse_inner(src: &U16Str, separator: Option<&U16Str>) -> Result<Self, AccessCodeParseError> {
        let source = until_nul(src).as_slice();
        let separator = separator.map(|separator| until_nul(separator).as_slice());
        let mut code = Self::default();
        let mut count = 0;
        let mut position = 0;
        let mut seen_separator = false;
        while position < source.len() {
            let current = source[position];
            if let Some(separator) = separator {
                if separator.first() == Some(&current) {
                    if source[position..].starts_with(separator) {
                        if count == 0 {
                            return Err(AccessCodeParseError::StartsWithSeparator);
                        }
                        if count >= Self::DIGIT_COUNT {
                            return Err(AccessCodeParseError::EndsWithSeparator);
                        }
                        if seen_separator {
                            return Err(AccessCodeParseError::ContinuousSeparators);
                        }
                        seen_separator = true;
                        position += separator.len();
                        continue;
                    }
                    seen_separator = false;
                }
            } else if current == b' ' as u16 || current == b'\t' as u16 {
                position += 1;
                continue;
            }
            if !(b'0' as u16..=b'9' as u16).contains(&current) {
                return Err(AccessCodeParseError::InvalidCharacter);
            }
            if count >= Self::DIGIT_COUNT {
                return Err(AccessCodeParseError::TooManyNumbers);
            }
            code.0[count / 2] = (code.0[count / 2] << 4) | (current - b'0' as u16) as u8;
            count += 1;
            position += 1;
        }
        if count != Self::DIGIT_COUNT {
            return Err(AccessCodeParseError::NotEnoughDigits);
        }
        Ok(code)
    }
    /// Extracts a raw nibble without first validating BCD. Out-of-range Logic fallback is zero.
    pub fn digit(self, index: usize) -> u8 {
        crate::error::or(self.try_digit(index), 0)
    }

    fn try_digit(self, index: usize) -> Result<u8, Error> {
        if index >= Self::DIGIT_COUNT {
            return Err(Error::logic("the access-code digit index is out of range"));
        }
        Ok((self.0[index / 2] >> (4 * (1 - (index & 1)))) & 15)
    }
    /// Uppercase hexadecimal nibbles in five four-character groups, even for invalid BCD.
    /// A nonempty separator is inserted four times; this need not parse back with the same separator.
    pub fn to_u16string(self, separator: Option<&U16Str>) -> U16String {
        let separator = separator.map_or(&[][..], |separator| until_nul(separator).as_slice());
        let mut result = U16String::with_capacity(Self::DIGIT_COUNT + 4 * separator.len());
        for (i, pair) in self.0.chunks_exact(2).enumerate() {
            if i != 0 {
                result.push_slice(separator);
            }
            for &byte in pair {
                push_hex(&mut result, byte);
            }
        }
        result
    }
}

fn push_hex(result: &mut U16String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    result.push_slice([HEX[(byte >> 4) as usize] as u16, HEX[(byte & 15) as usize] as u16]);
}

#[cfg(test)]
mod access_code_parse_tests {
    use super::*;

    fn parse_failure(src: &U16Str, separator: Option<&U16Str>) -> AccessCodeParseError {
        match AccessCode::parse_inner(src, separator) {
            Ok(_) => panic!("expected a parse failure"),
            Err(error) => error,
        }
    }

    #[test]
    fn parse_inner_reports_each_failure_message() {
        let separator = widestring::u16str!(",");
        let error = parse_failure(widestring::u16str!(",01234567890123456789"), Some(separator));
        assert_eq!(error, AccessCodeParseError::StartsWithSeparator);
        assert_eq!(error.message(), "the access-code source starts with a separator");

        let error = parse_failure(widestring::u16str!("01234567890123456789,"), Some(separator));
        assert_eq!(error, AccessCodeParseError::EndsWithSeparator);
        assert_eq!(error.message(), "the access-code source ends with a separator");

        let error = parse_failure(widestring::u16str!("1,,2"), Some(separator));
        assert_eq!(error, AccessCodeParseError::ContinuousSeparators);
        assert_eq!(error.message(), "the access-code source contains continuous separators");

        let error = parse_failure(widestring::u16str!("x"), None);
        assert_eq!(error, AccessCodeParseError::InvalidCharacter);
        assert_eq!(error.message(), "the access-code source contains an invalid character");

        let error = parse_failure(widestring::u16str!("012345678901234567890"), None);
        assert_eq!(error, AccessCodeParseError::TooManyNumbers);
        assert_eq!(error.message(), "the access-code source contains too many numbers");

        let error = parse_failure(widestring::u16str!("123"), None);
        assert_eq!(error, AccessCodeParseError::NotEnoughDigits);
        assert_eq!(error.message(), "the access-code source does not contain enough digits");
    }
}

/// Sixteen bytes in stored IDm/PMm order. No validity policy is imposed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct FeliCaId(pub [u8; 16]);

impl FeliCaId {
    /// Raw storage size.
    pub const SIZE: usize = 16;
    /// Raw construction.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
    /// Raw stored bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
    /// Exactly 32 uppercase hexadecimal UTF-16 characters in stored byte order.
    pub fn to_u16string(self) -> U16String {
        let mut result = U16String::with_capacity(32);
        for byte in self.0 {
            push_hex(&mut result, byte);
        }
        result
    }
}

/// Type byte followed by sixteen payload bytes. Equality/order include the unused tail of access-code ids.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct AimeOfflineId(pub [u8; 17]);

impl AimeOfflineId {
    /// Raw storage size.
    pub const SIZE: usize = 17;
    /// The all-zero, invalid none identity.
    pub const NONE: Self = Self([0; 17]);
    /// Raw construction without normalization.
    pub const fn from_bytes(bytes: [u8; 17]) -> Self {
        Self(bytes)
    }
    /// All stored bytes, including the type.
    pub const fn as_bytes(&self) -> &[u8; 17] {
        &self.0
    }
    /// Builds type 1, zeroing the unused six bytes; the code itself is not validated.
    pub fn from_access_code(code: AccessCode) -> Self {
        let mut bytes = [0; 17];
        bytes[0] = 1;
        bytes[1..11].copy_from_slice(&code.0);
        Self(bytes)
    }
    /// Builds type 2 without validating its contents (even all-zero FeliCa payload is accepted).
    pub fn from_felica_id(id: FeliCaId) -> Self {
        let mut bytes = [0; 17];
        bytes[0] = 2;
        bytes[1..].copy_from_slice(&id.0);
        Self(bytes)
    }
    /// Raw unsigned type byte; unknown types are preserved.
    pub const fn kind(self) -> u8 {
        self.0[0]
    }
    /// The untyped payload, without a type or validity check.
    pub fn data(&self) -> &[u8] {
        &self.0[1..]
    }
    /// Interprets the first ten payload bytes as an access code regardless of type/validity.
    pub fn access_code(self) -> AccessCode {
        let mut bytes = [0; 10];
        bytes.copy_from_slice(&self.0[1..11]);
        AccessCode(bytes)
    }
    /// Interprets all sixteen payload bytes as FeliCa data regardless of type/validity.
    pub fn felica_id(self) -> FeliCaId {
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&self.0[1..]);
        FeliCaId(bytes)
    }
    /// Type 1 requires decimal BCD; type 2 is always valid; every other type is invalid.
    pub fn valid(self) -> bool {
        match self.kind() {
            1 => self.access_code().valid(),
            2 => true,
            _ => false,
        }
    }
    /// `AccessCode:` or `FeliCaId:` plus raw uppercase hex; unknown types produce an empty string.
    pub fn to_u16string(self) -> U16String {
        match self.kind() {
            1 => {
                let mut result = U16String::with_capacity(31);
                result.push(widestring::u16str!("AccessCode:"));
                for &byte in &self.0[1..11] {
                    push_hex(&mut result, byte);
                }
                result
            }
            2 => {
                let mut result = U16String::with_capacity(41);
                result.push(widestring::u16str!("FeliCaId:"));
                for &byte in &self.0[1..] {
                    push_hex(&mut result, byte);
                }
                result
            }
            _ => U16String::new(),
        }
    }
}

impl From<AccessCode> for AimeOfflineId {
    fn from(code: AccessCode) -> Self {
        Self::from_access_code(code)
    }
}
impl From<FeliCaId> for AimeOfflineId {
    fn from(id: FeliCaId) -> Self {
        Self::from_felica_id(id)
    }
}

/// Named Aime error categories. The error-info getter reads the daemon's category, not this helper's mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum AimeErrorCategory {
    /// No error.
    None = 0,
    /// Reader/card warning.
    Warning = 1,
    /// Database/network error.
    Network = 2,
    /// Fatal reader error.
    Fatal = 3,
    /// Other error.
    Unknown = 4,
}

/// Raw published error id, preserving unknown values on read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct AimeErrorId(pub u32);

macro_rules! error_ids {
    ($($name:ident = $value:literal;)+) => { impl AimeErrorId { $(#[doc = stringify!($name)] pub const $name: Self = Self($value);)+ } };
}
error_ids! {
    NONE = 0; READER_SETUP_FAIL = 1; READER_FIRM_FILE_INVALID = 2; READER_FIRM_UP_TO_DATE = 3;
    READER_ACCESS_FAIL = 4; READER_TIMEOUT = 5; READER_INCOMPATIBLE = 6; READER_TWO_OR_MORE = 7;
    DB_RESOLVE_FAIL = 8; DB_ACCESS_TIMEOUT = 9; DB_ACCESS_FAIL = 10; FELICA_INVALID = 11;
    FELICA_NOT_FOUND = 12; FELICA_REGISTER_FAIL = 13; AIME_ID_INVALID = 14; AIME_ID_NOT_FOUND = 15;
    AIME_ID_REGISTER_FAIL = 16; FELICA_REQUIRED = 17; CARD_REQUIRED = 18; NO_BOARD_INFO = 19;
    LOG_REGISTER_FAIL = 20; FELICA_REGISTERED = 21; AIME_ID_REGISTERED = 22; LOCK_BAN_SYSTEM_USER = 23;
    LOCK_BAN_SYSTEM = 24; LOCK_BAN_USER = 25; LOCK_BAN = 26; LOCK_SYSTEM_USER = 27; LOCK_SYSTEM = 28;
    LOCK_USER = 29; READER_FIRM_UPDATE_FAIL = 30; CAMPAIGN_INFO_FAIL = 31; READER_DETECT_FAIL = 32;
    FELICA_COM_FAIL = 33;
}
impl AimeErrorId {
    /// Category helper inferred from the later DLL. Unknown ids raise Logic; native fallback is Unknown.
    /// This must not replace the published category returned by `AimeErrorInfo::category`.
    pub fn category(self) -> AimeErrorCategory {
        crate::error::or(self.try_category(), AimeErrorCategory::Unknown)
    }

    fn try_category(self) -> Result<AimeErrorCategory, Error> {
        Ok(match self.0 {
            0 => AimeErrorCategory::None,
            4..=7 | 11 | 14 | 17 | 18 | 23..=29 => AimeErrorCategory::Warning,
            8..=10 | 13 | 16 | 31 => AimeErrorCategory::Network,
            1 | 2 | 30 => AimeErrorCategory::Fatal,
            3 | 12 | 15 | 19..=22 | 32 | 33 => AimeErrorCategory::Unknown,
            _ => return Err(Error::logic("the Aime error id is outside the known domain")),
        })
    }
}
