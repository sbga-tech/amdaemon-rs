//! `amdaemon::Version`: a packed `major.minor.patch` (`spec/client/core.md` §8.1).

use std::fmt;

use crate::error::Error;

/// A version packed as `major << 16 | minor << 8 | patch` (major `0..=65535`, minor and patch `0..=255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Version(u32);

impl Version {
    /// Largest major part.
    pub const MAJOR_LIMIT: u32 = 0xFFFF;
    /// Largest minor part.
    pub const MINOR_LIMIT: u32 = 0xFF;
    /// Largest patch part.
    pub const PATCH_LIMIT: u32 = 0xFF;

    /// The packed value as published on the wire.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The packed value.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// `make(major, minor, patch)` (`0x5E0CA0`).
    pub fn from_parts(major: u32, minor: u32, patch: u32) -> Self {
        crate::error::or(Self::try_from_parts(major, minor, patch), Self(0))
    }

    /// Whether `major.minor.patch` fit their parts, without raising an error.
    pub const fn can_from_parts(major: u32, minor: u32, patch: u32) -> bool {
        major <= Self::MAJOR_LIMIT && minor <= Self::MINOR_LIMIT && patch <= Self::PATCH_LIMIT
    }

    fn try_from_parts(major: u32, minor: u32, patch: u32) -> Result<Self, Error> {
        if !Self::can_from_parts(major, minor, patch) {
            return Err(Error::logic(format!("version parts {major}.{minor}.{patch} are out of range")));
        }
        Ok(Self(major << 16 | minor << 8 | patch))
    }

    /// `make(string)` (`0x5E0DA0`): ASCII decimal `major.minor` or `major.minor.patch` (patch defaults to 0),
    /// at most 5 major digits and 3 minor/patch digits, nothing else.
    pub fn parse(text: &str) -> Self {
        crate::error::or(Self::try_parse(text), Self(0))
    }

    /// Whether [`Version::parse`] accepts `text`, without raising an error.
    pub fn can_parse(text: &str) -> bool {
        Self::try_parse(text).is_ok()
    }

    fn try_parse(text: &str) -> Result<Self, Error> {
        let invalid = || Error::logic(format!("`{text}` is not a version"));
        let mut parts = text.split('.');
        let mut part = |max_digits: usize| -> Result<Option<u32>, Error> {
            let Some(digits) = parts.next() else { return Ok(None) };
            if digits.is_empty() || digits.len() > max_digits || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            digits.parse().map(Some).map_err(|_| invalid())
        };
        let major = part(5)?.ok_or_else(invalid)?;
        let minor = part(3)?.ok_or_else(invalid)?;
        let patch = part(3)?.unwrap_or(0);
        if parts.next().is_some() {
            return Err(invalid());
        }
        Self::try_from_parts(major, minor, patch)
    }

    /// Major part.
    pub const fn major(self) -> u32 {
        self.0 >> 16
    }

    /// Minor part.
    pub const fn minor(self) -> u32 {
        self.0 >> 8 & 0xFF
    }

    /// Patch part.
    pub const fn patch(self) -> u32 {
        self.0 & 0xFF
    }

    /// `toString(withoutPatch)` (`0x5E0E80`): `%u.%02u.%02u`, or `%u.%02u` without the patch.
    pub fn to_string_with(self, without_patch: bool) -> String {
        if without_patch {
            format!("{}.{:02}", self.major(), self.minor())
        } else {
            format!("{}.{:02}.{:02}", self.major(), self.minor(), self.patch())
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}.{:02}", self.major(), self.minor(), self.patch())
    }
}
