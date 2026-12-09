//! Fixed-width IO identifiers and player selectors shared by input and output facades.
//!
//! The 23-unit limit and first-NUL text boundary come from the protocol; storage remains a small owned record.

use widestring::{U16CStr, U16Str};

use crate::error::Error;
use crate::payload::until_nul;

pub(crate) const SYSTEM_SELECTOR: u16 = u16::MAX;
const MAX_ID_UNITS: usize = 23;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Id {
    units: [u16; MAX_ID_UNITS],
    len: u8,
}

impl Id {
    pub(crate) fn from_user(value: &U16Str) -> Result<Self, Error> {
        let value = until_nul(value).as_slice();
        if value.len() > MAX_ID_UNITS {
            return Err(Error::logic("id is longer than 23 characters"));
        }
        let mut units = [0; MAX_ID_UNITS];
        units[..value.len()].copy_from_slice(value);
        Ok(Self { units, len: value.len() as u8 })
    }

    pub(crate) fn from_received(value: &U16CStr) -> Self {
        let mut units = [0; MAX_ID_UNITS];
        let slice = value.as_slice();
        let len = slice.len().min(MAX_ID_UNITS);
        units[..len].copy_from_slice(&slice[..len]);
        Self { units, len: len as u8 }
    }
}

pub(crate) fn selector_index(selector: u16) -> usize {
    if selector == SYSTEM_SELECTOR { 0 } else { usize::from(selector) + 1 }
}

pub(crate) fn id_to_u16(id: &Id) -> &U16Str {
    U16Str::from_slice(&id.units[..id.len as usize])
}

pub(crate) fn copy_id(id: &U16Str) -> Result<Id, Error> {
    Id::from_user(id)
}

pub(crate) fn bound_id(id: &U16Str) -> Id {
    Id::from_user(id).unwrap_or_else(|error| {
        crate::error::raise(error);
        let value = until_nul(id).as_slice();
        let len = value.len().min(MAX_ID_UNITS);
        let mut units = [0; MAX_ID_UNITS];
        units[..len].copy_from_slice(&value[..len]);
        Id { units, len: len as u8 }
    })
}

pub(crate) fn check_endpoints(min_value: f64, max_value: f64) {
    if let Err(error) = validate_endpoints(min_value, max_value) {
        crate::error::raise(error);
    }
}

pub(crate) fn player_selector(player_count: u32, index: u32) -> Result<u16, Error> {
    if index >= player_count || index >= 8 {
        return Err(Error::logic("playerIndex is out of range"));
    }
    Ok(index as u16)
}

pub(crate) fn validate_endpoints(min_value: f64, max_value: f64) -> Result<(), Error> {
    if !min_value.is_finite() {
        return Err(Error::logic("minValue is infinity or NaN"));
    }
    if !max_value.is_finite() {
        return Err(Error::logic("maxValue is infinity or NaN"));
    }
    Ok(())
}
