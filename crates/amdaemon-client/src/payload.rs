//! Request payloads and the UTF-16 text rules shared by every facade.
//!
//! A request's info union is built in an [`Info`] buffer and written through the payload schema of
//! `amdaemon_proto::schema` ([`payload_mut!`]), never by hand-computed offsets. Text arguments follow the original's
//! `const wchar_t *` contract: they end at the first NUL ([`until_nul`]).

use crate::{Client, Error};
use widestring::{U16CStr, U16Str};

/// A request info union of `N` bytes with the 8-byte alignment the payload schemas need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub(crate) struct Info<const N: usize>(pub [u8; N]);

impl<const N: usize> Default for Info<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

/// The checked write view of payload schema `$schema` at the front of `$info` (an [`Info`]). The view proves the
/// current bytes, so build payloads in a zeroed `Info` (every payload schema accepts zeroes).
macro_rules! payload_mut {
    ($schema:ident, $info:expr) => {
        $schema::access_mut_prefix(&mut $info.0[..]).expect("a zeroed payload satisfies its schema").0
    };
}
pub(crate) use payload_mut;

/// The part of `text` before its first NUL, as the original reads a `const wchar_t *` argument.
pub(crate) fn until_nul(text: &U16Str) -> &U16Str {
    let units = text.as_slice();
    U16Str::from_slice(&units[..units.iter().position(|&unit| unit == 0).unwrap_or(units.len())])
}

/// Shared payment coin argument validation.
pub(crate) fn validate_coin(client: &Client, player: u32, coin: u32) -> Result<(), Error> {
    if player >= client.player_count() {
        return Err(Error::logic("the player index is out of range"));
    }
    if coin == 0 {
        return Err(Error::logic("the coin count is zero"));
    }
    if coin > 99 {
        return Err(Error::logic("the coin count is out of range"));
    }
    Ok(())
}

/// Shared payment item/count validation.
pub(crate) fn validate_amount(item: &U16Str, count: u32) -> Result<&U16Str, Error> {
    let item = until_nul(item);
    if item.is_empty() {
        return Err(Error::logic("the item id is empty"));
    }
    if item.len() > 13 {
        return Err(Error::logic("the item id is longer than 13 characters"));
    }
    if !item.as_slice().iter().all(|unit| (b'0' as u16..=b'9' as u16).contains(unit)) {
        return Err(Error::logic("the item id contains a non-decimal character"));
    }
    if count == 0 {
        return Err(Error::logic("the item count is zero"));
    }
    if count > 99_999 {
        return Err(Error::logic("the item count is out of range"));
    }
    Ok(item)
}

/// UTF-16 text with its terminating NUL in a fixed buffer of `N` units, for the payload schemas' string setters.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Terminated<const N: usize>([u16; N]);

impl<const N: usize> Terminated<N> {
    /// `text` up to its first NUL, terminated; `None` when that needs more than `N - 1` units.
    pub fn new(text: &U16Str) -> Option<Self> {
        let text = until_nul(text).as_slice();
        let mut units = [0; N];
        units.get_mut(..text.len()).filter(|_| text.len() < N)?.copy_from_slice(text);
        Some(Self(units))
    }

    /// The terminated text.
    pub fn as_ucstr(&self) -> &U16CStr {
        U16CStr::from_slice_truncate(&self.0).expect("the buffer holds its terminator")
    }
}
