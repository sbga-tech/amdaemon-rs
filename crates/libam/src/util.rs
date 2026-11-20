//! Small value helpers shared by every module: UTF-16 buffers, code page 932 text, broken-down time and the C
//! runtime's integer conversions.

use encoding_rs::{EncoderResult, SHIFT_JIS};

use crate::time::{DateTime, Tm};

/// Copies `text` into a NUL-terminated UTF-16 array, truncating at `N - 1` units (the original's bounded copies).
pub fn wide_array<const N: usize>(text: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (slot, unit) in out.iter_mut().take(N.saturating_sub(1)).zip(text.encode_utf16()) {
        *slot = unit;
    }
    out
}

/// The text of a NUL-terminated (or array-filling) UTF-16 buffer.
pub fn wide_to_string(units: &[u16]) -> String {
    let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Unicode as code page 932, the cabinet's ANSI code page, the way `WideCharToMultiByte(932 or CP_ACP, flags 0)`
/// converts it: a character the code page lacks becomes `?`. Windows' best-fit substitutes (`é` → `e`) are not
/// reproduced.
pub fn encode_cp932(text: &str) -> Vec<u8> {
    let mut encoder = SHIFT_JIS.new_encoder();
    let mut out = Vec::with_capacity(text.len() * 2);
    let mut rest = text;
    let mut chunk = [0u8; 128];
    loop {
        let (result, read, written) = encoder.encode_from_utf8_without_replacement(rest, &mut chunk, true);
        out.extend_from_slice(&chunk[..written]);
        rest = &rest[read..];
        match result {
            EncoderResult::InputEmpty => return out,
            EncoderResult::OutputFull => {}
            EncoderResult::Unmappable(_) => out.push(b'?'),
        }
    }
}

/// `WideCharToMultiByte(CP_ACP, 0, units, -1, output, output.len())` with code page 932: the text before the first
/// NUL of `units`, then the NUL. Returns the bytes written including the NUL; `None`, leaving `output` untouched,
/// when `units` has no NUL or the converted text does not fit.
pub fn wide_to_cp932(units: &[u16], output: &mut [u8]) -> Option<usize> {
    let end = units.iter().position(|&unit| unit == 0)?;
    let bytes = encode_cp932(&String::from_utf16_lossy(&units[..end]));
    let target = output.get_mut(..=bytes.len())?;
    target[..bytes.len()].copy_from_slice(&bytes);
    target[bytes.len()] = 0;
    Some(target.len())
}

/// The game id of four alphabetic characters, `None` for anything else.
pub fn game_id(text: &str) -> Option<crate::nvram::GameId> {
    let mut units = [0u16; 5];
    for (count, unit) in text.encode_utf16().enumerate() {
        *units.get_mut(count)? = unit;
    }
    crate::nvram::GameId::parse(&units)
}

/// `struct tm` of a local [`DateTime`] (`tm_wday`, `tm_yday` derived; `tm_isdst` 0).
pub fn tm_from_date_time(time: DateTime) -> Tm {
    let civil = time.civil();
    let year = civil.year as i32;
    let jan_first = DateTime::make(year, 1, 1, 0, 0, 0, 0).map_or(0, |start| start.0);
    let this_day = DateTime::make(year, civil.month as i32, civil.day as i32, 0, 0, 0, 0).map_or(0, |day| day.0);
    let micros_per_day = 86_400_000_000i64;
    let yday = ((this_day - jan_first) / micros_per_day) as i32;
    // 0001-01-01 is a Monday.
    let days = (this_day.cast_unsigned() / micros_per_day.cast_unsigned()) as i64;
    let wday = ((days + 1) % 7) as i32;
    Tm {
        sec: civil.second as i32,
        min: civil.minute as i32,
        hour: civil.hour as i32,
        mday: civil.day as i32,
        mon: civil.month as i32 - 1,
        year: year - 1900,
        wday,
        yday,
        isdst: 0,
    }
}

/// `atoi` of the original's C runtime (`msvcr110`, 32-bit `int`): `strtol` in base 10 with its end discarded, so an
/// overflow gives `INT_MAX` or `INT_MIN`, as that runtime documents.
pub(crate) fn atoi(text: &[u8]) -> i32 {
    strtol(text, 10).0
}

/// `strtol(text, &end, radix)` (32-bit `long`): the value, saturated at the type's bounds, and the text after the
/// number; `(0, text)` when there is no number.
pub(crate) fn strtol(text: &[u8], radix: u32) -> (i32, &[u8]) {
    let Some((negative, digits, rest)) = c_number(text, radix) else { return (0, text) };
    // The digits are valid, so only an overflow fails.
    let magnitude = u64::from_str_radix(digits, radix).unwrap_or(u64::MAX);
    let value = if negative { -(magnitude.min(1 << 31) as i64) } else { magnitude.min(i32::MAX as u64) as i64 };
    (value as i32, rest)
}

/// `strtoul(text, &end, radix)` (32-bit `unsigned long`): a leading `-` negates the value modulo 2^32, an overflow
/// gives `u32::MAX`; `(0, text)` when there is no number.
pub(crate) fn strtoul(text: &[u8], radix: u32) -> (u32, &[u8]) {
    let Some((negative, digits, rest)) = c_number(text, radix) else { return (0, text) };
    let value = match u32::from_str_radix(digits, radix) {
        Ok(value) if negative => value.wrapping_neg(),
        Ok(value) => value,
        Err(_) => u32::MAX,
    };
    (value, rest)
}

/// The number the `strtol` family reads at the start of `text`: whitespace (`isspace`: ASCII whitespace and the
/// vertical tab), an optional sign, `0x`/`0X` in base 16, then the digits of `radix`. Whether it is negative, its
/// digits and the text after them; `None` without digits.
fn c_number(text: &[u8], radix: u32) -> Option<(bool, &str, &[u8])> {
    let start = text.iter().position(|&byte| !byte.is_ascii_whitespace() && byte != 0x0B).unwrap_or(text.len());
    let (negative, unsigned) = match &text[start..] {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        unsigned => (false, unsigned),
    };
    let unsigned = match unsigned {
        [b'0', b'x' | b'X', rest @ ..] if radix == 16 => rest,
        unsigned => unsigned,
    };
    let count = unsigned.iter().take_while(|&&byte| char::from(byte).is_digit(radix)).count();
    let (digits, rest) = unsigned.split_at(count);
    (count != 0).then(|| (negative, std::str::from_utf8(digits).expect("ASCII digits"), rest))
}
