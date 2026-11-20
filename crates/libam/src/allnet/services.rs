//! Shared ALL.Net identity and legacy address boundaries.

/// The keychip identity every request and accounting record carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeychipIdentity {
    /// 11-character keychip id (`serial=`).
    pub keychip: String,
    /// 11-character board id.
    pub board: String,
    /// 4-character game id (`game_id=`).
    pub game_id: String,
    /// 5-character game version (`ver=`).
    pub game_version: String,
    /// Function type byte.
    pub function_type: u8,
}

/// Winsock `inet_addr` accepts one-to-four numeric components, including octal and hexadecimal.
/// Rust's standard IPv4 parser deliberately excludes those spellings; this bounded compatibility
/// grammar follows the existing beacon parser without its 15-byte field restriction. Failure and
/// the valid broadcast spelling both return INADDR_NONE, rather than dropping title location_ip.
pub(crate) fn inet_addr(bytes: &[u8]) -> std::net::Ipv4Addr {
    fn parse(bytes: &[u8]) -> Option<u32> {
        let end = bytes.iter().position(|&byte| byte == 0 || byte.is_ascii_whitespace()).unwrap_or(bytes.len());
        let text = std::str::from_utf8(&bytes[..end]).ok()?;
        if text.is_empty() {
            return None;
        }
        let mut parts = [0u32; 4];
        let mut count = 0;
        for part in text.split('.') {
            if count == parts.len() || part.is_empty() {
                return None;
            }
            let (digits, radix) = if let Some(digits) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (digits, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (&part[1..], 8)
            } else {
                (part, 10)
            };
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return None;
            }
            parts[count] = u32::from_str_radix(digits, radix).ok()?;
            count += 1;
        }
        let last_bits = 8 * (5 - count);
        if parts[..count - 1].iter().any(|part| *part > 255) || (last_bits < 32 && parts[count - 1] >= (1 << last_bits))
        {
            return None;
        }
        let mut value = parts[count - 1];
        for (index, part) in parts[..count - 1].iter().enumerate() {
            value |= part << (24 - 8 * index);
        }
        Some(value)
    }
    std::net::Ipv4Addr::from(parse(bytes).unwrap_or(u32::MAX))
}
