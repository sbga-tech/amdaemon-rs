//! The `amsBeacon` protocol of LAN install (`spec/libam/network.md` L.9): the `amyItemList` text codec, the
//! beacon datagram (build and `CheckBeacon` validation) and the per-role beacon context. Text records use the
//! cabinet ACP (code page 932, through `encoding_rs`) and bounded NUL-separated wide storage, not UTF-8 or
//! unrestricted query-string parsing.

use std::net::Ipv4Addr;

use backend::lan::MAX_DATAGRAM;

/// Largest server list a beacon carries.
pub const MAX_SERVER_IPS: usize = 22;
/// Addresses per `iplist` line.
const IPS_PER_LINE: usize = 15;
/// Largest record before NUL (`254` bytes).
const MAX_RECORD_BYTES: usize = 254;
/// Records the receiver decodes.
const MAX_RECORDS: usize = 4;
/// Items one record holds.
const MAX_ITEMS: usize = 32;
/// Record capacity in wide characters (`key + value + terminator`).
const RECORD_CAPACITY: usize = 255;
/// Beacon version the senders use.
const BEACON_VERSION: u8 = 2;

/// Whether `c` may appear in a key or value (`amyItemList` add rule): a letter or digit by `iswctype(c, 0x107)`, or
/// one of `. _ - @`. `char::is_alphanumeric` of the 16-bit range stands for the C runtime's table: ASCII is identical,
/// and of the characters a code page 932 beacon can carry only the circled numbers ①–⑳ differ (accepted here,
/// rejected by the original; measured against Wine's C runtime).
fn item_char_ok(c: char) -> bool {
    (u32::from(c) <= u32::from(u16::MAX) && c.is_alphanumeric()) || matches!(c, '.' | '_' | '-' | '@')
}

/// `amyItemList` encode: `key=value&key=value\r\n`. `None` where `Add` rejects an item (duplicate key, more than
/// 32 items, capacity, forbidden characters). A value equal to `?` is exempt from the character rule.
pub fn encode_record(items: &[(&str, &str)]) -> Option<String> {
    if items.len() > MAX_ITEMS {
        return None;
    }
    let mut out = String::new();
    let mut used = 0usize;
    for (index, (key, value)) in items.iter().enumerate() {
        if items[..index].iter().any(|(other, _)| other == key) {
            return None;
        }
        let key_len = key.encode_utf16().count();
        let value_len = value.encode_utf16().count();
        if used + key_len + 4 > RECORD_CAPACITY
            || used + key_len + 1 + value_len + 4 > RECORD_CAPACITY
            || (*key != "?" && !key.chars().all(item_char_ok))
            || (*value != "?" && !value.chars().all(item_char_ok))
        {
            return None;
        }
        used += key_len + value_len + 2;
        if index != 0 {
            out.push('&');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(value);
    }
    out.push_str("\r\n");
    Some(out)
}

/// One decoded record: the key/value pairs in order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Record(Vec<(String, String)>);

impl Record {
    /// Value of `key` (`0x1402FC1D0`).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, value)| value.as_str())
    }
}

/// Decode through the original ordered terminators and Add checks; `wcstok` skips empty tokens.
/// The 32nd decoded token fails even though direct Add/encode can hold 32 items. A record is at most 254 bytes, so
/// its code page 932 text always fits the original's 255-wchar conversion buffer.
fn decode_record(line: &[u8]) -> Option<Record> {
    let text = encoding_rs::SHIFT_JIS.decode_without_bom_handling(line).0;
    let end = ["\r\n", "\r", "\n", "#"].into_iter().find_map(|terminator| text.find(terminator))?;
    let mut items: Vec<(String, String)> = Vec::new();
    let mut used = 0usize;
    for (index, token) in text[..end].split('&').filter(|token| !token.is_empty()).enumerate() {
        if token == "?" {
            items.clear();
            used = RECORD_CAPACITY;
            if index + 1 >= MAX_ITEMS {
                return None;
            }
            continue;
        }
        // The native decoder returns success early for a token without '=' other than '?'.
        let Some((key, value)) = token.split_once('=') else { break };
        let key_len = key.encode_utf16().count();
        let value_len = value.encode_utf16().count();
        if items.iter().any(|(other, _)| other == key)
            || used + key_len + 4 > RECORD_CAPACITY
            || used + key_len + 1 + value_len + 4 > RECORD_CAPACITY
            || (key != "?" && !key.chars().all(item_char_ok))
            || (value != "?" && !value.chars().all(item_char_ok))
        {
            return None;
        }
        used += key_len + value_len + 2;
        items.push((key.to_owned(), value.to_owned()));
        if index + 1 >= MAX_ITEMS {
            return None;
        }
    }
    Some(Record(items))
}

/// Splits a datagram into at most four NUL-terminated records. `None` when a record exceeds 254 bytes or does not
/// parse (the receiver then marks the data incompatible).
pub fn decode_datagram(data: &[u8]) -> Option<Vec<Record>> {
    if data.len() > MAX_DATAGRAM {
        return None;
    }
    let mut records = Vec::new();
    let mut rest = data;
    while !rest.is_empty() && records.len() < MAX_RECORDS {
        let end = rest.iter().position(|&b| b == 0)?;
        if end == 0 || end > MAX_RECORD_BYTES {
            return None;
        }
        records.push(decode_record(&rest[..end])?);
        rest = rest.get(end + 1..).unwrap_or(&[]);
    }
    Some(records)
}

/// Winsock's legacy one-to-four-part IPv4 forms (decimal, leading-zero octal, or 0x hexadecimal).
/// Standard Rust IPv4 parsers intentionally exclude these protocol spellings, so this bounded grammar is local.
fn parse_beacon_ip(text: &str) -> Option<Ipv4Addr> {
    if text.is_empty() || text.len() > 15 {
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
    if parts[..count - 1].iter().any(|part| *part > 255) || (last_bits < 32 && parts[count - 1] >= (1 << last_bits)) {
        return None;
    }
    let mut value = parts[count - 1];
    for (index, part) in parts[..count - 1].iter().enumerate() {
        value |= part << (24 - 8 * index);
    }
    (value != u32::MAX).then(|| Ipv4Addr::from(value))
}

/// The beacon context of one role (`ctx` of `amsBeacon`, L.9.1): identity, local foreground CRC, server list and
/// the flags of the last datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconContext {
    /// `id`: the game id (4 characters).
    pub id: String,
    /// `hw`: the platform id (compared on 3 characters).
    pub hw: String,
    /// Local foreground CRC.
    pub crc: u32,
    /// Server: own address. Client: the address learnt from the last beacon.
    pub sender_ip: Option<Ipv4Addr>,
    /// Client: own address. Server: unset.
    pub own_ip: Option<Ipv4Addr>,
    /// Server list (installation sources), at most 22.
    pub ips: Vec<Ipv4Addr>,
    /// Server state of the last beacon (0..=5).
    pub server_state: u8,
    /// Sticky: an incompatible datagram was received.
    pub incompatible: bool,
    /// The last datagram was valid.
    pub valid: bool,
    /// Server CRC differs from the local one.
    pub need_sync: bool,
}

impl BeaconContext {
    /// A fresh context (`amsBeaconInit` after the registry values are known).
    pub fn new(id: String, hw: String, crc: u32) -> Self {
        Self {
            id,
            hw,
            crc,
            sender_ip: None,
            own_ip: None,
            ips: Vec::new(),
            server_state: 0,
            incompatible: false,
            valid: false,
            need_sync: false,
        }
    }

    /// `AddServerIpAddress` (`0x140303D30`): rejects 0.0.0.0 and duplicates, at most 22 entries.
    pub fn add_server_ip(&mut self, ip: Ipv4Addr) -> bool {
        if ip.is_unspecified() || self.ips.contains(&ip) || self.ips.len() >= MAX_SERVER_IPS {
            return false;
        }
        self.ips.push(ip);
        true
    }

    /// The datagram a server sends: header, foreground CRC and the `iplist` lines (`0x140304480`). Each record is
    /// followed by its NUL. `None` when the identity does not fit the item grammar.
    pub fn build_beacon(&self, server_ip: Ipv4Addr, state: u8) -> Option<Vec<u8>> {
        let ip = server_ip.to_string();
        let state = state.to_string();
        let version = BEACON_VERSION.to_string();
        let mut out = Vec::new();
        let mut push = |record: String| {
            out.extend_from_slice(record.as_bytes());
            out.push(0);
        };
        push(encode_record(&[
            ("beacon", "2"),
            ("version", &version),
            ("ip", &ip),
            ("hw", &self.hw),
            ("id", &self.id),
            ("state", &state),
        ])?);
        push(encode_record(&[("foregroundcrc", &self.crc.to_string())])?);
        for line in self.ips.chunks(IPS_PER_LINE) {
            let list: Vec<String> = line.iter().map(Ipv4Addr::to_string).collect();
            push(encode_record(&[("iplist", &list.join("_"))])?);
        }
        (out.len() <= MAX_DATAGRAM).then_some(out)
    }

    /// `CheckBeacon` (`0x140303E20`): validates a datagram and, on success, adopts its sender, list and state.
    /// Every failure sets the sticky `incompatible` flag and leaves `valid` clear.
    pub fn check_beacon(&mut self, data: &[u8]) {
        self.valid = false;
        if self.try_check(data).is_none() {
            self.incompatible = true;
        }
    }

    fn try_check(&mut self, data: &[u8]) -> Option<()> {
        let records = decode_datagram(data)?;
        if records.len() < 3 {
            return None;
        }
        let head = &records[0];
        if head.get("beacon")? != "2" {
            return None;
        }
        let version: u8 = head.get("version")?.parse().ok()?;
        let ip = parse_beacon_ip(head.get("ip")?)?;
        let hw = head.get("hw")?;
        let id = head.get("id")?;
        if hw.is_empty() || hw.encode_utf16().count() > 4 || id.is_empty() || id.encode_utf16().count() > 4 {
            return None;
        }
        let state = if version >= 2 { head.get("state")?.parse::<u8>().ok().filter(|state| *state <= 5)? } else { 0 };
        if id != self.id || hw.chars().take(3).ne(self.hw.chars().take(3)) {
            return None;
        }
        let crc: u32 = records[1].get("foregroundcrc")?.parse().ok()?;
        let mut ips = Vec::new();
        for record in &records[2..] {
            for part in record.get("iplist")?.split('_') {
                if let Some(ip) = parse_beacon_ip(part)
                    && ips.len() < MAX_SERVER_IPS
                {
                    ips.push(ip);
                }
            }
        }
        if ips.is_empty() {
            return None;
        }
        self.sender_ip = Some(ip);
        self.ips = ips;
        self.server_state = state;
        self.valid = true;
        self.need_sync = crc != self.crc;
        Some(())
    }

    /// `NeedToSendSync` (`0x140304DB0`): a valid beacon of a server with our image whose list lacks us.
    pub fn need_send_sync(&self) -> bool {
        self.valid
            && !self.need_sync
            && self.server_state == 0
            && self.own_ip.is_some_and(|own| !self.ips.contains(&own))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> BeaconContext {
        let mut ctx = BeaconContext::new("SDEZ".into(), "AAV".into(), 0x1234_5678);
        ctx.add_server_ip(Ipv4Addr::new(192, 168, 10, 5));
        ctx.add_server_ip(Ipv4Addr::new(192, 168, 10, 6));
        ctx
    }

    #[test]
    fn build_matches_the_documented_example() {
        let bytes = server().build_beacon(Ipv4Addr::new(192, 168, 10, 5), 0).unwrap();
        assert_eq!(
            bytes,
            b"beacon=2&version=2&ip=192.168.10.5&hw=AAV&id=SDEZ&state=0\r\n\0foregroundcrc=305419896\r\n\0\
              iplist=192.168.10.5_192.168.10.6\r\n\0"
        );
    }

    #[test]
    fn long_server_lists_split_into_lines_of_fifteen() {
        let mut ctx = BeaconContext::new("SDEZ".into(), "AAV".into(), 1);
        for last in 1..=22 {
            assert!(ctx.add_server_ip(Ipv4Addr::new(10, 0, 0, last)));
        }
        assert!(!ctx.add_server_ip(Ipv4Addr::new(10, 0, 0, 23)));
        let bytes = ctx.build_beacon(Ipv4Addr::new(10, 0, 0, 1), 0).unwrap();
        assert_eq!(decode_datagram(&bytes).unwrap().len(), 4);
    }

    #[test]
    fn client_accepts_a_server_beacon_and_flags_a_different_crc() {
        let bytes = server().build_beacon(Ipv4Addr::new(192, 168, 10, 5), 0).unwrap();
        let mut client = BeaconContext::new("SDEZ".into(), "AAV".into(), 7);
        client.own_ip = Some(Ipv4Addr::new(192, 168, 10, 9));
        client.check_beacon(&bytes);
        assert!(client.valid && client.need_sync && !client.incompatible);
        assert_eq!(client.sender_ip, Some(Ipv4Addr::new(192, 168, 10, 5)));
        assert_eq!(client.ips.len(), 2);
        assert!(!client.need_send_sync());
    }

    #[test]
    fn matching_crc_asks_for_a_sync_until_listed() {
        let bytes = server().build_beacon(Ipv4Addr::new(192, 168, 10, 5), 0).unwrap();
        let mut client = BeaconContext::new("SDEZ".into(), "AAV".into(), 0x1234_5678);
        client.own_ip = Some(Ipv4Addr::new(192, 168, 10, 9));
        client.check_beacon(&bytes);
        assert!(client.need_send_sync());
        client.own_ip = Some(Ipv4Addr::new(192, 168, 10, 6));
        assert!(!client.need_send_sync());
    }

    #[test]
    fn foreign_game_or_broken_data_is_incompatible_and_sticky() {
        let bytes = server().build_beacon(Ipv4Addr::new(192, 168, 10, 5), 0).unwrap();
        let mut client = BeaconContext::new("SDEY".into(), "AAV".into(), 0);
        client.check_beacon(&bytes);
        assert!(client.incompatible && !client.valid);
        let mut same = BeaconContext::new("SDEZ".into(), "AAV".into(), 0);
        same.incompatible = true;
        same.check_beacon(&bytes);
        assert!(same.valid && same.incompatible);
        same.check_beacon(b"beacon=2&version=2&ip=255.255.255.255&hw=AAV&id=SDEZ&state=0\r\n\0foregroundcrc=1\r\n\0iplist=1.2.3.4\r\n\0");
        assert!(!same.valid);
    }

    #[test]
    fn platform_id_is_compared_on_three_characters() {
        let bytes = server().build_beacon(Ipv4Addr::new(192, 168, 10, 5), 0).unwrap();
        let mut client = BeaconContext::new("SDEZ".into(), "AAVX".into(), 0);
        client.check_beacon(&bytes);
        assert!(client.valid);
    }

    #[test]
    fn item_list_rejects_bad_items() {
        assert!(encode_record(&[("a", "1"), ("a", "2")]).is_none());
        assert!(encode_record(&[("a", "b c")]).is_none());
        assert_eq!(encode_record(&[("a", "?")]).as_deref(), Some("a=?\r\n"));
        assert!(decode_datagram(b"a=1\0").is_none(), "text terminator required");
        assert!(decode_datagram(b"a=1&a=2\r\n\0").is_none(), "duplicate keys");
        assert!(decode_datagram(b"a=1#ignored\r\n\0").is_none(), "CRLF takes priority over earlier #");
        let items: Vec<_> = (0..32).map(|i| (format!("k{i}"), "1")).collect();
        let pairs: Vec<_> = items.iter().map(|(key, value)| (key.as_str(), *value)).collect();
        let mut bytes = encode_record(&pairs[..31]).unwrap().into_bytes();
        bytes.push(0);
        assert!(decode_datagram(&bytes).is_some());
        let mut bytes = encode_record(&pairs).unwrap().into_bytes();
        bytes.push(0);
        assert!(decode_datagram(&bytes).is_none(), "32nd decoded item fails");
    }

    #[test]
    fn older_beacons_ignore_state_and_keep_legacy_address_list_duplicates() {
        let mut client = BeaconContext::new("SDEZ".into(), "AAV".into(), 7);
        client.check_beacon(b"beacon=2&version=1&ip=127.1&hw=AAV&id=SDEZ&state=ignored\r\n\0foregroundcrc=7\r\n\0iplist=0x7f000001_0177.0.0.1_127.1\r\n\0");
        assert!(client.valid && !client.incompatible);
        assert_eq!(client.sender_ip, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(client.server_state, 0);
        assert_eq!(client.ips, vec![Ipv4Addr::LOCALHOST; 3]);
    }
}
