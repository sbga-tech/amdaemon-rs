//! The five-slot `alib.conf` store and Windows CRT text-stream boundary.
//!
//! Prefix keys, untrimmed values, partial loads and unterminated final lines are vendor-specific. General INI
//! parsers and the `sscanf` crate (UTF-8/regex-based, not CRT field consumption) do not preserve these rules.
//! Text streams fold CRLF to LF and stop at Ctrl-Z; binary PEM staging deliberately bypasses this adapter.

use std::io::{self, BufRead, BufReader, Read};

/// Property keys in slot order (`0x140739C80`, 64-byte stride).
const KEYS: [&[u8]; 5] = [
    b"accounting-report.host",
    b"accounting-report.start-time",
    b"accounting-report.delay-time",
    b"accounting-report.near-full",
    b"is_restored",
];

/// CRT text read translation, independent of the host's newline convention.
pub struct TextReader<R> {
    inner: BufReader<R>,
    eof: bool,
    translated: [u8; 1],
    ready: bool,
}

impl<R: Read> TextReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner: BufReader::new(inner), eof: false, translated: [0], ready: false }
    }

    fn byte(&mut self) -> io::Result<Option<u8>> {
        if self.eof {
            return Ok(None);
        }
        let Some(&byte) = self.inner.fill_buf()?.first() else {
            return Ok(None);
        };
        self.inner.consume(1);
        if byte == 0x1A {
            self.eof = true;
            return Ok(None);
        }
        if byte == b'\r' && self.inner.fill_buf()?.first() == Some(&b'\n') {
            self.inner.consume(1);
            return Ok(Some(b'\n'));
        }
        Ok(Some(byte))
    }
}

impl<R: Read> Read for TextReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut count = 0;
        for slot in bytes {
            let Some(&byte) = self.fill_buf()?.first() else { break };
            *slot = byte;
            self.consume(1);
            count += 1;
        }
        Ok(count)
    }
}

impl<R: Read> BufRead for TextReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.ready {
            let Some(byte) = self.byte()? else {
                return Ok(&[]);
            };
            self.translated[0] = byte;
            self.ready = true;
        }
        Ok(&self.translated)
    }

    fn consume(&mut self, amount: usize) {
        if amount != 0 {
            self.ready = false;
        }
    }
}

/// Translate each LF written to a CRT text stream into CRLF, including an LF preceded by CR.
pub fn text_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + bytes.iter().filter(|&&b| b == b'\n').count());
    for &byte in bytes {
        if byte == b'\n' {
            out.push(b'\r');
        }
        out.push(byte);
    }
    out
}

/// The original retained settings, including values stored before a failed load.
#[derive(Debug, Clone)]
pub struct Settings {
    slots: [Option<Vec<u8>>; 5],
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            slots: [
                Some(b"ib.naominet.jp".to_vec()),
                Some(b"0700".to_vec()),
                None,
                Some(b"1".to_vec()),
                Some(b"1".to_vec()),
            ],
        }
    }
}

fn line_end(text: &[u8], from: usize) -> usize {
    text.get(from..).and_then(|rest| rest.iter().position(|&b| b == b'\n')).map_or(text.len(), |at| from + at)
}

impl Settings {
    /// Load at most 4096 translated bytes; failure retains any slots already parsed.
    pub fn load(&mut self, input: impl Read) -> io::Result<()> {
        let mut text = Vec::new();
        TextReader::new(input).take(4096).read_to_end(&mut text)?;
        if text.len() == 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "billing properties exceed read buffer"));
        }
        let text = &text[..text.iter().position(|&b| b == 0).unwrap_or(text.len())];
        let mut pos = 0;
        while pos < text.len() {
            if text[pos] == b';' {
                pos = line_end(text, pos + 1) + 1;
                continue;
            }
            if text[pos].is_ascii_whitespace() {
                pos += 1;
                continue;
            }
            let mut key_start = pos;
            let mut at = pos;
            while at < text.len() && text[at] != b'=' {
                if text[at] == b'\n' {
                    key_start = at + 1;
                }
                at += 1;
            }
            if at == text.len() {
                break;
            }
            let key = &text[key_start..at];
            let slot = KEYS.iter().position(|entry| {
                !key.is_empty()
                    && key.len() <= 64
                    && key.iter().enumerate().all(|(i, &b)| b == entry.get(i).copied().unwrap_or(0))
            });
            let Some(slot) = slot else {
                pos = line_end(text, at + 2);
                continue;
            };
            let value_start = at + 1;
            let Some(length) = text[value_start..].iter().position(|&b| b == b'\n' || b == b';') else {
                break;
            };
            if length >= 64 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "billing property exceeds slot"));
            }
            let end = value_start + length;
            self.slots[slot] = Some(text[value_start..end].to_vec());
            pos = if text[end] == b'\n' { end + 1 } else { line_end(text, end + 1) };
        }
        Ok(())
    }

    /// Save valid slots in their original order and CRT text encoding.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in KEYS.iter().zip(&self.slots) {
            if let Some(value) = value {
                out.extend_from_slice(key);
                out.push(b'=');
                out.extend_from_slice(value);
                out.extend_from_slice(b"\r\n");
            }
        }
        out
    }

    pub fn host(&self) -> String {
        String::from_utf8_lossy(self.slots[0].as_deref().unwrap_or_default()).into_owned()
    }

    /// Settings application rejects anything except exactly four decimal digits.
    pub fn start_time(&self) -> Option<(u32, u32)> {
        let value = self.slots[1].as_deref()?;
        if value.len() != 4 || !value.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some((
            u32::from(10 * (value[0] - b'0') + value[1] - b'0') % 24,
            u32::from(10 * (value[2] - b'0') + value[3] - b'0') % 60,
        ))
    }

    pub fn delay(&self) -> Option<u32> {
        let value = self.slots[2].as_deref()?;
        // ARGetArDelayTime uses a 32-byte GetProperty buffer; overlong values fall back to the computed delay.
        (value.len() < 32).then(|| crate::util::atoi(value) as u32)
    }

    pub fn set_delay(&mut self, delay: u32) {
        self.slots[2] = Some(delay.to_string().into_bytes());
    }

    pub fn near_full(&self) -> bool {
        self.slots[3].as_deref() != Some(b"0")
    }

    pub fn set_near_full(&mut self, enabled: bool) {
        self.slots[3] = Some(if enabled { b"1".to_vec() } else { b"0".to_vec() });
    }

    pub fn restore_requested(&self) -> bool {
        self.slots[4].as_deref() == Some(b"0")
    }
}
