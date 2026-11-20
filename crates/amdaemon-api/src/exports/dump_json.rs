//! Streaming UTF-16 JSON with the native dumper's intentionally nonstandard escaper.
//!
//! serde_json cannot preserve unpaired UTF-16 code units or the literal unhandled control characters
//! required by `spec/api/dump.md`; a narrow writer avoids an intermediate allocated JSON tree.

use std::fmt::{self, Write};

#[derive(Debug)]
pub(super) struct Json {
    pub text: Vec<u16>,
    depth: Option<usize>,
    counts: Vec<usize>,
}

impl fmt::Write for Json {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.text.extend(text.encode_utf16());
        Ok(())
    }
}

impl Json {
    pub fn new(indent: i32) -> Self {
        Self { text: Vec::new(), depth: usize::try_from(indent).ok(), counts: Vec::new() }
    }

    fn raw(&mut self, value: &str) {
        self.text.extend(value.encode_utf16());
    }

    fn newline(&mut self) {
        if let Some(depth) = self.depth {
            self.text.push(10);
            self.text.resize(self.text.len() + depth * 2, 32);
        }
    }

    fn item(&mut self) {
        if let Some(count) = self.counts.last_mut() {
            if *count != 0 {
                self.text.push(44);
            }
            *count += 1;
        }
        self.newline();
    }

    pub fn member(&mut self, key: &str, value: impl FnOnce(&mut Self)) {
        self.item();
        self.string(key.encode_utf16());
        self.text.push(58);
        if self.depth.is_some() {
            self.text.push(32);
        }
        value(self);
    }

    pub fn element(&mut self, value: impl FnOnce(&mut Self)) {
        self.item();
        value(self);
    }

    fn container(&mut self, open: u16, close: u16, contents: impl FnOnce(&mut Self)) {
        self.text.push(open);
        self.depth = self.depth.map(|depth| depth + 1);
        self.counts.push(0);
        contents(self);
        let count = self.counts.pop().unwrap_or(0);
        self.depth = self.depth.map(|depth| depth - 1);
        if count != 0 {
            self.newline();
        }
        self.text.push(close);
    }

    pub fn object(&mut self, contents: impl FnOnce(&mut Self)) {
        self.container(123, 125, contents);
    }
    pub fn array(&mut self, contents: impl FnOnce(&mut Self)) {
        self.container(91, 93, contents);
    }
    pub fn null(&mut self) {
        self.raw("null");
    }
    pub fn boolean(&mut self, value: bool) {
        self.raw(if value { "true" } else { "false" });
    }
    pub fn number(&mut self, value: impl fmt::Display) {
        let _ = write!(self, "{value}");
    }
    pub fn display_string(&mut self, value: impl fmt::Display) {
        // Formatting goes straight into the UTF-16 output; date/value formatters emit only safe ASCII.
        self.text.push(34);
        let _ = write!(self, "{value}");
        self.text.push(34);
    }
    pub fn string(&mut self, units: impl IntoIterator<Item = u16>) {
        self.text.push(34);
        for unit in units {
            match unit {
                8 => self.raw("\\b"),
                9 => self.raw("\\t"),
                10 => self.raw("\\n"),
                12 => self.raw("\\f"),
                13 => self.raw("\\r"),
                34 => self.raw("\\\""),
                47 => self.raw("\\/"),
                92 => self.raw("\\\\"),
                _ => self.text.push(unit),
            }
        }
        self.text.push(34);
    }
}
