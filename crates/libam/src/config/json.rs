//! The JSON tree the loader works on, and the byte-exact pretty printer of the `-m` dump.
//!
//! The original links picojson: one value is parsed without requiring EOF, numbers use a permissive
//! strtod token grammar, and strings/keys are bytes rather than validated UTF-8. serde_json and JSON5
//! cannot provide this combination (JSON5 also accepts unrelated syntax). This compatibility parser
//! therefore implements only the recovered grammar. UTF-8 replacement is deferred until a typed
//! wide-string reader asks for text; merging and the picojson dump preserve the original bytes.
//! The serializer is likewise specific: `/` and 0x7F are escaped, numbers use `%.f` / `%.17g`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

/// Object members in unsigned byte-wise key order, as `std::map<std::string, ...>` iterates them.
pub(super) type Map = BTreeMap<Vec<u8>, Json>;

/// One JSON value; every number is a double.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    /// Invalid UTF-8 is retained verbatim; decoding is cached only at a wide-string consumer.
    ByteString(Vec<u8>, OnceLock<String>),
    Array(Vec<Json>),
    Object(Map),
}

impl Json {
    /// The type name used by the merge error texts (`source type (<S>) and target type (<D>) ...`).
    pub(super) fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) | Self::ByteString(..) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }

    /// A fresh value of the same JSON type with the type's default content (`null`, `false`, `0`, `""`, `[]`,
    /// `{}`): what the merge creates for a key that is missing in the target.
    pub(super) fn empty_like(&self) -> Self {
        match self {
            Self::Null => Self::Null,
            Self::Bool(_) => Self::Bool(false),
            Self::Number(_) => Self::Number(0.0),
            Self::String(_) | Self::ByteString(..) => Self::String(String::new()),
            Self::Array(_) => Self::Array(Vec::new()),
            Self::Object(_) => Self::Object(Map::new()),
        }
    }

    /// Parses one value with the original file-stream grammar, leaving trailing bytes unread.
    pub(super) fn parse(text: &[u8]) -> Result<Self, ParseError> {
        Parser { text, offset: 0 }.value()
    }

    /// Decodes text at the original CP_UTF8/flags=0 wide-string boundary, not during file parsing.
    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            Self::ByteString(bytes, decoded) => {
                Some(decoded.get_or_init(|| String::from_utf8_lossy(bytes).into_owned()))
            }
            _ => None,
        }
    }

    /// The text the validators put after `value = ` in their messages: numbers as in the dump, strings raw
    /// (no quotes), `true` / `false` / `null`, and the words `array` and `object` for containers.
    pub(super) fn describe(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Bool(b) => b.to_string(),
            Self::Number(n) => format_number(*n),
            Self::String(s) => s.clone(),
            Self::ByteString(bytes, _) => String::from_utf8_lossy(bytes).into_owned(),
            Self::Array(_) => "array".to_owned(),
            Self::Object(_) => "object".to_owned(),
        }
    }
}

/// Syntax failures produce result 3; nonfinite strtod output escapes as a fatal overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Syntax,
    Overflow,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid JSON value",
            Self::Overflow => "JSON number overflow",
        })
    }
}

impl std::error::Error for ParseError {}

struct Parser<'a> {
    text: &'a [u8],
    offset: usize,
}

impl Parser<'_> {
    fn take(&mut self) -> Result<u8, ParseError> {
        let byte = self.text.get(self.offset).copied().ok_or(ParseError::Syntax)?;
        self.offset += 1;
        Ok(byte)
    }

    fn space(&mut self) {
        while self.text.get(self.offset).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
            self.offset += 1;
        }
    }

    fn literal(&mut self, tail: &[u8], value: Json) -> Result<Json, ParseError> {
        if self.text.get(self.offset..self.offset + tail.len()) != Some(tail) {
            return Err(ParseError::Syntax);
        }
        self.offset += tail.len();
        Ok(value)
    }

    fn value(&mut self) -> Result<Json, ParseError> {
        self.space();
        match self.take()? {
            b'n' => self.literal(b"ull", Json::Null),
            b't' => self.literal(b"rue", Json::Bool(true)),
            b'f' => self.literal(b"alse", Json::Bool(false)),
            b'"' => {
                let bytes = self.string()?;
                Ok(match String::from_utf8(bytes) {
                    Ok(text) => Json::String(text),
                    Err(error) => Json::ByteString(error.into_bytes(), OnceLock::new()),
                })
            }
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => {
                self.offset -= 1;
                let start = self.offset;
                while self
                    .text
                    .get(self.offset)
                    .is_some_and(|b| matches!(b, b'+' | b'-' | b'0'..=b'9' | b'e' | b'E' | b'.'))
                {
                    self.offset += 1;
                }
                // Rust's float parser accepts the same decimal forms as strtod here (including 01,
                // 1., -.1 and signed exponents), and requires consumption of the complete token.
                let token = std::str::from_utf8(&self.text[start..self.offset]).map_err(|_| ParseError::Syntax)?;
                let number = token.parse::<f64>().map_err(|_| ParseError::Syntax)?;
                if !number.is_finite() {
                    return Err(ParseError::Overflow);
                }
                Ok(Json::Number(number))
            }
            _ => Err(ParseError::Syntax),
        }
    }

    fn array(&mut self) -> Result<Json, ParseError> {
        self.space();
        let mut items = Vec::new();
        if self.text.get(self.offset) == Some(&b']') {
            self.offset += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.space();
            match self.take()? {
                b']' => return Ok(Json::Array(items)),
                b',' => {}
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn object(&mut self) -> Result<Json, ParseError> {
        self.space();
        let mut map = Map::new();
        if self.text.get(self.offset) == Some(&b'}') {
            self.offset += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.space();
            if self.take()? != b'"' {
                return Err(ParseError::Syntax);
            }
            let key = self.string()?;
            self.space();
            if self.take()? != b':' {
                return Err(ParseError::Syntax);
            }
            map.insert(key, self.value()?);
            self.space();
            match self.take()? {
                b'}' => return Ok(Json::Object(map)),
                b',' => {}
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + char::from(self.take()?).to_digit(16).ok_or(ParseError::Syntax)?;
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<Vec<u8>, ParseError> {
        let mut bytes = Vec::new();
        loop {
            match self.take()? {
                b'"' => return Ok(bytes),
                0..=0x1f => return Err(ParseError::Syntax),
                b'\\' => match self.take()? {
                    b'"' => bytes.push(b'"'),
                    b'\\' => bytes.push(b'\\'),
                    b'/' => bytes.push(b'/'),
                    b'b' => bytes.push(8),
                    b'f' => bytes.push(12),
                    b'n' => bytes.push(b'\n'),
                    b'r' => bytes.push(b'\r'),
                    b't' => bytes.push(b'\t'),
                    b'u' => {
                        let mut code = self.hex4()?;
                        if (0xd800..=0xdbff).contains(&code) {
                            if self.take()? != b'\\' || self.take()? != b'u' {
                                return Err(ParseError::Syntax);
                            }
                            let low = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err(ParseError::Syntax);
                            }
                            code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                        }
                        let ch = char::from_u32(code).ok_or(ParseError::Syntax)?;
                        bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    _ => return Err(ParseError::Syntax),
                },
                byte => bytes.push(byte),
            }
        }
    }
}

/// `2^53`: numbers below it with no fractional part print through `%.f`.
const TWO_POW_53: f64 = 9_007_199_254_740_992.0;

/// picojson's number rendering: `%.f` when `|x| < 2^53` and `x` is integral, else `%.17g` (with the three-digit
/// exponents of the Visual C++ 2012 runtime the original links: `1e22` prints `1e+022`).
pub(super) fn format_number(x: f64) -> String {
    if x.abs() < TWO_POW_53 && x.fract() == 0.0 {
        return format!("{x:.0}");
    }
    format_g17(x)
}

/// C `printf("%.17g", x)` for a finite `x`, with three exponent digits.
fn format_g17(x: f64) -> String {
    if x == 0.0 {
        return if x.is_sign_negative() { "-0".to_owned() } else { "0".to_owned() };
    }
    if !x.is_finite() {
        return if x.is_nan() {
            "nan".to_owned()
        } else if x < 0.0 {
            "-inf".to_owned()
        } else {
            "inf".to_owned()
        };
    }
    // `{:.16e}` is `d.dddddddddddddddde<exp>`: 17 significant digits, correctly rounded.
    let rendered = format!("{x:.16e}");
    let (mantissa, exponent) = rendered.split_once('e').unwrap_or((&rendered, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let sign = if mantissa.starts_with('-') { "-" } else { "" };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();

    let mut out = String::from(sign);
    if !(-4..17).contains(&exponent) {
        let fraction = digits[1..].trim_end_matches('0');
        out.push_str(&digits[..1]);
        if !fraction.is_empty() {
            out.push('.');
            out.push_str(fraction);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&format!("{:03}", exponent.unsigned_abs()));
    } else if exponent >= 0 {
        let int_len = exponent as usize + 1;
        let fraction = digits[int_len..].trim_end_matches('0');
        out.push_str(&digits[..int_len]);
        if !fraction.is_empty() {
            out.push('.');
            out.push_str(fraction);
        }
    } else {
        out.push_str("0.");
        for _ in 0..(-exponent - 1) {
            out.push('0');
        }
        out.push_str(digits.trim_end_matches('0'));
    }
    out
}

/// The `-m` dump: picojson `serialize(prettify = true)` followed by one newline.
pub(super) fn dump_pretty(root: &Map) -> Vec<u8> {
    let mut out = Vec::new();
    write_object(&mut out, root, 1);
    out.push(b'\n');
    out
}

fn push_indent(out: &mut Vec<u8>, depth: usize) {
    out.push(b'\n');
    for _ in 0..depth {
        out.extend_from_slice(b"  ");
    }
}

fn write_value(out: &mut Vec<u8>, value: &Json, depth: usize) {
    match value {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(true) => out.extend_from_slice(b"true"),
        Json::Bool(false) => out.extend_from_slice(b"false"),
        Json::Number(n) => out.extend_from_slice(format_number(*n).as_bytes()),
        Json::String(s) => write_string(out, s.as_bytes()),
        Json::ByteString(bytes, _) => write_string(out, bytes),
        Json::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                push_indent(out, depth);
                write_value(out, item, depth + 1);
            }
            if !items.is_empty() {
                push_indent(out, depth - 1);
            }
            out.push(b']');
        }
        Json::Object(map) => write_object(out, map, depth),
    }
}

fn write_object(out: &mut Vec<u8>, map: &Map, depth: usize) {
    out.push(b'{');
    for (i, (key, value)) in map.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        push_indent(out, depth);
        write_string(out, key);
        out.extend_from_slice(b": ");
        write_value(out, value, depth + 1);
    }
    if !map.is_empty() {
        push_indent(out, depth - 1);
    }
    out.push(b'}');
}

/// picojson escapes controls, quote, backslash and slash; bytes >= 0x80 remain unvalidated.
fn write_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &byte in bytes {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'/' => out.extend_from_slice(b"\\/"),
            8 => out.extend_from_slice(b"\\b"),
            12 => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f | 0x7f => out.extend_from_slice(format!("\\u{byte:04x}").as_bytes()),
            byte => out.push(byte),
        }
    }
    out.push(b'"');
}
