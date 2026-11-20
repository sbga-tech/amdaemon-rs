//! Windows-profile download instructions (`network.md` D.10.5). The binary-specific format/kind gates, five-list
//! integrity hash and raw ANSI description boundary are not supplied by general INI crates (`rust-ini` was
//! considered: it requires UTF-8 strings and does not retain ANSI bytes). ANSI text is code page 932, the cabinet's
//! ANSI code page, through `encoding_rs`; Windows' best-fit substitutions are not reproduced.

use std::borrow::Cow;

use crate::time::DateTime;

use super::deliver_image::{ImageName, parse_image_filename};

/// Why a DLI was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DliError {
    /// A required key is missing or malformed (the engine status 302).
    #[error("download instruction has a bad key: {0}")]
    Format(&'static str),
    /// `GAME_ID` is not the system's (the engine status 303).
    #[error("download instruction is for another game")]
    GameId,
}

/// Instruction kind, deliberately independent of the engine's APP=0/OPT=1 set indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DliKind {
    /// `dliApp.ini` (the original parser's isApp=1).
    App,
    /// `dliOpt.ini` (isApp=0).
    Option,
}

/// One image the DLI lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DliImage {
    /// The URL (`INSTALL`) or file name (`EXIST`) text.
    pub location: String,
    /// The file-name grammar result (D.10.4).
    pub name: ImageName,
    /// Only an existing local file is expected (`EXIST<n>`).
    pub exist_only: bool,
    /// Listed under `[OPTIONAL]`.
    pub optional: bool,
    /// Private installation, independent of membership of the optional group.
    pub private: bool,
    /// Secondary group from `[IGNORE_RELEASE_TIME]`, rather than `[OPTIONAL]`.
    pub ignore_release_time: bool,
    /// Integrity list index: common install/exist/secondary install/common private/secondary private = 0..4.
    pub list: u8,
}

/// A parsed DLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dli {
    /// `DLFORMAT * 100`.
    pub format: u32,
    /// `GAME_ID`.
    pub game_id: String,
    /// `ORDER_TIME`.
    pub order_time: DateTime,
    /// `RELEASE_TIME`.
    pub release_time: DateTime,
    /// Stored explicit biases, or None for a suffix-less date resolved against RTC location bias.
    pub order_bias: Option<i32>,
    /// RELEASE_TIME bias, with the native sign convention rather than ISO normalization.
    pub release_bias: Option<i32>,
    /// `PART_SIZE`: bytes per request for the three line types.
    pub part_size: [u32; 3],
    /// `INTERVAL`, `DSL_INTERVAL`, `BB_INTERVAL` rows of four levels.
    pub intervals: [[i32; 4]; 3],
    /// `CLOUD`: one level (0..=3) per half hour.
    pub cloud: [u8; 48],
    /// `REPORT_INTERVAL` seconds, 0 when absent.
    pub report_interval: u32,
    /// `REPORT` URL.
    pub report_url: String,
    /// `GAME_DESC` as returned by the ANSI profile API (at most 2046 bytes).
    pub game_desc: Vec<u8>,
    /// `IMMEDIATELY_RELEASE`.
    pub immediate_release: bool,
    /// `RELEASE_WITH_OPTION`.
    pub release_with_option: bool,
    /// Required for options (0 or 1), forbidden for application instructions.
    pub release_type: Option<u32>,
    /// Required integrity word for formats 410..499 and format-500 application instructions.
    pub download_id: Option<u32>,
    /// Successfully parsed format500 FOREGROUND interval; absent blocks leave the UI warning enabled.
    pub foreground_interval: Option<u32>,
    /// The listed images, in file order.
    pub images: Vec<DliImage>,
}

struct ProfileValue<'a> {
    section: String,
    key: String,
    text: String,
    ansi: Option<&'a [u8]>,
}

/// Case-insensitive profile keys with first-key precedence and matching surrounding-quote removal.
struct Ini<'a> {
    values: Vec<ProfileValue<'a>>,
}

fn unquote(text: &str) -> &str {
    if text.len() >= 2
        && matches!(text.as_bytes()[0], b'\'' | b'"')
        && text.as_bytes()[0] == text.as_bytes()[text.len() - 1]
    {
        &text[1..text.len() - 1]
    } else {
        text
    }
}

fn trim_bytes(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

impl<'a> Ini<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, DliError> {
        let mut section = String::new();
        let mut values = Vec::new();
        if let Some(bytes) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            if bytes.len() % 2 != 0 {
                return Err(DliError::Format("encoding"));
            }
            let units: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            let text = String::from_utf16_lossy(&units);
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with(';') {
                    continue;
                }
                if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.split_once(']').map(|(name, _)| name)) {
                    section = name.trim().to_ascii_uppercase();
                } else if let Some((key, value)) = line.split_once('=') {
                    values.push(ProfileValue {
                        section: section.clone(),
                        key: key.trim().to_owned(),
                        text: unquote(value.trim()).to_owned(),
                        ansi: None,
                    });
                }
            }
        } else {
            let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            for line in bytes.split(|byte| *byte == b'\n') {
                let line = trim_bytes(line.split(|byte| *byte == 0).next().unwrap_or_default());
                if line.is_empty() || line.starts_with(b";") {
                    continue;
                }
                if line.starts_with(b"[") {
                    if let Some(end) = line.iter().position(|byte| *byte == b']') {
                        section = decode_ansi(trim_bytes(&line[1..end])).to_ascii_uppercase();
                    }
                } else if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
                    let mut value = trim_bytes(&line[equals + 1..]);
                    if value.len() >= 2 && matches!(value[0], b'\'' | b'"') && value[0] == value[value.len() - 1] {
                        value = &value[1..value.len() - 1];
                    }
                    values.push(ProfileValue {
                        section: section.clone(),
                        key: decode_ansi(trim_bytes(&line[..equals])),
                        text: decode_ansi(value),
                        ansi: Some(value),
                    });
                }
            }
        }
        Ok(Self { values })
    }

    fn value(&self, section: &str, key: &str) -> Option<&ProfileValue<'a>> {
        self.values
            .iter()
            .find(|value| value.section == section && value.key.eq_ignore_ascii_case(key))
            .filter(|value| !value.text.is_empty() && value.text != "ERROR")
    }

    fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.value(section, key).map(|value| value.text.as_str())
    }

    fn has_section(&self, section: &str) -> bool {
        self.values.iter().any(|value| value.section == section)
    }

    fn description(&self) -> Result<Cow<'_, [u8]>, DliError> {
        let Some(value) = self.value("COMMON", "GAME_DESC") else { return Ok(Cow::Borrowed(&[])) };
        let bytes = match value.ansi {
            Some(bytes) => Cow::Borrowed(bytes),
            None => Cow::Owned(crate::util::encode_cp932(&value.text)),
        };
        if bytes.len() >= 2047 {
            return Err(DliError::Format("GAME_DESC"));
        }
        Ok(bytes)
    }
}

/// `GetPrivateProfileStringA`'s conversion of profile bytes: code page 932, undecodable bytes replaced.
fn decode_ansi(bytes: &[u8]) -> String {
    encoding_rs::SHIFT_JIS.decode_without_bom_handling(bytes).0.into_owned()
}

/// Preserve calendar notation and native bias separately; UTC conversion is deferred until comparison.
fn parse_time(text: &str) -> Option<(DateTime, Option<i32>)> {
    if text.len() < 19 || !text.is_char_boundary(19) {
        return None;
    }
    let (stamp, suffix) = text.split_at(19);
    let number = |from: usize, to: usize| stamp.get(from..to)?.parse::<i32>().ok();
    let (separators_ok, _) = (stamp.as_bytes()[4] == b'-' && stamp.as_bytes()[10] == b'T', ());
    if !separators_ok {
        return None;
    }
    let base = DateTime::make(
        number(0, 4)?,
        number(5, 7)?,
        number(8, 10)?,
        number(11, 13)?,
        number(14, 16)?,
        number(17, 19)?,
        0,
    )?;
    let bias_minutes = match suffix {
        "" => return Some((base, None)),
        "Z" => 0,
        _ => {
            let sign = match suffix.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (hours, minutes) = suffix.get(1..)?.split_once(':')?;
            let (hours, minutes): (i64, i64) = (hours.parse().ok()?, minutes.parse().ok()?);
            if hours > 14 || minutes >= 60 {
                return None;
            }
            -sign * (60 * hours + minutes)
        }
    };
    Some((base, Some(bias_minutes as i32)))
}

fn parse_part_size(text: &str) -> Option<[u32; 3]> {
    if !text.bytes().all(|byte| byte.is_ascii_digit() || byte == b',') {
        return None;
    }
    let values: Vec<u32> = text.split(',').map(|part| part.trim().parse().ok()).collect::<Option<_>>()?;
    let values: [u32; 3] = values.try_into().ok()?;
    values.iter().all(|v| *v >= 2 && v.is_power_of_two()).then_some(values)
}

/// A scanf decimal conversion: whitespace/sign and a numeric prefix, not full-string parsing.
fn scan_decimal(text: &str) -> Option<(i64, usize)> {
    let bytes = text.as_bytes();
    let mut end = bytes.iter().take_while(|byte| byte.is_ascii_whitespace()).count();
    let start = end;
    if bytes.get(end).is_some_and(|byte| matches!(byte, b'+' | b'-')) {
        end += 1;
    }
    let digits = end;
    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    (end != digits).then(|| text[start..end].parse().ok().map(|value| (value, end))).flatten()
}

fn scan_unsigned(text: &str) -> Option<u32> {
    let (value, _) = scan_decimal(text)?;
    if value >= 0 { u32::try_from(value).ok() } else { u32::try_from(value.unsigned_abs()).ok().map(u32::wrapping_neg) }
}

fn scan_format(text: &str) -> Option<u32> {
    let text = text.trim_start();
    let mut end = text
        .bytes()
        .take_while(|byte| byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.' | b'e' | b'E'))
        .count();
    while end > 0 {
        if let Ok(value) = text[..end].parse::<f32>() {
            return Some((value * 100.0 + 0.5) as u32);
        }
        end -= 1;
    }
    None
}

/// Up to four scanf conversions, with missing values repeated; spaces and plus signs are forbidden.
fn parse_row(text: &str, format: u32) -> Option<[i32; 4]> {
    if text.bytes().filter(|byte| *byte == b',').count() > 3
        || !text.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b','))
    {
        return None;
    }
    let mut rest = text;
    let mut row = [0; 4];
    let mut last = None;
    for slot in &mut row {
        if let Some((value, used)) = scan_decimal(rest) {
            last = Some(i32::try_from(value).ok()?);
            rest = rest[used..].strip_prefix(',').unwrap_or("");
        } else {
            rest = "";
        }
        *slot = last?;
    }
    if row.iter().all(|value| *value < 0) || (format < 430 && row.iter().any(|value| (0..1000).contains(value))) {
        return None;
    }
    Some(row)
}

fn download_id(images: &[DliImage]) -> u32 {
    images.iter().fold(0, |value, image| {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&[b'0' + image.list, 0]);
        for unit in image.location.rsplit('/').next().unwrap_or_default().encode_utf16() {
            crc.update(&unit.to_le_bytes());
        }
        value ^ crc.finalize()
    })
}

fn parse_cloud(text: &str) -> Option<[u8; 48]> {
    let bytes = text.as_bytes();
    (bytes.len() == 48 && bytes.iter().all(|b| (b'0'..=b'3').contains(b)))
        .then(|| std::array::from_fn(|index| bytes[index] - b'0'))
}

impl Dli {
    /// Parses an ANSI or BOM-marked UTF-16LE Windows profile instruction, validating keys and integrity before
    /// any BootId request or promotion. `kind` is explicit because app and option have different required keys.
    pub fn parse(bytes: &[u8], system_game_id: &str, kind: DliKind) -> Result<Self, DliError> {
        let ini = Ini::parse(bytes)?;
        let need = |section: &str, key: &'static str| ini.get(section, key).ok_or(DliError::Format(key));
        let format = scan_format(need("COMMON", "DLFORMAT")?).ok_or(DliError::Format("DLFORMAT"))?;
        if !(400..=500).contains(&format) {
            return Err(DliError::Format("DLFORMAT"));
        }
        let game_id = need("COMMON", "GAME_ID")?;
        if game_id.len() != 4 || !game_id.bytes().all(|byte| byte.is_ascii_uppercase()) {
            return Err(DliError::Format("GAME_ID"));
        }
        let release_type = match (kind, ini.get("COMMON", "RELEASE_TYPE")) {
            (DliKind::App, None) => None,
            (DliKind::Option, Some(value)) => {
                Some(scan_unsigned(value).filter(|value| *value <= 1).ok_or(DliError::Format("RELEASE_TYPE"))?)
            }
            _ => return Err(DliError::Format("RELEASE_TYPE")),
        };
        let (order_time, order_bias) =
            parse_time(need("COMMON", "ORDER_TIME")?).ok_or(DliError::Format("ORDER_TIME"))?;
        let (release_time, release_bias) =
            parse_time(need("COMMON", "RELEASE_TIME")?).ok_or(DliError::Format("RELEASE_TIME"))?;
        let part_size = parse_part_size(need("COMMON", "PART_SIZE")?).ok_or(DliError::Format("PART_SIZE"))?;
        let mut intervals = [[0; 4]; 3];
        for (row, key) in intervals.iter_mut().zip(["INTERVAL", "DSL_INTERVAL", "BB_INTERVAL"]) {
            *row = parse_row(need("COMMON", key)?, format).ok_or(DliError::Format(key))?;
        }
        let cloud = parse_cloud(need("COMMON", "CLOUD")?).ok_or(DliError::Format("CLOUD"))?;
        if intervals.iter().any(|row| cloud.iter().all(|level| row[usize::from(*level)] < 0)) {
            return Err(DliError::Format("CLOUD"));
        }
        let flag = |key, minimum| -> Result<bool, DliError> {
            if format < minimum {
                return Ok(false);
            }
            match ini.get("COMMON", key) {
                None => Ok(false),
                Some(value) => scan_unsigned(value)
                    .filter(|value| *value <= 1)
                    .map(|value| value == 1)
                    .ok_or(DliError::Format(key)),
            }
        };
        let immediate_release = flag("IMMEDIATELY_RELEASE", 420)?;
        let release_with_option = flag("RELEASE_WITH_OPTION", 500)?;
        let optional = ini.has_section("OPTIONAL");
        let ignore_release_time = ini.has_section("IGNORE_RELEASE_TIME");
        if (optional && ignore_release_time) || ((optional || ignore_release_time) && kind == DliKind::App) {
            return Err(DliError::Format("OPTIONAL"));
        }
        let secondary = if optional { "OPTIONAL" } else { "IGNORE_RELEASE_TIME" };
        let mut images = Vec::new();
        for (section, prefix, list, enabled) in [
            ("COMMON", "INSTALL", 0, true),
            ("COMMON", "EXIST", 1, true),
            (secondary, "INSTALL", 2, optional || (ignore_release_time && format >= 500)),
            ("COMMON", "PRIVATE_INSTALL", 3, format >= 500),
            (secondary, "PRIVATE_INSTALL", 4, (optional || ignore_release_time) && format >= 500),
        ] {
            if !enabled {
                continue;
            }
            for index in 1.. {
                let Some(location) = ini.get(section, &format!("{prefix}{index}")) else { break };
                if !location.is_ascii() || location.len() >= 256 {
                    return Err(DliError::Format("image entry"));
                }
                let name = parse_image_filename(location).ok_or(DliError::Format("image name"))?;
                if list == 3
                    && (name.kind == super::deliver_image::ImageType::Os
                        || (name.kind == super::deliver_image::ImageType::App && name.generation == 0))
                {
                    return Err(DliError::Format("PRIVATE_INSTALL"));
                }
                images.push(DliImage {
                    location: location.to_owned(),
                    name,
                    exist_only: list == 1,
                    optional: matches!(list, 2 | 4),
                    private: matches!(list, 3 | 4),
                    ignore_release_time: ignore_release_time && matches!(list, 2 | 4),
                    list,
                });
            }
        }
        let download_id = if format >= 410 && (format < 500 || kind == DliKind::App) {
            let value = scan_unsigned(need("COMMON", "DOWNLOAD_ID")?).ok_or(DliError::Format("DOWNLOAD_ID"))?;
            if value != download_id(&images) {
                return Err(DliError::Format("DOWNLOAD_ID"));
            }
            Some(value)
        } else {
            None
        };
        let report_url = ini.get("COMMON", "REPORT").unwrap_or_default();
        if !report_url.is_ascii() || report_url.len() >= 256 {
            return Err(DliError::Format("REPORT"));
        }
        let report_interval = match ini.get("COMMON", "REPORT_INTERVAL") {
            Some(value) => {
                let (value, _) = scan_decimal(value).ok_or(DliError::Format("REPORT_INTERVAL"))?;
                u32::try_from(value).map_err(|_| DliError::Format("REPORT_INTERVAL"))?.max(60)
            }
            None => 0,
        };
        let game_desc = ini.description()?.into_owned();
        let foreground_interval = if format >= 500 && ini.has_section("FOREGROUND") {
            let interval = need("FOREGROUND", "INTERVAL")?;
            if !interval.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(DliError::Format("FOREGROUND INTERVAL"));
            }
            let interval = interval
                .parse::<u32>()
                .ok()
                .filter(|value| *value <= i32::MAX as u32)
                .ok_or(DliError::Format("FOREGROUND INTERVAL"))?;
            let part = need("FOREGROUND", "PART_SIZE")?;
            let part = part
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse::<u32>().ok())
                .flatten()
                .filter(|value| *value >= 2 && value.is_power_of_two());
            if part.is_none() {
                return Err(DliError::Format("FOREGROUND PART_SIZE"));
            }
            if ini.get("FOREGROUND", "IMAGE").is_some() {
                return Err(DliError::Format("FOREGROUND IMAGE"));
            }
            let mut selected = Vec::new();
            for index in 1..=images.len() {
                let Some(name) = ini.get("FOREGROUND", &format!("IMAGE{index}")) else { break };
                let name = parse_image_filename(name).ok_or(DliError::Format("FOREGROUND IMAGE"))?;
                if !images.iter().any(|image| image.name == name && !image.exist_only) {
                    return Err(DliError::Format("FOREGROUND IMAGE"));
                }
                selected.push(index);
            }
            if selected.is_empty() {
                selected.push(0);
            }
            for index in selected {
                let suffix = if index == 0 { String::new() } else { index.to_string() };
                ini.get("FOREGROUND", &format!("ORDER_TIME{suffix}"))
                    .and_then(parse_time)
                    .ok_or(DliError::Format("FOREGROUND ORDER_TIME"))?;
                ini.get("FOREGROUND", &format!("RELEASE_CONFIRM{suffix}"))
                    .and_then(scan_unsigned)
                    .filter(|value| *value <= 1)
                    .ok_or(DliError::Format("FOREGROUND RELEASE_CONFIRM"))?;
            }
            Some(interval)
        } else {
            None
        };
        if game_id != system_game_id {
            return Err(DliError::GameId);
        }
        Ok(Self {
            format,
            game_id: game_id.to_owned(),
            order_time,
            release_time,
            order_bias,
            release_bias,
            part_size,
            intervals,
            cloud,
            report_interval,
            report_url: report_url.to_owned(),
            game_desc,
            immediate_release,
            release_with_option,
            release_type,
            download_id,
            foreground_interval,
            images,
        })
    }

    /// Original conversion subtracts the stored explicit bias; suffix-less dates use the negated RTC bias.
    pub fn order_utc(&self, location_bias: i32) -> DateTime {
        resolve_time(self.order_time, self.order_bias, location_bias)
    }

    /// RELEASE_TIME compared with GetSystemTime UTC, not local wall time.
    pub fn release_utc(&self, location_bias: i32) -> DateTime {
        resolve_time(self.release_time, self.release_bias, location_bias)
    }

    /// The milliseconds to wait between chunk requests at RTC server time `hour:minute` for line type `line`
    /// (`0x1402F0060`): a negative value means "no download in this slot".
    pub fn interval_ms(&self, line: usize, hour: u32, minute: u32) -> i32 {
        let level = usize::from(self.cloud[(2 * hour + minute / 30).min(47) as usize]);
        self.intervals[line.min(2)][level]
    }
}

fn resolve_time(calendar: DateTime, bias: Option<i32>, location_bias: i32) -> DateTime {
    let bias = bias.unwrap_or(-location_bias);
    DateTime(calendar.0 - i64::from(bias) * 60 * DateTime::MICROS_PER_SECOND)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\u{feff}[COMMON]\r\nDLFORMAT=4.30\r\nGAME_ID=SDEZ\r\nRELEASE_TYPE=0\r\nDOWNLOAD_ID=3379326852\r\nORDER_TIME=2024-05-01T10:00:00Z\r\n\
RELEASE_TIME=2024-05-02T10:00:00+09:00\r\nPART_SIZE=1048576,2097152,4194304\r\nINTERVAL=-1,1000\r\n\
DSL_INTERVAL=2000\r\nBB_INTERVAL=3000,-1\r\nCLOUD=100000000000000000000000000000000000000000000000\r\n\
GAME_DESC=hello\r\nINSTALL1=http://x/SDEZ_1.02.03_20240102030405_0.app\r\n[OPTIONAL]\r\n\
INSTALL1=http://x/SDEZ_A001_20240102030405_0.opt\r\n";

    #[test]
    fn parses_the_common_block_and_both_image_lists() {
        let dli = Dli::parse(SAMPLE.as_bytes(), "SDEZ", DliKind::Option).unwrap();
        assert_eq!(dli.format, 430);
        assert_eq!(dli.part_size, [1 << 20, 2 << 20, 4 << 20]);
        assert_eq!(dli.intervals[0], [-1, 1000, 1000, 1000]);
        assert_eq!(dli.images.len(), 2);
        assert!(dli.images[1].optional);
        assert!(dli.release_time > dli.order_time);
        assert_eq!(dli.interval_ms(0, 3, 40), -1);
        assert_eq!(dli.release_utc(-540), DateTime::make(2024, 5, 2, 19, 0, 0, 0).unwrap());
        let implicit = SAMPLE.replace("RELEASE_TIME=2024-05-02T10:00:00+09:00", "RELEASE_TIME=2024-05-02T10:00:00");
        let implicit = Dli::parse(implicit.as_bytes(), "SDEZ", DliKind::Option).unwrap();
        assert_eq!(implicit.release_utc(-480), DateTime::make(2024, 5, 2, 2, 0, 0, 0).unwrap());
        let foreground =
            SAMPLE.replace("DLFORMAT=4.30", "DLFORMAT=5.00").replace("[OPTIONAL]", "[IGNORE_RELEASE_TIME]")
                + "[FOREGROUND]\nPART_SIZE=1048576\nINTERVAL=16\nORDER_TIME=2024-05-01T10:00:00Z\nRELEASE_CONFIRM=0\n";
        let foreground = Dli::parse(foreground.as_bytes(), "SDEZ", DliKind::Option).unwrap();
        assert_eq!(foreground.foreground_interval, Some(16));
    }

    #[test]
    fn another_game_id_is_rejected_after_the_whole_file_parsed() {
        assert_eq!(Dli::parse(SAMPLE.as_bytes(), "SDAA", DliKind::Option), Err(DliError::GameId));
        let broken = SAMPLE.replace("DLFORMAT=4.30", "DLFORMAT=9.00");
        assert_eq!(Dli::parse(broken.as_bytes(), "SDEZ", DliKind::Option), Err(DliError::Format("DLFORMAT")));
    }

    #[test]
    fn profile_encoding_and_integrity_guard_the_published_description() {
        let quoted = SAMPLE.trim_start_matches('\u{feff}').replace("GAME_ID=SDEZ", "GAME_ID=\"SDEZ\"");
        let unicode: Vec<u8> =
            [0xFF, 0xFE].into_iter().chain(quoted.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let dli = Dli::parse(&unicode, "SDEZ", DliKind::Option).unwrap();
        assert_eq!(dli.game_desc, b"hello");
        let mut ansi = quoted.replace("GAME_DESC=hello", "GAME_DESC=").into_bytes();
        let offset = ansi.windows(10).position(|bytes| bytes == b"GAME_DESC=").unwrap() + 10;
        ansi.splice(offset..offset, [0x82, 0xA0, b'/', b'"']);
        let dli = Dli::parse(&ansi, "SDEZ", DliKind::Option).unwrap();
        let report = super::super::deliver_fetcher::Report { game_desc: dli.game_desc, ..Default::default() };
        let description = b"\"gd\":\"\x82\xA0\\/\\\"";
        assert!(report.request("http://x/report").body.windows(description.len()).any(|bytes| bytes == description));
        let wrong_id = SAMPLE.replace("DOWNLOAD_ID=3379326852", "DOWNLOAD_ID=1");
        assert_eq!(Dli::parse(wrong_id.as_bytes(), "SDEZ", DliKind::Option), Err(DliError::Format("DOWNLOAD_ID")));
        let long = SAMPLE.replace("GAME_DESC=hello", &format!("GAME_DESC={}", "x".repeat(2047)));
        assert_eq!(Dli::parse(long.as_bytes(), "SDEZ", DliKind::Option), Err(DliError::Format("GAME_DESC")));
    }

    #[test]
    fn malformed_keys_and_private_lists_are_rejected_before_installation() {
        for (from, to, key) in [
            ("GAME_ID=SDEZ", "GAME_ID=sdez", "GAME_ID"),
            ("RELEASE_TYPE=0", "RELEASE_TYPE=2", "RELEASE_TYPE"),
            ("DLFORMAT=4.30", "DLFORMAT=4.20\r\nIMMEDIATELY_RELEASE=2", "IMMEDIATELY_RELEASE"),
            ("INTERVAL=-1,1000", "INTERVAL=-1,+1", "INTERVAL"),
            ("CLOUD=100", "CLOUD=000", "CLOUD"),
        ] {
            let text = SAMPLE.replace(from, to);
            assert_eq!(Dli::parse(text.as_bytes(), "SDEZ", DliKind::Option), Err(DliError::Format(key)));
        }
        let base = SAMPLE.replace("DLFORMAT=4.30", "DLFORMAT=5.00").replace("[OPTIONAL]", "[IGNORE_RELEASE_TIME]");
        let private = base.replace(
            "GAME_DESC=hello",
            "GAME_DESC=hello\r\nPRIVATE_INSTALL1=http://x/SDEZ_ABCD_20240102030405_1_A001.opt",
        );
        let dli = Dli::parse(private.as_bytes(), "SDEZ", DliKind::Option).unwrap();
        assert!(dli.images.iter().any(|image| image.private && image.list == 3));
        assert!(dli.images.iter().any(|image| image.ignore_release_time && image.optional));
        let bad = private.replace("SDEZ_ABCD_20240102030405_1_A001.opt", "AAV_0001.00.00_20240102030405_0.pack");
        assert_eq!(Dli::parse(bad.as_bytes(), "SDEZ", DliKind::Option), Err(DliError::Format("PRIVATE_INSTALL")));
        assert_eq!(Dli::parse(SAMPLE.as_bytes(), "SDEZ", DliKind::App), Err(DliError::Format("RELEASE_TYPE")));
    }
}
