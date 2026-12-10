//! All diagnostic exports (`spec/api/dump.md`), decoded from the client's 2024 IPC images.
//!
//! The binary format is ClientData (0x1A88), then ServerData (0x1A5E8), **not** the 2026
//! DLL's 0x1860 + 0x1B210 layout. ServerIO is live-only: a binary snapshot has no JVS/USBIO
//! server body, so decoding it renders those unavailable blocks as their zero-initialized state.
//! Compiler-derived schema metadata keeps byte offsets, array strides and integer signedness in one
//! place. JSON-specific request envelopes, union views and spellings are applied below, not guessed
//! from Rust Debug output. Fixed arrays retain inactive/stale slots except relation sets, whose dump
//! contract explicitly includes only the active prefix.
//!
//! 2024-only boundaries: Process has no preload `value` member, Credit's special device contains
//! availability/lockout flags (not the later credit value/addable-coin data), and coin-in-ignore is
//! one bool. Those fields retain their real 2024 shape. Process `liveCounter` and IO `updateCounter`
//! use the only published generation at those locations; no independent later-version counter is
//! synthesized. These aliases are a compatibility inference, not additional daemon state.

use amdaemon_client::{DateTime, Error};
use amdaemon_proto::schema::{
    self as s,
    image::{CLIENT_DATA_SIZE, SERVER_DATA_SIZE, SERVER_IO_BODY_SIZE},
};
use widestring::U16Str;
use zero_schema::{
    ArrayDescriptor, ArrayElementKind, FieldDescriptor, FieldKind, LayoutDescriptor, PrimitiveKind, StringDescriptor,
    StringEncoding,
};

use crate::{abi, state};

#[path = "dump_json.rs"]
mod json;
use json::Json;

const BINARY_SIZE: usize = CLIENT_DATA_SIZE + SERVER_DATA_SIZE;
static EMPTY_IO: [u8; SERVER_IO_BODY_SIZE] = [0; SERVER_IO_BODY_SIZE];

#[derive(Clone, Copy, Debug)]
struct Block {
    key: &'static str,
    offset: usize,
    layout: &'static LayoutDescriptor,
    io: bool,
}

macro_rules! block {
    ($key:literal, $offset:expr, $module:ident::$ty:ident) => {
        Block { key: $key, offset: $offset, layout: s::$module::$ty::LAYOUT, io: false }
    };
    ($key:literal, $offset:expr, $module:ident::$ty:ident, io) => {
        Block { key: $key, offset: $offset, layout: s::$module::$ty::LAYOUT, io: true }
    };
}

const CLIENT: &[Block] = &[
    block!("process", 0x1AA8, process::ClientProcess),
    block!("error", 0x1AD8, error::ClientError),
    block!("backup", 0, backup::ClientBackup),
    block!("boardIO", 0x1A9C, board_io::ClientBoardIo),
    block!("network", 0x1888, network::ClientNetwork),
    block!("usbDevice", 0x169C, usb_device::ClientUsbDevice),
    block!("jvs", 0xBF8, jvs::ClientJvs),
    block!("can", 0x16A8, can::ClientCan),
    block!("usbIO", 0x298, usb_io::ClientUsbIo),
    block!("credit", 0xCC0, credit::ClientCredit),
    block!("sequence", 0xC38, sequence::ClientSequence),
    block!("aime", 0xC70, aime::ClientAime),
    block!("allnetAccounting", 0xD80, allnet::ClientAccounting),
    block!("abaasLog", 0xE90, abaas::ClientAbaasLog),
    block!("eMoney", 0xD04, emoney::ClientEMoney),
    block!("aimePay", 0xD40, aime_pay::ClientAimePay),
    block!("apm", 0x1AF0, apm::ClientApm),
];
const SERVER: &[Block] = &[
    block!("process", 0x51C8, process::ServerProcess),
    block!("common", 0xA94C, common::ServerCommon),
    block!("systemInfo", 0xA970, system_info::ServerSystemInfo),
    block!("error", 0x6FD0, error::ServerError),
    block!("backup", 0x268, backup::ServerBackup),
    block!("boardIO", 0x60A4, board_io::ServerBoardIo),
    block!("network", 0x51E0, network::ServerNetwork),
    block!("usbDevice", 0x60AC, usb_device::ServerUsbDevice),
    block!("jvs", 0x8A0, jvs::ServerJvs, io),
    block!("can", 0x57F8, can::ServerCan),
    block!("usbIO", 0, usb_io::ServerUsbIo, io),
    block!("input", 0xAE0C, input::ServerInput),
    block!("output", 0x1279E, output::ServerOutput),
    block!("credit", 0x1BC8, credit::ServerCredit),
    block!("sequence", 0x58, sequence::ServerSequence),
    block!("aime", 0x410, aime::ServerAime),
    block!("allnetAuth", 0x6500, allnet::ServerAuth),
    block!("allnetAccounting", 0, allnet::ServerAccounting),
    block!("appImage", 0x1AA30, app_image::ServerAppImage),
    block!("lanInstall", 0x64F4, lan_install::ServerLanInstall),
    block!("netDelivery", 0x3B0, net_delivery::ServerNetDelivery),
    block!("abaasLog", 0x5658, abaas::ServerAbaasLog),
    block!("eMoney", 0x1CA8, emoney::ServerEMoney),
    block!("aimePay", 0x47E0, aime_pay::ServerAimePay),
    block!("ePayment", 0x4E00, epayment::ServerEPayment),
    block!("apm", 0xA940, apm::ServerApm),
];

fn unsigned(bytes: &[u8]) -> u64 {
    bytes.iter().take(8).enumerate().fold(0, |value, (i, byte)| value | (u64::from(*byte) << (8 * i)))
}

fn key<'a>(layout: &str, field: &'a str) -> &'a str {
    match (layout, field) {
        (_, "generation") => "taskNo",
        (_, "kind" | "target_type") => "type",
        ("ServerProcess", "manager_running") => "ready",
        ("ServerError", "data") => "error",
        ("ServerAbaasLog", "upload") => "uploading",
        ("CreditBookkeeping", "coin") => "coins",
        ("CreditConfig", "freeplay") => "freePlay",
        ("CreditConfig", "multipliers") => "coinMultipliers",
        ("CreditConfig", "game_cost") => "gameCosts",
        ("TimeHistogramItem", "lower") => "timeRangeMin",
        ("TimeHistogramItem", "upper") => "timeRangeMax",
        (_, "relations") => "values",
        ("SpecialLockoutInfo", "lockout") => "on",
        ("CoinInIgnoreInfo", "ignore") => "ignored",
        ("ClientAccountingUnitInfo" | "ClientAccountingGeneralIdInfo", "player") => "playerIndex",
        ("LedInfo", "red") => "onR",
        ("LedInfo", "green") => "onG",
        ("LedInfo", "blue") => "onB",
        ("AimeCampaignInfo" | "AimeCampaignProgress", "campaign_id") => "id",
        ("AimeCampaignProgress", "flag") => "entry",
        ("AimeCampaignProgress", "value") => "bits",
        ("ServerCampaign", "progress_count") => "lastProgressCount",
        ("ServerCampaign", "progresses") => "lastProgresses",
        (_, "progress2") => "optionalProgress",
        _ => field,
    }
}

// Member names are ASCII protocol identifiers. Stack storage avoids allocating a camelCase string per field.
fn member(j: &mut Json, name: &str, value: impl FnOnce(&mut Json)) {
    let mut buf = [0u8; 96];
    let mut length = 0;
    let mut upper = false;
    for byte in name.bytes() {
        if byte == b'_' {
            upper = true;
            continue;
        }
        buf[length] = if upper { byte.to_ascii_uppercase() } else { byte };
        length += 1;
        upper = false;
    }
    j.member(std::str::from_utf8(&buf[..length]).expect("ASCII schema field"), value);
}

fn field<'a>(layout: &LayoutDescriptor, bytes: &'a [u8], name: &str) -> Option<(&'static FieldDescriptor, &'a [u8])> {
    let field = layout.fields().iter().find(|field| field.name() == name)?;
    Some((field, &bytes[field.offset()..field.offset() + field.size()]))
}

fn named(j: &mut Json, layout: &LayoutDescriptor, bytes: &[u8], name: &str) {
    if let Some((f, data)) = field(layout, bytes, name) {
        member(j, key(layout.name(), name), |j| value(j, layout, f, data, bytes));
    }
}

fn task_names(name: &str) -> &'static [&'static str] {
    match name {
        "ClientProcess" => &["Kill", "Language", "Reboot", "Preload"],
        "ClientError" => &["Reset", "Set", "LogClear"],
        "ClientBackup" => &["Setup", "Write"],
        "ClientNetwork" => &["TestStart"],
        "ClientUsbDevice" => &["Reconnect"],
        "ClientRequest" => &["Send"],
        "ClientJvsRequest" => &["GeneralOutput"],
        "ClientUsbIoRequest" => &["Output"],
        "ClientCreditRequest" => &["Config", "Clear", "Pay", "SpecialLockout", "CoinInIgnore"],
        "ClientSequence" => &["Clear", "PlayBegin", "PlayContinue", "PlayEnd", "TestBegin", "TestEnd"],
        "ClientAimeRequest" => &["Log", "CampaignProgress"],
        "ClientAimeUnitRequest" => &["Start", "Cancel", "Confirm", "Led", "LedStatus"],
        "ClientAccounting" => &["NearFull", "PlayBegin", "PlayEnd", "PlayContinue", "Item", "Quantity", "GeneralId"],
        "ClientAbaasLog" => &["Error"],
        "ClientEMoney" => {
            &["Cancel", "DisplayCheck", "TerminalAuth", "TerminalRemove", "Balance", "AmountPay", "CoinPay"]
        }
        "ClientAimePay" => {
            &["Cancel", "Confirm", "DisplayCheck", "Activate", "Deactivate", "UserSetting", "CoinPay", "AmountPay"]
        }
        "ClientNetDelivery" => &["DownloadInstructionUri"],
        "ClientApm" => &["GameStart", "GameExit"],
        _ => &[],
    }
}

fn payload(j: &mut Json, owner: &str, bytes: &[u8]) {
    macro_rules! arms {
        ($( $key:literal => $module:ident::$ty:ident ),* $(,)?) => { j.object(|j| { $(j.member($key, |j| schema(j, s::$module::$ty::LAYOUT, bytes));)* }) };
    }
    match owner {
        "ClientProcess" => j.object(|j| {
            j.member("kill", |j| schema(j, s::process::KillInfo::LAYOUT, bytes));
            named(j, s::process::LanguageInfo::LAYOUT, bytes, "language");
            j.member("preload", |j| schema(j, s::process::PreloadInfo::LAYOUT, bytes));
        }),
        "ClientError" => arms!("set" => error::SetInfo),
        "ClientBackup" => arms!("setup" => backup::SetupInfo, "write" => backup::WriteInfo),
        "ClientUsbDevice" => arms!("reconnect" => usb_device::ClientReconnectInfo),
        "ClientRequest" => arms!("send" => can::ClientSendInfo),
        "ClientJvsRequest" => arms!("generalOutput" => jvs::GeneralOutputInfo),
        "ClientUsbIoRequest" => arms!("output" => usb_io::ClientOutputInfo),
        "ClientCreditRequest" => {
            arms!("config" => credit::CreditConfig, "pay" => credit::PayInfo, "specialLockout" => credit::SpecialLockoutInfo, "coinInIgnore" => credit::CoinInIgnoreInfo)
        }
        "ClientSequence" => arms!("play" => sequence::PlayInfo),
        "ClientAimeRequest" => arms!("log" => aime::LogInfo, "campaignProgress" => aime::CampaignProgressInfo),
        "ClientAimeUnitRequest" => {
            arms!("start" => aime::StartInfo, "led" => aime::LedInfo, "ledStatus" => aime::LedStatusInfo)
        }
        "ClientAccounting" => j.object(|j| {
            j.member("nearFull", |j| j.boolean(bytes[0] != 0));
            j.member("unit", |j| schema(j, s::allnet::ClientAccountingUnitInfo::LAYOUT, bytes));
            j.member("generalId", |j| schema(j, s::allnet::ClientAccountingGeneralIdInfo::LAYOUT, bytes));
        }),
        "ClientAbaasLog" => arms!("error" => abaas::ErrorLogInfo),
        "ClientEMoney" => j.object(|j| {
            j.member("balance", |j| j.number(unsigned(&bytes[..4])));
            j.member("amountPay", |j| schema(j, s::emoney::BalanceInfo::LAYOUT, bytes));
            j.member("coinPay", |j| schema(j, s::emoney::AmountPayInfo::LAYOUT, bytes));
        }),
        "ClientAimePay" => j.object(|j| {
            j.member("confirm", |j| {
                let f = &s::aime_pay::ConfirmInfo::LAYOUT.fields()[0];
                value(j, s::aime_pay::ConfirmInfo::LAYOUT, f, &bytes[..f.size()], bytes);
            });
            j.member("userSetting", |j| j.number(unsigned(&bytes[..4])));
            j.member("coinPay", |j| {
                j.object(|j| j.member("param", |j| schema(j, s::aime_pay::UserSettingInfo::LAYOUT, bytes)))
            });
            j.member("amountPay", |j| schema(j, s::aime_pay::CoinPayInfo::LAYOUT, bytes));
            j.member("itemPay", |j| schema(j, s::aime_pay::AmountPayInfo::LAYOUT, bytes));
        }),
        "ClientNetDelivery" => arms!("downloadInstructionUri" => net_delivery::DownloadInstructionUri),
        "ClientApm" => arms!("gameStart" => apm::GameStartInfo, "gameExit" => apm::GameExitInfo),
        _ => j.object(|_| {}),
    }
}

fn schema(j: &mut Json, layout: &LayoutDescriptor, bytes: &[u8]) {
    let name = layout.name();
    let wrap = matches!(
        name,
        "ClientProcess"
            | "ClientError"
            | "ClientNetwork"
            | "ClientUsbDevice"
            | "ClientSequence"
            | "ClientAccounting"
            | "ClientAbaasLog"
            | "ClientEMoney"
            | "ClientAimePay"
            | "ClientNetDelivery"
            | "ClientApm"
            | "ClientJvsRequest"
            | "ClientUsbIoRequest"
            | "ClientAimeUnitRequest"
    );
    j.object(|j| {
        if wrap {
            j.member("request", |j| {
                j.object(|j| {
                    for field in ["generation", "task", "info"] {
                        named(j, layout, bytes, field);
                    }
                })
            });
            for f in layout.fields().iter().filter(|f| !matches!(f.name(), "generation" | "task" | "info")) {
                match f.name() {
                    "sound_generation" | "pay_completion_generation" => {
                        let name = if f.name() == "sound_generation" { "sound" } else { "payCompletion" };
                        j.member(name, |j| {
                            j.object(|j| {
                                j.member("taskNo", |j| j.number(unsigned(&bytes[f.offset()..f.offset() + f.size()])))
                            })
                        });
                    }
                    _ => emit(j, layout, f, bytes),
                }
            }
            return;
        }
        match name {
            "ErrorData" => {
                for name in ["number", "sub_number", "message", "time", "reset_type"] {
                    named(j, layout, bytes, name);
                }
            }
            "ServerAccountingResponse" => {
                if let Some((_, header)) = field(layout, bytes, "header") {
                    for f in s::shared::Response::LAYOUT.fields() {
                        emit(j, s::shared::Response::LAYOUT, f, header);
                    }
                }
            }
            "ServerCredit" => {
                for f in layout.fields() {
                    emit(j, layout, f, bytes);
                }
                if let Some((_, special)) = field(layout, bytes, "special") {
                    for name in ["lockout_on", "can_lockout"] {
                        named(j, s::credit::ServerSpecialDevice::LAYOUT, special, name);
                    }
                }
            }
            "ServerJvsNode" => {
                // The 2024 node's only node-local generation is its response generation.
                j.member("updateCounter", |j| j.number(unsigned(&bytes[..4])));
                j.member("response", |j| j.object(|j| j.member("taskNo", |j| j.number(unsigned(&bytes[..4])))));
                if let Some((_, switches)) = field(layout, bytes, "switch_input") {
                    named(j, s::jvs::JvsSwitchInput::LAYOUT, switches, "systems");
                }
                for name in ["switch_input", "analog_input", "rotary_input"] {
                    named(j, layout, bytes, name);
                }
            }
            "ServerUsbIoNode" => {
                j.member("updateCounter", |j| j.number(unsigned(&bytes[..4])));
                for name in ["response", "switch_input", "analog_input", "rotary_input", "unique_input"] {
                    named(j, layout, bytes, name);
                }
                if let Some((_, unique)) = field(layout, bytes, "unique_input") {
                    j.member("outputInfo", |j| {
                        j.object(|j| {
                            for name in ["commands", "data"] {
                                named(j, s::usb_io::UsbIoUniqueInput::LAYOUT, unique, name);
                            }
                        })
                    });
                }
                if let Some((_, output)) = field(layout, bytes, "output_info") {
                    j.member("test", |j| schema(j, s::usb_io::UsbIoOutputInfo::LAYOUT, output));
                }
            }
            "UsbIoUniqueInput" => {
                if let Some((_, count)) = field(layout, bytes, "reported_count") {
                    j.member("channelCount", |j| j.number(unsigned(count)));
                }
                if let Some((f, data)) = field(layout, bytes, "descriptors") {
                    j.member("values", |j| value(j, layout, f, data, bytes));
                }
            }
            "ServerNetDeliveryAppInfo" | "ServerNetDeliveryOptionInfo" => {
                j.member("time", |j| {
                    j.object(|j| {
                        if let Some((_, data)) = field(layout, bytes, "order_time") {
                            j.member("order", |j| date(j, data));
                        }
                        if let Some((_, data)) = field(layout, bytes, "release_time") {
                            j.member("release", |j| date(j, data));
                        }
                    })
                });
                j.member("image", |j| {
                    j.object(|j| {
                        for f in layout.fields().iter().filter(|f| !matches!(f.name(), "order_time" | "release_time")) {
                            emit(j, layout, f, bytes);
                        }
                    })
                });
            }
            "ServerBackup" => {
                if let Some((_, data)) = field(layout, bytes, "response") {
                    for f in s::shared::Response::LAYOUT.fields() {
                        emit(j, s::shared::Response::LAYOUT, f, data);
                    }
                }
                j.member("info", |j| {
                    j.object(|j| j.member("setup", |j| j.object(|j| named(j, layout, bytes, "record_status"))))
                });
            }
            "ServerSequence" => {
                for f in ["response", "bookkeeping", "test", "play_accounting_timing", "players", "error_id"] {
                    named(j, layout, bytes, f);
                }
            }
            "ServerProcess" => {
                named(j, layout, bytes, "response");
                named(j, layout, bytes, "manager_running");
                j.member("liveCounter", |j| j.number(unsigned(&bytes[..4])));
                named(j, layout, bytes, "boot_clock");
            }
            "ServerPort" => {
                named(j, layout, bytes, "response");
                if let Some((_, data)) = field(layout, bytes, "ack") {
                    for name in ["packet_count", "packets"] {
                        named(j, s::can::ServerAckData::LAYOUT, data, name);
                    }
                }
                named(j, layout, bytes, "targets");
            }
            "AimeCampaignInfo" => {
                named(j, layout, bytes, "campaign_id");
                named(j, layout, bytes, "name");
                if let Some((_, times)) = field(layout, bytes, "times") {
                    j.member("noticeTime", |j| date(j, &times[..8]));
                    for (key, start) in [("openTimeRange", 8), ("rewardTimeRange", 24)] {
                        j.member(key, |j| {
                            j.object(|j| {
                                j.member("begin", |j| date(j, &times[start..start + 8]));
                                j.member("end", |j| date(j, &times[start + 8..start + 16]));
                            })
                        });
                    }
                }
            }
            "ServerAccounting" => {
                for f in [
                    "response",
                    "mode",
                    "playable",
                    "log_full",
                    "near_full_enabled",
                    "seconds_until_report",
                    "play_count",
                    "report_time",
                    "bg_report_time",
                ] {
                    named(j, layout, bytes, f);
                }
                j.member("handle", |j| j.number(unsigned(&bytes[8..12])));
                if let Some((_, counts)) = field(layout, bytes, "play_count") {
                    for f in s::allnet::AccountingPlayCount::LAYOUT.fields() {
                        emit(j, s::allnet::AccountingPlayCount::LAYOUT, f, counts);
                    }
                }
            }
            _ => {
                for f in layout.fields() {
                    emit(j, layout, f, bytes);
                }
            }
        }
    });
}

fn emit(j: &mut Json, layout: &LayoutDescriptor, f: &FieldDescriptor, bytes: &[u8]) {
    if matches!(
        (layout.name(), f.name()),
        ("ServerCoinIn", "generation")
            | ("ServerSound", "generation")
            | ("ServerEMoney", "available")
            | ("ServerAimePay", "deal_result")
            | ("ServerNetDelivery", "response")
            | ("ServerJvs" | "ServerUsbIo", "detect_counter")
            | ("ServerUsbIo", "firmware_updating" | "firmware_progress")
            | ("ClientAimeRequest", "time")
            | ("ServerAccountingResponse", "handle")
    ) {
        return;
    }
    member(j, key(layout.name(), f.name()), |j| value(j, layout, f, &bytes[f.offset()..f.offset() + f.size()], bytes));
}

fn date(j: &mut Json, bytes: &[u8]) {
    j.display_string(DateTime::from_micros(unsigned(bytes)));
}

fn value(j: &mut Json, owner: &LayoutDescriptor, f: &FieldDescriptor, data: &[u8], parent: &[u8]) {
    if owner.name() == "SetupInfo" && f.name() == "game_id" {
        j.string(data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|unit| *unit != 0));
        return;
    }
    if owner.name() == "KillInfo" && f.name() == "next_process" {
        let names = ["Auto", "SegaBoot", "SegaBootError", "SystemTest"];
        j.string(names.get(unsigned(data) as usize).unwrap_or(&"Auto").encode_utf16());
        return;
    }
    if f.name() == "task" {
        if let Some(name) = task_names(owner.name()).get(unsigned(data) as usize) {
            j.string(name.encode_utf16());
        } else {
            j.null();
        }
        return;
    }
    if f.name() == "info" && !task_names(owner.name()).is_empty() {
        payload(j, owner.name(), data);
        return;
    }
    if matches!(
        f.name(),
        "creation_time"
            | "last_auth_time"
            | "report_time"
            | "bg_report_time"
            | "month"
            | "date"
            | "order_time"
            | "release_time"
    ) || (f.name() == "time" && data.len() == 8)
    {
        date(j, data);
        return;
    }
    if f.name() == "access_code" && data.len() == 10 {
        let mut units = [0u16; 20];
        let hex = b"0123456789ABCDEF";
        for (i, byte) in data.iter().enumerate() {
            units[i * 2] = hex[(byte >> 4) as usize] as u16;
            units[i * 2 + 1] = hex[(byte & 15) as usize] as u16;
        }
        j.string(units);
        return;
    }
    if f.name() == "offline_id" && data.len() == 17 {
        let id = amdaemon_client::AimeOfflineId(data.try_into().expect("offline id size"));
        j.string(id.to_u16string().as_slice().iter().copied());
        return;
    }
    match f.kind() {
        FieldKind::Primitive { primitive, .. } => primitive_value(j, primitive, data),
        FieldKind::Bool => j.boolean(unsigned(data) != 0),
        FieldKind::ScalarEnum { .. } => j.number(unsigned(data)),
        FieldKind::String(desc) => string(j, desc, data),
        FieldKind::FixedBytes { .. } => j.array(|j| {
            for byte in data {
                j.element(|j| j.number(byte));
            }
        }),
        FieldKind::Schema { layout } => schema(j, layout, data),
        FieldKind::Array(desc) => {
            let count = if f.name() == "relations" {
                field(owner, parent, "count").map(|(_, data)| unsigned(data) as usize).unwrap_or(0).min(desc.length())
            } else {
                desc.length()
            };
            array(j, desc, data, count);
        }
        FieldKind::ExternalTaggedUnion { payload, tag } => {
            let tag_value = unsigned(&parent[tag.offset()..tag.offset() + tag.layout().size()]);
            if let Some(variant) = payload.variants().iter().find(|variant| variant.raw_tag() == tag_value) {
                schema(j, variant.payload(), data);
            } else {
                j.null();
            }
        }
        _ => j.null(),
    }
}

fn string(j: &mut Json, desc: StringDescriptor, bytes: &[u8]) {
    let data = &bytes[desc.data_offset()..];
    match desc.encoding() {
        StringEncoding::U16 | StringEncoding::U16C => j.string(
            data.chunks_exact(2)
                .take(desc.capacity())
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0),
        ),
        _ => j.string(data.iter().take(desc.capacity()).copied().take_while(|byte| *byte != 0).map(u16::from)),
    }
}

fn primitive_value(j: &mut Json, primitive: PrimitiveKind, bytes: &[u8]) {
    let raw = unsigned(bytes);
    match primitive {
        PrimitiveKind::I8 => j.number(raw as i8),
        PrimitiveKind::I16 => j.number(raw as i16),
        PrimitiveKind::I32 => j.number(raw as i32),
        PrimitiveKind::I64 => j.number(raw as i64),
        PrimitiveKind::F32 => {
            let value = f32::from_bits(raw as u32);
            if value.is_finite() {
                j.number(value);
            } else {
                j.null();
            }
        }
        PrimitiveKind::F64 => {
            let value = f64::from_bits(raw);
            if value.is_finite() {
                j.number(value);
            } else {
                j.null();
            }
        }
        _ => j.number(raw),
    }
}

fn array(j: &mut Json, desc: ArrayDescriptor, bytes: &[u8], count: usize) {
    j.array(|j| {
        for data in bytes.chunks_exact(desc.stride()).take(count) {
            j.element(|j| match desc.element() {
                ArrayElementKind::Primitive { primitive, .. } => primitive_value(j, primitive, data),
                ArrayElementKind::Bool => j.boolean(unsigned(data) != 0),
                ArrayElementKind::ScalarEnum { .. } => j.number(unsigned(data)),
                ArrayElementKind::Schema { layout } => schema(j, layout, data),
                ArrayElementKind::String(desc) => string(j, desc, data),
                ArrayElementKind::Array(desc) => array(j, *desc, data, desc.length()),
                _ => j.null(),
            });
        }
    });
}

fn block_json(j: &mut Json, block: &Block, root: &[u8], io: &[u8]) {
    let bytes = if block.io { io } else { root };
    schema(j, block.layout, &bytes[block.offset..block.offset + block.layout.size()]);
}

fn render(client: &[u8], server: &[u8], io: &[u8], area: Option<&str>, indent: i32) -> Vec<u16> {
    let mut j = Json::new(indent);
    if let Some(area) = area {
        let client_block = CLIENT.iter().find(|block| block.key == area);
        let server_block = SERVER.iter().find(|block| block.key == area);
        if client_block.is_none() {
            if let Some(block) = server_block {
                block_json(&mut j, block, server, io);
            }
        } else {
            j.object(|j| {
                if let Some(block) = client_block {
                    j.member("client", |j| block_json(j, block, client, io));
                }
                if let Some(block) = server_block {
                    j.member("server", |j| block_json(j, block, server, io));
                }
            });
        }
    } else {
        j.object(|j| {
            j.member("client", |j| {
                j.object(|j| {
                    for block in CLIENT {
                        j.member(block.key, |j| block_json(j, block, client, io));
                    }
                })
            });
            j.member("server", |j| {
                j.object(|j| {
                    for block in SERVER {
                        j.member(block.key, |j| block_json(j, block, server, io));
                    }
                })
            });
        });
    }
    j.text
}

fn dump(area: Option<&str>, indent: i32) -> *const u16 {
    state::with(|api| {
        let text = render(
            api.client.client_data_bytes(),
            api.client.server_data_bytes(),
            api.client.server_io_bytes(),
            area,
            indent,
        );
        api.shared_text(U16Str::from_slice(&text))
    })
}

macro_rules! export_area {
    ($( $name:ident => $key:literal ),* $(,)?) => { $( #[unsafe(no_mangle)] pub extern "C" fn $name(indent: i32) -> *const u16 { dump(Some($key), indent) } )* };
}
export_area!(
    dump_dumpAbaasLog => "abaasLog", dump_dumpAime => "aime", dump_dumpAimePay => "aimePay",
    dump_dumpAllnetAccounting => "allnetAccounting", dump_dumpAllnetAuth => "allnetAuth",
    dump_dumpAppImage => "appImage", dump_dumpBackup => "backup", dump_dumpBoardIO => "boardIO",
    dump_dumpCan => "can", dump_dumpCommon => "common", dump_dumpCredit => "credit",
    dump_dumpEMoney => "eMoney", dump_dumpError => "error", dump_dumpInput => "input",
    dump_dumpJvs => "jvs", dump_dumpLanInstall => "lanInstall", dump_dumpNetDelivery => "netDelivery",
    dump_dumpNetwork => "network", dump_dumpOutput => "output", dump_dumpProcess => "process",
    dump_dumpSequence => "sequence", dump_dumpSystem => "systemInfo", dump_dumpUsbDevice => "usbDevice",
    dump_dumpUsbIO => "usbIO",
);

#[unsafe(no_mangle)]
pub extern "C" fn dump_dumpAll(indent: i32) -> *const u16 {
    dump(None, indent)
}

/// Size of the 2024 roots (0x1A88 + 0x1A5E8), intentionally different from the 2026 DLL's 0x1CA70.
#[unsafe(no_mangle)]
pub extern "C" fn dump_getDumpBinarySize() -> i32 {
    BINARY_SIZE as i32
}

/// Copies precisely the 2024 ClientData then ServerData images; leaves any destination tail untouched.
///
/// # Safety
/// `dest` is null or writable and exclusively accessible for `dest_size` bytes during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dump_dumpBinary(dest: *mut u8, dest_size: i32) {
    state::with(|api| {
        if dest_size < BINARY_SIZE as i32 {
            api.raise(Error::logic("`destSize` is not enouth."));
            return;
        }
        // SAFETY: the caller supplies a writable buffer; only the required prefix is borrowed or written.
        let Some(dest) = (unsafe { abi::bytes_mut(dest, BINARY_SIZE as i32) }) else {
            api.raise(Error::logic("`dest` is null."));
            return;
        };
        dest[..CLIENT_DATA_SIZE].copy_from_slice(api.client.client_data_bytes());
        dest[CLIENT_DATA_SIZE..].copy_from_slice(api.client.server_data_bytes());
    });
}

/// Decodes the 2024 binary layout, not the 2026 roots. ServerIO is absent from this format.
///
/// # Safety
/// `src` is null or readable for `src_size` bytes and unchanged during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dump_dumpAllFromBinary(src: *const u8, src_size: i32, indent: i32) -> *const u16 {
    state::with(|api| {
        if src_size < BINARY_SIZE as i32 {
            api.raise(Error::logic("`srcSize` is not enouth."));
            return std::ptr::null();
        }
        // SAFETY: the caller supplies the readable prefix; trailing bytes are deliberately ignored.
        let Some(src) = (unsafe { abi::bytes(src, BINARY_SIZE as i32) }) else {
            api.raise(Error::logic("`src` is null."));
            return std::ptr::null();
        };
        let text = render(&src[..CLIENT_DATA_SIZE], &src[CLIENT_DATA_SIZE..], &EMPTY_IO, None, indent);
        api.shared_text(U16Str::from_slice(&text))
    })
}
