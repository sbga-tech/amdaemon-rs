//! The six cross-section validators, the prelude and the epilogue that run after every section validator
//! (`spec/libam/config.md` Part E §3, Part H §4, Part I §5, Part J §4-§6; driver `0x14008DC90`).
//!
//! The order is IO, Network, Install, Allnet, EMoney/AimePay, ComPort; the first failure stops the chain. Every
//! failure is a complete message (the validators do not wrap it in `Config error at`, except where the original's
//! text already starts with it).

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use super::Config;
use super::allnet::AuthType;
use super::network::LocationRouterDirectly;
use super::reader::c_text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinInputSite {
    Jvs { list: usize, node: usize },
    Can { port: usize, target: usize },
    Usb { node: usize },
}

impl fmt::Display for CoinInputSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Jvs { list, node } => write!(f, "jvs.node[{list}][{node}].required_function.coin_input"),
            Self::Can { port, target } => write!(f, "can.port[{port}].target[{target}].auto_reply.coin_input"),
            Self::Usb { node } => write!(f, "usb_io.node[{node}].required_function.coin_input"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComPortSource {
    CreditAs6db,
    AimeUnit(usize),
    EmoneyDisplay,
    AimepayDisplay,
}

impl fmt::Display for ComPortSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreditAs6db => f.write_str("credit.coin_selector_AS6DB.port"),
            Self::AimeUnit(index) => write!(f, "aime.unit[{index}].port"),
            Self::EmoneyDisplay => f.write_str("emoney.display_port"),
            Self::AimepayDisplay => f.write_str("aimepay.display_port"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicatePortNames(pub Vec<ComPortSource>);

impl fmt::Display for DuplicatePortNames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, name) in self.0.iter().enumerate() {
            if index > 0 {
                if index + 1 == self.0.len() {
                    f.write_str(" and ")?;
                } else {
                    f.write_str(", ")?;
                }
            }
            f.write_char('\"')?;
            write!(f, "{name}")?;
            f.write_char('\"')?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MixedError {
    #[error("Both \"{first}\" and \"{second}\" must not be enabled.")]
    BothCoinInputsEnabled { first: CoinInputSite, second: CoinInputSite },
    #[error(
        "Config error at \"credit.coin_selector_AS6DB\". Coin input function is not enabled in all of the I/O board config."
    )]
    As6dbCoinInputMissing,
    #[error("Config error at \"credit.coin_selector_AS6DB\". Coin input function of JVS nodes is disabled.")]
    As6dbJvsCoinInputDisabled,
    #[error(
        "Config error at \"credit.coin_selector_AS6DB.counted_coin\". Array size is not match the coin slot count of the JVS node."
    )]
    As6dbJvsCoinCountMismatch { counted_coin: u32, slot_count: u32 },
    #[error("Config error at \"credit.coin_selector_AS6DB\". Coin input function of CAN targets is disabled.")]
    As6dbCanCoinInputDisabled,
    #[error(
        "Config error at \"credit.coin_selector_AS6DB.counted_coin\". Array size is not match the coin slot count of the CAN target."
    )]
    As6dbCanCoinCountMismatch { counted_coin: u32, slot_count: u32 },
    #[error("Config error at \"credit.coin_selector_AS6DB\". Coin input function of USB nodes is disabled.")]
    As6dbUsbCoinInputDisabled,
    #[error(
        "Config error at \"credit.coin_selector_AS6DB.counted_coin\". Array size is not match the coin slot count of the USB node."
    )]
    As6dbUsbCoinCountMismatch { counted_coin: u32, slot_count: u32 },
    #[error("\"{first}\" and \"{second}\" are inconsistent.")]
    Inconsistent { first: &'static str, second: &'static str },
    #[error("\"{first}\" and \"{second}\" are different.")]
    Different { first: &'static str, second: &'static str },
    #[error("A value of true is not contained in \"{field}\".")]
    MissingTrueValue { field: &'static str },
    #[error("\"{field}\" is out of \"{range}\" range.")]
    OutOfRange { field: &'static str, range: &'static str },
    #[error("\"{field}\" is empty.")]
    EmptyField { field: &'static str },
    #[error("Both \"{first}\" and \"{second}\" are empty.")]
    BothFieldsEmpty { first: &'static str, second: &'static str },
    #[error("Both \"{first}\" and \"{second}\" are zero.")]
    BothFieldsZero { first: &'static str, second: &'static str },
    #[error("\"{field}\" is out of range.")]
    FieldOutOfRange { field: &'static str },
    #[error("{names} are duplicated (COM{port}).")]
    DuplicateComPort { port: u32, names: DuplicatePortNames },
}

/// The message of a failed cross-section rule.
pub(super) type MixedResult = Result<(), MixedError>;

/// Runs the six validators in order, then the epilogue.
pub(super) fn validate(cfg: &mut Config, files: &dyn backend::Fs) -> MixedResult {
    io(cfg)?;
    network(cfg)?;
    install(cfg)?;
    allnet(cfg)?;
    emoney_aimepay(cfg, files)?;
    com_port(cfg)?;
    epilogue(cfg);
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// IO: which board provides the coin input, and the AS6DB coin selector against it.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoinBoard {
    None,
    Jvs,
    Can,
    Usb,
}

/// One board's coin-input hit: the message fragment.
struct CoinScan {
    jvs: Option<CoinInputSite>,
    can: Option<CoinInputSite>,
    usb: Option<CoinInputSite>,
}

fn scan_coin_inputs(cfg: &Config) -> CoinScan {
    let mut scan = CoinScan { jvs: None, can: None, usb: None };
    if cfg.jvs.enable {
        // The first hit of the last slot that has any.
        for (i, list) in cfg.jvs.lists.iter().enumerate() {
            if let Some(j) = list.iter().position(|node| node.required_function.coin_input.is_some()) {
                scan.jvs = Some(CoinInputSite::Jvs { list: i, node: j });
            }
        }
    }
    if cfg.can.enable {
        // The first hit of the last port that has any.
        for (i, port) in cfg.can.ports.iter().enumerate() {
            let hit = port.targets.iter().position(|t| t.auto_reply.interval != 0 && t.auto_reply.coin_slot != 0);
            if let Some(j) = hit {
                scan.can = Some(CoinInputSite::Can { port: i, target: j });
            }
        }
    }
    if cfg.usb_io.enable {
        let hit = cfg.usb_io.nodes.iter().position(|n| n.required_function.coin_input.is_some());
        if let Some(k) = hit {
            scan.usb = Some(CoinInputSite::Usb { node: k });
        }
    }
    scan
}

fn coin_input_board(cfg: &Config) -> Result<CoinBoard, MixedError> {
    let scan = scan_coin_inputs(cfg);
    match (scan.jvs, scan.can, scan.usb) {
        (Some(first), Some(second), _) => Err(MixedError::BothCoinInputsEnabled { first, second }),
        (Some(first), None, Some(second)) => Err(MixedError::BothCoinInputsEnabled { first, second }),
        (None, Some(first), Some(second)) => Err(MixedError::BothCoinInputsEnabled { first, second }),
        (Some(_), None, None) => Ok(CoinBoard::Jvs),
        (None, Some(_), None) => Ok(CoinBoard::Can),
        (None, None, Some(_)) => Ok(CoinBoard::Usb),
        (None, None, None) => Ok(CoinBoard::None),
    }
}

fn io(cfg: &Config) -> MixedResult {
    let board = coin_input_board(cfg)?;
    let selector = &cfg.credit.as6db;
    if !cfg.credit.enable || !selector.enable {
        return Ok(());
    }
    let count = selector.counted_coin.len() as u32;
    match board {
        CoinBoard::None => Err(MixedError::As6dbCoinInputMissing),
        CoinBoard::Jvs => {
            for list in cfg.jvs.lists.iter().filter(|list| !list.is_empty()) {
                let Some(slots) = list.iter().rev().find_map(|node| node.required_function.coin_input) else {
                    return Err(MixedError::As6dbJvsCoinInputDisabled);
                };
                if count != slots {
                    return Err(MixedError::As6dbJvsCoinCountMismatch { counted_coin: count, slot_count: slots });
                }
            }
            Ok(())
        }
        CoinBoard::Can => {
            let slot = cfg
                .can
                .ports
                .iter()
                .flat_map(|port| &port.targets)
                .find(|t| t.auto_reply.interval != 0 && t.auto_reply.coin_slot != 0)
                .map(|t| u32::from(t.auto_reply.coin_slot));
            match slot {
                None => Err(MixedError::As6dbCanCoinInputDisabled),
                Some(slot) if slot == count => Ok(()),
                Some(slot) => Err(MixedError::As6dbCanCoinCountMismatch { counted_coin: count, slot_count: slot }),
            }
        }
        CoinBoard::Usb => {
            let slot = cfg.usb_io.nodes.iter().find_map(|n| n.required_function.coin_input);
            match slot {
                None => Err(MixedError::As6dbUsbCoinInputDisabled),
                Some(slot) if slot == count => Ok(()),
                Some(slot) => Err(MixedError::As6dbUsbCoinCountMismatch { counted_coin: count, slot_count: slot }),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Network, install.

fn network(cfg: &Config) -> MixedResult {
    let n = &cfg.network;
    let l = &cfg.lan_install;
    let d = &cfg.net_delivery;
    if n.enable {
        if !n.use_gateway {
            if cfg.auth.enable {
                return Err(MixedError::Inconsistent { first: "network.use_gateway", second: "allnet_auth.enable" });
            }
            if cfg.air {
                return Err(MixedError::Inconsistent { first: "network.use_gateway", second: "allnet_air.enable" });
            }
            if l.enable {
                return Err(MixedError::Inconsistent { first: "network.use_gateway", second: "lan_install.enable" });
            }
            if d.enable && d.local {
                return Err(MixedError::Inconsistent { first: "network.use_gateway", second: "net_delivery.local" });
            }
        }
        if n.location_router_directly == LocationRouterDirectly::Require {
            if !n.use_location_router {
                return Err(MixedError::Inconsistent {
                    first: "network.use_location_router",
                    second: "network.location_router_directly",
                });
            }
            if l.enable {
                return Err(MixedError::Inconsistent {
                    first: "network.location_router_directly",
                    second: "lan_install.enable",
                });
            }
            if d.enable && d.local {
                return Err(MixedError::Inconsistent {
                    first: "network.location_router_directly",
                    second: "net_delivery.local",
                });
            }
        }
        return Ok(());
    }
    let first_enabled = [
        ("lan_install.enable", l.enable),
        ("net_delivery.enable", d.enable),
        ("allnet_auth.enable", cfg.auth.enable),
        ("allnet_accounting.enable", cfg.accounting.enable),
        ("allnet_wifi.enable", cfg.wifi.enable),
        ("allnet_air.enable", cfg.air),
        ("emoney.enable", cfg.emoney.enable),
        ("aimepay.enable", cfg.aimepay.enable),
    ]
    .into_iter()
    .find_map(|(field, enabled)| enabled.then_some(field));
    match first_enabled {
        Some(second) => Err(MixedError::Inconsistent { first: "network.enable", second }),
        None => Ok(()),
    }
}

fn install(cfg: &Config) -> MixedResult {
    let l = &cfg.lan_install;
    let d = &cfg.net_delivery;
    if !l.enable || !d.enable {
        return Ok(());
    }
    if !l.server {
        return Err(MixedError::Inconsistent { first: "lan_install.server", second: "net_delivery.enable" });
    }
    if d.local {
        return Err(MixedError::Inconsistent { first: "lan_install.enable", second: "net_delivery.local" });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Allnet.

fn allnet(cfg: &Config) -> MixedResult {
    let auth = &cfg.auth;
    let d = &cfg.net_delivery;
    if auth.enable {
        if !auth.support_line.any() {
            return Err(MixedError::MissingTrueValue { field: "allnet_auth.support_line" });
        }
        if auth.auth_type == AuthType::V1 && d.enable && d.use_aws_signature {
            return Err(MixedError::Inconsistent {
                first: "allnet_auth.type",
                second: "net_delivery.use_aws_signature",
            });
        }
    } else {
        let second = if d.enable && !d.local {
            Some("net_delivery.enable")
        } else if cfg.accounting.enable {
            Some("allnet_accounting.enable")
        } else if cfg.wifi.enable {
            Some("allnet_wifi.enable")
        } else if cfg.aimepay.enable {
            Some("aimepay.enable")
        } else {
            None
        };
        if let Some(second) = second {
            return Err(MixedError::Inconsistent { first: "allnet_auth.enable", second });
        }
    }

    // A disabled section keeps level 0 ("unspecified"), which never conflicts.
    let levels = [
        ("allnet_auth.log.level", if auth.enable { auth.log_level } else { 0 }),
        ("allnet_accounting.log.level", if cfg.accounting.enable { cfg.accounting.log_level } else { 0 }),
        ("allnet_wifi.log.level", if cfg.wifi.enable { cfg.wifi.log_level } else { 0 }),
    ];
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        let ((first, first_level), (second, second_level)) = (levels[a], levels[b]);
        if first_level != 0 && second_level != 0 && first_level != second_level {
            return Err(MixedError::Different { first, second });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// EMoney and AimePay.

fn emoney_aimepay(cfg: &Config, files: &dyn backend::Fs) -> MixedResult {
    let aime = &cfg.aime;
    let e = &cfg.emoney;
    let p = &cfg.aimepay;
    if e.enable {
        if !aime.enable {
            return Err(MixedError::Inconsistent { first: "emoney.enable", second: "aime.enable" });
        }
        if usize::from(e.aime_unit) >= aime.units.len() {
            return Err(MixedError::OutOfRange { field: "emoney.aime_unit", range: "aime.unit" });
        }
        if !aime.high_baudrate {
            return Err(MixedError::Inconsistent { first: "emoney.enable", second: "aime.high_baudrate" });
        }
    }
    if p.enable && !aime.enable {
        return Err(MixedError::Inconsistent { first: "aimepay.enable", second: "aime.enable" });
    }
    match (e.enable, p.enable) {
        (false, false) => Ok(()),
        (false, true) if p.resource_path.is_empty() => Err(MixedError::EmptyField { field: "aimepay.resource_path" }),
        (true, false) if e.resource_path.is_empty() => Err(MixedError::EmptyField { field: "emoney.resource_path" }),
        (false, true) | (true, false) => Ok(()),
        (true, true) => match (e.resource_path.is_empty(), p.resource_path.is_empty()) {
            (true, true) => {
                Err(MixedError::BothFieldsEmpty { first: "emoney.resource_path", second: "aimepay.resource_path" })
            }
            (true, false) | (false, true) => Ok(()),
            (false, false) => {
                // `GetFullPathNameW` of each C string (`0x14005BC30`), compared exactly.
                if files.full_path(c_text(&e.resource_path)) == files.full_path(c_text(&p.resource_path)) {
                    Ok(())
                } else {
                    Err(MixedError::Different { first: "emoney.resource_path", second: "aimepay.resource_path" })
                }
            }
        },
    }
}

// ---------------------------------------------------------------------------------------------------------------
// COM ports.

fn com_port(cfg: &Config) -> MixedResult {
    // (port, name) in insertion order.
    let mut entries: Vec<(u32, ComPortSource)> = Vec::new();
    if cfg.credit.enable && cfg.credit.as6db.enable {
        entries.push((u32::from(cfg.credit.as6db.port), ComPortSource::CreditAs6db));
    }
    if cfg.aime.enable {
        for (i, unit) in cfg.aime.units.iter().enumerate() {
            entries.push((unit.port, ComPortSource::AimeUnit(i)));
        }
    }

    let e = &cfg.emoney;
    let p = &cfg.aimepay;
    let (ep, ap) = (e.display_port, p.display_port);
    match (e.enable, p.enable) {
        (true, true) => {
            if ep == 0 && ap == 0 {
                return Err(MixedError::BothFieldsZero {
                    first: "emoney.display_port",
                    second: "aimepay.display_port",
                });
            }
            if ep != 0 && ap != 0 && ap != ep {
                return Err(MixedError::Different { first: "emoney.display_port", second: "aimepay.display_port" });
            }
            if ep != 0 {
                entries.push((ep, ComPortSource::EmoneyDisplay));
            } else {
                entries.push((ap, ComPortSource::AimepayDisplay));
            }
        }
        (true, false) => {
            if ep == 0 {
                return Err(MixedError::FieldOutOfRange { field: "emoney.display_port" });
            }
            entries.push((ep, ComPortSource::EmoneyDisplay));
        }
        (false, true) => {
            if ap == 0 {
                return Err(MixedError::FieldOutOfRange { field: "aimepay.display_port" });
            }
            entries.push((ap, ComPortSource::AimepayDisplay));
        }
        (false, false) => {}
    }

    let mut counts: HashMap<u32, usize> = HashMap::new();
    for (port, _) in &entries {
        *counts.entry(*port).or_default() += 1;
    }
    // The first group (in order of first insertion) with at least two members.
    let Some(&(port, _)) = entries.iter().find(|(port, _)| counts[port] >= 2) else { return Ok(()) };
    let names = DuplicatePortNames(entries.iter().filter(|(p, _)| *p == port).map(|(_, name)| *name).collect());
    Err(MixedError::DuplicateComPort { port, names })
}

// ---------------------------------------------------------------------------------------------------------------
// Epilogue.

/// With both `emoney` and `aimepay` enabled, an empty `resource_path` and a zero `display_port` are copied from
/// the other section.
fn epilogue(cfg: &mut Config) {
    if !cfg.emoney.enable || !cfg.aimepay.enable {
        return;
    }
    if cfg.emoney.resource_path.is_empty() {
        cfg.emoney.resource_path.clone_from(&cfg.aimepay.resource_path);
    } else if cfg.aimepay.resource_path.is_empty() {
        cfg.aimepay.resource_path.clone_from(&cfg.emoney.resource_path);
    }
    if cfg.emoney.display_port == 0 {
        cfg.emoney.display_port = cfg.aimepay.display_port;
    } else if cfg.aimepay.display_port == 0 {
        cfg.aimepay.display_port = cfg.emoney.display_port;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_matches_original_wording() {
        let err = MixedError::BothCoinInputsEnabled {
            first: CoinInputSite::Jvs { list: 1, node: 2 },
            second: CoinInputSite::Can { port: 3, target: 4 },
        };
        assert_eq!(
            err.to_string(),
            "Both \"jvs.node[1][2].required_function.coin_input\" and \"can.port[3].target[4].auto_reply.coin_input\" must not be enabled."
        );
        let err = MixedError::As6dbJvsCoinCountMismatch { counted_coin: 2, slot_count: 5 };
        assert_eq!(
            err.to_string(),
            "Config error at \"credit.coin_selector_AS6DB.counted_coin\". Array size is not match the coin slot count of the JVS node."
        );
    }

    #[test]
    fn duplicate_ports_list_the_sources_in_order() {
        let names = DuplicatePortNames(vec![
            ComPortSource::CreditAs6db,
            ComPortSource::AimeUnit(0),
            ComPortSource::EmoneyDisplay,
        ]);
        let err = MixedError::DuplicateComPort { port: 2, names };
        assert_eq!(
            err.to_string(),
            "\"credit.coin_selector_AS6DB.port\", \"aime.unit[0].port\" and \"emoney.display_port\" are duplicated (COM2)."
        );
    }
}
