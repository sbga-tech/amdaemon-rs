//! The game side of amdaemon: the library a game links to talk to the daemon, behaviour-equivalent to the client
//! half of `amdaemonLib Ver.91f83d14` (`spec/client/`).
//!
//! A game creates one [`Client`] and calls [`Client::execute`] once per frame on the same thread. The client
//! claims a relation index, connects to the daemon over the shared protocol ([`amdaemon_proto`]), mirrors the
//! daemon's `ServerData` and ServerIO, publishes the game's `ClientData`, and exposes the daemon's features as
//! facades. [`Client::is_ready`] turns true once the daemon's Manager runs and a ServerIO packet arrived.
//!
//! Requests either wait for the daemon's answer (blocking calls return the result) or return a
//! [`RequestState`] to poll. Every failure goes through the hook registered with [`Client::set_exception_hook`]
//! (`0x567830`); a returning hook lets the facade that raised return its library fallback, and each facade
//! documents it. The `try_` variants return the [`Error`] instead.
//!
//! [`Client::connect`] uses the platform's clocks and the original's exchange (`amdipc`) on the platform's IPC
//! objects; [`Client::new`] takes any other clock and [`amdaemon_proto::transport::ClientTransport`].

mod abaas;
mod aime;
mod aime_pay;
mod aime_types;
mod allnet;
mod apm;
mod backup;
mod board_io;
mod can;
mod client;
mod controller;
mod credit;
mod emoney;
mod epayment;
mod error;
mod error_ctrl;
mod input;
mod io_id;
mod jvs;
mod net_delivery;
mod network;
mod output;
mod payload;
mod process;
mod received;
mod request;
mod sequence;
mod snapshot;
mod system;
mod time;
mod usb_device;
mod usb_io;
mod version;
mod zero;

pub use abaas::Log as AbaasLog;
pub use aime::{Aime, AimeCampaignInfo, AimeCampaignProgress, AimeErrorInfo, AimeResult, AimeUnit};
pub use aime_pay::{
    AimePay, AimePayDealResult, AimePayDealSummary, AimePayLocationInfo, AimePayOperation, AimePayUserSetting,
};
pub use aime_types::{AccessCode, AimeErrorCategory, AimeErrorId, AimeId, AimeOfflineId, FeliCaId};
pub use allnet::{
    Accounting, AccountingHandle, AccountingPlayCountItem, AccountingUnit, Air, Auth, AuthLineType, WiFi, WiFiUnit,
};
pub use amdaemon_proto::schema::aime_pay::AimePayConfirm;
pub use amdaemon_proto::schema::backup::{BackupDevice, BackupRecordStatus};
pub use amdaemon_proto::schema::can::CanTargetType;
pub use amdaemon_proto::schema::credit::CreditConfig as CreditConfigValue;
pub use amdaemon_proto::schema::credit::CreditSound;
pub use amdaemon_proto::schema::emoney::EMoneyBrandId;
pub use amdaemon_proto::schema::process::NextProcess;
pub use amdaemon_proto::schema::usb_device::UsbDeviceReconnectResult;
pub use apm::{Apm, ApmGameExitReason};
pub use backup::{BackupRecord, RecordBuffers};
pub use board_io::BoardIO;
pub use can::{Can, CanAck, CanPort, CanTarget, CanTargetProperty};
pub use client::{Backup, Client, LIBRARY_VERSION};
pub use credit::{CoinInHook, Credit, CreditBookkeeping, CreditConfig, CreditSpecialDevice, CreditUnit};
pub use emoney::{
    EMoney, EMoneyBrand, EMoneyOperation, EMoneyPayAmountHook, EMoneyReport, EMoneyResult, EMoneySound, EMoneySoundHook,
};
pub use epayment::EPayment;
pub use error::{Category, Error};
pub use error_ctrl::{ErrorInfo, ErrorLog, ErrorResetType, ErrorService, ErrorTimesItem};
pub use input::{AnalogInput, Input, InputUnit, SwitchInput};
pub use jvs::{Jvs, JvsAnalogInput, JvsGeneralOutput, JvsNode, JvsRotaryInput, JvsSwitchInput};
pub use net_delivery::{
    NetDelivery, NetDeliveryAppImageInfo, NetDeliveryOptionImageInfo, NetDeliveryProgress, NetDeliveryStatus,
    NetDeliveryTimeInfo,
};
pub use network::{Network, NetworkProperty, NetworkTestInfo, NetworkTestItem, NetworkTestResult, NetworkTestState};
pub use output::{AnalogOutput, Output, OutputUnit, SwitchOutput};
pub use request::RequestState;
pub use sequence::{
    PlayAccountingTiming, PlayErrorId, PlayParamHolder, Sequence, SequenceBookkeeping, SequencePlayInfo,
    TimeHistogramItem,
};
pub use system::{AppImage, LanInstall, OptionImageInfo, Resolution, SerialId, System, SystemInfo};
pub use time::{DateParts, DateTime, TimeSpan};
pub use usb_device::UsbDevice;
pub use usb_io::{
    UsbIO, UsbIOAnalogInput, UsbIOCoinCondition, UsbIOGeneralOutput, UsbIONode, UsbIOPwmOutput, UsbIORotaryInput,
    UsbIOSwitchInput, UsbIOUniqueInput, UsbIOUniqueOutput,
};
pub use version::Version;
