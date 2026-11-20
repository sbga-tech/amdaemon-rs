//! Every facade the daemon is built against, as one value: the interface, the configuration loader and one port per
//! controller, in the controllers' construction order.

use std::fmt;

use crate::abaas::LogPort;
use crate::aime::AimePort;
use crate::aimepay::AimePayPort;
use crate::allnet::billing::AccountingPort;
use crate::allnet::wifi::WiFiPort;
use crate::allnet::{AirPort, AuthPort};
use crate::apm::ApmPort;
use crate::appimage::AppImagePort;
use crate::can::CanPort;
use crate::config::ConfigLoader;
use crate::credit::CreditPort;
use crate::emoney::EMoneyPort;
use crate::error::ErrorPort;
use crate::interface::AmInterface;
use crate::jvs::{InputPort, JvsPort, OutputPort};
use crate::network::{LanInstallPort, NetDeliveryPort, NetworkPort};
use crate::nvram::BackupPort;
use crate::platform::{CommonPort, ProcessPort, SystemInfoPort};
use crate::sequence::SequencePort;
use crate::shared::Libam;
use crate::usbio::{BoardIoPort, UsbDevicePort, UsbIoPort};

/// The facades of one libam (or of any other implementation of them): what the daemon's App and its 27 controllers
/// reach libam through. A layer above libam wraps or replaces any of them.
pub struct Ports {
    /// The App's and Manager's `am::Interface`.
    pub interface: Box<dyn AmInterface>,
    /// The configuration loader behind the cabinet-type callback.
    pub config_loader: Box<dyn ConfigLoader>,
    /// #1 `ProcessController`.
    pub process: Box<dyn ProcessPort>,
    /// #2 `CommonController`.
    pub common: Box<dyn CommonPort>,
    /// #3 `SystemInfoController`.
    pub system_info: Box<dyn SystemInfoPort>,
    /// #4 `ErrorController`.
    pub error: Box<dyn ErrorPort>,
    /// #5 `SequenceController`.
    pub sequence: Box<dyn SequencePort>,
    /// #6 `JvsController`.
    pub jvs: Box<dyn JvsPort>,
    /// #7 `CanController`.
    pub can: Box<dyn CanPort>,
    /// #8 `UsbIOController`.
    pub usb_io: Box<dyn UsbIoPort>,
    /// #9 `InputController`.
    pub input: Box<dyn InputPort>,
    /// #10 `OutputController`.
    pub output: Box<dyn OutputPort>,
    /// #11 `BackupController`.
    pub backup: Box<dyn BackupPort>,
    /// #12 `BoardIoController`.
    pub board_io: Box<dyn BoardIoPort>,
    /// #13 `UsbDeviceController`.
    pub usb_device: Box<dyn UsbDevicePort>,
    /// #14 `AppImageController`.
    pub app_image: Box<dyn AppImagePort>,
    /// #15 `CreditController`.
    pub credit: Box<dyn CreditPort>,
    /// #16 `NetworkController`.
    pub network: Box<dyn NetworkPort>,
    /// #17 `LanInstallController`.
    pub lan_install: Box<dyn LanInstallPort>,
    /// #18 `NetDeliveryController`.
    pub net_delivery: Box<dyn NetDeliveryPort>,
    /// #19 `allnet::AuthController`.
    pub allnet_auth: Box<dyn AuthPort>,
    /// #20 `allnet::AccountingController`.
    pub allnet_accounting: Box<dyn AccountingPort>,
    /// #21 `allnet::WiFiController`.
    pub allnet_wifi: Box<dyn WiFiPort>,
    /// #22 `allnet::AirController`.
    pub allnet_air: Box<dyn AirPort>,
    /// #23 `AimeController`.
    pub aime: Box<dyn AimePort>,
    /// #24 `EMoneyController`.
    pub emoney: Box<dyn EMoneyPort>,
    /// #25 `AimePayController`.
    pub aime_pay: Box<dyn AimePayPort>,
    /// #26 `abaas::LogController`.
    pub abaas_log: Box<dyn LogPort>,
    /// #27 `ApmController`.
    pub apm: Box<dyn ApmPort>,
}

impl fmt::Debug for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

impl Libam {
    /// Every facade of this libam: the handles share its state, as the facades of the original share the statically
    /// linked library.
    pub fn ports(&self) -> Ports {
        Ports {
            interface: self.interface(),
            config_loader: self.config_loader(),
            process: self.process(),
            common: self.common(),
            system_info: self.system_info(),
            error: self.error(),
            sequence: self.sequence(),
            jvs: self.jvs(),
            can: self.can(),
            usb_io: self.usb_io(),
            input: self.input(),
            output: self.output(),
            backup: self.backup(),
            board_io: self.board_io(),
            usb_device: self.usb_device(),
            app_image: self.app_image(),
            credit: self.credit(),
            network: self.network(),
            lan_install: self.lan_install(),
            net_delivery: self.net_delivery(),
            allnet_auth: self.auth(),
            allnet_accounting: self.accounting(),
            allnet_wifi: self.wifi(),
            allnet_air: self.air(),
            aime: self.aime(),
            emoney: self.emoney(),
            aime_pay: self.aime_pay(),
            abaas_log: self.log(),
            apm: self.apm(),
        }
    }
}
