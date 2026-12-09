//! The shared state behind every handle, and the [`Libam`] handle factory.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use backend::Backend;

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
use crate::core::Core;
use crate::credit::CreditPort;
use crate::emoney::EMoneyPort;
use crate::error::ErrorPort;
use crate::interface::AmInterface;
use crate::jvs::{InputPort, JvsNodePort, JvsPort, OutputPort};
use crate::network::{LanInstallPort, NetDeliveryPort, NetworkPort};
use crate::nvram::BackupPort;
use crate::platform::{CommonPort, ProcessPort, SystemInfoPort};
use crate::result::{AmError, AmResult};
use crate::sequence::SequencePort;
use crate::usbio::{BoardIoPort, UsbDevicePort, UsbIoPort};

/// The libam state every handle points at.
#[derive(Clone)]
pub struct Shared(Rc<RefCell<Core>>);

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shared(libam)")
    }
}

impl Shared {
    /// Runs `f` with exclusive access to the state.
    pub fn with<R>(&self, f: impl FnOnce(&mut Core) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }

    /// Runs `f` with shared access to the state.
    pub fn read<R>(&self, f: impl FnOnce(&Core) -> R) -> R {
        f(&self.0.borrow())
    }

    /// The facade accessor check every handle method starts with (`0x140218C10` and siblings): `Err` with
    /// result code 2 ("amw is uninitialized") while libam is not initialised.
    pub fn guard(&self) -> AmResult<()> {
        if self.read(|core| core.exists) {
            Ok(())
        } else {
            Err(AmError::with_message(AmError::NOT_INITIALIZED, "amw is uninitialized"))
        }
    }
}

/// The file loader shares the cabinet's backend without keeping a RefCell borrow across a callback.
struct ConfigFs(Shared);

impl backend::Fs for ConfigFs {
    fn map(&self, path: &str) -> std::path::PathBuf {
        self.0.read(|core| core.backend.fs.map(path))
    }

    fn full_path(&self, path: &str) -> String {
        self.0.read(|core| core.backend.fs.full_path(path))
    }

    fn open(&self, path: &std::path::Path, options: backend::fs::FileOpen) -> std::io::Result<backend::fs::File> {
        self.0.read(|core| core.backend.fs.open(path, options))
    }

    fn metadata(&self, path: &std::path::Path) -> std::io::Result<backend::fs::Metadata> {
        self.0.read(|core| core.backend.fs.metadata(path))
    }

    fn attributes(&self, path: &std::path::Path) -> std::io::Result<backend::fs::Metadata> {
        self.0.read(|core| core.backend.fs.attributes(path))
    }

    fn link_metadata(&self, path: &std::path::Path) -> std::io::Result<backend::fs::Metadata> {
        self.0.read(|core| core.backend.fs.link_metadata(path))
    }

    fn create_dir(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.create_dir(path))
    }

    fn create_dir_all(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.create_dir_all(path))
    }

    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<backend::fs::ReadDir> {
        self.0.read(|core| core.backend.fs.read_dir(path))
    }

    fn remove_file(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.remove_file(path))
    }

    fn remove_dir(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.remove_dir(path))
    }

    fn remove_dir_all(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.remove_dir_all(path))
    }

    fn rename(&self, from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.rename(from, to))
    }

    fn copy(&self, from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.copy(from, to))
    }

    fn create_dir_link(&self, target: &std::path::Path, link: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.create_dir_link(target, link))
    }

    fn remove_dir_link(&self, link: &std::path::Path) -> std::io::Result<()> {
        self.0.read(|core| core.backend.fs.remove_dir_link(link))
    }
}

/// The one shared libam. Every handle it returns shares the same state.
#[derive(Debug, Clone)]
pub struct Libam {
    shared: Shared,
}

impl Libam {
    /// A libam that has not been initialised yet, on the given external interfaces.
    pub fn new(backend: Backend) -> Self {
        Self { shared: Shared(Rc::new(RefCell::new(Core::new(backend)))) }
    }

    /// `am::Interface`.
    pub fn interface(&self) -> Box<dyn AmInterface> {
        Box::new(crate::interface::InterfaceHandle(self.shared.clone()))
    }

    /// The configuration loader behind the cabinet-type callback.
    pub fn config_loader(&self) -> Box<dyn ConfigLoader> {
        Box::new(crate::config::FileConfigLoader::new(Box::new(ConfigFs(self.shared.clone()))))
    }

    /// `ErrorPort`.
    pub fn error(&self) -> Box<dyn ErrorPort> {
        Box::new(crate::error::ErrorHandle(self.shared.clone()))
    }

    /// `SequencePort`.
    pub fn sequence(&self) -> Box<dyn SequencePort> {
        Box::new(crate::sequence::SequenceHandle(self.shared.clone()))
    }

    /// `SystemInfoPort`.
    pub fn system_info(&self) -> Box<dyn SystemInfoPort> {
        Box::new(crate::platform::SystemInfoHandle(self.shared.clone()))
    }

    /// `ProcessPort`.
    pub fn process(&self) -> Box<dyn ProcessPort> {
        Box::new(crate::platform::ProcessHandle(self.shared.clone()))
    }

    /// `CommonPort`.
    pub fn common(&self) -> Box<dyn CommonPort> {
        Box::new(crate::platform::CommonHandle(self.shared.clone()))
    }

    /// `UsbIoPort`.
    pub fn usb_io(&self) -> Box<dyn UsbIoPort> {
        Box::new(crate::usbio::UsbIoHandle(self.shared.clone()))
    }

    /// `BoardIoPort`.
    pub fn board_io(&self) -> Box<dyn BoardIoPort> {
        Box::new(crate::usbio::BoardIoHandle(self.shared.clone()))
    }

    /// `UsbDevicePort`.
    pub fn usb_device(&self) -> Box<dyn UsbDevicePort> {
        Box::new(crate::usbio::UsbDeviceHandle(self.shared.clone()))
    }

    /// `JvsPort`.
    pub fn jvs(&self) -> Box<dyn JvsPort> {
        Box::new(crate::jvs::JvsHandle(self.shared.clone()))
    }

    /// `JvsNodePort`.
    pub fn jvs_node(&self) -> Box<dyn JvsNodePort> {
        Box::new(crate::jvs::JvsNodeHandle(self.shared.clone()))
    }

    /// `InputPort`.
    pub fn input(&self) -> Box<dyn InputPort> {
        Box::new(crate::jvs::JvsNodeHandle(self.shared.clone()))
    }

    /// `OutputPort`.
    pub fn output(&self) -> Box<dyn OutputPort> {
        Box::new(crate::jvs::JvsNodeHandle(self.shared.clone()))
    }

    /// `CanPort`.
    pub fn can(&self) -> Box<dyn CanPort> {
        Box::new(crate::can::CanHandle(self.shared.clone()))
    }

    /// `CreditPort`.
    pub fn credit(&self) -> Box<dyn CreditPort> {
        Box::new(crate::credit::CreditHandle(self.shared.clone()))
    }

    /// `BackupPort`.
    pub fn backup(&self) -> Box<dyn BackupPort> {
        Box::new(crate::nvram::BackupHandle(self.shared.clone()))
    }

    /// `AppImagePort`.
    pub fn app_image(&self) -> Box<dyn AppImagePort> {
        Box::new(crate::appimage::AppImageHandle(self.shared.clone()))
    }

    /// `ApmPort`.
    pub fn apm(&self) -> Box<dyn ApmPort> {
        Box::new(crate::apm::ApmHandle(self.shared.clone()))
    }

    /// `LogPort` (ABaaS log).
    pub fn log(&self) -> Box<dyn LogPort> {
        Box::new(crate::abaas::LogHandle(self.shared.clone()))
    }

    /// `AuthPort`.
    pub fn auth(&self) -> Box<dyn AuthPort> {
        Box::new(crate::allnet::AuthHandle(self.shared.clone()))
    }

    /// `AccountingPort`.
    pub fn accounting(&self) -> Box<dyn AccountingPort> {
        Box::new(crate::allnet::AccountingHandle(self.shared.clone()))
    }

    /// `AirPort`.
    pub fn air(&self) -> Box<dyn AirPort> {
        Box::new(crate::allnet::AirHandle)
    }

    /// `WiFiPort`.
    pub fn wifi(&self) -> Box<dyn WiFiPort> {
        Box::new(crate::allnet::WifiHandle(self.shared.clone()))
    }

    /// `NetworkPort`.
    pub fn network(&self) -> Box<dyn NetworkPort> {
        Box::new(crate::network::NetworkHandle(self.shared.clone()))
    }

    /// `LanInstallPort`.
    pub fn lan_install(&self) -> Box<dyn LanInstallPort> {
        Box::new(crate::network::LanInstallHandle(self.shared.clone()))
    }

    /// `NetDeliveryPort`.
    pub fn net_delivery(&self) -> Box<dyn NetDeliveryPort> {
        Box::new(crate::network::NetDeliveryHandle(self.shared.clone()))
    }

    /// `AimePort`.
    pub fn aime(&self) -> Box<dyn AimePort> {
        Box::new(crate::aime::AimeHandle(self.shared.clone()))
    }

    /// `EMoneyPort`.
    pub fn emoney(&self) -> Box<dyn EMoneyPort> {
        Box::new(crate::emoney::EMoneyHandle(self.shared.clone()))
    }

    /// `AimePayPort`.
    pub fn aime_pay(&self) -> Box<dyn AimePayPort> {
        Box::new(crate::aimepay::AimePayHandle(self.shared.clone()))
    }
}
