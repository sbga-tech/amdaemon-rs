//! The per-feature controllers and the order the pump runs them in (`Manager::Impl`, `spec/client/core.md` §1.1,
//! §3.2).
//!
//! Each feature of the daemon that the game uses has one controller. A controller sees the session's roots only
//! during its stages ([`Io`]); facade calls between ticks work on the controller's own state and its owned
//! `ClientData` snapshot. The stages of one pump iteration are: every working controller's
//! [`Controller::before_exchange`], one exchange, every working controller's [`Controller::after_exchange`], then
//! controllers whose [`Controller::keeps_pumping`] is false leave the working list.
//!
//! [`controllers!`] declares the controllers once, in the registry order the original appends them on readiness.

use amdaemon_proto::schema::image::{ClientImage, ServerIoMirror, ServerMirror};

use crate::error::Error;

/// The roots a controller stage works on.
#[derive(Debug)]
pub(crate) struct Io<'a> {
    /// Received `ServerData`.
    pub server: &'a ServerMirror,
    /// Live `ClientData`.
    pub client: &'a mut ClientImage,
    /// Last accepted ServerIO body.
    pub server_io: &'a ServerIoMirror,
    /// Errors raised while the library runs on its own, drained by `Client::take_errors`.
    pub errors: &'a mut Vec<Error>,
    /// Set by the JVS and USBIO controllers when their device set changed (the Manager callback `0x563C90`): the
    /// pump resets and re-activates Input and Output right after the signalling controller's stage.
    pub devices_changed: &'a mut bool,
}

/// One controller's stages.
pub(crate) trait Controller {
    /// Readiness registered the controller: `first` when it was appended to the empty registry, `false` when the
    /// registry was already populated.
    fn activate(&mut self, io: &mut Io<'_>, first: bool);

    /// The daemon restarted (its boot clock changed): drop requests and per-session state.
    fn reset(&mut self, io: &mut Io<'_>);

    /// Before the exchange: promote queued requests and restore the owned `ClientData` snapshot.
    fn before_exchange(&mut self, io: &mut Io<'_>);

    /// After the exchange: complete requests and refresh what the controller derives from the roots.
    fn after_exchange(&mut self, io: &mut Io<'_>);

    /// The current pump must keep exchanging for this controller (work is outstanding that the caller waits
    /// for).
    fn keeps_pumping(&self, server: &ServerMirror) -> bool;
}

/// Declares every controller in registry order: the [`ControllerId`] enum, the [`Controllers`] struct with one
/// field per controller, [`REGISTRY_ORDER`] and the dynamic accessors the pump uses.
macro_rules! controllers {
    ($($id:ident => $field:ident: $ty:ty,)+) => {
        /// A controller of the registry.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub(crate) enum ControllerId {
            $($id,)+
        }

        /// The order readiness appends controllers to the registry (`0x563D00`).
        pub(crate) const REGISTRY_ORDER: &[ControllerId] = &[$(ControllerId::$id,)+];

        /// A set of controllers in registry order (the registry itself, or a pump's working list).
        pub(crate) type Registry = arrayvec::ArrayVec<ControllerId, { REGISTRY_ORDER.len() }>;

        /// Every controller of the client.
        #[derive(Debug)]
        pub(crate) struct Controllers {
            $(pub $field: $ty,)+
        }

        impl Controllers {
            /// Every controller in its initial state.
            pub fn new(setup: &$crate::controller::Setup<'_>) -> Self {
                Self { $($field: <$ty>::new(setup),)+ }
            }

            /// The controller `id`.
            pub fn get(&self, id: ControllerId) -> &dyn Controller {
                match id {
                    $(ControllerId::$id => &self.$field,)+
                }
            }

            /// The controller `id`, mutable.
            pub fn get_mut(&mut self, id: ControllerId) -> &mut dyn Controller {
                match id {
                    $(ControllerId::$id => &mut self.$field,)+
                }
            }
        }
    };
}

/// What a controller needs to construct itself.
#[derive(Debug)]
pub(crate) struct Setup<'a> {
    /// The transport's Backup object, taken by the Backup controller.
    pub backup: std::cell::RefCell<Option<Box<dyn amdaemon_proto::transport::BackupMemory>>>,
    /// The claimed relation index.
    pub relation_index: Option<u32>,
    /// State several controllers share.
    pub shared: &'a Shared,
}

/// State that several controllers read or write: the original's controllers hold references to each other (Input
/// and Output reach the BoardIO, JVS, CAN and USBIO controllers). A controller takes a clone of the cells it needs in
/// `new`.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    pub can_acks: std::rc::Rc<std::cell::RefCell<crate::can::AckCache>>,
}

controllers! {
    Process => process: crate::process::ProcessCtrl,
    Sequence => sequence: crate::sequence::SequenceCtrl,
    BoardIo => board_io: crate::board_io::BoardIoCtrl,
    UsbDevice => usb_device: crate::usb_device::UsbDeviceCtrl,
    Network => network: crate::network::NetworkCtrl,
    Accounting => accounting: crate::allnet::AccountingCtrl,
    Wifi => wifi: crate::allnet::WifiCtrl,
    Air => air: crate::allnet::AirCtrl,
    NetDelivery => net_delivery: crate::net_delivery::NetDeliveryCtrl,
    Aime => aime: crate::aime::AimeCtrl,
    AbaasLog => abaas_log: crate::abaas::AbaasLogCtrl,
    EMoney => emoney: crate::emoney::EMoneyCtrl,
    AimePay => aime_pay: crate::aime_pay::AimePayCtrl,
    Apm => apm: crate::apm::ApmCtrl,
    Jvs => jvs: crate::jvs::JvsCtrl,
    Can => can: crate::can::CanCtrl,
    UsbIo => usb_io: crate::usb_io::UsbIoCtrl,
    Input => input: crate::input::InputCtrl,
    Output => output: crate::output::OutputCtrl,
    Credit => credit: crate::credit::CreditCtrl,
    Error => error: crate::error_ctrl::ErrorCtrl,
    Backup => backup: crate::backup::BackupCtrl,
}
