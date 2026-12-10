//! The external interfaces of amdaemon, libam and the game-side library: how they talk to the processes, services,
//! DLLs and devices they do not manage themselves, as traits with one implementation per platform.
//!
//! # What belongs here
//!
//! Decide by state, not by system call: whether an answer depends on state the daemon does not own, not whether the
//! original makes a Win32 call for it. Every amdaemon-rs crate that reads such state (the daemon, libam, the game-side
//! library) reads it through here, enabling only the interfaces it uses; none keeps a private seam for one of them.
//!
//! 1. **A fixed function stays pure** in the crate that uses it, through a crate where one serves, even when the
//!    original computes it with a Win32 call: code page 932 text (`encoding_rs`), Windows path syntax, CRCs,
//!    calendar arithmetic, character classes. It is no interface here and needs no `cfg`.
//! 2. **An answer that depends on state the daemon does not own is an interface here.** The other side is outside
//!    the daemon:
//!    * **another process**: the game, whose modules the preloader pages in, and the named pipes, sections and
//!      mutexes both ends of the connection share;
//!    * **an operating-system service**: the registry the launcher writes, service control, reboot, the clocks and
//!      their zone and the clock and time-zone setters, the cabinet's storage volumes and how they resolve a path;
//!    * **the network**: HTTP, TLS, DNS, ICMP, the adapters, the LAN-install and Wi-Fi sockets, the Aime DB server;
//!    * **a device or its driver**: the keychip, the hardware monitor, the USB I/O boards, the COM-port devices;
//!    * **a vendor DLL**: the display DLL and `ThincaPayment.dll`.
//!
//!    On Windows the implementation reads that state the way the original does. Elsewhere it gives the nearest
//!    answer a cabinet would give, else [`Unsupported`]. Tests set the state through the `mock` doubles.
//! 3. **A call that mixes both is split**: the state comes from here, the rules stay pure. The exception is a call
//!    whose rules are operating-system behaviour themselves. [`Fs::full_path`] is `GetFullPathNameW` on Windows: the
//!    current and per-drive directories plus Windows' trailing-dot and device-name rules, which change between
//!    Windows versions. The whole query is the interface, and a pure model of it is the portable implementation.
//! 4. **The daemon's own machinery stays in its crates**, even when it calls the operating system: the main-loop
//!    clock, the log and its subscriber, the configuration, the hidden window and its message pump, the console, the
//!    fatal-condition policy and the single-instance guard (`amdaemon-server` holds their seams, `amdaemon-bin` their
//!    Win32 implementations). Where a test must control one, that crate keeps the seam and its double.
//! 5. **An import that hook stacks patch decides how the Windows implementation is written**, not where it lives:
//!    segatools pins the cabinet's time zone by patching `GetLocalTime`/`GetSystemTime`/`GetTimeZoneInformation` and
//!    redirects files through the file APIs, so the Windows code calls those imports rather than an equivalent (the
//!    clocks, `CopyFileW`).
//! 6. **That production cannot reach a code path off Windows is no reason to skip these rules**: tests and
//!    simulations reach it.
//!
//! Where a pure replacement accepts a gap against the original, the gap is documented at the replacement (the code
//! page 932 helpers in libam's `util`, the beacon item classification in libam's `network::deliver_beacon`).
//!
//! # Interfaces and features
//!
//! One file per interface: the trait, the value types of its signatures and its default implementation. The default
//! is portable: `std` or a cross-platform crate where one serves the interface on any operating system, otherwise
//! [`Unsupported`], the answers of a cabinet where that part is absent.
//!
//! Every interface is a Cargo feature of the same name, and nothing is on by default: a crate enables the interfaces
//! it uses, and only those, with their implementations, doubles and dependencies, are compiled. The game-side library
//! enables `clock` and `ipc`; libam everything else but `ipc`; `full` enables all of them.
//!
//! | file (feature) | interface | other side | default (any OS) | `windows` | `unix` (Linux, macOS) |
//! |---|---|---|---|---|---|
//! | `clock` | `Clock` | the OS: monotonic counters, wall clock, its zone, sleep | `NativeClock` (`std`, `quanta`, chrono); on wasm32 `Unsupported`, a clock that stands still, which a distro replaces | Win32 reads; the CRT's conversions modelled over `GetTimeZoneInformation` | - |
//! | `ipc` | `IpcPlatform` | the game process: named pipes, sections, mutexes, memory protection | `Unsupported`; `LoopbackPlatform` for both ends in one process | `WindowsIpcPlatform` | - |
//! | `random` | `Random` | the OS: random bytes (session keys, the Auth 2.0 fallback packet) | `OsRandom` (`getrandom`); `Unsupported` on `wasm32` | - | - |
//! | `registry` | `Registry` | the launcher and the platform: `HKLM` values and their named mutexes | `Unsupported` | `WindowsRegistry` | - |
//! | `services` | `ServiceControl` | Windows services: user control codes | `Unsupported` | `WindowsServices` | - |
//! | `system` | `SystemActions` | the OS: reboot, clock/zone setters, computer name, environment | `Unsupported` (environment from `std`) | `WindowsSystem` | `UnixSystem` (computer name) |
//! | `fs` | `Fs` | the cabinet's volumes: path mapping and resolution, share modes, system attribute, directory links | `NativeFs` | `WindowsFs` | - |
//! | `preload` | `Preloader` | the game process: page-in of its modules | `Unsupported` | `WindowsPreloader` | `LinuxPreloader` (Linux) |
//! | `http` | `HttpClient`, `CurlHttpClient` | network services: delivery HTTP(S), nonblocking ABaaS HTTP | `UreqHttp`, `CurlHttp` | - | - |
//! | `tls` | `TlsProvider` | ALL.Net: TLS sessions | `NativeTls` | - | - |
//! | `dns` | `Dns` | the system resolver: A lookups | `HickoryDns` | `WindowsDns` | - |
//! | `icmp` | `Icmp` | the network: one echo with TTL and timeout | `SurgePing` | `WindowsIcmp` | - |
//! | `adapters` | `Adapters` | the network adapters: enumeration, read-back, address configuration | `Unsupported` | `WindowsAdapters` | `UnixAdapters` (read-only) |
//! | `lan` | `LanNet` | other cabinets: LAN-install beacon socket and sync channel | `StdLanNet` | - | - |
//! | `wlan` | `WlanSocket` | the Wi-Fi unit: announcement socket | `UdpAnnounce` | - | - |
//! | `workers` | `Workers` | the OS: threads for the daemon's background work (network jobs, LAN install, DNS tickets, the exchange, the Aime DB jobs) | `Threads`; `Unsupported` on `wasm32` | - | - |
//! | `aime_db` | `AimeDbTransport` | the Aime DB server: resolution and connections | `TcpTransport` | - | - |
//! | `keychip` | `KeychipDriver` | the keychip driver and its registry store | `Unsupported` | `WindowsKeychip` | - |
//! | `hwm` | `HwMonitor` | the hardware monitor driver | `Unsupported` | `WindowsHwMonitor` | - |
//! | `hid` | `HidBus` | the USB I/O boards on HID | `Unsupported` (no boards) | `WindowsHid` | `UnixHid` |
//! | `serial` | `SerialPorts` | the COM-port devices: Aime readers, coin selector, VFD | `SerialportPorts` | - | - |
//! | `video` | `VideoDriver` | the vendor display DLL | `Unsupported` | `WindowsVideoDriver` | - |
//! | `thinca` | `ThincaSdk` | `ThincaPayment.dll` | `Unsupported` | `WindowsThinca` | - |
//!
//! [`Backend`] holds one public field per enabled interface of the machine; it is `#[non_exhaustive]` because the
//! fields depend on the features, so it is built from [`Backend::default`] (or `mock::machine`) and fields are
//! replaced. [`Backend::default`] picks every field at compile time, in that one place: the platform's own
//! implementation where the target has one, else the portable one, else [`Unsupported`]. Where a crate needs one
//! interface without a whole backend, the interface's `native()` is that same selection. The IPC objects are no
//! field: the hosts of the two ends of a connection pass matching ones to its transport ([`ipc::native`], or one
//! [`ipc::LoopbackPlatform`] when both ends share a process).
//!
//! # Platform folders
//!
//! Platform code lives only in its folder, one file per interface it implements, with the interface file's name. The
//! folders are private: nothing above this crate can name a platform, so [`Backend::default`] and the portable entry
//! points are the only places that select one.
//!
//! * `windows` (`cfg(windows)`): the cabinet. Every `unsafe` of the backend lives here, besides TLS's narrow OpenSSL
//!   ownership/time adapter.
//! * `unix` (`cfg(unix)`): Linux and macOS machines.
//! * `linux` (`cfg(target_os = "linux")`): the Linux-only parts.
//! * `macos` (`cfg(target_os = "macos")`): macOS details of a portable implementation (the TLS trust roots).
//! * `mock` (feature `mock`): deterministic doubles of every enabled interface, for tests, and `mock::machine`, a
//!   backend of them. Emulators of the specific devices and servers libam talks to (they reuse libam's protocol
//!   code) are libam's own `mock` module.
//!
//! A portable implementation that needs an OS detail calls into the folder from one `cfg`-selected site (the TLS
//! trust roots, `NativeFs`'s open flags, the clocks, the COM-port setup). This crate holds the only `cfg(windows)`
//! of the external interfaces; code above it takes the traits and the portable entry points.
//!
//! # Another platform or environment
//!
//! An implementation for another platform or environment is ordinary code in any crate: implement the interfaces it
//! can serve and put them into a [`Backend`], starting from [`Backend::default`]:
//!
//! ```no_run
//! # #[cfg(feature = "serial")] {
//! # use backend::Backend;
//! # use backend::serial::SerialportPorts;
//! let mut backend = Backend::default();
//! backend.serial = std::rc::Rc::new(SerialportPorts::named(|com| format!("/dev/ttyS{}", com - 1)));
//! // backend.keychip = Box::new(MyKeychip::connect(..)); and so on for every part the machine has.
//! # }
//! ```

#![deny(unsafe_code)]

#[cfg(feature = "adapters")]
pub mod adapters;
#[cfg(feature = "aime_db")]
pub mod aime_db;
#[cfg(feature = "clock")]
pub mod clock;
#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "hid")]
pub mod hid;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "hwm")]
pub mod hwm;
#[cfg(feature = "icmp")]
pub mod icmp;
#[cfg(feature = "ipc")]
pub mod ipc;
#[cfg(feature = "keychip")]
pub mod keychip;
#[cfg(feature = "lan")]
pub mod lan;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(test, feature = "mock"))]
pub mod mock;
#[cfg(feature = "preload")]
pub mod preload;
#[cfg(feature = "random")]
pub mod random;
#[cfg(feature = "registry")]
pub mod registry;
#[cfg(feature = "serial")]
pub mod serial;
#[cfg(feature = "services")]
pub mod services;
#[cfg(feature = "system")]
pub mod system;
#[cfg(feature = "thinca")]
pub mod thinca;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(unix)]
mod unix;
#[cfg(feature = "video")]
pub mod video;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(feature = "wlan")]
pub mod wlan;
#[cfg(feature = "workers")]
pub mod workers;

#[cfg(any(feature = "clock", feature = "serial"))]
use std::rc::Rc;
#[cfg(any(
    feature = "adapters",
    feature = "aime_db",
    feature = "dns",
    feature = "icmp",
    feature = "lan",
    feature = "random",
    feature = "workers"
))]
use std::sync::Arc;

#[cfg(feature = "adapters")]
pub use adapters::{AdapterConfig, AdapterError, AdapterId, Adapters, DhcpApply, InterfaceKind, Nic};
#[cfg(feature = "aime_db")]
pub use aime_db::{AimeDbStream, AimeDbTransport, ServerAddr};
#[cfg(feature = "clock")]
pub use clock::{Clock, ClockReading, WallTime};
#[cfg(feature = "dns")]
pub use dns::Dns;
#[cfg(feature = "fs")]
pub use fs::Fs;
#[cfg(feature = "hid")]
pub use hid::{HidBoard, HidBus, HidDevice, HidError};
#[cfg(feature = "http")]
pub use http::{
    CurlHttpClient, CurlOptions, CurlRequest, HttpClient, HttpError, HttpRequest, HttpResponse, HttpTransfer, LowSpeed,
    Method, ProxyPolicy,
};
#[cfg(feature = "hwm")]
pub use hwm::{HwMonitor, HwmError};
#[cfg(feature = "icmp")]
pub use icmp::{EchoReply, EchoStatus, Icmp, IcmpError};
#[cfg(feature = "ipc")]
pub use ipc::IpcPlatform;
#[cfg(feature = "keychip")]
pub use keychip::KeychipDriver;
#[cfg(feature = "lan")]
pub use lan::{Datagram, LanNet, SyncListener};
#[cfg(feature = "preload")]
pub use preload::{PreloadError, Preloader};
#[cfg(feature = "random")]
pub use random::{Random, RandomError};
#[cfg(feature = "registry")]
pub use registry::{
    KeyMode, RawRegValue, RegValue, Registry, RegistryAccess, RegistryError, RegistryGuard, RegistryOptions,
    RegistryValueGuard,
};
#[cfg(feature = "serial")]
pub use serial::{
    DataBits, FlowControl, Parity, RtsControl, SerialPort, SerialPorts, SerialProfile, SerialSettings, StopBits,
};
#[cfg(feature = "services")]
pub use services::{ServiceControl, ServiceError};
#[cfg(feature = "system")]
pub use system::{
    ComputerName, PrivilegeError, PrivilegeStage, RebootError, SystemActions, SystemError, TimeZoneInformation,
    TransitionRule,
};
#[cfg(feature = "thinca")]
pub use thinca::ThincaSdk;
#[cfg(feature = "tls")]
pub use tls::{AllnetTls, TlsError, TlsProvider};
#[cfg(feature = "video")]
pub use video::{DisplayMode, DisplayRequest, VideoDriver, VideoError, VideoSession};
#[cfg(feature = "wlan")]
pub use wlan::WlanSocket;
#[cfg(all(feature = "workers", not(target_arch = "wasm32")))]
pub use workers::Threads;
#[cfg(feature = "workers")]
pub use workers::{Handle, Step, Task, Turn, Worker, Workers};

/// The external interfaces of the machine, one public field per enabled interface but `ipc`.
#[non_exhaustive]
pub struct Backend {
    // Operating system.
    /// The clocks: monotonic counters, wall clock, its zone, sleep.
    #[cfg(feature = "clock")]
    pub clock: Rc<dyn Clock>,
    /// `HKLM` registry.
    #[cfg(feature = "registry")]
    pub registry: Box<dyn Registry>,
    /// Windows service control.
    #[cfg(feature = "services")]
    pub services: Box<dyn ServiceControl>,
    /// Reboot, clock and time-zone setters, computer name.
    #[cfg(feature = "system")]
    pub system: Box<dyn SystemActions>,
    /// Cabinet path to host path mapping, sharing modes, system attribute and directory links.
    #[cfg(feature = "fs")]
    pub fs: Box<dyn Fs>,
    /// The page-in worker behind `CommonPort::preload`.
    #[cfg(feature = "preload")]
    pub preload: Box<dyn Preloader>,

    #[cfg(feature = "random")]
    pub random: Arc<dyn Random>,

    #[cfg(feature = "workers")]
    pub workers: Arc<dyn Workers>,

    // Network.
    /// Blocking HTTP client.
    #[cfg(feature = "http")]
    pub http: Box<dyn HttpClient>,
    /// Nonblocking HTTP-only ABaaS transport with curl's proxy, timeout and rate policies.
    #[cfg(feature = "http")]
    pub abaas_http: Box<dyn CurlHttpClient>,
    /// The TLS client of alAuth, alAbEx and the accounting reporter.
    #[cfg(feature = "tls")]
    pub tls: Box<dyn TlsProvider>,
    /// A lookup of the system DNS configuration.
    #[cfg(feature = "dns")]
    pub dns: Arc<dyn Dns>,
    /// ICMP echo for the traceroute probes.
    #[cfg(feature = "icmp")]
    pub icmp: Arc<dyn Icmp>,
    /// Adapter enumeration, read-back and address configuration.
    #[cfg(feature = "adapters")]
    pub adapters: Arc<dyn Adapters>,
    /// LAN transports shared by independently scheduled catcher/server role workers.
    #[cfg(feature = "lan")]
    pub lan: Arc<dyn LanNet>,
    /// The Wi-Fi unit announcement socket.
    #[cfg(feature = "wlan")]
    pub wlan: Box<dyn WlanSocket>,
    /// The Aime DB transport.
    #[cfg(feature = "aime_db")]
    pub aime_db: Arc<dyn AimeDbTransport>,

    // Devices.
    /// The keychip driver `\??\FddDriver` and the registry store behind the `amy` request pipeline.
    #[cfg(feature = "keychip")]
    pub keychip: Box<dyn KeychipDriver>,
    /// The hardware monitor driver (`sghwmonitor`).
    #[cfg(feature = "hwm")]
    pub hwm: Box<dyn HwMonitor>,
    /// The HID bus the USB I/O boards sit on.
    #[cfg(feature = "hid")]
    pub hid: Box<dyn HidBus>,
    /// The COM ports: Aime readers, the AS-6DB coin selector and the VFD.
    #[cfg(feature = "serial")]
    pub serial: Rc<dyn SerialPorts>,

    // Vendor DLLs.
    /// The vendor video DLL (`amVideo`).
    #[cfg(feature = "video")]
    pub video: Box<dyn VideoDriver>,
    /// `ThincaPayment.dll` as the e-money module sees it.
    #[cfg(feature = "thinca")]
    pub thinca: Box<dyn ThincaSdk>,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend").finish_non_exhaustive()
    }
}

/// Every interface's implementation for the target being compiled, chosen here and only here. Each field takes the
/// first that exists for the target: the platform's own (`windows`, `unix`, `linux`), else the portable one (`std`
/// or a cross-platform crate), else [`Unsupported`]. The `cfg`s of a field cover every target exactly once; a gap or
/// an overlap is a missing or duplicated field, which the compiler rejects for the target being built.
///
/// On Windows with `thinca` this links `ThincaPayment.dll` as a load-time import, like the original: a Windows binary
/// that builds the default backend needs the DLL even with e-money disabled.
impl Default for Backend {
    fn default() -> Self {
        Self {
            #[cfg(feature = "clock")]
            clock: clock::native(),

            #[cfg(all(feature = "registry", windows))]
            registry: Box::new(windows::registry::WindowsRegistry),
            #[cfg(all(feature = "registry", not(windows)))]
            registry: Box::new(Unsupported),

            #[cfg(all(feature = "services", windows))]
            services: Box::new(windows::services::WindowsServices),
            #[cfg(all(feature = "services", not(windows)))]
            services: Box::new(Unsupported),

            #[cfg(all(feature = "system", windows))]
            system: Box::new(windows::system::WindowsSystem::default()),
            #[cfg(all(feature = "system", unix))]
            system: Box::new(unix::system::UnixSystem),
            #[cfg(all(feature = "system", not(any(windows, unix))))]
            system: Box::new(Unsupported),

            #[cfg(all(feature = "fs", windows))]
            fs: Box::new(windows::fs::WindowsFs::default()),
            #[cfg(all(feature = "fs", not(windows)))]
            fs: Box::new(fs::NativeFs),

            #[cfg(all(feature = "preload", windows))]
            preload: Box::new(windows::preload::WindowsPreloader),
            #[cfg(all(feature = "preload", target_os = "linux"))]
            preload: Box::new(linux::preload::LinuxPreloader),
            #[cfg(all(feature = "preload", not(any(windows, target_os = "linux"))))]
            preload: Box::new(Unsupported),

            #[cfg(feature = "random")]
            random: random::builtin(),

            #[cfg(feature = "workers")]
            workers: workers::builtin(),

            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            http: Box::new(http::UreqHttp::new()),
            #[cfg(all(feature = "http", not(target_arch = "wasm32")))]
            abaas_http: Box::new(http::CurlHttp),
            #[cfg(all(feature = "http", target_arch = "wasm32"))]
            http: Box::new(Unsupported),
            #[cfg(all(feature = "http", target_arch = "wasm32"))]
            abaas_http: Box::new(Unsupported),
            #[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
            tls: Box::new(tls::NativeTls::default()),
            #[cfg(all(feature = "tls", target_arch = "wasm32"))]
            tls: Box::new(Unsupported),

            #[cfg(all(feature = "dns", windows))]
            dns: Arc::new(windows::dns::WindowsDns),
            #[cfg(all(feature = "dns", not(any(windows, target_arch = "wasm32"))))]
            dns: Arc::new(dns::HickoryDns),
            #[cfg(all(feature = "dns", target_arch = "wasm32"))]
            dns: Arc::new(Unsupported),

            #[cfg(all(feature = "icmp", windows))]
            icmp: Arc::new(windows::icmp::WindowsIcmp),
            #[cfg(all(feature = "icmp", not(any(windows, target_arch = "wasm32"))))]
            icmp: Arc::new(icmp::SurgePing),
            #[cfg(all(feature = "icmp", target_arch = "wasm32"))]
            icmp: Arc::new(Unsupported),

            #[cfg(all(feature = "adapters", windows))]
            adapters: Arc::new(windows::adapters::WindowsAdapters),
            #[cfg(all(feature = "adapters", unix))]
            adapters: Arc::new(unix::adapters::UnixAdapters),
            #[cfg(all(feature = "adapters", not(any(windows, unix))))]
            adapters: Arc::new(Unsupported),

            #[cfg(all(feature = "lan", not(target_arch = "wasm32")))]
            lan: Arc::new(lan::StdLanNet::real()),
            #[cfg(all(feature = "lan", target_arch = "wasm32"))]
            lan: Arc::new(Unsupported),
            #[cfg(all(feature = "wlan", not(target_arch = "wasm32")))]
            wlan: Box::new(wlan::UdpAnnounce::default()),
            #[cfg(all(feature = "wlan", target_arch = "wasm32"))]
            wlan: Box::new(Unsupported),
            #[cfg(all(feature = "aime_db", not(target_arch = "wasm32")))]
            aime_db: Arc::new(aime_db::TcpTransport::new()),
            #[cfg(all(feature = "aime_db", target_arch = "wasm32"))]
            aime_db: Arc::new(Unsupported),

            #[cfg(all(feature = "keychip", windows))]
            keychip: Box::new(windows::keychip::WindowsKeychip::new()),
            #[cfg(all(feature = "keychip", not(windows)))]
            keychip: Box::new(Unsupported),

            #[cfg(all(feature = "hwm", windows))]
            hwm: Box::new(windows::hwm::WindowsHwMonitor::new()),
            #[cfg(all(feature = "hwm", not(windows)))]
            hwm: Box::new(Unsupported),

            #[cfg(all(feature = "hid", windows))]
            hid: Box::new(windows::hid::WindowsHid::new()),
            #[cfg(all(feature = "hid", any(target_os = "linux", target_os = "macos")))]
            hid: Box::new(unix::hid::UnixHid::default()),
            #[cfg(all(feature = "hid", not(any(windows, target_os = "linux", target_os = "macos"))))]
            hid: Box::new(Unsupported),

            #[cfg(all(feature = "serial", not(target_arch = "wasm32")))]
            serial: Rc::new(serial::SerialportPorts::new()),
            #[cfg(all(feature = "serial", target_arch = "wasm32"))]
            serial: Rc::new(Unsupported),

            #[cfg(all(feature = "video", windows))]
            video: Box::new(windows::video::WindowsVideoDriver),
            #[cfg(all(feature = "video", not(windows)))]
            video: Box::new(Unsupported),

            #[cfg(all(feature = "thinca", windows))]
            thinca: Box::new(windows::thinca::WindowsThinca::default()),
            #[cfg(all(feature = "thinca", not(windows)))]
            thinca: Box::new(Unsupported),
        }
    }
}

/// The answers of a cabinet where a part is absent: the last fallback of [`Backend::default`].
///
/// A machine without the SEGA registry keys, keychip and hardware-monitor drivers, USB I/O boards or adapter
/// enumeration still runs libam: requests fail at their observable boundaries. The mandatory vendor Thinca DLL and
/// imports are different: on Windows the default backend requires them before process entry.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unsupported;
