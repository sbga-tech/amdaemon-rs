//! Deterministic doubles of the external interfaces, for tests (feature `mock`).
//!
//! One double per interface, named `Sim<Interface>`: a scripted or recording implementation whose clones
//! share state, so a test keeps one clone as the handle it scripts and inspects and hands the other to the
//! [`Backend`]. The IPC double is [`LoopbackPlatform`]: one in-process hub in which both ends of the connection find
//! each other's named objects. [`machine`] assembles a backend of them.
//!
//! Emulators of the specific devices and servers libam talks to (Aime readers, the coin selector, the VFD, the
//! keychip, the Aime DB server) reuse libam's protocol code and are libam's own `mock` module, which also assembles
//! these doubles into a healthy cabinet.

#[cfg(feature = "adapters")]
pub mod adapters;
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
#[cfg(feature = "lan")]
pub mod lan;
#[cfg(feature = "preload")]
pub mod preload;
#[cfg(feature = "registry")]
pub mod registry;
#[cfg(feature = "services")]
pub mod services;
#[cfg(feature = "system")]
pub mod system;
#[cfg(feature = "thinca")]
pub mod thinca;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "video")]
pub mod video;
#[cfg(feature = "wlan")]
pub mod wlan;

#[cfg(feature = "adapters")]
pub use adapters::SimAdapters;
#[cfg(feature = "clock")]
pub use clock::SimClock;
#[cfg(feature = "dns")]
pub use dns::SimDns;
#[cfg(feature = "fs")]
pub use fs::SimFs;
#[cfg(feature = "hid")]
pub use hid::SimHid;
#[cfg(feature = "http")]
pub use http::SimHttp;
#[cfg(feature = "hwm")]
pub use hwm::SimHwMonitor;
#[cfg(feature = "icmp")]
pub use icmp::SimIcmp;
#[cfg(feature = "ipc")]
pub use ipc::LoopbackPlatform;
#[cfg(feature = "lan")]
pub use lan::SimLan;
#[cfg(feature = "preload")]
pub use preload::SimPreloader;
#[cfg(feature = "registry")]
pub use registry::SimRegistry;
#[cfg(feature = "services")]
pub use services::{SimServiceState, SimServices};
#[cfg(feature = "system")]
pub use system::{SimSystem, SimSystemState};
#[cfg(feature = "thinca")]
pub use thinca::SimThinca;
#[cfg(feature = "tls")]
pub use tls::{Responder, Script, SimConnection, SimTls};
#[cfg(feature = "video")]
pub use video::SimVideoDriver;
#[cfg(feature = "wlan")]
pub use wlan::SimWlan;

#[cfg(any(feature = "clock", feature = "ipc", feature = "serial"))]
use std::rc::Rc;
#[cfg(any(feature = "adapters", feature = "aime_db", feature = "dns", feature = "icmp", feature = "lan"))]
use std::sync::Arc;

#[allow(unused_imports)]
use crate::{Backend, Unsupported};

/// A machine of doubles with nothing scripted, every cabinet drive below `root`: the simulated clock, an empty
/// registry, a fresh IPC hub, and [`Unsupported`] where the double is libam's emulator (keychip, COM ports, Aime DB).
/// A test replaces the fields it scripts.
#[allow(unused_variables)]
pub fn machine(root: impl Into<std::path::PathBuf>) -> Backend {
    Backend {
        #[cfg(feature = "clock")]
        clock: Rc::new(SimClock::new()),
        #[cfg(feature = "registry")]
        registry: Box::new(SimRegistry::new()),
        #[cfg(feature = "services")]
        services: Box::new(SimServices::new()),
        #[cfg(feature = "system")]
        system: Box::new(SimSystem::new()),
        #[cfg(feature = "fs")]
        fs: Box::new(SimFs::new(root.into())),
        #[cfg(feature = "preload")]
        preload: Box::new(SimPreloader::new()),
        #[cfg(feature = "ipc")]
        ipc: Rc::new(LoopbackPlatform::new()),
        #[cfg(feature = "http")]
        http: Box::new(SimHttp::new()),
        #[cfg(feature = "http")]
        abaas_http: Box::new(SimHttp::new()),
        #[cfg(feature = "tls")]
        tls: Box::new(SimTls::new()),
        #[cfg(feature = "dns")]
        dns: Arc::new(SimDns::new()),
        #[cfg(feature = "icmp")]
        icmp: Arc::new(SimIcmp::new()),
        #[cfg(feature = "adapters")]
        adapters: Arc::new(SimAdapters::new()),
        #[cfg(feature = "lan")]
        lan: Arc::new(SimLan::new()),
        #[cfg(feature = "wlan")]
        wlan: Box::new(SimWlan::default()),
        #[cfg(feature = "aime_db")]
        aime_db: Arc::new(Unsupported),
        #[cfg(feature = "keychip")]
        keychip: Box::new(Unsupported),
        #[cfg(feature = "hwm")]
        hwm: Box::new(SimHwMonitor::new()),
        #[cfg(feature = "hid")]
        hid: Box::new(SimHid::default().bus()),
        #[cfg(feature = "serial")]
        serial: Rc::new(Unsupported),
        #[cfg(feature = "video")]
        video: Box::new(SimVideoDriver::new()),
        #[cfg(feature = "thinca")]
        thinca: Box::new(SimThinca::new()),
    }
}
