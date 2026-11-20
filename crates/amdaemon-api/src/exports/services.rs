//! Service exports backed by the 2024 client protocol (`spec/client/services.md`).
//!
//! The six modules cover sequence/bookkeeping, errors, ALL.Net, network tests, delivery, and system/image/APM/
//! ABaaS. Object handles resolve live views at each access. The HOPS text keeps an independent buffer per test;
//! calculated option progress uses the original's single overwritten sum buffer. No service is simulated locally.

#[path = "services_allnet.rs"]
mod allnet;
#[path = "services_delivery.rs"]
mod delivery;
#[path = "services_error.rs"]
mod error;
#[path = "services_network.rs"]
mod network;
#[path = "services_sequence.rs"]
mod sequence;
#[path = "services_system.rs"]
mod system;
