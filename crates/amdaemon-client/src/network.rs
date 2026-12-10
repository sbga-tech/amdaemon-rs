//! Network properties and network-test requests (`spec/client/services.md` §7).
//!
//! The ten-item table is the 2024 table, including ALL.Net Air; the later DLL's nine-item limit is not imported.
//! Status convenience behavior is inferred from the cited DLL bodies where the target's wrappers were missing.

use std::net::Ipv4Addr;
use std::time::Instant;

use amdaemon_proto::schema::image::ServerMirror;
use amdaemon_proto::schema::network::{ClientNetwork, ServerPropertyRef, ServerTestItemRef, ServerTestRef};
use widestring::{U16CStr, U16String, u16cstr};

use crate::controller::{Controller, ControllerId, Io, Setup};
use crate::received::received;
use crate::request::Executor;
use crate::snapshot::{BlockSnapshot, client_snapshot, snapshot_mut, snapshot_ref};
use crate::{Client, Error, ErrorInfo};

pub use amdaemon_proto::schema::network::{NetworkTestResult, NetworkTestState};

/// Network-test checker, in target enum order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NetworkTestItem {
    /// IP address.
    IpAddress = 0,
    /// Gateway.
    Gateway = 1,
    /// LAN DNS.
    DnsLan = 2,
    /// Hop count.
    Hops = 3,
    /// Line type.
    LineType = 4,
    /// ALL.Net authentication.
    AllnetAuthentication = 5,
    /// Aime.
    Aime = 6,
    /// Electronic money.
    EMoney = 7,
    /// AimePay.
    AimePay = 8,
    /// ALL.Net Air (present in 2024).
    AllnetAir = 9,
}
impl NetworkTestItem {
    /// Exact English target table (`0x177E760`).
    pub fn as_str(self) -> &'static U16CStr {
        [
            u16cstr!("IP ADDRESS"),
            u16cstr!("GATEWAY"),
            u16cstr!("DNS(LAN)"),
            u16cstr!("HOPS"),
            u16cstr!("LINE TYPE"),
            u16cstr!("ALL.Net AUTHENTICATION"),
            u16cstr!("Aime"),
            u16cstr!("E-MONEY"),
            u16cstr!("AimePay"),
            u16cstr!("ALL.Net Air"),
        ][self as usize]
    }
}
impl TryFrom<u32> for NetworkTestItem {
    type Error = Error;
    fn try_from(value: u32) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::IpAddress),
            1 => Ok(Self::Gateway),
            2 => Ok(Self::DnsLan),
            3 => Ok(Self::Hops),
            4 => Ok(Self::LineType),
            5 => Ok(Self::AllnetAuthentication),
            6 => Ok(Self::Aime),
            7 => Ok(Self::EMoney),
            8 => Ok(Self::AimePay),
            9 => Ok(Self::AllnetAir),
            _ => Err(Error::logic("network test item is out of range")),
        }
    }
}

#[derive(Debug)]
pub(crate) struct NetworkCtrl {
    snapshot: BlockSnapshot,
    executor: Executor<()>,
    blink_epoch: Instant,
    blink_visible: bool,
}
impl NetworkCtrl {
    pub fn new(_: &Setup<'_>) -> Self {
        Self {
            snapshot: client_snapshot!(ClientNetwork @ 0x1888),
            executor: Executor::default(),
            blink_epoch: Instant::now(),
            blink_visible: true,
        }
    }
    fn generation(&self) -> u32 {
        snapshot_ref!(ClientNetwork, self.snapshot).generation()
    }
}
impl Controller for NetworkCtrl {
    fn activate(&mut self, io: &mut Io<'_>, first: bool) {
        if first {
            self.snapshot.refresh(io.client);
        }
    }
    fn reset(&mut self, io: &mut Io<'_>) {
        self.snapshot.refresh(io.client);
        self.executor.reset();
        let mut block = snapshot_mut!(ClientNetwork, self.snapshot);
        block.generation_mut().set(0).expect("integer field");
        block.task_mut().set(0).expect("integer field");
        self.blink_epoch = Instant::now();
        self.blink_visible = true;
    }
    fn before_exchange(&mut self, io: &mut Io<'_>) {
        if let Some(sent) =
            self.executor.try_send(self.generation(), received!(io.server, network).response().generation())
        {
            let mut block = snapshot_mut!(ClientNetwork, self.snapshot);
            block.generation_mut().set(sent.generation).expect("integer field");
            block.task_mut().set(sent.request.task).expect("integer field");
        }
        self.snapshot.restore(io.client);
    }
    fn after_exchange(&mut self, io: &mut Io<'_>) {
        let response = received!(io.server, network).response();
        self.executor.try_complete(self.generation(), response.generation(), response.succeeded());
        // Target timer initialization 0x59AEE0 selects 500 ms. Only post-exchange advances its visible phase.
        self.blink_visible = (self.blink_epoch.elapsed().as_millis() / 500).is_multiple_of(2);
    }
    fn keeps_pumping(&self, server: &ServerMirror) -> bool {
        self.executor.is_busy(self.generation(), received!(server, network).response().generation())
    }
}

/// Network control facade.
#[derive(Debug)]
pub struct Network<'a> {
    client: &'a mut Client,
}
impl Client {
    /// Network properties, connectivity and test control.
    pub fn network(&mut self) -> Network<'_> {
        Network { client: self }
    }
}
impl Network<'_> {
    /// Published network availability.
    pub fn is_available(&self) -> bool {
        received!(self.client.server(), network).available()
    }
    /// LAN status.
    pub fn is_lan_available(&self) -> bool {
        received!(self.client.server(), network).lan_available()
    }
    /// Location-LAN status. Direct-read inference from the DLL facade.
    pub fn is_location_lan_available(&self) -> bool {
        received!(self.client.server(), network).location_lan_available()
    }
    /// WAN status. Direct-read inference from the DLL facade.
    pub fn is_wan_available(&self) -> bool {
        received!(self.client.server(), network).wan_available()
    }
    pub fn location_address_raw(&self) -> u32 {
        received!(self.client.server(), network).location_address()
    }
    pub fn location_address(&self) -> Ipv4Addr {
        Ipv4Addr::from(received!(self.client.server(), network).location_address().to_le_bytes())
    }
    pub fn linkup_speed(&self) -> u64 {
        received!(self.client.server(), network).linkup_speed()
    }
    /// Published active property.
    pub fn property(&self) -> NetworkProperty<'_> {
        NetworkProperty { data: received!(self.client.server(), network).property() }
    }
    /// Ordinary test. Each accessor resolves the selected live test rather than copying it.
    pub fn test_info(&self) -> NetworkTestInfo<'_> {
        NetworkTestInfo { client: self.client, power_on: false }
    }
    /// Power-on test.
    pub fn power_on_test_info(&self) -> NetworkTestInfo<'_> {
        NetworkTestInfo { client: self.client, power_on: true }
    }
    /// Whether the configured network is available and Sequence is in test mode.
    /// Target Manager callback `0x562A80` forwards to SequenceCtrl `0x596230` (the published test byte).
    pub fn can_start_test(&self) -> bool {
        self.is_available() && received!(self.client.server(), sequence).test()
    }
    /// Submit TestStart and wait for its acceptance response, not for all checkers to finish.
    /// Target thunk `0x440791` resolves to blocking wrapper `0x59A9D0`.
    /// Not-ready returning-hook fallback: false.
    pub fn start_test(&mut self) -> bool {
        crate::error::or(self.try_start_test(), false)
    }

    fn try_start_test(&mut self) -> Result<bool, Error> {
        if !self.can_start_test() {
            return Ok(false);
        }
        let state = self.client.controllers.network.executor.enqueue(0, ());
        self.client.execute_blocking(ControllerId::Network, state, |c| &mut c.network.executor)
    }
}

/// Received network property; address words retain their little-endian octet ordering.
#[derive(Debug, Clone, Copy)]
pub struct NetworkProperty<'a> {
    data: ServerPropertyRef<'a>,
}
impl NetworkProperty<'_> {
    /// A property was published.
    pub fn is_valid(&self) -> bool {
        self.data.valid()
    }
    /// DHCP flag (direct-read DLL inference).
    pub fn is_dhcp_enabled(&self) -> bool {
        self.data.dhcp_enabled()
    }
    /// Raw address word.
    pub fn address_raw(&self) -> u32 {
        self.data.address()
    }
    /// Address; conversion inferred from DLL `0x1800F3A90` (low byte first).
    pub fn address(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.data.address().to_le_bytes())
    }
    /// Subnet mask, using the same DLL conversion.
    pub fn subnet_mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.data.subnet_mask().to_le_bytes())
    }
    /// Gateway, using the same DLL conversion.
    pub fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.data.gateway().to_le_bytes())
    }
    /// Primary DNS, using the same DLL conversion.
    pub fn primary_dns(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.data.primary_dns().to_le_bytes())
    }
    /// Secondary DNS, using the same DLL conversion.
    pub fn secondary_dns(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.data.secondary_dns().to_le_bytes())
    }
}

/// A live ordinary or power-on network test.
#[derive(Debug, Clone, Copy)]
pub struct NetworkTestInfo<'a> {
    client: &'a Client,
    power_on: bool,
}
impl NetworkTestInfo<'_> {
    fn data(&self) -> ServerTestRef<'_> {
        let network = received!(self.client.server(), network);
        if self.power_on { network.power_on_test() } else { network.test() }
    }
    fn item(&self, item: u32) -> Result<ServerTestItemRef<'_>, Error> {
        NetworkTestItem::try_from(item)?;
        Ok(self.data().items().get(item as usize).expect("validated network item"))
    }
    /// Test-wide running flag; direct-read DLL inference.
    pub fn is_running(&self) -> bool {
        self.data().running()
    }
    /// Test-wide completion flag; direct-read DLL inference.
    pub fn is_completed(&self) -> bool {
        self.data().completed()
    }
    /// Enabled checker count. Inferred from DLL `0x180042CB0`, retaining all ten target items.
    pub fn available_item_count(&self) -> u32 {
        self.data().items().iter().filter(|item| item.available()).count() as u32
    }
    /// Nth enabled checker in enum order. DLL `0x180042D00` inference; invalid-index returning-hook fallback: 0.
    pub fn available_item(&self, index: u32) -> NetworkTestItem {
        crate::error::or(self.try_available_item(index), NetworkTestItem::IpAddress)
    }

    fn try_available_item(&self, index: u32) -> Result<NetworkTestItem, Error> {
        self.data()
            .items()
            .iter()
            .enumerate()
            .filter(|(_, item)| item.available())
            .nth(index as usize)
            .map(|(i, _)| NetworkTestItem::try_from(i as u32).expect("wire item range"))
            .ok_or_else(|| Error::logic("available network test item index is out of range"))
    }
    /// Availability; invalid-item returning-hook fallback: false.
    pub fn is_available_item(&self, item: u32) -> bool {
        crate::error::or(self.try_is_available_item(item), false)
    }

    fn try_is_available_item(&self, item: u32) -> Result<bool, Error> {
        Ok(self.item(item)?.available())
    }
    /// State; invalid-item returning-hook fallback: Idle (0).
    pub fn state(&self, item: u32) -> NetworkTestState {
        crate::error::or(self.try_state(item), NetworkTestState::Idle)
    }

    fn try_state(&self, item: u32) -> Result<NetworkTestState, Error> {
        Ok(self.item(item)?.state())
    }
    /// Running checker predicate, inferred from DLL `NetworkTestInfo_isBusy`.
    pub fn is_busy(&self, item: u32) -> bool {
        crate::error::or(self.try_is_busy(item), false)
    }

    fn try_is_busy(&self, item: u32) -> Result<bool, Error> {
        Ok(self.try_state(item)? == NetworkTestState::Running)
    }
    /// Finished checker predicate, inferred from DLL `NetworkTestInfo_isDone`.
    pub fn is_done(&self, item: u32) -> bool {
        crate::error::or(self.try_is_done(item), false)
    }

    fn try_is_done(&self, item: u32) -> Result<bool, Error> {
        Ok(self.try_state(item)? == NetworkTestState::Done)
    }
    /// Result; invalid-item returning-hook fallback: None (0).
    pub fn result(&self, item: u32) -> NetworkTestResult {
        crate::error::or(self.try_result(item), NetworkTestResult::None)
    }

    fn try_result(&self, item: u32) -> Result<NetworkTestResult, Error> {
        Ok(self.item(item)?.result())
    }
    /// Hops parsed by the daemon.
    pub fn hops(&self) -> u32 {
        self.data().hops()
    }
    /// Error embedded in the selected live test.
    pub fn error_info(&self) -> ErrorInfo<'_> {
        ErrorInfo::from_data(self.data().error())
    }
    /// Busy text. DLL `0x180042B80` inference: optional blinking between CHECK and empty.
    pub fn busy_status_text(&self, blink: bool) -> &'static U16CStr {
        if !blink || self.client.controllers.network.blink_visible { u16cstr!("CHECK") } else { u16cstr!("") }
    }
    /// Checker status. DLL `0x180042F00` inference: Running overrides the result; successful HOPS renders its
    /// decimal count with no suffix. Other results use the target N/A/GOOD/BAD/empty table.
    /// Invalid-item returning-hook fallback: empty text.
    pub fn status_text(&self, item: u32, blink: bool) -> U16String {
        crate::error::or(self.try_status_text(item, blink), U16String::new())
    }

    fn try_status_text(&self, item: u32, blink: bool) -> Result<U16String, Error> {
        let data = self.item(item)?;
        if data.state() == NetworkTestState::Running {
            return Ok(self.busy_status_text(blink).as_ustr().to_owned());
        }
        if item == NetworkTestItem::Hops as u32 && data.result() == NetworkTestResult::Good {
            return Ok(U16String::from_str(&self.hops().to_string()));
        }
        Ok(match data.result() {
            NetworkTestResult::None => u16cstr!(""),
            NetworkTestResult::NotApplicable => u16cstr!("N/A"),
            NetworkTestResult::Good => u16cstr!("GOOD"),
            NetworkTestResult::Bad => u16cstr!("BAD"),
        }
        .as_ustr()
        .to_owned())
    }
}
