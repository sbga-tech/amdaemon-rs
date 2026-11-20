//! The adapter facts the ALL.Net manager publishes (`allnet.md` object model `+0x494..+0x4B0`, refresh
//! `0x14023E110`; network class `0x1403B3F70`, classification at IP_ADDRESS END): the eth0 properties, taken once
//! the adapter answered, and the class of the address.

use super::auth::Auth;
use crate::network::PropertyBuffer;

/// The class of the adapter address (`N+236`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetClass {
    /// 0: neither of the others.
    Other,
    /// 1: an address in 10.0.0.0/8 while the router type is not the title router.
    Net10,
    /// 2: the same subnet as the keychip network.
    Keychip,
}

/// IP_ADDRESS classification compares against the setup-validated dongle snapshot, not live serverIpIpv4.
pub(super) fn classify_address(buffer: &PropertyBuffer, keychip: u32, title_router: bool) -> NetClass {
    if keychip == buffer.ip & buffer.mask {
        NetClass::Keychip
    } else if buffer.ip.to_le_bytes()[0] == 10 && !title_router {
        NetClass::Net10
    } else {
        NetClass::Other
    }
}

/// The eth0 properties and their class, filled once.
#[derive(Debug, Default)]
pub struct NetInfo {
    record: Option<(PropertyBuffer, NetClass)>,
}

impl NetInfo {
    /// Publishes the first validated eth0 answer from auth without issuing a competing process-wide request.
    pub fn step(&mut self, auth: &Auth) {
        if self.record.is_none() {
            self.record = auth.network_info();
        }
    }

    /// The properties (slot 3: `+1172` flag set).
    pub fn property(&self) -> Option<&PropertyBuffer> {
        self.record.as_ref().map(|(buffer, _)| buffer)
    }

    /// The class of the address.
    pub fn class(&self) -> Option<NetClass> {
        self.record.map(|(_, class)| class)
    }
}
