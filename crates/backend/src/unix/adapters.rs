//! Adapter enumeration and read-back (`spec/libam/network.md` P.4, P.8) through `netdev`, built here with its
//! `gateway` feature: gateways come from the routing table and DNS servers from the resolver configuration;
//! `netdev` reports DNS servers for the default-route adapter only. No Unix API reports IPv4 duplicate-address
//! detection, so `duplicate` is always false. Changing an address needs the system's own network configuration and
//! root, so the writes fail, like a cabinet whose `netsh` fails.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use netdev::interface::state::OperState;

use crate::adapters::{ROUTE_PROBE, default_route_address, netdev_nics};
use crate::{AdapterConfig, AdapterError, AdapterId, Adapters, DhcpApply, Nic};

/// The adapters of a Unix machine: enumeration and read-back, no writes.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnixAdapters;

impl Adapters for UnixAdapters {
    fn list(&self) -> Vec<Nic> {
        netdev_nics()
    }

    fn read(&self, id: &AdapterId) -> Result<AdapterConfig, AdapterError> {
        let interface = netdev::get_interfaces()
            .into_iter()
            .find(|interface| interface.index == id.index)
            .ok_or(AdapterError::Failed)?;
        let (ip, prefix, mask) = interface
            .ipv4
            .first()
            .map_or((None, 0, Ipv4Addr::UNSPECIFIED), |net| (Some(net.addr()), net.prefix_len(), net.netmask()));
        Ok(AdapterConfig {
            dhcp: interface.dhcp_v4_enabled == Some(true),
            ip,
            prefix,
            mask,
            gateway: interface.gateway.and_then(|gateway| gateway.ipv4.first().copied()),
            dns: interface
                .dns_servers
                .iter()
                .filter_map(|server| match server {
                    IpAddr::V4(server) => Some(*server),
                    IpAddr::V6(_) => None,
                })
                .collect(),
            link_up: interface.oper_state == OperState::Up,
            duplicate: false,
        })
    }

    fn apply_dhcp(&self, _id: &AdapterId, _how: DhcpApply) -> Result<(), AdapterError> {
        Err(AdapterError::Failed)
    }

    fn apply_static(
        &self,
        _id: &AdapterId,
        _ip: Ipv4Addr,
        _mask: Ipv4Addr,
        _gateway: Option<Ipv4Addr>,
        _dns: &[Ipv4Addr],
    ) -> Result<(), AdapterError> {
        Err(AdapterError::Failed)
    }

    fn local_address(&self) -> Option<Ipv4Addr> {
        default_route_address()
    }

    fn route_ready(&self, source: Ipv4Addr) -> bool {
        UdpSocket::bind((source, 0)).and_then(|socket| socket.connect(ROUTE_PROBE)).is_ok()
    }

    fn linkup_speed(&self, id: &AdapterId) -> Option<u64> {
        netdev::get_interfaces()
            .into_iter()
            .find(|interface| interface.index == id.index)
            .and_then(|interface| interface.transmit_speed)
    }
}
