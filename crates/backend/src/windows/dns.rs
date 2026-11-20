//! Windows DNS through the original `dnsapi.dll` import, so cabinet DNS hooks see every lookup.
//!
//! The ALL.Net worker calls `DnsQuery_A` at `0x1403BEB3A` (worker `0x1403BEA30`), with type A,
//! options `0x88` (bypass cache, no NetBT), and no extra server list or resolver timeout. The hosts
//! file and local-name rules still apply (`spec/libam/allnet.md`, "Worker thread and name resolution").
//! [`crate::dns::DnsTickets`] already owns that worker and its retry lifetimes, and calls with no limit.
//!
//! amDns instead uses `DnsQueryEx` (`0x1402FD440`), called by NameResolver (`0x1402AADC0`), with the
//! same system-server, A-only, `0x88` request (`spec/libam/network.md` P.10). Its Rust caller is
//! `AmNetwork::dns_resolve`, which supplies a 30-second limit. The synchronous query runs on a helper
//! for bounded calls: timeout/cancellation discards the answer, but the OS call may finish later and
//! still frees its records. This does not reproduce amDns's rejection of immediate `DnsQueryEx`
//! success or its `DnsCancelQuery` side effect. Both APIs use the same segatools redirect table.
//!
//! `windows-sys` supplies the maintained SDK bindings. A resolver crate cannot replace this narrow
//! boundary: its own DNS packets or another resolver API would bypass the original import hooks.

use std::ffi::{CStr, CString};
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_NETBT, DNS_TYPE_A, DnsFree, DnsFreeRecordList, DnsQuery_A,
};

use crate::Dns;

/// System DNS A lookup using the same import and query options as the ALL.Net worker.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsDns;

impl Dns for WindowsDns {
    fn lookup_a(&self, host: &str, limit: Option<Duration>) -> Option<Ipv4Addr> {
        let host = CString::new(host).ok()?;
        let Some(limit) = limit else { return query(&host) };
        let started = Instant::now();
        let (sender, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("dns-query".into())
            .spawn(move || {
                let _ = sender.send(query(&host));
            })
            .ok()?;
        receiver.recv_timeout(limit.saturating_sub(started.elapsed())).ok().flatten()
    }
}

fn query(host: &CStr) -> Option<Ipv4Addr> {
    let mut records = ptr::null_mut();
    // SAFETY: `host` is NUL-terminated and lives until this synchronous call returns; `records` is a
    // writable output pointer. Both reserved arguments are NULL as required by the DNS API.
    let status = unsafe {
        DnsQuery_A(
            host.as_ptr().cast(),
            DNS_TYPE_A,
            DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_NETBT,
            ptr::null_mut(),
            &mut records,
            ptr::null_mut(),
        )
    };
    let mut answer = None;
    if status == ERROR_SUCCESS {
        let mut current = records;
        // SAFETY: DNS owns this well-formed linked record list until DnsFree below. NULL ends the
        // list, and no reference to a record or its data escapes this function.
        while let Some(record) = unsafe { current.as_ref() } {
            // SAFETY: Flags is the SDK's DWORD/bitfield union. The type discriminator selects the A
            // payload, whose IPv4 bytes are stored in network order; only question/answer records count.
            if record.wType == DNS_TYPE_A && unsafe { record.Flags.DW & 3 <= 1 } {
                // SAFETY: The DNS_TYPE_A discriminator above identifies the active A payload.
                answer = Some(Ipv4Addr::from(unsafe { record.Data.A.IpAddress }.to_ne_bytes()));
                break;
            }
            current = record.pNext;
        }
    }
    if !records.is_null() {
        // SAFETY: This is the original list returned by DnsQuery_A, freed exactly once with the SDK's
        // record-list allocation kind, after all record references have gone out of scope.
        unsafe { DnsFree(records.cast(), DnsFreeRecordList) };
    }
    answer
}
