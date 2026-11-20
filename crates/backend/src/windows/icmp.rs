//! The ICMP probe of the altr traceroute (`allnet.md` part 5 section 7.3, `network.md` P.11).
//!
//! The original sends through `IcmpSendEcho2` at `0x1403F0B00`: no payload, hop TTL, zero TOS/flags/options,
//! a 48-byte reply buffer and the configured timeout (default 5000 ms). Like the original it supplies an
//! auto-reset event and no APC/context; this boundary waits for completion to keep the `Icmp` trait blocking.
//! Each probe opens/closes its own handle (`0x1403F0980` / `0x1403F0860`). Reply statuses follow
//! `0x1403F08D0`; send errors retain the existing boundary classification.
//!
//! `winping` 0.10 uses `IcmpSendEcho`, which bypasses segatools' `IcmpSendEcho2` import hook. The existing
//! `windows-sys` bindings expose the required import directly; only this OS boundary needs raw FFI.

use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::ptr::null;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_HOST_UNREACHABLE, ERROR_IO_PENDING, ERROR_NETWORK_UNREACHABLE, ERROR_PROTOCOL_UNREACHABLE,
    GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpParseReplies, IcmpSendEcho2,
};
use windows_sys::Win32::System::Threading::{CreateEventA, WaitForSingleObject};

use crate::{EchoReply, EchoStatus, Icmp, IcmpError};

/// `IP_STATUS_BASE` .. `MAX_IP_STATUS`: the range of the ICMP helper's IP status codes.
const IP_STATUS: RangeInclusive<u32> = 11000..=11050;

/// The class of an IP status of the Windows ICMP helper (`IP_SUCCESS` 0, `IP_DEST_*_UNREACHABLE`
/// 11002..11005, `IP_TTL_EXPIRED_TRANSIT` / `_REASSEM` 11013 / 11014). Same table as
/// [`crate::allnet::trace::Reply::from_ip_status`].
fn status_of(status: u32) -> EchoStatus {
    match status {
        0 => EchoStatus::Reached,
        11002..=11005 => EchoStatus::Unreachable,
        11013 | 11014 => EchoStatus::Expired,
        _ => EchoStatus::Silent,
    }
}

fn classify(code: u32) -> Result<EchoStatus, IcmpError> {
    if matches!(code, ERROR_NETWORK_UNREACHABLE | ERROR_HOST_UNREACHABLE | ERROR_PROTOCOL_UNREACHABLE) {
        Ok(EchoStatus::Unreachable)
    } else if IP_STATUS.contains(&code) {
        Ok(status_of(code))
    } else {
        Err(IcmpError::Send(code))
    }
}

/// The original's 48-byte reply allocation, aligned for the native reply header and with room for ICMP errors.
#[repr(C)]
struct ReplyBuffer {
    reply: ICMP_ECHO_REPLY,
    extra: [u8; 48 - size_of::<ICMP_ECHO_REPLY>()],
}

/// Event-based `IcmpSendEcho2`, blocking until completion or the caller-supplied timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsIcmp;

impl Icmp for WindowsIcmp {
    fn echo(&self, target: Ipv4Addr, ttl: u8, timeout: Duration) -> Result<EchoReply, IcmpError> {
        // SAFETY: IcmpCreateFile has no pointer arguments; the returned handle is checked before use.
        let handle = unsafe { IcmpCreateFile() };
        if handle == INVALID_HANDLE_VALUE {
            return Err(IcmpError::Unavailable);
        }
        // SAFETY: Null security/name pointers request a private auto-reset event, initially nonsignalled.
        let event = unsafe { CreateEventA(null(), 0, 0, null()) };
        if event.is_null() {
            // SAFETY: This function owns the valid ICMP handle; no operation has been submitted.
            unsafe { IcmpCloseHandle(handle) };
            return Err(IcmpError::Unavailable);
        }
        let options = IP_OPTION_INFORMATION { Ttl: ttl, ..Default::default() };
        let mut buffer =
            ReplyBuffer { reply: ICMP_ECHO_REPLY::default(), extra: [0; 48 - size_of::<ICMP_ECHO_REPLY>()] };
        let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        let started = Instant::now();
        // SAFETY: Both handles are live; options and the aligned 48-byte buffer stay valid until
        // completion or cancellation by IcmpCloseHandle below. Null request data has length zero.
        let replies = unsafe {
            IcmpSendEcho2(
                handle,
                event,
                None,
                null(),
                u32::from_ne_bytes(target.octets()),
                null(),
                0,
                &options,
                (&raw mut buffer).cast(),
                48,
                timeout_ms,
            )
        };
        // SAFETY: Read the thread-local send error before another API can overwrite it.
        let error = if replies == 0 { unsafe { GetLastError() } } else { 0 };
        let result = if replies != 0 || error == ERROR_IO_PENDING {
            // SAFETY: The event remains owned and live while the probe is outstanding.
            match unsafe { WaitForSingleObject(event, timeout_ms) } {
                WAIT_OBJECT_0 => {
                    // SAFETY: Completion signalled the event; the same live 48-byte reply allocation
                    // passed to IcmpSendEcho2 is now available for parsing.
                    let parsed = unsafe { IcmpParseReplies((&raw mut buffer).cast(), 48) };
                    if parsed == 0 {
                        Ok((EchoStatus::Silent, None))
                    } else {
                        Ok((status_of(buffer.reply.Status), Some(Ipv4Addr::from(buffer.reply.Address.to_ne_bytes()))))
                    }
                }
                WAIT_TIMEOUT => Ok((EchoStatus::Silent, None)),
                // SAFETY: Read the wait failure before cleanup overwrites the thread-local error.
                _ => Err(IcmpError::Send(unsafe { GetLastError() })),
            }
        } else {
            classify(error).map(|status| (status, None))
        };
        let rtt = started.elapsed();
        // SAFETY: This function exclusively owns both handles. Closing the ICMP handle cancels any
        // outstanding probe before the reply allocation and event are released (as at 0x1403F0860).
        unsafe {
            IcmpCloseHandle(handle);
            CloseHandle(event);
        }
        let (status, from) = result?;
        Ok(EchoReply { status, from, rtt })
    }
}
