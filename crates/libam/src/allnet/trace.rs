//! The altr traceroute (`allnet.md` part 5 sections 7.3 and 7.4): 3 probes per hop, up to 10 hops, 5000 ms
//! each. [`Tracer`] starts at most one probe per poll through [`backend::Icmp`], retaining asynchronous
//! outstanding replies. [`run`] describes row verdicts; [`Reply`] matches [`backend::EchoStatus`].

use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::network::{ProbeTrace, TraceState};
use backend::Backend;

/// What one probe was answered with (the reply class of `0x1403F08D0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Echo reply: the destination was reached (class 0).
    Reached,
    /// Net, host, protocol or port unreachable, also a local "network unreachable" (class 1).
    Unreachable,
    /// TTL expired in transit: an intermediate hop answered (class 2).
    Expired,
    /// No answer within the probe timeout, or any other status (classes 3 and 4).
    Silent,
}

impl Reply {
    /// The class of an IP status of the Windows ICMP helper (`IP_SUCCESS` 0, `IP_DEST_*_UNREACHABLE`
    /// 11002..11005, `IP_TTL_EXPIRED_TRANSIT` / `_REASSEM` 11013 / 11014).
    pub fn from_ip_status(status: u32) -> Self {
        match status {
            0 => Self::Reached,
            11002..=11005 => Self::Unreachable,
            11013 | 11014 => Self::Expired,
            _ => Self::Silent,
        }
    }
}

impl From<backend::EchoStatus> for Reply {
    fn from(status: backend::EchoStatus) -> Self {
        match status {
            backend::EchoStatus::Reached => Self::Reached,
            backend::EchoStatus::Unreachable => Self::Unreachable,
            backend::EchoStatus::Expired => Self::Expired,
            backend::EchoStatus::Silent => Self::Silent,
        }
    }
}

/// Runs the trace: `send(ttl)` sends one probe and returns its answer.
///
/// A hop is finished when one of its probes was answered by the destination or an unreachable report, or when it
/// is the last hop. The result is the number of that hop when the destination answered and the previous hop had
/// shown a TTL-expired answer (hop 1 has no previous hop); every other outcome is `None` (unknown, the hop count
/// 0 of the original).
pub fn run(max_hops: u8, probes_per_hop: u8, mut send: impl FnMut(u8) -> Reply) -> Option<u32> {
    let mut previous_expired = true;
    for hop in 1..=max_hops {
        let mut reached = false;
        let mut unreachable = false;
        let mut expired = false;
        for _ in 0..probes_per_hop {
            match send(hop) {
                Reply::Reached => reached = true,
                Reply::Unreachable => unreachable = true,
                Reply::Expired => expired = true,
                Reply::Silent => {}
            }
        }
        if reached || unreachable {
            return (reached && previous_expired).then_some(u32::from(hop));
        }
        previous_expired = expired;
    }
    None
}

const MAX_HOPS: u8 = 10;

/// The state of a traceroute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trace {
    /// The probes are still out.
    Running,
    /// Finished: the hop count, `None` when the target was not reached (the original's "unknown ttls").
    Done(Option<u32>),
}

/// Execute-driven altr trace for ALL.Net, sharing the Context scheduler with TTL 10.
/// Each poll starts at most one probe; a suspended caller cannot emit further probes or advance hops.
#[derive(Default)]
pub struct Tracer {
    job: Option<(Ipv4Addr, ProbeTrace)>,
}

impl Tracer {
    /// Advances one execute for `target`, returning the original completed-row hop verdict.
    pub fn poll(&mut self, backend: &Backend, target: Ipv4Addr) -> Trace {
        if self.job.as_ref().is_none_or(|(current, _)| *current != target) {
            self.job = Some((target, ProbeTrace::new(Arc::clone(&backend.workers), Arc::clone(&backend.icmp), target, MAX_HOPS)));
        }
        let Some((_, trace)) = self.job.as_mut() else { return Trace::Done(None) };
        let state = if trace.step().is_err() {
            Trace::Done(None)
        } else if trace.state == TraceState::Finished {
            Trace::Done((trace.hops() != 0).then(|| trace.hops()))
        } else {
            Trace::Running
        };
        if state != Trace::Running {
            self.job = None;
        }
        state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path of `routers` silent-or-expiring hops in front of the destination at hop `routers + 1`.
    fn path(routers: &[Reply], last: Reply) -> impl FnMut(u8) -> Reply + '_ {
        move |ttl| routers.get(usize::from(ttl) - 1).copied().unwrap_or(last)
    }

    #[test]
    fn destination_behind_two_routers_is_three_hops_away() {
        let routers = [Reply::Expired, Reply::Expired];
        assert_eq!(run(10, 3, path(&routers, Reply::Reached)), Some(3));
    }

    #[test]
    fn directly_attached_destination_is_one_hop_away() {
        assert_eq!(run(10, 3, path(&[], Reply::Reached)), Some(1));
    }

    #[test]
    fn a_silent_previous_hop_makes_the_count_unknown() {
        let routers = [Reply::Expired, Reply::Silent];
        assert_eq!(run(10, 3, path(&routers, Reply::Reached)), None);
    }

    #[test]
    fn unreachable_report_ends_the_trace_without_a_count() {
        let routers = [Reply::Expired];
        let mut probes = 0;
        let hops = run(10, 3, |ttl| {
            probes += 1;
            path(&routers, Reply::Unreachable)(ttl)
        });
        assert_eq!((hops, probes), (None, 6));
    }

    #[test]
    fn a_trace_that_never_arrives_stops_at_the_last_hop() {
        let mut probes = 0;
        let hops = run(10, 3, |_| {
            probes += 1;
            Reply::Expired
        });
        assert_eq!((hops, probes), (None, 30));
    }
}
