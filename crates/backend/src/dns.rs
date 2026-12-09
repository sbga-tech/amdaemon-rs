//! Name resolution (`alDns` / amDns): one A lookup against the system DNS configuration.
//!
//! [`HickoryDns`] is the portable default: one `hickory-resolver` per lookup, using the system DNS
//! servers, honouring the hosts file and bypassing its cache. Only A answers count; the resolver
//! follows CNAMEs and does not use NetBT.
//!
//! Windows cabinets instead use `windows::dns::WindowsDns`: an imported `DnsQuery_A` with options
//! `0x88`, as in the ALL.Net worker at `0x1403BEB3A` (`spec/libam/allnet.md`, "Worker thread and
//! name resolution"). This preserves the Windows resolver and segatools' import hooks rather than
//! sending independent DNS packets. amDns's `DnsQueryEx` caller (`spec/libam/network.md` P.10,
//! `0x1402FD440`) requests the same system-server A lookup; its bounded wait uses this boundary too.
//! [`DnsTickets`] owns the authentication worker and retry lifetimes; the frame only queues and polls.

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use crate::Unsupported;
use crate::workers::{Step, Task, Turn, Workers};

#[cfg(not(target_arch = "wasm32"))]
use hickory_resolver::TokioResolver;
#[cfg(not(target_arch = "wasm32"))]
use hickory_resolver::config::ResolveHosts;
#[cfg(not(target_arch = "wasm32"))]
use hickory_resolver::proto::rr::{RData, RecordType};

/// A lookup of the machine's DNS configuration. Blocking; callers that must not stall a frame run it
/// on a worker.
pub trait Dns: Send + Sync + fmt::Debug {
    /// The first A record for `host`.
    ///
    /// The hosts file is honoured and nothing is cached. `None` when the lookup failed or ran longer than
    /// `limit` (`None` waits without a limit).
    fn lookup_a(&self, host: &str, limit: Option<Duration>) -> Option<Ipv4Addr>;
}

/// System-resolver A lookup. One current-thread runtime per call, on the calling thread, so nothing is shared
/// and nothing is cached between lookups.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct HickoryDns;

#[cfg(not(target_arch = "wasm32"))]
impl Dns for HickoryDns {
    fn lookup_a(&self, host: &str, limit: Option<Duration>) -> Option<Ipv4Addr> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
        runtime.block_on(async {
            let mut builder = TokioResolver::builder_tokio().ok()?;
            let options = builder.options_mut();
            options.use_hosts_file = ResolveHosts::Always;
            options.cache_size = 0;
            let resolver = builder.build().ok()?;
            let lookup = resolver.lookup(host, RecordType::A);
            let answer = match limit {
                Some(limit) => tokio::time::timeout(limit, lookup).await.ok()?,
                None => lookup.await,
            };
            answer.ok()?.answers().iter().find_map(|record| match &record.data {
                RData::A(address) => Some(address.0),
                _ => None,
            })
        })
    }
}

/// A cabinet without name resolution: no lookup answers.
impl Dns for Unsupported {
    fn lookup_a(&self, _host: &str, _limit: Option<Duration>) -> Option<Ipv4Addr> {
        None
    }
}

/// One auth DNS ticket's public result. Failure remains pending until its retry lifetime expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketResult {
    /// A worker attempt or its back-off is still pending.
    Pending,
    /// The address passed the authentication callback's IPv4 filter.
    Address(Ipv4Addr),
    /// The ticket's lifetime expired after an unsuccessful attempt.
    Timeout,
}

#[derive(Debug)]
struct Ticket {
    host: Arc<str>,
    created: u32,
    last: u32,
    lifetime: i32,
    retry: usize,
    state: TicketState,
}

#[derive(Debug, Clone, Copy)]
enum TicketState {
    Queued,
    Working,
    Retry,
    Done(TicketResult),
}

struct Lookups {
    dns: Arc<dyn Dns>,
    incoming: mpsc::Receiver<Arc<str>>,
    outgoing: mpsc::Sender<Option<Ipv4Addr>>,
}

impl Task for Lookups {
    fn step(&mut self, turn: Turn) -> Step {
        let host = if turn.blocking {
            match self.incoming.recv() {
                Ok(host) => host,
                Err(_) => return Step::Done,
            }
        } else {
            match self.incoming.try_recv() {
                Ok(host) => host,
                Err(mpsc::TryRecvError::Empty) => return Step::Wait(Duration::ZERO),
                Err(mpsc::TryRecvError::Disconnected) => return Step::Done,
            }
        };
        let address = host.parse().ok().or_else(|| self.dns.lookup_a(&host, None)).filter(|address: &Ipv4Addr| {
            let first = address.octets()[0];
            first != 0 && first != 127 && first < 240
        });
        if self.outgoing.send(address).is_err() {
            return Step::Done;
        }
        Step::Wait(Duration::ZERO)
    }
}

/// The native auth DNS boundary: one worker, at most sixteen tickets, frame-polled completions and
/// per-ticket 60/120/240/480/900-second retries. The initial query is immediate; only the first retry
/// receives keychip-derived jitter. Lifetime is measured from ticket creation, not worker completion.
/// Uses the repository's standard-library worker/channel pattern rather than an async frame runtime.
#[derive(Debug)]
pub struct DnsTickets {
    requests: mpsc::Sender<Arc<str>>,
    completions: mpsc::Receiver<Option<Ipv4Addr>>,
    tickets: [Option<Ticket>; 16],
    active: Option<usize>,
    jitter: u32,
}

impl DnsTickets {
    /// Starts the worker without performing any lookup on the caller. Dropping the service abandons
    /// queued work; an already running OS lookup may finish, but never blocks the dropping frame.
    pub fn new(workers: &dyn Workers, dns: Arc<dyn Dns>, keychip: &[u8]) -> std::io::Result<Self> {
        let (requests, incoming) = mpsc::channel::<Arc<str>>();
        let (outgoing, completions) = mpsc::channel();
        workers.start("alDns", Box::new(Lookups { dns, incoming, outgoing }))?.detach();
        let mut decimal = 0u32;
        for index in 7..11 {
            let byte = keychip.get(index).copied().unwrap_or(0);
            let digit = if byte.is_ascii_digit() { u32::from(byte - b'0') } else { (byte as i8 as u32) % 10 };
            decimal = decimal * 10 + digit;
        }
        Ok(Self { requests, completions, tickets: std::array::from_fn(|_| None), active: None, jitter: 6 * decimal })
    }

    /// Queues a ticket. `lifetime_ms < 0` retries indefinitely; zero permits only the initial attempt.
    /// Returns its stable slot, or `None` when all sixteen tickets are occupied/the hostname is too long.
    pub fn queue(&mut self, host: &str, now_ms: u64, lifetime_ms: i32) -> Option<usize> {
        if host.len() >= 128 {
            return None;
        }
        let slot = self
            .tickets
            .iter()
            .enumerate()
            .find_map(|(slot, ticket)| (ticket.is_none() && self.active != Some(slot)).then_some(slot))?;
        let now = now_ms as u32;
        self.tickets[slot] = Some(Ticket {
            host: Arc::from(host),
            created: now,
            last: now,
            lifetime: lifetime_ms,
            retry: 0,
            state: TicketState::Queued,
        });
        Some(slot)
    }

    /// Polls the worker once, then schedules the next queued or due attempt. No resolver call or wait
    /// runs here. Native strict `>` comparisons and 32-bit tick wrapping are retained.
    pub fn update(&mut self, now_ms: u64) {
        let now = now_ms as u32;
        if let Some(slot) = self.active {
            let answer = match self.completions.try_recv() {
                Ok(answer) => Some(answer),
                Err(mpsc::TryRecvError::Disconnected) => Some(None),
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some(answer) = answer {
                self.active = None;
                if let Some(ticket) = &mut self.tickets[slot] {
                    ticket.state = match answer {
                        Some(address) => TicketState::Done(TicketResult::Address(address)),
                        None => TicketState::Retry,
                    };
                }
            }
        }
        const DELAYS: [u32; 5] = [60_000, 120_000, 240_000, 480_000, 900_000];
        for ticket in self.tickets.iter_mut().flatten() {
            if !matches!(ticket.state, TicketState::Retry) {
                continue;
            }
            if ticket.lifetime == 0
                || (ticket.lifetime > 0 && now.wrapping_sub(ticket.created) > ticket.lifetime as u32)
            {
                ticket.state = TicketState::Done(TicketResult::Timeout);
            } else if now.wrapping_sub(ticket.last)
                > DELAYS[ticket.retry.min(4)] + if ticket.retry == 0 { self.jitter } else { 0 }
            {
                ticket.last = now;
                ticket.retry = (ticket.retry + 1).min(5);
                ticket.state = TicketState::Queued;
            }
        }
        if self.active.is_none()
            && let Some(slot) = self
                .tickets
                .iter()
                .position(|ticket| ticket.as_ref().is_some_and(|ticket| matches!(ticket.state, TicketState::Queued)))
            && let Some(ticket) = &mut self.tickets[slot]
        {
            if self.requests.send(Arc::clone(&ticket.host)).is_ok() {
                ticket.state = TicketState::Working;
                self.active = Some(slot);
            } else {
                ticket.state = TicketState::Done(TicketResult::Timeout);
            }
        }
    }

    /// Reads the current result without consuming it. Released/unknown tickets are timed out.
    pub fn result(&self, ticket: usize) -> TicketResult {
        match self.tickets.get(ticket).and_then(Option::as_ref).map(|ticket| ticket.state) {
            Some(TicketState::Done(result)) => result,
            Some(_) => TicketResult::Pending,
            None => TicketResult::Timeout,
        }
    }

    /// Releases a ticket. An in-flight completion is drained before the slot can be submitted again.
    pub fn release(&mut self, ticket: usize) {
        if let Some(slot) = self.tickets.get_mut(ticket) {
            *slot = None;
        }
    }
}
