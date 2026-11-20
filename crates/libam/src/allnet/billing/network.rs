//! Accounting's slot-5 resolver and one-shot host publication (`0x1403CB220`).
//! The shared DNS service owns retry/filter behavior; this protocol-specific procedure retains
//! the published addresses separately from auth's changing discovery results. A completed
//! procedure is not recovery-eligible even though its two transient push latches are cleared.

use std::net::Ipv4Addr;

use backend::dns::{DnsTickets, TicketResult};

use super::AuthLink;

/// Native accounting DNS procedure state, independent of the billing phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsProc {
    /// Arm the accounting hostname.
    #[default]
    Initial = 0,
    /// Wait for the shared resolver and submit an unlimited-lifetime ticket.
    Request = 2,
    /// Publish venue and accounting-server addresses independently.
    Push = 3,
    /// Both hosts have been published; no further updates occur in this context.
    Complete = 4,
}

#[derive(Debug, Default)]
pub(super) struct Hosts {
    pub procedure: DnsProc,
    ticket: Option<usize>,
    pub server: Option<Ipv4Addr>,
    pub tenpo: Option<Ipv4Addr>,
    pub tenpo_invalid: bool,
    server_pushed: bool,
    tenpo_pushed: bool,
}

impl Hosts {
    pub fn recovery_eligible(&self) -> bool {
        !self.tenpo_pushed && self.procedure != DnsProc::Complete
    }

    /// Reinitializing accounting preserves slot 5's resolved address/ticket, as root DNS reinit does.
    pub fn restart(&mut self) {
        self.procedure = DnsProc::Initial;
        self.tenpo = None;
        self.tenpo_invalid = false;
        self.server_pushed = false;
        self.tenpo_pushed = false;
    }

    pub fn advance(&mut self, dns: Option<&mut DnsTickets>, auth: &AuthLink, now: u64) {
        match self.procedure {
            DnsProc::Initial => self.procedure = DnsProc::Request,
            DnsProc::Request => {
                if self.server.is_some() {
                    self.procedure = DnsProc::Push;
                } else if let Some(dns) = dns {
                    if self.ticket.is_none() {
                        self.ticket = dns.queue("ib.naominet.jp", now, -1);
                    }
                    if self.ticket.is_some() {
                        self.procedure = DnsProc::Push;
                    }
                }
            }
            DnsProc::Push => {
                if !self.tenpo_pushed && (auth.router_mode == 1 || (auth.router_mode == 2 && auth.done)) {
                    let wired = auth.line_byte & 0x0B != 0;
                    let mixed = wired && auth.line_byte & 4 != 0;
                    if (auth.router_mode == 2 || wired || auth.line_byte & 4 != 0)
                        && let Some(address) = auth.tenpo
                    {
                        // Kind 2 changes only validity; it does not replace the stored address.
                        self.tenpo_invalid = auth.router_mode == 1 && mixed;
                        if !self.tenpo_invalid {
                            self.tenpo = Some(address);
                        }
                        self.tenpo_pushed = true;
                    }
                }
                if !self.server_pushed {
                    if let (Some(dns), Some(ticket)) = (dns, self.ticket)
                        && let TicketResult::Address(address) = dns.result(ticket)
                    {
                        self.server = Some(address);
                        dns.release(ticket);
                        self.ticket = None;
                    }
                    self.server_pushed = self.server.is_some();
                }
                if self.tenpo_pushed && self.server_pushed {
                    self.tenpo_pushed = false;
                    self.server_pushed = false;
                    self.procedure = DnsProc::Complete;
                }
            }
            DnsProc::Complete => {}
        }
    }
}
