//! The accounting report's HTTPS link over the backend's TLS client (`allnet.md` part 10, "HTTPS utility").
//! Trust (-6) and certificate dates (-7) are definitive X.509 results, not handshake/setup/name (-12)
//! failures. CA acquisition failures belong to the keychip path before an exchange is constructed.

use std::net::Ipv4Addr;
use std::time::Duration;

use backend::tls::{AllnetTls, TlsError, TlsOptions, TlsTrust};

/// Connect and every send/receive wait (`0x1403FE050`).
const TIMEOUT: Duration = Duration::from_secs(60);

/// Bytes read per `read` call.
const CHUNK: usize = 4096;

/// One HTTPS exchange: connect (when no session is open), send the request, read the whole response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    /// The auth-server address (`alpbExSetHostIpAddress` kind 1).
    pub address: Ipv4Addr,
    /// TCP port; 8443 for the accounting server.
    pub port: u16,
    /// Host header and optional original CN pattern (not a SAN/SNI hostname).
    pub host: String,
    /// Reopened `cacert.pem` trust bytes; unavailable staging is a TLS setup failure, never an in-memory fallback.
    pub ca_pem: Option<Vec<u8>>,
    /// Open a new session first (the previous one was closed or never existed).
    pub new_session: bool,
    /// The complete HTTP request, head and body.
    pub request: Vec<u8>,
}

/// Why an exchange failed; the reporter maps these to its status codes and messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// The connection attempt timed out (60 s).
    ConnectTimeout,
    /// The TCP connection was refused or broke while connecting.
    ConnectFailed,
    /// TLS setup/CA-file decoding, handshake or common-name failure; retryable rather than trust/date rejection.
    Tls,
    /// The server certificate does not verify against `cacert.pem` (X509 error other than a date error).
    CertificateRejected,
    /// The server certificate is not yet valid or expired.
    CertificateDate,
    /// Send or receive timed out (60 s).
    Timeout,
    /// Send or receive failed.
    Io,
}

impl std::fmt::Debug for ReportLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportLink").finish_non_exhaustive()
    }
}

/// The HTTPS client of the accounting reporter: one TLS session, reopened whenever an [`Exchange`] asks for a new
/// one.
pub struct ReportLink {
    session: Box<dyn AllnetTls>,
}

impl ReportLink {
    /// A link over `session`.
    pub fn new(session: Box<dyn AllnetTls>) -> Self {
        Self { session }
    }

    /// Close before entering the frame-driven server wait; reopening is forbidden until the RTC timer expires.
    pub fn close(&mut self) {
        self.session.close();
    }

    /// Performs one exchange and returns the raw HTTP response.
    pub fn exchange(&mut self, exchange: &Exchange) -> Result<Vec<u8>, LinkError> {
        if exchange.new_session {
            self.session.close();
            let ca_pem = exchange.ca_pem.as_deref().ok_or(LinkError::Tls)?;
            self.session
                .connect(
                    exchange.address,
                    exchange.port,
                    TlsOptions { server_name: &exchange.host, trust: TlsTrust::Pem(ca_pem), ocsp: false },
                    TIMEOUT,
                )
                .map_err(map)?;
        }
        self.session.write(&exchange.request).map_err(map)?;
        let mut response = Vec::new();
        let mut chunk = [0u8; CHUNK];
        loop {
            if complete_length(&response).is_some_and(|length| response.len() >= length) {
                return Ok(response);
            }
            match self.session.read(&mut chunk).map_err(map)? {
                0 if response.is_empty() => return Err(LinkError::Io),
                0 => return Ok(response),
                read => response.extend_from_slice(&chunk[..read]),
            }
        }
    }
}

fn map(error: TlsError) -> LinkError {
    match error {
        TlsError::ConnectTimeout => LinkError::ConnectTimeout,
        TlsError::ConnectFailed => LinkError::ConnectFailed,
        TlsError::Handshake | TlsError::Setup => LinkError::Tls,
        TlsError::CertificateRejected => LinkError::CertificateRejected,
        TlsError::CertificateDate => LinkError::CertificateDate,
        TlsError::Timeout => LinkError::Timeout,
        TlsError::Closed | TlsError::Io | TlsError::WouldBlock => LinkError::Io,
    }
}

/// Total length of the HTTP response in `bytes` once the head and the `Content-Length` body are complete.
fn complete_length(bytes: &[u8]) -> Option<usize> {
    let split = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&bytes[..split]);
    let length = head.split("\r\n").skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok()).flatten()
    });
    // Without a length the response is parsed (and rejected) as it is.
    Some(split + 4 + length.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_is_complete_after_the_content_length_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
        assert_eq!(complete_length(response), Some(response.len()));
        assert_eq!(complete_length(&response[..response.len() - 1]), Some(response.len()));
        assert_eq!(complete_length(b"HTTP/1.1 200 OK\r\nContent-Le"), None);
    }
}
