//! ALL.Net's blocking OpenSSL transport (`allnet.md` part 12).
//!
//! The vendored `openssl` binding owns TLS, X.509 paths and OCSP. The recovered 1.0.2h policy uses a
//! version-flexible client capped at TLS 1.2, SSL_VERIFY_NONE followed by CN-only and verify-result checks,
//! no SNI, and conditional status_request. Windows imports current-user ROOT; custom PEM is exclusive.
//!
//! OpenSSL 3 moved option bits and removed some 1.0.2h suites. We use the semantic equivalents of
//! 0x81000BFF, enable the vendored legacy algorithms, and exclude EC/DSA suites and signature schemes.
//! This does not reproduce the old ClientHello byte-for-byte: modern extension/order differences and
//! removed SHA-0 support cannot be restored by the binding. See the specification's capability notes.

#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
use std::net::Ipv4Addr;
#[cfg(not(target_arch = "wasm32"))]
use std::net::TcpStream;
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::LazyLock;
use std::time::Duration;

use crate::Unsupported;

#[cfg(not(target_arch = "wasm32"))]
use openssl::error::ErrorStack;
#[cfg(not(target_arch = "wasm32"))]
use openssl::nid::Nid;
#[cfg(not(target_arch = "wasm32"))]
use openssl::pkey::Id;
#[cfg(not(target_arch = "wasm32"))]
use openssl::provider::Provider;
#[cfg(not(target_arch = "wasm32"))]
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslRef, SslStream, SslVerifyMode, SslVersion, StatusType,
};
#[cfg(not(target_arch = "wasm32"))]
use openssl::stack::StackRef;
#[cfg(not(target_arch = "wasm32"))]
use openssl::x509::store::{X509Store, X509StoreBuilder};
#[cfg(not(target_arch = "wasm32"))]
use openssl::x509::verify::X509VerifyParam;
#[cfg(not(target_arch = "wasm32"))]
use openssl::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyResult};

#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
mod ffi;
#[cfg(not(target_arch = "wasm32"))]
mod observe;
#[cfg(not(target_arch = "wasm32"))]
mod ocsp;

/// The certificate store of a connected session: the OpenSSL `X509Store` its handshake validated against, which
/// CMS signer chains are validated against too.
#[cfg(not(target_arch = "wasm32"))]
pub use openssl::x509::store::X509Store as TrustStore;

/// Targets without OpenSSL have no certificate store: no value of the type exists, so no session reports one.
#[cfg(target_arch = "wasm32")]
#[derive(Debug)]
pub enum TrustStore {}

#[cfg(test)]
mod tests;

/// Why a TLS (or plain TCP) operation failed. Trust (-6), dates (-7) and handshake/name/setup (-12) stay distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    /// TCP connect timeout (WSA 10060).
    #[error("connect timed out")]
    ConnectTimeout,
    /// TCP connection failure.
    #[error("connect failed")]
    ConnectFailed,
    /// TLS protocol, handshake, common-name or supplied-staple failure (-12).
    #[error("handshake failed")]
    Handshake,
    /// TLS configuration or CA-file decoding failure (retryable, not a trust rejection).
    #[error("TLS setup failed")]
    Setup,
    /// The X.509 chain is not trusted (-6).
    #[error("certificate rejected")]
    CertificateRejected,
    /// An X.509 chain certificate is expired or not yet valid (-7).
    #[error("certificate date invalid")]
    CertificateDate,
    /// Send, receive or handshake timeout (WSA 10060).
    #[error("timed out")]
    Timeout,
    /// The session is not open.
    #[error("closed")]
    Closed,
    /// Other socket error.
    #[error("i/o error")]
    Io,
    #[error("would block")]
    WouldBlock,
}

impl TlsError {
    /// Whether the socket timeout maps single this error out.
    pub fn is_timeout(self) -> bool {
        matches!(self, Self::ConnectTimeout | Self::Timeout)
    }
}

/// A TLS session's exclusive trust source; empty/invalid PEM is a setup failure, never a fallback to ROOT.
#[derive(Debug, Clone, Copy)]
pub enum TlsTrust<'a> {
    /// Windows current-user ROOT (native roots on non-Windows development hosts).
    WindowsRoot,
    /// Only the supplied CA bundle, for billing and title activation.
    Pem(&'a [u8]),
}

/// Per-session certificate policy. The name is a CN pattern, not a DNS/SNI name.
#[derive(Debug, Clone, Copy)]
pub struct TlsOptions<'a> {
    /// Empty skips name checking; nonempty uses the original CN-only comparison.
    pub server_name: &'a str,
    /// Trust source; custom PEM never adds platform roots.
    pub trust: TlsTrust<'a>,
    /// Validate an optional supplied OCSP staple (Auth 2.0 and AuthData mode).
    pub ocsp: bool,
}

/// One TLS or plain TCP session. Its operations block for their result, except that `connect`, `connect_plain`,
/// `write` and `read` of a session on a poll-style API may answer [`TlsError::WouldBlock`] with the operation not
/// done: ALL.Net's exchange asks again with the same arguments on a later turn. The accounting report's link, which
/// only blocks, takes it for an I/O error.
pub trait AllnetTls: Send {
    /// Connects with the explicit trust/name/staple policy, without SNI.
    fn connect(
        &mut self,
        addr: Ipv4Addr,
        port: u16,
        options: TlsOptions<'_>,
        timeout: Duration,
    ) -> Result<(), TlsError>;
    /// Bounds subsequent blocking reads/writes by the caller's remaining stage deadline.
    fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), TlsError>;
    /// Connects a plain TCP session.
    fn connect_plain(&mut self, addr: Ipv4Addr, port: u16, timeout: Duration) -> Result<(), TlsError>;
    /// Sends all bytes.
    fn write(&mut self, data: &[u8]) -> Result<(), TlsError>;
    /// Reads bytes; zero is peer closure.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError>;
    /// Verified TLS peer chain, DER, leaf first, including every server-supplied intermediate.
    fn peer_chain(&self) -> Vec<Vec<u8>>;
    /// Exact DER trust anchors used by this successful session; never its leaf certificate.
    fn trust_anchors(&self) -> Vec<Vec<u8>>;
    /// The exact OpenSSL context trust store, retained independently for CMS signer-chain validation.
    fn trust_store(&self) -> Option<Arc<TrustStore>>;
    /// Closes and forgets all certificate material.
    fn close(&mut self);
}

/// Creates sessions; the TLS field of [`crate::Backend`].
pub trait TlsProvider: Send {
    /// A fresh unconnected session.
    fn open(&self) -> Box<dyn AllnetTls>;
    /// Imported platform DER roots. None means unavailable, never permission to anchor a CMS signer at the leaf.
    fn trust_anchors(&self) -> Option<Vec<Vec<u8>>>;
    /// Independent FILETIME-derived verification clock, shared by certificate and OCSP checks.
    fn verification_time(&self) -> Arc<dyn VerificationTime>;
    /// Changes the clock captured by newly opened sessions; existing sessions retain their source.
    fn set_verification_time(&mut self, source: Arc<dyn VerificationTime>);
}

/// FILETIME-derived UTC seconds used for certificate/OCSP validation, independently from calendar reads.
pub trait VerificationTime: Send + Sync + std::fmt::Debug {
    /// Seconds since 1970-01-01 UTC.
    fn unix_seconds(&self) -> u64;
    /// Subsecond source precision before FILETIME hooks. Integral injected clocks may use the default.
    fn unix_duration(&self) -> Duration {
        Duration::from_secs(self.unix_seconds())
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// The host's FILETIME/system-clock source.
#[derive(Debug)]
pub struct SystemVerificationTime;

#[cfg(not(target_arch = "wasm32"))]
impl VerificationTime for SystemVerificationTime {
    fn unix_seconds(&self) -> u64 {
        self.unix_duration().as_secs()
    }
    fn unix_duration(&self) -> Duration {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default()
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// Vendored OpenSSL transport with native ROOT and an independently injectable verification clock.
pub struct NativeTls {
    time: Arc<dyn VerificationTime>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for NativeTls {
    fn default() -> Self {
        Self { time: Arc::new(SystemVerificationTime) }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl TlsProvider for NativeTls {
    fn open(&self) -> Box<dyn AllnetTls> {
        Box::new(NativeSession { stream: None, chain: Vec::new(), store: None, time: Arc::clone(&self.time) })
    }
    fn trust_anchors(&self) -> Option<Vec<Vec<u8>>> {
        let store = trust_store(TlsTrust::WindowsRoot, self.time.unix_seconds()).ok()?;
        store.all_certificates().iter().map(|cert| cert.to_der().ok()).collect()
    }
    fn verification_time(&self) -> Arc<dyn VerificationTime> {
        Arc::clone(&self.time)
    }
    fn set_verification_time(&mut self, source: Arc<dyn VerificationTime>) {
        self.time = source;
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// Loads the default and legacy OpenSSL providers once, retaining them for all TLS/CMS operations.
/// Legacy algorithms are built statically by openssl-src; no dynamic provider or network lookup is needed.
pub fn initialize_crypto() -> Result<(), TlsError> {
    static PROVIDERS: LazyLock<Result<(Provider, Provider), ErrorStack>> =
        LazyLock::new(|| Ok((Provider::load(None, "default")?, Provider::load(None, "legacy")?)));
    PROVIDERS.as_ref().map(|_| ()).map_err(|_| TlsError::Setup)
}

#[cfg(not(target_arch = "wasm32"))]
/// Builds a real OpenSSL store, with legacy authentication strength and the independent verification time.
/// ROOT import intentionally stops, successfully, on the first certificate decode/store-add failure.
pub fn store_from_der(roots: &[Vec<u8>], now: u64) -> Result<X509Store, TlsError> {
    initialize_crypto()?;
    let mut builder = X509StoreBuilder::new().map_err(|_| TlsError::Setup)?;
    set_store_time(&mut builder, now)?;
    for der in roots {
        let Ok(cert) = X509::from_der(der) else { break };
        if builder.add_cert(cert).is_err() {
            break;
        }
    }
    Ok(builder.build())
}

#[cfg(not(target_arch = "wasm32"))]
fn set_store_time(builder: &mut X509StoreBuilder, now: u64) -> Result<(), TlsError> {
    let mut param = X509VerifyParam::new().map_err(|_| TlsError::Setup)?;
    param.set_time(now.try_into().map_err(|_| TlsError::Setup)?);
    param.set_auth_level(0);
    builder.set_param(&param).map_err(|_| TlsError::Setup)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn trust_store(trust: TlsTrust<'_>, now: u64) -> Result<X509Store, TlsError> {
    initialize_crypto()?;
    let mut builder = X509StoreBuilder::new().map_err(|_| TlsError::Setup)?;
    set_store_time(&mut builder, now)?;
    match trust {
        TlsTrust::Pem(pem) => {
            let certificates = X509::stack_from_pem(pem).map_err(|_| TlsError::Setup)?;
            if certificates.is_empty() {
                return Err(TlsError::Setup);
            }
            for certificate in certificates {
                builder.add_cert(certificate).map_err(|_| TlsError::Setup)?;
            }
        }
        TlsTrust::WindowsRoot => import_roots(&mut builder)?,
    }
    Ok(builder.build())
}

#[cfg(windows)]
use crate::windows::tls::import_roots;

#[cfg(target_os = "macos")]
use crate::macos::tls::import_roots;

/// OpenSSL's own default certificate locations, where the platform has no folder of its own.
#[cfg(not(any(windows, target_os = "macos", target_arch = "wasm32")))]
fn import_roots(builder: &mut X509StoreBuilder) -> Result<(), TlsError> {
    builder.set_default_paths().map_err(|_| TlsError::Setup)
}

#[cfg(not(target_arch = "wasm32"))]
/// Sets a manual CMS/X.509 context's time from the provider seam, not the host wall clock.
pub fn set_verification_time(context: &mut X509StoreContextRef, now: u64) -> Result<(), TlsError> {
    ffi::set_verification_time(context, now)
}

#[cfg(not(target_arch = "wasm32"))]
/// Matches the vendor's first-subject-CN rule, never SAN; empty patterns disable the check.
/// The original raw ASN1 string is truncated to 255 bytes, and strcmp stops at the first NUL.
pub fn common_name_matches(der: &[u8], pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    X509::from_der(der).is_ok_and(|cert| certificate_name_matches(&cert, pattern))
}

#[cfg(not(target_arch = "wasm32"))]
fn certificate_name_matches(cert: &X509Ref, pattern: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    let Some(cn) = cert.subject_name().entries_by_nid(Nid::COMMONNAME).next() else { return false };
    let raw = cn.data().as_slice();
    let raw = &raw[..raw.len().min(255)];
    let name = &raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())];
    let pattern = pattern.as_bytes();
    !name.is_empty()
        && (name == pattern
            || (pattern.starts_with(b"*.")
                && name.len() >= 2
                && name.iter().position(|&c| c == b'.').is_some_and(|dot| name[dot..] == pattern[1..])))
}

#[cfg(not(target_arch = "wasm32"))]
/// Validates an OCSP staple against peer leaf/index-1 issuer and the exact trust anchors at provider time.
pub fn verify_ocsp(
    response: &[u8],
    peer_chain: &[Vec<u8>],
    roots: &[Vec<u8>],
    unix_seconds: u64,
) -> Result<(), TlsError> {
    let store = store_from_der(roots, unix_seconds)?;
    let chain = peer_chain
        .iter()
        .map(|cert| X509::from_der(cert))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsError::Handshake)?;
    ocsp::verify(response, &chain, &store, unix_seconds, true).map_err(|_| TlsError::Handshake)
}

#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub(crate) fn verify_ocsp_with_store(
    response: &[u8],
    chain: &[X509],
    store: &openssl::x509::store::X509StoreRef,
    now: u64,
) -> Result<(), TlsError> {
    ocsp::verify(response, chain, store, now, false).map_err(|_| TlsError::Handshake)
}

#[cfg(not(target_arch = "wasm32"))]
/// The original EVP build has no EC/DSA methods. Apply that capability restriction to verified paths.
pub fn supported_chain(chain: &StackRef<X509>) -> bool {
    chain.iter().enumerate().all(|(index, cert)| {
        if !cert.public_key().is_ok_and(|key| matches!(key.id(), Id::RSA | Id::RSA_PSS)) {
            return false;
        }
        // Default verification skips a trusted self-issued root's self-signature, not its key or dates.
        if index + 1 == chain.len() && cert.subject_name().try_cmp(cert.issuer_name()).is_ok_and(|order| order.is_eq())
        {
            return true;
        }
        supported_signature_nid(cert.signature_algorithm().object().nid())
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn supported_signature_nid(nid: Nid) -> bool {
    matches!(
        nid,
        Nid::MD4WITHRSAENCRYPTION
            | Nid::MD5WITHRSAENCRYPTION
            | Nid::MD5WITHRSA
            | Nid::SHA1WITHRSAENCRYPTION
            | Nid::SHA1WITHRSA
            | Nid::SHA224WITHRSAENCRYPTION
            | Nid::SHA256WITHRSAENCRYPTION
            | Nid::SHA384WITHRSAENCRYPTION
            | Nid::SHA512WITHRSAENCRYPTION
            | Nid::RIPEMD160WITHRSA
            | Nid::RSASSAPSS
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn peer_chain(ssl: &SslRef) -> Result<Vec<X509>, TlsError> {
    let leaf = ssl.peer_certificate().ok_or(TlsError::Handshake)?;
    let mut chain = vec![leaf];
    if let Some(peers) = ssl.peer_cert_chain() {
        for (index, cert) in peers.iter().enumerate() {
            // OpenSSL's client-side peer stack normally already includes the leaf.
            if index == 0 && cert == chain[0].as_ref() {
                continue;
            }
            chain.push(cert.to_owned());
        }
    }
    Ok(chain)
}

#[cfg(not(target_arch = "wasm32"))]
fn context(time: Arc<dyn VerificationTime>, ocsp_requested: bool, store: X509Store) -> Result<SslContext, TlsError> {
    initialize_crypto()?;
    let mut builder = SslContextBuilder::new(SslMethod::tls_client()).map_err(|_| TlsError::Setup)?;
    // OpenSSL 3 repurposed the old numeric bits; do not apply 0x81000BFF literally to this ABI.
    builder
        .clear_options(SslOptions::NO_SSLV3 | SslOptions::NO_TLSV1 | SslOptions::NO_TLSV1_1 | SslOptions::NO_TLSV1_2);
    builder.set_options(
        SslOptions::ALL
            | SslOptions::NO_SSLV2
            | SslOptions::from_bits_retain(openssl_sys::SSL_OP_LEGACY_SERVER_CONNECT as _),
    );
    builder.set_min_proto_version(Some(SslVersion::SSL3)).map_err(|_| TlsError::Setup)?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_2)).map_err(|_| TlsError::Setup)?;
    builder.set_security_level(0);
    builder.set_cipher_list("ALL:!ADH:!LOW:!EXP:!DH:!MD5:!ECDH:!ECDSA:!DSS:@STRENGTH").map_err(|_| TlsError::Setup)?;
    builder.set_sigalgs_list("RSA+SHA512:RSA+SHA384:RSA+SHA256:RSA+SHA224:RSA+SHA1").map_err(|_| TlsError::Setup)?;
    builder.set_verify(SslVerifyMode::NONE);
    let now = time.unix_seconds();
    builder.verify_param_mut().set_time(now.try_into().map_err(|_| TlsError::Setup)?);
    builder.verify_param_mut().set_auth_level(0);
    builder.set_cert_store(store);
    if ocsp_requested {
        builder
            .set_status_callback(move |ssl| {
                let Some(response) = ssl.ocsp_status() else { return Ok(true) };
                let Ok(chain) = peer_chain(ssl) else { return Ok(false) };
                Ok(ocsp::verify(response, &chain, ssl.ssl_context().cert_store(), time.unix_seconds(), true).is_ok())
            })
            .map_err(|_| TlsError::Setup)?;
    }
    Ok(builder.build())
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_result(result: X509VerifyResult) -> Result<(), TlsError> {
    match result.as_raw() {
        0 => Ok(()),
        9 | 10 => Err(TlsError::CertificateDate),
        _ => Err(TlsError::CertificateRejected),
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum Stream {
    Plain(TcpStream),
    Tls(SslStream<observe::ObservedTcp>),
}

#[cfg(not(target_arch = "wasm32"))]
struct NativeSession {
    stream: Option<Stream>,
    chain: Vec<Vec<u8>>,
    store: Option<Arc<X509Store>>,
    time: Arc<dyn VerificationTime>,
}

#[cfg(not(target_arch = "wasm32"))]
fn io_error(error: &std::io::Error) -> TlsError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => TlsError::Timeout,
        _ => TlsError::Io,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn tcp(addr: Ipv4Addr, port: u16, timeout: Duration) -> Result<TcpStream, TlsError> {
    let stream =
        TcpStream::connect_timeout(&std::net::SocketAddr::from((addr, port)), timeout).map_err(|error| match error
            .kind()
        {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => TlsError::ConnectTimeout,
            _ => TlsError::ConnectFailed,
        })?;
    stream.set_read_timeout(Some(timeout)).map_err(|_| TlsError::Io)?;
    stream.set_write_timeout(Some(timeout)).map_err(|_| TlsError::Io)?;
    Ok(stream)
}

#[cfg(not(target_arch = "wasm32"))]
impl AllnetTls for NativeSession {
    fn connect(
        &mut self,
        addr: Ipv4Addr,
        port: u16,
        options: TlsOptions<'_>,
        timeout: Duration,
    ) -> Result<(), TlsError> {
        self.close();
        let store = trust_store(options.trust, self.time.unix_seconds())?;
        let ctx = context(Arc::clone(&self.time), options.ocsp, store)?;
        // Share the context's exact store with later CMS validation, never substitute the TLS leaf.
        let shared_store = Arc::new(ffi::retain_store(ctx.cert_store())?);
        let mut ssl = Ssl::new(&ctx).map_err(|_| TlsError::Setup)?;
        if options.ocsp {
            ssl.set_status_type(StatusType::OCSP).map_err(|_| TlsError::Setup)?;
        }
        let mut stream = SslStream::new(ssl, observe::ObservedTcp::new(tcp(addr, port, timeout)?, timeout))
            .map_err(|_| TlsError::Setup)?;
        stream.connect().map_err(|error| {
            error.io_error().map(io_error).filter(|error| *error == TlsError::Timeout).unwrap_or(TlsError::Handshake)
        })?;
        stream.get_mut().finish_handshake(timeout).map_err(|error| io_error(&error))?;
        // A declined extension is allowed, an acknowledged-but-missing response is not.
        if options.ocsp
            && stream.get_ref().status_ack
            && (!stream.get_ref().status_seen || stream.ssl().ocsp_status().is_none_or(|response| response.is_empty()))
        {
            return Err(TlsError::Handshake);
        }
        let chain = peer_chain(stream.ssl())?;
        if !certificate_name_matches(&chain[0], options.server_name) {
            return Err(TlsError::Handshake);
        }
        verify_result(stream.ssl().verify_result())?;
        if !stream.ssl().verified_chain().is_some_and(supported_chain) {
            return Err(TlsError::CertificateRejected);
        }
        self.chain =
            chain.iter().map(|cert| cert.to_der().map_err(|_| TlsError::Handshake)).collect::<Result<_, _>>()?;
        self.store = Some(shared_store);
        self.stream = Some(Stream::Tls(stream));
        Ok(())
    }
    fn connect_plain(&mut self, addr: Ipv4Addr, port: u16, timeout: Duration) -> Result<(), TlsError> {
        self.close();
        self.stream = Some(Stream::Plain(tcp(addr, port, timeout)?));
        Ok(())
    }
    fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), TlsError> {
        if timeout.is_zero() {
            return Err(TlsError::Timeout);
        }
        let socket = match self.stream.as_ref().ok_or(TlsError::Closed)? {
            Stream::Plain(socket) => socket,
            Stream::Tls(stream) => &stream.get_ref().socket,
        };
        socket.set_read_timeout(Some(timeout)).map_err(|error| io_error(&error))?;
        socket.set_write_timeout(Some(timeout)).map_err(|error| io_error(&error))
    }
    fn write(&mut self, data: &[u8]) -> Result<(), TlsError> {
        match self.stream.as_mut().ok_or(TlsError::Closed)? {
            Stream::Plain(stream) => stream.write_all(data),
            Stream::Tls(stream) => stream.write_all(data),
        }
        .map_err(|error| io_error(&error))
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        match self.stream.as_mut().ok_or(TlsError::Closed)? {
            Stream::Plain(stream) => stream.read(buf),
            Stream::Tls(stream) => stream.read(buf),
        }
        .map_err(|error| io_error(&error))
    }
    fn peer_chain(&self) -> Vec<Vec<u8>> {
        self.chain.clone()
    }
    fn trust_anchors(&self) -> Vec<Vec<u8>> {
        self.store
            .as_ref()
            .map(|store| store.all_certificates().iter().filter_map(|cert| cert.to_der().ok()).collect())
            .unwrap_or_default()
    }
    fn trust_store(&self) -> Option<Arc<TrustStore>> {
        self.store.clone()
    }
    fn close(&mut self) {
        self.stream = None;
        self.chain.clear();
        self.store = None;
    }
}

/// A cabinet without a network: no session connects, no root is imported, and the verification clock reads zero.
impl TlsProvider for Unsupported {
    fn open(&self) -> Box<dyn AllnetTls> {
        Box::new(Unsupported)
    }
    fn trust_anchors(&self) -> Option<Vec<Vec<u8>>> {
        None
    }
    fn verification_time(&self) -> Arc<dyn VerificationTime> {
        Arc::new(Unsupported)
    }
    fn set_verification_time(&mut self, _source: Arc<dyn VerificationTime>) {}
}

impl VerificationTime for Unsupported {
    fn unix_seconds(&self) -> u64 {
        0
    }
}

impl AllnetTls for Unsupported {
    fn connect(&mut self, _addr: Ipv4Addr, _port: u16, _options: TlsOptions<'_>, _timeout: Duration) -> Result<(), TlsError> {
        Err(TlsError::ConnectFailed)
    }
    fn set_io_timeout(&mut self, _timeout: Duration) -> Result<(), TlsError> {
        Err(TlsError::Closed)
    }
    fn connect_plain(&mut self, _addr: Ipv4Addr, _port: u16, _timeout: Duration) -> Result<(), TlsError> {
        Err(TlsError::ConnectFailed)
    }
    fn write(&mut self, _data: &[u8]) -> Result<(), TlsError> {
        Err(TlsError::Closed)
    }
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, TlsError> {
        Err(TlsError::Closed)
    }
    fn peer_chain(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn trust_anchors(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn trust_store(&self) -> Option<Arc<TrustStore>> {
        None
    }
    fn close(&mut self) {}
}
