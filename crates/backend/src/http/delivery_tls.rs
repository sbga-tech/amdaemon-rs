//! Extra WinHTTP delivery gates over ordinary HTTPS chain/hostname validation. OpenSSL supplies TLS,
//! X.509, OCSP and ASN1 name decoding; ureq retains HTTP framing, cancellation and operation timeouts.

use super::HttpError;
use crate::tls::{SystemVerificationTime, TlsTrust, VerificationTime};
use openssl::nid::Nid;
use openssl::ssl::{SslConnector, SslMethod, SslStream, StatusType};
use openssl::x509::X509Ref;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector, Transport, TransportAdapter,
};

pub(super) fn agent(cancelled: Arc<AtomicBool>) -> Result<ureq::Agent, HttpError> {
    crate::tls::initialize_crypto().map_err(|error| HttpError::Transfer(error.to_string()))?;
    let mut tls =
        SslConnector::builder(SslMethod::tls_client()).map_err(|error| HttpError::Transfer(error.to_string()))?;
    tls.set_cert_store(
        crate::tls::trust_store(TlsTrust::WindowsRoot, SystemVerificationTime.unix_seconds())
            .map_err(|error| HttpError::Transfer(error.to_string()))?,
    );
    let connector =
        ().chain(TcpConnector::default()).chain(DeliveryConnector(tls.build())).chain(PhaseConnector(cancelled));
    let config = ureq::Agent::config_builder().http_status_as_error(false).max_redirects(0).proxy(None).build();
    Ok(ureq::Agent::with_parts(config, connector, DefaultResolver::default()))
}

pub(super) fn direct_agent(cancelled: Arc<AtomicBool>) -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    use ureq::unversioned::transport::NativeTlsConnector;
    let tls = TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build();
    let config =
        ureq::Agent::config_builder().http_status_as_error(false).max_redirects(0).proxy(None).tls_config(tls).build();
    let connector =
        ().chain(TcpConnector::default()).chain(NativeTlsConnector::default()).chain(PhaseConnector(cancelled));
    ureq::Agent::with_parts(config, connector, DefaultResolver::default())
}

/// ureq's body timeout is a total body budget, not WinHTTP's receive-operation timeout. Every progressing
/// transport read gets its own 30-second allowance.
#[derive(Debug)]
struct PhaseConnector(Arc<AtomicBool>);
impl<In: Transport> Connector<In> for PhaseConnector {
    type Out = PhaseTransport<In>;
    fn connect(&self, _: &ConnectionDetails<'_>, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| PhaseTransport { inner, cancelled: Arc::clone(&self.0) }))
    }
}
#[derive(Debug)]
struct PhaseTransport<In> {
    inner: In,
    cancelled: Arc<AtomicBool>,
}
impl<In> PhaseTransport<In> {
    fn ensure_active(&self) -> Result<(), ureq::Error> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "delivery cancelled").into())
        } else {
            Ok(())
        }
    }
}
impl<In: Transport> Transport for PhaseTransport<In> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }
    fn transmit_output(&mut self, amount: usize, _: NextTimeout) -> Result<(), ureq::Error> {
        self.ensure_active()?;
        self.inner.transmit_output(
            amount,
            NextTimeout {
                after: ureq::unversioned::transport::time::Duration::from_secs(30),
                reason: ureq::Timeout::SendBody,
            },
        )
    }
    fn await_input(&mut self, _: NextTimeout) -> Result<bool, ureq::Error> {
        self.ensure_active()?;
        self.inner.await_input(NextTimeout {
            after: ureq::unversioned::transport::time::Duration::from_secs(30),
            reason: ureq::Timeout::RecvBody,
        })
    }
    fn is_open(&mut self) -> bool {
        !self.cancelled.load(Ordering::Relaxed) && self.inner.is_open()
    }
    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

/// CERT_NAME_SIMPLE_DISPLAY_TYPE chooses CN, OU, O, then email. The original's 65-WCHAR buffer and
/// case-sensitive suffix-from-first-dot comparison are distinct from ordinary DNS hostname validation.
fn display_name_matches(cert: &X509Ref) -> bool {
    let alternatives = cert.subject_alt_names();
    let subject = if cert.subject_name().entries().next().is_none() {
        alternatives
            .as_ref()
            .and_then(|names| names.iter().find_map(|name| name.directory_name()))
            .unwrap_or_else(|| cert.subject_name())
    } else {
        cert.subject_name()
    };
    let preferred = [Nid::COMMONNAME, Nid::ORGANIZATIONALUNITNAME, Nid::ORGANIZATIONNAME, Nid::PKCS9_EMAILADDRESS]
        .into_iter()
        .find_map(|nid| subject.entries_by_nid(nid).next());
    let name = if let Some(entry) = preferred {
        entry.data().to_string().ok()
    } else if let Some(email) = alternatives.as_ref().and_then(|names| names.iter().find_map(|name| name.email())) {
        Some(email.to_owned())
    } else {
        subject.entries().next().and_then(|entry| entry.data().to_string().ok())
    };
    let Some(name) = name else { return false };
    let units = name.encode_utf16().take(64).take_while(|unit| *unit != 0);
    units.clone().eq("*.auth.sys-all.net".encode_utf16())
        || units.skip_while(|unit| *unit != u16::from(b'.')).eq(".auth.sys-all.net".encode_utf16())
}

#[derive(Debug)]
struct DeliveryConnector(SslConnector);
impl<In: Transport> Connector<In> for DeliveryConnector {
    type Out = Either<In, DeliveryTransport>;
    fn connect(&self, details: &ConnectionDetails<'_>, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else { return Err(ureq::Error::ConnectionFailed) };
        if !details.needs_tls() {
            return Err(std::io::Error::other("delivery certificate gate requires HTTPS (-27)").into());
        }
        if transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details.uri.host().ok_or(ureq::Error::ConnectionFailed)?;
        let mut ssl =
            self.0.configure().map_err(std::io::Error::other)?.into_ssl(host).map_err(std::io::Error::other)?;
        ssl.set_status_type(StatusType::OCSP).map_err(std::io::Error::other)?;
        let mut adapter = TransportAdapter::new(transport.boxed());
        adapter.set_timeout(details.timeout);
        let mut stream = SslStream::new(ssl, adapter).map_err(std::io::Error::other)?;
        stream.connect().map_err(std::io::Error::other)?;
        let chain = crate::tls::peer_chain(stream.ssl()).map_err(std::io::Error::other)?;
        let response = stream
            .ssl()
            .ocsp_status()
            .filter(|response| !response.is_empty())
            .ok_or_else(|| std::io::Error::other("delivery missing OCSP response (-27)"))?;
        if !display_name_matches(&chain[0])
            || crate::tls::verify_ocsp_with_store(
                response,
                &chain,
                stream.ssl().ssl_context().cert_store(),
                SystemVerificationTime.unix_seconds(),
            )
            .is_err()
        {
            return Err(std::io::Error::other("delivery certificate gate (-27)").into());
        }
        Ok(Some(Either::B(DeliveryTransport {
            stream,
            buffers: LazyBuffers::new(details.config.input_buffer_size(), details.config.output_buffer_size()),
        })))
    }
}

struct DeliveryTransport {
    stream: SslStream<TransportAdapter>,
    buffers: LazyBuffers,
}
impl std::fmt::Debug for DeliveryTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("DeliveryTransport").finish_non_exhaustive()
    }
}
impl Transport for DeliveryTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        self.stream.write_all(&self.buffers.output()[..amount])?;
        Ok(())
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let amount = self.stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }
    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }
    fn is_tls(&self) -> bool {
        true
    }
}
