//! The trust roots of the ALL.Net TLS transport on a cabinet: exactly the current-user `ROOT` store, through
//! `schannel`, without `SSL_CERT_FILE` overrides.

use openssl::x509::X509;
use openssl::x509::store::X509StoreBuilder;

use crate::tls::TlsError;

/// Copies the current-user `ROOT` certificates into `builder`, stopping at the first one OpenSSL rejects.
pub(crate) fn import_roots(builder: &mut X509StoreBuilder) -> Result<(), TlsError> {
    let roots = schannel::cert_store::CertStore::open_current_user("ROOT").map_err(|_| TlsError::Setup)?;
    for root in roots.certs() {
        let Ok(cert) = X509::from_der(root.to_der()) else { break };
        if builder.add_cert(cert).is_err() {
            break;
        }
    }
    Ok(())
}
