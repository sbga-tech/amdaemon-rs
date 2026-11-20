//! The trust roots of the ALL.Net TLS transport on a macOS development host: the certificates the user, admin and
//! system trust settings mark as roots, through `security-framework`.

use std::collections::HashMap;

use openssl::x509::X509;
use openssl::x509::store::X509StoreBuilder;
use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};

use crate::tls::TlsError;

/// Copies every trusted root into `builder`; the first domain that rules on a certificate decides.
pub(crate) fn import_roots(builder: &mut X509StoreBuilder) -> Result<(), TlsError> {
    let mut certificates = HashMap::new();
    for domain in [Domain::User, Domain::Admin, Domain::System] {
        let settings = TrustSettings::new(domain);
        let roots = settings.iter().map_err(|_| TlsError::Setup)?;
        for root in roots {
            let decision = settings
                .tls_trust_settings_for_certificate(&root)
                .map_err(|_| TlsError::Setup)?
                .unwrap_or(TrustSettingsForCertificate::TrustRoot);
            certificates.entry(root.to_der()).or_insert(decision);
        }
    }
    for (der, decision) in certificates {
        if matches!(decision, TrustSettingsForCertificate::TrustRoot | TrustSettingsForCertificate::TrustAsRoot) {
            let cert = X509::from_der(&der).map_err(|_| TlsError::Setup)?;
            builder.add_cert(cert).map_err(|_| TlsError::Setup)?;
        }
    }
    Ok(())
}
