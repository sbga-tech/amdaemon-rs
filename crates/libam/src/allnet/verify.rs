//! Auth 2.0 CMS verification (`spec/libam/allnet.md` part 6 section 5).
//!
//! OpenSSL decodes the first BER-capable ContentInfo and verifies every signer's signature, signed attributes
//! and content digest. Only then may any signer establish trust against the connected TLS session's X.509
//! store, using its peer chain (including the leaf) as the only untrusted pool. Embedded CMS certificates may
//! identify signers but are not added to that chain pool. Certificate time comes from the TLS provider's
//! independent FILETIME-derived clock, not the calendar clock used for renewal and offline grace.

use backend::tls::TrustStore;
#[cfg(not(target_arch = "wasm32"))]
use openssl::cms::CmsContentInfo;
#[cfg(not(target_arch = "wasm32"))]
use openssl::stack::Stack;
#[cfg(not(target_arch = "wasm32"))]
use openssl::x509::X509;

/// Unix time (UTC seconds) the validity dates are compared with.
pub type UnixSeconds = u64;

/// The longest signed content alAuth accepts (`CMS_get0_content` cap).
pub const CONTENT_CAP: usize = 256;

/// `0x1403FC230`: verifies the first CMS object and returns its encapsulated content, at most [`CONTENT_CAP`].
///
/// `store` must be the connected session's store, never a store implicitly trusting its peer leaf. All signer
/// signatures must verify; trust requires only one signer chain. Trailing input bytes are deliberately ignored.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_auth_data(
    encoded: &[u8],
    peer_chain: &[Vec<u8>],
    store: &TrustStore,
    now: UnixSeconds,
) -> Option<Vec<u8>> {
    if peer_chain.is_empty() {
        return None;
    }
    backend::tls::initialize_crypto().ok()?;
    let mut cms = CmsContentInfo::from_der(encoded).ok()?;
    let mut peers = Stack::new().ok()?;
    for certificate in peer_chain {
        peers.push(X509::from_der(certificate).ok()?).ok()?;
    }
    if !native::verify_signatures(&mut cms, &peers, store) || !native::any_trusted_signer(&cms, &peers, store, now) {
        return None;
    }
    let content = native::content(&cms)?;
    (content.len() <= CONTENT_CAP).then(|| content.to_vec())
}

/// Without OpenSSL no CMS object verifies. No [`TrustStore`] exists on this target either, so no session offers
/// evidence and Auth 2.0 answers are refused before this is reached.
#[cfg(target_arch = "wasm32")]
pub fn verify_auth_data(
    _encoded: &[u8],
    _peer_chain: &[Vec<u8>],
    store: &TrustStore,
    _now: UnixSeconds,
) -> Option<Vec<u8>> {
    match *store {}
}

// The binding's safe CMS_verify always allocates an output BIO, even when no output is requested, and lacks
// CMS_get0_signers/CMS_get0_content. This narrow adapter preserves the original NULL output and ownership;
// parsing, cryptographic algorithms and X.509 path validation remain entirely OpenSSL's implementation.
#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
mod native {
    use std::ptr;

    use foreign_types::ForeignTypeRef;
    use openssl::asn1::Asn1OctetStringRef;
    use openssl::cms::{CMSOptions, CmsContentInfoRef};
    use openssl::error::ErrorStack;
    use openssl::pkey::Id;
    use openssl::stack::StackRef;
    use openssl::x509::store::X509StoreRef;
    use openssl::x509::{X509, X509StoreContext};
    use openssl_sys as ffi;

    unsafe extern "C" {
        fn CMS_get0_signers(cms: *mut ffi::CMS_ContentInfo) -> *mut ffi::stack_st_X509;
        fn CMS_get0_content(cms: *mut ffi::CMS_ContentInfo) -> *mut *mut ffi::ASN1_OCTET_STRING;
    }

    pub(super) fn verify_signatures(cms: &mut CmsContentInfoRef, peers: &StackRef<X509>, store: &X509StoreRef) -> bool {
        // SAFETY: all pointers are owned by live binding objects for this call. No detached content or output
        // BIO is supplied. The sole flag skips only certificate-path validation, which follows separately.
        let valid = unsafe {
            ffi::CMS_verify(
                cms.as_ptr(),
                peers.as_ptr(),
                store.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                CMSOptions::NO_SIGNER_CERT_VERIFY.bits(),
            ) == 1
        };
        if !valid {
            let _ = ErrorStack::get();
        }
        valid
    }

    // CMS_get0_signers allocates the stack but borrows its certificates from CMS. Stack<X509> would incorrectly
    // free the borrowed certificates, so release only the stack container, before the CMS object is dropped.
    struct Signers(*mut ffi::stack_st_X509);

    impl Drop for Signers {
        fn drop(&mut self) {
            // SAFETY: this non-null stack is exclusively owned by this guard; its certificates remain CMS-owned.
            unsafe { ffi::OPENSSL_sk_free(self.0.cast()) };
        }
    }

    pub(super) fn any_trusted_signer(
        cms: &CmsContentInfoRef,
        peers: &StackRef<X509>,
        store: &X509StoreRef,
        now: u64,
    ) -> bool {
        // SAFETY: CMS remains alive throughout this function and the preceding verification resolved all signers.
        let signers = unsafe { CMS_get0_signers(cms.as_ptr()) };
        if signers.is_null() {
            let _ = ErrorStack::get();
            return false;
        }
        let signers = Signers(signers);
        // SAFETY: the stack is non-null, contains borrowed X509 pointers, and cannot outlive its guard or CMS.
        let certificates = unsafe { StackRef::<X509>::from_ptr(signers.0) };
        // The original EVP build has no EC/DSA signer methods, even if a different signer supplies trust.
        if certificates
            .iter()
            .any(|signer| !signer.public_key().is_ok_and(|key| matches!(key.id(), Id::RSA | Id::RSA_PSS)))
        {
            return false;
        }
        let Ok(mut context) = X509StoreContext::new() else { return false };
        certificates.iter().any(|signer| {
            context
                .init(store, signer, peers, |context| {
                    // Update this context's clock, not the shared session store.
                    if backend::tls::set_verification_time(context, now).is_err() {
                        return Ok(false);
                    }
                    if !context.verify_cert()? {
                        return Ok(false);
                    }
                    Ok(context.chain().is_some_and(backend::tls::supported_chain))
                })
                .is_ok_and(|valid| valid)
        })
    }

    pub(super) fn content(cms: &CmsContentInfoRef) -> Option<&[u8]> {
        // SAFETY: get0 returns CMS-owned content. Both pointer levels are checked, and the returned slice's
        // lifetime is tied to the borrowed CMS; nothing mutates or frees it before the caller copies the bytes.
        unsafe {
            let content = CMS_get0_content(cms.as_ptr());
            if content.is_null() || (*content).is_null() {
                return None;
            }
            Some(Asn1OctetStringRef::from_ptr(*content).as_slice())
        }
    }
}
