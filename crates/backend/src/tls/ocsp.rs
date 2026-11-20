//! OCSP_basic_verify with only the TLS index-1 issuer as external untrusted pool. Response-embedded
//! certificates remain available to OpenSSL. Status freshness uses the provider clock, not wall time.

use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::ocsp::{OcspCertId, OcspCertStatus, OcspFlag, OcspResponse, OcspResponseStatus};
use openssl::stack::Stack;
use openssl::x509::X509;
use openssl::x509::store::X509StoreRef;
use std::cmp::Ordering;

pub(super) fn verify(
    response: &[u8],
    chain: &[X509],
    store: &X509StoreRef,
    now: u64,
    legacy_algorithms: bool,
) -> Result<(), ()> {
    let leaf = chain.first().ok_or(())?;
    let issuer = chain.get(1).ok_or(())?;
    let response = OcspResponse::from_der(response).map_err(|_| ())?;
    if response.status() != OcspResponseStatus::SUCCESSFUL {
        return Err(());
    }
    let basic = response.basic().map_err(|_| ())?;
    let mut issuers = Stack::new().map_err(|_| ())?;
    issuers.push(issuer.to_owned()).map_err(|_| ())?;
    // ALL.Net's OpenSSL build has no EC/DSA; WinHTTP delivery did not share that compile-time limit.
    if legacy_algorithms && !super::ffi::ocsp_signer_supported(&basic, &issuers) {
        return Err(());
    }
    basic.verify(&issuers, store, OcspFlag::empty()).map_err(|_| ())?;
    let id = OcspCertId::from_cert(MessageDigest::sha1(), leaf, issuer).map_err(|_| ())?;
    let status = basic.find_status(&id).ok_or(())?;
    if status.status != OcspCertStatus::GOOD {
        return Err(());
    }
    // OCSP_check_validity(0,-1) has no injectable clock. Its equivalent comparisons are delegated to
    // OpenSSL ASN1_TIME_compare against the same FILETIME-derived second used by the X509 store.
    let now = Asn1Time::from_unix(now.try_into().map_err(|_| ())?).map_err(|_| ())?;
    if super::ffi::compare_time(status.this_update, &now)? == Ordering::Greater {
        return Err(());
    }
    if let Some(next) = status.next_update() {
        // The original X509_cmp_time treats equality as past: nextUpdate == now is stale.
        if super::ffi::compare_time(next, &now)? != Ordering::Greater {
            return Err(());
        }
    }
    Ok(())
}
