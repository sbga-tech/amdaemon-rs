//! Narrow adapters for OpenSSL ownership and verification-time APIs absent from the safe binding.
//! No TLS, ASN1 parser or certificate-path algorithm is implemented here.

use super::TlsError;
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::asn1::{Asn1GeneralizedTimeRef, Asn1Time};
use openssl::ocsp::OcspBasicResponseRef;
use openssl::pkey::Id;
use openssl::stack::StackRef;
use openssl::x509::X509StoreContextRef;
use openssl::x509::store::{X509Store, X509StoreRef};
use openssl::x509::{X509, X509AlgorithmRef, X509Ref};
use openssl_sys as sys;
use std::cmp::Ordering;

unsafe extern "C" {
    fn X509_STORE_up_ref(store: *mut sys::X509_STORE) -> libc::c_int;
    fn X509_STORE_CTX_get0_param(context: *mut sys::X509_STORE_CTX) -> *mut sys::X509_VERIFY_PARAM;
    fn ASN1_TIME_compare(a: *const sys::ASN1_TIME, b: *const sys::ASN1_TIME) -> libc::c_int;
    fn OCSP_resp_get0_signer(
        response: *mut sys::OCSP_BASICRESP,
        signer: *mut *mut sys::X509,
        extra: *mut sys::stack_st_X509,
    ) -> libc::c_int;
    fn OCSP_resp_get0_tbs_sigalg(response: *const sys::OCSP_BASICRESP) -> *const sys::X509_ALGOR;
}

pub(super) fn retain_store(store: &X509StoreRef) -> Result<X509Store, TlsError> {
    // SAFETY: the borrowed store is live; up_ref grants exactly one owned reference to the returned wrapper.
    unsafe {
        if X509_STORE_up_ref(store.as_ptr()) != 1 {
            return Err(TlsError::Setup);
        }
        Ok(X509Store::from_ptr(store.as_ptr()))
    }
}

pub(super) fn ocsp_signer_supported(response: &OcspBasicResponseRef, issuers: &StackRef<X509>) -> bool {
    let mut signer = std::ptr::null_mut();
    // SAFETY: get0 borrows from the live response or issuer stack; neither returned pointer escapes.
    unsafe {
        if OCSP_resp_get0_signer(response.as_ptr(), &mut signer, issuers.as_ptr()) != 1 || signer.is_null() {
            return false;
        }
        let algorithm = OCSP_resp_get0_tbs_sigalg(response.as_ptr());
        !algorithm.is_null()
            && X509Ref::from_ptr(signer).public_key().is_ok_and(|key| matches!(key.id(), Id::RSA | Id::RSA_PSS))
            && super::supported_signature_nid(X509AlgorithmRef::from_ptr(algorithm.cast_mut()).object().nid())
    }
}

pub(super) fn set_verification_time(context: &mut X509StoreContextRef, now: u64) -> Result<(), TlsError> {
    let now = now.try_into().map_err(|_| TlsError::Setup)?;
    // SAFETY: init() keeps the context and its borrowed parameter alive for this synchronous operation.
    unsafe {
        let param = X509_STORE_CTX_get0_param(context.as_ptr());
        if param.is_null() {
            return Err(TlsError::Setup);
        }
        sys::X509_VERIFY_PARAM_set_time(param, now);
        sys::X509_VERIFY_PARAM_set_auth_level(param, 0);
    }
    Ok(())
}

pub(super) fn compare_time(time: &Asn1GeneralizedTimeRef, now: &Asn1Time) -> Result<Ordering, ()> {
    // SAFETY: ASN1_GENERALIZEDTIME and ASN1_TIME are both ASN1_STRING in OpenSSL's public ABI.
    // ASN1_TIME_compare validates the type and encoding; -2 is the documented parse-error sentinel.
    match unsafe { ASN1_TIME_compare(time.as_ptr().cast(), now.as_ptr()) } {
        -1 => Ok(Ordering::Less),
        0 => Ok(Ordering::Equal),
        1 => Ok(Ordering::Greater),
        _ => Err(()),
    }
}
