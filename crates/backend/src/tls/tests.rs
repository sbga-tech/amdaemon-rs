//! Existing offline certificate/OCSP regressions: real DER and RSA signatures, no sockets.

use super::*;
use der::asn1::{Any, BitString, GeneralizedTime, Null, OctetString};
use der::{Decode, Encode};
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::signature::{SignatureEncoding, Signer};
use sha1::{Digest, Sha1};
use x509_cert::Certificate;
use x509_ocsp::{CertId, OcspGeneralizedTime, ResponseBytes, ResponseData, SingleResponse};

const NOW: u64 = 1_800_000_000;

/// A self-signed CA and a version 1 leaf it issued, both valid from 2018-10-15 to 2118-10-15.
fn pki() -> (Vec<u8>, Vec<u8>) {
    use openssl::asn1::{Asn1Integer, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509Builder, X509Name, X509NameBuilder};

    let key = PKey::from_rsa(Rsa::generate(1024).expect("RSA key")).expect("key");
    let name = |common_name: &str| -> X509Name {
        let mut builder = X509NameBuilder::new().expect("name builder");
        builder.append_entry_by_text("CN", common_name).expect("CN");
        builder.build()
    };
    let ca = name("Test CA");
    let certificate = |subject: &X509Name, version: i32, serial: u32, is_ca: bool| {
        let mut builder = X509Builder::new().expect("certificate builder");
        builder.set_version(version).expect("version");
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(serial).expect("serial")).expect("serial");
        builder.set_serial_number(&serial).expect("serial");
        builder.set_subject_name(subject).expect("subject");
        builder.set_issuer_name(&ca).expect("issuer");
        builder.set_not_before(&Asn1Time::from_unix(1_539_631_851).expect("time")).expect("not before");
        builder.set_not_after(&Asn1Time::from_unix(4_695_305_451).expect("time")).expect("not after");
        builder.set_pubkey(&key).expect("public key");
        if is_ca {
            builder.append_extension(BasicConstraints::new().critical().ca().build().expect("CA")).expect("CA");
        }
        builder.sign(&key, MessageDigest::sha256()).expect("signature");
        builder.build().to_der().expect("DER")
    };
    (certificate(&ca, 2, 1, true), certificate(&name("server"), 0, 0, false))
}

fn signed_fixture() -> (rsa::pkcs1v15::SigningKey<Sha1>, Vec<Vec<u8>>) {
    let key = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("test RSA key");
    let public = key.to_public_key().to_pkcs1_der().expect("public key");
    let key = rsa::pkcs1v15::SigningKey::<Sha1>::new(key);
    let (root, leaf) = pki();
    let mut root = Certificate::from_der(&root).expect("root");
    root.tbs_certificate.subject_public_key_info.subject_public_key =
        BitString::from_bytes(public.as_bytes()).expect("key bits");
    let mut leaf = Certificate::from_der(&leaf).expect("leaf DER");
    for certificate in [&mut root, &mut leaf] {
        certificate.signature_algorithm.oid = der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
        certificate.tbs_certificate.signature = certificate.signature_algorithm.clone();
        let signature = key.sign(&certificate.tbs_certificate.to_der().expect("TBS"));
        certificate.signature = BitString::from_bytes(&signature.to_bytes()).expect("signature bits");
    }
    (key, vec![leaf.to_der().expect("leaf DER"), root.to_der().expect("root DER")])
}

fn verify_chain(chain: &[Vec<u8>], roots: &[Vec<u8>], now: u64) -> Result<(), TlsError> {
    use openssl::stack::Stack;
    use openssl::x509::{X509PurposeId, X509StoreContext};
    let mut builder = X509StoreBuilder::new().map_err(|_| TlsError::Setup)?;
    set_store_time(&mut builder, now)?;
    builder.set_purpose(X509PurposeId::SSL_SERVER).map_err(|_| TlsError::Setup)?;
    for root in roots {
        builder.add_cert(X509::from_der(root).map_err(|_| TlsError::Setup)?).map_err(|_| TlsError::Setup)?;
    }
    let store = builder.build();
    let leaf = X509::from_der(&chain[0]).expect("leaf");
    let mut untrusted = Stack::new().expect("stack");
    for certificate in &chain[1..] {
        untrusted.push(X509::from_der(certificate).expect("issuer")).expect("stack push");
    }
    let mut context = X509StoreContext::new().expect("context");
    context
        .init(&store, &leaf, &untrusted, |context| {
            let _ = context.verify_cert()?;
            Ok(context.error())
        })
        .map_err(|_| TlsError::Setup)
        .and_then(verify_result)
}

#[test]
fn cn_policy_is_independent_of_trust_and_certificate_dates() {
    let (_, chain) = signed_fixture();
    let roots = vec![chain[1].clone()];
    assert_eq!(verify_chain(&chain, &roots, NOW), Ok(()));
    assert_eq!(verify_chain(&chain, &[], NOW), Err(TlsError::CertificateRejected));
    assert_eq!(verify_chain(&chain, &roots, 1_000_000_000), Err(TlsError::CertificateDate));
    assert_eq!(verify_chain(&chain, &roots, 5_000_000_000), Err(TlsError::CertificateDate));
    assert!(matches!(trust_store(TlsTrust::Pem(b"not a certificate"), NOW), Err(TlsError::Setup)));
    assert!(common_name_matches(&chain[1], ""), "empty patterns do not require a CN");
    let mut leaf = Certificate::from_der(&chain[0]).expect("leaf");
    for (name, accepted) in [
        ("at.auth.sys-all.net", true),
        ("op.auth.sys-all.net", true),
        ("a.b.auth.sys-all.net", false),
        ("AT.AUTH.SYS-ALL.NET", false),
        ("*.auth.sys-all.net", true),
    ] {
        leaf.tbs_certificate.subject = format!("CN={name}").parse().expect("CN subject");
        let certificate = leaf.to_der().expect("changed CN");
        assert_eq!(common_name_matches(&certificate, "*.auth.sys-all.net"), accepted, "{name}");
        assert!(common_name_matches(&certificate, name), "case-sensitive exact CN");
    }
}

fn time(seconds: u64) -> OcspGeneralizedTime {
    OcspGeneralizedTime(GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).expect("OCSP time"))
}

fn staple(key: &rsa::pkcs1v15::SigningKey<Sha1>, issuer: &Certificate, status: SingleResponse) -> Vec<u8> {
    let data = ResponseData {
        version: Default::default(),
        responder_id: x509_ocsp::ResponderId::ByName(issuer.tbs_certificate.subject.clone()),
        produced_at: time(NOW),
        responses: vec![status],
        response_extensions: None,
    };
    let signature = key.sign(&data.to_der().expect("response TBS"));
    let basic = x509_ocsp::BasicOcspResponse {
        tbs_response_data: data,
        signature_algorithm: issuer.signature_algorithm.clone(),
        signature: BitString::from_bytes(&signature.to_bytes()).expect("response signature"),
        certs: None,
    };
    x509_ocsp::OcspResponse {
        response_status: x509_ocsp::OcspResponseStatus::Successful,
        response_bytes: Some(ResponseBytes {
            response_type: der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1"),
            response: OctetString::new(basic.to_der().expect("basic response")).expect("response bytes"),
        }),
    }
    .to_der()
    .expect("response DER")
}

#[test]
fn supplied_ocsp_staples_require_signed_good_matching_zero_tolerance_status() {
    let (key, chain) = signed_fixture();
    let roots = vec![chain[1].clone()];
    let issuer = Certificate::from_der(&chain[1]).expect("issuer");
    let leaf = Certificate::from_der(&chain[0]).expect("leaf");
    let status = SingleResponse {
        cert_id: CertId {
            hash_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                oid: der::asn1::ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
                parameters: Some(Any::encode_from(&Null).expect("NULL")),
            },
            issuer_name_hash: OctetString::new(
                Sha1::digest(issuer.tbs_certificate.subject.to_der().expect("issuer name")).to_vec(),
            )
            .expect("name hash"),
            issuer_key_hash: OctetString::new(
                Sha1::digest(issuer.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes()).to_vec(),
            )
            .expect("key hash"),
            serial_number: leaf.tbs_certificate.serial_number,
        },
        cert_status: x509_ocsp::CertStatus::Good(Null),
        this_update: time(1_500_000_000),
        next_update: None,
        single_extensions: None,
    };
    let response = staple(&key, &issuer, status.clone());
    assert_eq!(verify_ocsp(&response, &chain, &roots, NOW), Ok(()), "no maximum response age");
    assert_eq!(
        verify_ocsp(&response, &chain[..1], &roots, NOW),
        Err(TlsError::Handshake),
        "issuer must be peer index 1"
    );
    let mut exact = status.clone();
    exact.this_update = time(NOW);
    exact.next_update = Some(time(NOW));
    assert_eq!(
        verify_ocsp(&staple(&key, &issuer, exact), &chain, &roots, NOW),
        Err(TlsError::Handshake),
        "nextUpdate equality is expired"
    );
    let mut future = status.clone();
    future.this_update = time(NOW + 1);
    let mut stale = status.clone();
    stale.next_update = Some(time(NOW - 1));
    let mut unknown = status.clone();
    unknown.cert_status = x509_ocsp::CertStatus::Unknown(Null);
    let mut wrong_id = status;
    wrong_id.cert_id.issuer_key_hash = OctetString::new([0u8; 20]).expect("wrong issuer hash");
    for invalid in [future, stale, unknown, wrong_id] {
        assert_eq!(verify_ocsp(&staple(&key, &issuer, invalid), &chain, &roots, NOW), Err(TlsError::Handshake));
    }
    let mut damaged = response;
    *damaged.last_mut().expect("signed response") ^= 1;
    assert_eq!(verify_ocsp(&damaged, &chain, &roots, NOW), Err(TlsError::Handshake), "bad signature");
}
