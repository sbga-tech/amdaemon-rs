//! Auth 2.0 acceptance regressions with real OpenSSL signatures and offline certificate stores.

use foreign_types::ForeignType;
use libam::allnet::verify::verify_auth_data;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::stack::Stack;
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier};
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::{X509, X509NameBuilder};
use openssl_sys as ffi;

const NOW: u64 = 1_800_000_000;
const CONTENT: &[u8] = b"result=0&renewal=2027-01-01T00:00:00Z&limit=2028-01-01T00:00:00Z";

struct Identity {
    certificate: X509,
    key: PKey<Private>,
}

fn identity(name: &str, serial: u32, issuer: Option<&Identity>, ca: bool) -> Identity {
    let key = PKey::from_rsa(Rsa::generate(2048).expect("RSA key")).expect("private key");
    let mut subject = X509NameBuilder::new().expect("subject");
    subject.append_entry_by_text("CN", name).expect("CN");
    let subject = subject.build();
    let mut certificate = X509::builder().expect("certificate");
    certificate.set_version(2).expect("version");
    certificate.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap()).unwrap();
    certificate.set_subject_name(&subject).unwrap();
    certificate.set_issuer_name(issuer.map_or(subject.as_ref(), |issuer| issuer.certificate.subject_name())).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate.set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap()).unwrap();
    certificate.set_not_after(&Asn1Time::from_unix(1_900_000_000).unwrap()).unwrap();
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if ca {
        constraints.ca();
    }
    certificate.append_extension(constraints.build().unwrap()).unwrap();
    let mut usage = KeyUsage::new();
    if ca {
        usage.key_cert_sign();
    } else {
        usage.digital_signature();
    }
    certificate.append_extension(usage.build().unwrap()).unwrap();
    let ski = SubjectKeyIdentifier::new()
        .build(&certificate.x509v3_context(issuer.map(|issuer| issuer.certificate.as_ref()), None))
        .unwrap();
    certificate.append_extension(ski).unwrap();
    certificate.sign(issuer.map_or(&key, |issuer| &issuer.key), MessageDigest::sha384()).unwrap();
    Identity { certificate: certificate.build(), key }
}

fn store(root: &Identity) -> X509Store {
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(root.certificate.clone()).unwrap();
    store.build()
}

#[derive(Clone, Copy)]
enum Mutation {
    None,
    BadSignature,
    DuplicateDigest,
    MultivaluedDigest,
}

enum SignerInfo {}

unsafe extern "C" {
    fn CMS_SignerInfo_get0_pkey_ctx(signer: *mut SignerInfo) -> *mut ffi::EVP_PKEY_CTX;
    fn CMS_add1_signer(
        cms: *mut ffi::CMS_ContentInfo,
        signer: *mut ffi::X509,
        key: *mut ffi::EVP_PKEY,
        digest: *const ffi::EVP_MD,
        flags: u32,
    ) -> *mut SignerInfo;
    fn CMS_final(cms: *mut ffi::CMS_ContentInfo, input: *mut ffi::BIO, detached: *mut ffi::BIO, flags: u32) -> i32;
    fn CMS_SignerInfo_get0_signature(signer: *mut SignerInfo) -> *mut ffi::ASN1_OCTET_STRING;
    fn CMS_signed_get_attr_count(signer: *const SignerInfo) -> i32;
    fn CMS_signed_get_attr(signer: *const SignerInfo, index: i32) -> *mut ffi::X509_ATTRIBUTE;
    fn CMS_signed_get_attr_by_NID(signer: *const SignerInfo, nid: i32, last: i32) -> i32;
    fn CMS_signed_add1_attr_by_NID(
        signer: *mut SignerInfo,
        nid: i32,
        kind: i32,
        data: *const std::ffi::c_void,
        length: i32,
    ) -> i32;
}

// Fixtures need alternate digests, multiple signers and correctly signed malformed attributes. The high-level
// binding only exposes CMS_sign's default digest; these adapters use OpenSSL's own CMS/ASN.1 encoders instead.
fn signed(identities: &[&Identity], content: &[u8], options: CMSOptions, mutation: Mutation) -> Vec<u8> {
    let cms =
        CmsContentInfo::sign::<Private>(None, None, None, None, CMSOptions::PARTIAL | CMSOptions::BINARY).unwrap();
    let flags = CMSOptions::CMS_NOCERTS | CMSOptions::NOSMIMECAP | options;
    let mut signers = Vec::new();
    // SAFETY: the CMS, all keys and certificates outlive finalization. The memory BIO borrows content only
    // until CMS_final returns and is released exactly once. SignerInfo pointers remain CMS-owned.
    unsafe {
        for identity in identities {
            let signer = CMS_add1_signer(
                cms.as_ptr(),
                identity.certificate.as_ptr(),
                identity.key.as_ptr(),
                MessageDigest::sha384().as_ptr(),
                flags.bits(),
            );
            assert!(!signer.is_null(), "add CMS signer");
            if options.contains(CMSOptions::KEY_PARAM) {
                let context = CMS_SignerInfo_get0_pkey_ctx(signer);
                assert!(!context.is_null(), "RSA-PSS context");
                assert_eq!(ffi::EVP_PKEY_CTX_set_rsa_padding(context, ffi::RSA_PKCS1_PSS_PADDING), 1);
                assert_eq!(ffi::EVP_PKEY_CTX_set_rsa_pss_saltlen(context, 48), 1);
            }
            signers.push(signer);
        }
        let input = ffi::BIO_new_mem_buf(content.as_ptr().cast(), i32::try_from(content.len()).unwrap());
        assert!(!input.is_null(), "content BIO");
        let result = CMS_final(cms.as_ptr(), input, std::ptr::null_mut(), CMSOptions::BINARY.bits());
        ffi::BIO_free_all(input);
        assert_eq!(result, 1, "finalize CMS");
        let signer = *signers.last().unwrap();
        match mutation {
            Mutation::None => {}
            Mutation::BadSignature => {
                let signature = CMS_SignerInfo_get0_signature(signer);
                let data = ffi::ASN1_STRING_get0_data(signature.cast()).cast_mut();
                *data ^= 1;
            }
            Mutation::DuplicateDigest | Mutation::MultivaluedDigest => {
                let digest = openssl::hash::hash(MessageDigest::sha384(), content).unwrap();
                let nid = openssl::nid::Nid::PKCS9_MESSAGEDIGEST.as_raw();
                let mut extra = digest.to_vec();
                extra[0] ^= 1; // Keep one correct value and add a distinct invalid one.
                if matches!(mutation, Mutation::DuplicateDigest) {
                    assert_eq!(
                        CMS_signed_add1_attr_by_NID(
                            signer,
                            nid,
                            ffi::V_ASN1_OCTET_STRING,
                            extra.as_ptr().cast(),
                            extra.len() as i32
                        ),
                        1
                    );
                } else {
                    let index = CMS_signed_get_attr_by_NID(signer, nid, -1);
                    let attribute = CMS_signed_get_attr(signer, index);
                    assert_eq!(
                        ffi::X509_ATTRIBUTE_set1_data(
                            attribute,
                            ffi::V_ASN1_OCTET_STRING,
                            extra.as_ptr().cast(),
                            extra.len() as i32
                        ),
                        1
                    );
                }
                let mut attributes = Vec::new();
                for index in 0..CMS_signed_get_attr_count(signer) {
                    let attribute = CMS_signed_get_attr(signer, index);
                    let length = ffi::i2d_X509_ATTRIBUTE(attribute, std::ptr::null_mut());
                    assert!(length > 0);
                    let mut encoded = vec![0; length as usize];
                    let mut pointer = encoded.as_mut_ptr();
                    assert_eq!(ffi::i2d_X509_ATTRIBUTE(attribute, &mut pointer), length);
                    attributes.push(encoded);
                }
                attributes.sort();
                let attributes: Vec<u8> = attributes.into_iter().flatten().collect();
                let mut encoded = vec![0x31]; // DER SET OF encoded signed attributes, not a CMS parser.
                if attributes.len() < 128 {
                    encoded.push(attributes.len() as u8);
                } else if attributes.len() < 256 {
                    encoded.extend_from_slice(&[0x81, attributes.len() as u8]);
                } else {
                    encoded.extend_from_slice(&[0x82, (attributes.len() >> 8) as u8, attributes.len() as u8]);
                }
                encoded.extend_from_slice(&attributes);
                let mut signing = Signer::new(MessageDigest::sha384(), &identities.last().unwrap().key).unwrap();
                signing.update(&encoded).unwrap();
                let signature = signing.sign_to_vec().unwrap();
                assert_eq!(
                    ffi::ASN1_STRING_set(
                        CMS_SignerInfo_get0_signature(signer).cast(),
                        signature.as_ptr().cast(),
                        signature.len() as i32
                    ),
                    1
                );
            }
        }
    }
    cms.to_der().unwrap()
}

#[test]
fn auth_data_accepts_sha384_subject_key_signer_ber_and_trailing_bytes() {
    let root = identity("root", 1, None, true);
    let signer = identity("signer", 2, Some(&root), false);
    let peers = vec![signer.certificate.to_der().unwrap()];
    let store = store(&root);
    let cms = signed(&[&signer], CONTENT, CMSOptions::USE_KEYID, Mutation::None);
    assert_eq!(verify_auth_data(&cms, &peers, &store, NOW).as_deref(), Some(CONTENT));
    let header = if cms[1] & 0x80 == 0 { 2 } else { 2 + usize::from(cms[1] & 0x7f) };
    let pss = signed(&[&signer], CONTENT, CMSOptions::USE_KEYID | CMSOptions::KEY_PARAM, Mutation::None);
    assert_eq!(verify_auth_data(&pss, &peers, &store, NOW).as_deref(), Some(CONTENT));
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&cms[header..]);
    ber.extend_from_slice(&[0, 0, 0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(verify_auth_data(&ber, &peers, &store, NOW).as_deref(), Some(CONTENT));
}

#[test]
fn auth_data_requires_all_signatures_and_lookups_but_only_one_trusted_signer() {
    let root = identity("root", 1, None, true);
    let good = identity("good", 2, Some(&root), false);
    let untrusted = identity("untrusted", 3, None, false);
    let peers = vec![good.certificate.to_der().unwrap(), untrusted.certificate.to_der().unwrap()];
    let store = store(&root);
    let cms = signed(&[&good, &untrusted], CONTENT, CMSOptions::empty(), Mutation::None);
    assert_eq!(verify_auth_data(&cms, &peers, &store, NOW).as_deref(), Some(CONTENT));
    assert!(verify_auth_data(&cms, &peers[..1], &store, NOW).is_none());
    let invalid = signed(&[&good, &untrusted], CONTENT, CMSOptions::empty(), Mutation::BadSignature);
    assert!(verify_auth_data(&invalid, &peers, &store, NOW).is_none());
}

#[test]
fn auth_data_rejects_correctly_signed_duplicate_and_multivalued_message_digests() {
    let root = identity("root", 1, None, true);
    let signer = identity("signer", 2, Some(&root), false);
    let peers = vec![signer.certificate.to_der().unwrap()];
    let store = store(&root);
    for mutation in [Mutation::DuplicateDigest, Mutation::MultivaluedDigest] {
        let invalid = signed(&[&signer], CONTENT, CMSOptions::empty(), mutation);
        assert!(verify_auth_data(&invalid, &peers, &store, NOW).is_none());
    }
}

#[test]
fn auth_data_rejects_mislabeled_envelope_and_honors_content_and_certificate_time_bounds() {
    let root = identity("root", 1, None, true);
    let signer = identity("signer", 2, Some(&root), false);
    let peers = vec![signer.certificate.to_der().unwrap()];
    let store = store(&root);
    let mut mislabeled = signed(&[&signer], CONTENT, CMSOptions::empty(), Mutation::None);
    let oid = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
    let position = mislabeled.windows(oid.len()).position(|window| window == oid).unwrap();
    mislabeled[position + oid.len() - 1] = 1;
    assert!(verify_auth_data(&mislabeled, &peers, &store, NOW).is_none());
    let boundary = signed(&[&signer], &[b'x'; 256], CMSOptions::empty(), Mutation::None);
    assert_eq!(verify_auth_data(&boundary, &peers, &store, NOW).unwrap().len(), 256);
    let oversized = signed(&[&signer], &[b'x'; 257], CMSOptions::empty(), Mutation::None);
    assert!(verify_auth_data(&oversized, &peers, &store, NOW).is_none());
    assert!(verify_auth_data(&boundary, &peers, &store, 1_900_000_001).is_none());
    assert!(verify_auth_data(&boundary, &peers, &store, 1_699_999_999).is_none());
    let empty_store = X509StoreBuilder::new().unwrap().build();
    assert!(verify_auth_data(&boundary, &peers, &empty_store, NOW).is_none());
}

#[test]
fn auth_data_embedded_intermediates_do_not_extend_the_tls_untrusted_pool() {
    let root = identity("root", 1, None, true);
    let intermediate = identity("intermediate", 2, Some(&root), true);
    let signer = identity("signer", 3, Some(&intermediate), false);
    let tls = identity("TLS peer", 4, Some(&root), false);
    let mut embedded = Stack::new().unwrap();
    embedded.push(intermediate.certificate.clone()).unwrap();
    let cms = CmsContentInfo::sign(
        Some(&signer.certificate),
        Some(&signer.key),
        Some(&embedded),
        Some(CONTENT),
        CMSOptions::BINARY,
    )
    .unwrap()
    .to_der()
    .unwrap();
    let mut peers = vec![tls.certificate.to_der().unwrap()];
    let store = store(&root);
    assert!(verify_auth_data(&cms, &peers, &store, NOW).is_none());
    peers.push(intermediate.certificate.to_der().unwrap());
    assert_eq!(verify_auth_data(&cms, &peers, &store, NOW).as_deref(), Some(CONTENT));
}

#[derive(Debug)]
struct VerificationClock(std::sync::atomic::AtomicU64);

impl backend::tls::VerificationTime for VerificationClock {
    fn unix_seconds(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[test]
fn alauth_uses_the_connected_store_and_provider_clock_and_publishes_verbatim_token() {
    use std::sync::Arc;

    use backend::mock::tls::{Script, SimTls};
    use backend::tls::TlsProvider;
    use base64::Engine;
    use libam::allnet::alauth::{AlAuth, Env, Kind, State};

    let root = identity("root", 1, None, true);
    let signer = identity("signer", 2, Some(&root), false);
    let mut cms = signed(&[&signer], CONTENT, CMSOptions::USE_KEYID, Mutation::None);
    cms.extend_from_slice(b"ignored trailing bytes");
    let token = base64::engine::general_purpose::STANDARD.encode(&cms);
    let body = format!("packet_data=&auth_data={token}");
    let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
    let clock = Arc::new(VerificationClock(std::sync::atomic::AtomicU64::new(NOW)));
    let mut provider = SimTls::new();
    provider.set_anchors(vec![root.certificate.to_der().unwrap()]);
    provider.set_verification_time(clock.clone());
    for verification_time in [NOW, 1_900_000_001] {
        clock.0.store(verification_time, std::sync::atomic::Ordering::Relaxed);
        provider.push_script(Script {
            reply: reply.clone(),
            chain: vec![signer.certificate.to_der().unwrap()],
            ..Script::default()
        });
        let mut client = AlAuth::default();
        client.init(std::net::Ipv4Addr::LOCALHOST).unwrap();
        client.set_packet_data(b"packet").unwrap();
        for frame in 0..400 {
            client.exec(&Env { tls: &provider, workers: &backend::Threads, tick: frame * 20, now: 1_800_000_000 });
            if client.state() != State::Running {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if verification_time == NOW {
            assert_eq!(client.state(), State::Finished);
            assert_eq!(client.status(), 1);
            assert_eq!(client.get_data(Kind::AuthData, 2048).unwrap(), [token.as_bytes(), &[0]].concat());
        } else {
            assert_eq!(client.state(), State::Failed);
            assert_eq!(client.error(), 3);
        }
    }
}
