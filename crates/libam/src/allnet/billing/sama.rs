//! SAMA verifies signed play-limit/near-full values using a transient binary `public.pem` stream.
//!
//! The existing RustCrypto `rsa` crate performs public modular exponentiation. Its canonical signature verifier
//! is intentionally unsuitable here: the original unpads PKCS#1 type 1 and compares only bytes 15..35 with
//! SHA-1(LE32(value) || serial[0..11]), without checking DigestInfo or the unpadded block's exact length.
//! Staging/reopen failures reject the signature; deletion is attempted after every successful staging open.

use std::io::{Read as _, Write as _};
use std::path::Path;

use backend::fs::{FileAccess, FileDisposition, FileOpen, ShareMode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{BigUint, RsaPublicKey};
use sha1::{Digest as _, Sha1};

/// Why a signature was refused; report-level failures are mapped to status -2 by the reporter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamaError {
    /// Invalid signature/key or required staging/reopen failure (`-1`).
    Failed,
    /// RSA padding or digest mismatch (`-7`).
    Mismatch,
}

/// The 20-byte digest of `value` and the first 11 bytes of `serial`.
pub fn message_digest(value: u32, serial: &str) -> [u8; 20] {
    let mut message = [0u8; 15];
    message[..4].copy_from_slice(&value.to_le_bytes());
    let length = serial.len().min(11);
    message[4..4 + length].copy_from_slice(&serial.as_bytes()[..length]);
    Sha1::digest(message).into()
}

/// Decodes the 256-character hex signature into 128 bytes.
pub fn decode_signature(hex: &str) -> Result<Vec<u8>, SamaError> {
    if hex.len() != 256 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SamaError::Failed);
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).map_err(|_| SamaError::Failed))
        .collect()
}

/// Stage the keychip DER as LF-only PEM, close/reopen it, verify, then attempt ordinary mapped-path deletion.
/// Ignored fwrite/close results are discovered only if the reopened PEM cannot be decoded.
pub fn verify_staged(
    fs: &dyn backend::Fs,
    path: &Path,
    public_key: &[u8],
    serial: &str,
    value: u32,
    signature_hex: &str,
) -> Result<(), SamaError> {
    let signature = decode_signature(signature_hex)?;
    let mut stream = fs
        .open(
            path,
            FileOpen {
                access: FileAccess::Write,
                share: ShareMode::READ_WRITE,
                disposition: FileDisposition::CreateAlways,
                write_through: false,
            },
        )
        .map_err(|_| SamaError::Failed)?;
    let _ = stream.write_all(b"-----BEGIN PUBLIC KEY-----\n");
    let encoded = STANDARD.encode(public_key);
    for line in encoded.as_bytes().chunks(64) {
        let _ = stream.write_all(line);
        let _ = stream.write_all(b"\n");
    }
    let _ = stream.write_all(b"-----END PUBLIC KEY-----\n");
    let _ = fs.flush(&stream);
    drop(stream);
    let result = (|| {
        let mut stream = fs
            .open(
                path,
                FileOpen {
                    access: FileAccess::Read,
                    share: ShareMode::READ_WRITE,
                    disposition: FileDisposition::OpenExisting,
                    write_through: false,
                },
            )
            .map_err(|_| SamaError::Failed)?;
        let mut pem = String::new();
        stream.read_to_string(&mut pem).map_err(|_| SamaError::Failed)?;
        let key = RsaPublicKey::from_public_key_pem(&pem).map_err(|_| SamaError::Failed)?;
        verify(&key, serial, value, &signature)
    })();
    let _ = std::fs::remove_file(path);
    result
}

fn verify(key: &RsaPublicKey, serial: &str, value: u32, signature: &[u8]) -> Result<(), SamaError> {
    let signed = BigUint::from_bytes_be(signature);
    if key.size() != 128 || &signed >= key.n() {
        return Err(SamaError::Mismatch);
    }
    let decrypted = rsa::hazmat::rsa_encrypt(key, &signed).map_err(|_| SamaError::Mismatch)?.to_bytes_be();
    let mut block = [0u8; 128];
    block[128 - decrypted.len()..].copy_from_slice(&decrypted);
    if block[..2] != [0, 1] {
        return Err(SamaError::Mismatch);
    }
    let padding = block[2..].iter().take_while(|&&byte| byte == 0xFF).count();
    if padding < 8 || block.get(2 + padding) != Some(&0) {
        return Err(SamaError::Mismatch);
    }
    let message = &block[3 + padding..];
    if message.get(15..35) != Some(message_digest(value, serial).as_slice()) {
        return Err(SamaError::Mismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_covers_the_little_endian_value_and_eleven_serial_characters() {
        let expected: [u8; 20] = Sha1::digest(b"\x01\x00\x00\x00ABCD1234567").into();
        assert_eq!(message_digest(1, "ABCD12345678"), expected);
    }

    #[test]
    fn short_or_non_hex_signatures_fail() {
        assert_eq!(decode_signature("00"), Err(SamaError::Failed));
        assert_eq!(decode_signature(&"g".repeat(256)), Err(SamaError::Failed));
        assert_eq!(decode_signature(&"0f".repeat(128)).map(|bytes| bytes.len()), Ok(128));
    }

    #[test]
    fn staged_verification_accepts_noncanonical_digest_info_and_deletes_failed_keys() {
        use rsa::pkcs8::EncodePublicKey as _;
        let root = tempfile::tempdir().expect("temp directory");
        let path = root.path().join("public.pem");
        let private = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("test RSA key");
        let public = private.to_public_key().to_public_key_der().expect("public DER");
        let serial = "12345678901";
        let mut block = [0xFF; 128];
        block[..2].copy_from_slice(&[0, 1]);
        block[87] = 0;
        block[88..103].fill(0xA5); // Noncanonical 15-byte DigestInfo is deliberately ignored.
        block[103..123].copy_from_slice(&message_digest(42, serial));
        block[123..].fill(0x5A); // Extra unpadded suffix bytes are also ignored.
        let signature =
            rsa::hazmat::rsa_decrypt::<rsa::rand_core::OsRng>(None, &private, &BigUint::from_bytes_be(&block))
                .expect("raw fixture signature")
                .to_bytes_be();
        let mut signature_hex = String::new();
        for byte in std::iter::repeat_n(0, 128 - signature.len()).chain(signature) {
            use std::fmt::Write as _;
            write!(signature_hex, "{byte:02x}").expect("hex signature");
        }
        assert_eq!(verify_staged(&backend::fs::NativeFs, &path, public.as_bytes(), serial, 42, &signature_hex), Ok(()));
        assert!(!path.exists(), "successful verification removes staging");
        assert_eq!(
            verify_staged(&backend::fs::NativeFs, &path, public.as_bytes(), serial, 43, &signature_hex),
            Err(SamaError::Mismatch)
        );
        assert!(!path.exists(), "digest mismatch still removes staging");
        std::fs::create_dir(&path).expect("deny the staging file open");
        assert_eq!(
            verify_staged(&backend::fs::NativeFs, &path, public.as_bytes(), serial, 42, &signature_hex),
            Err(SamaError::Failed)
        );
        assert!(path.is_dir(), "failed staging does not remove a pre-existing directory");
    }
}
