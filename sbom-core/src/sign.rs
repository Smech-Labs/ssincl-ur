//! The SBOM author signature: Ed25519 over the DSSE pre-authentication encoding
//! of the document bytes, so a detached `.sig` and a future OCI DSSE envelope
//! carry the same signature. The sidecar line mirrors `image.json.sig`.

use std::fmt;

use pkg_sign::{PrivateKey, PublicKey, Signature};
use sha2::{Digest, Sha256};

use crate::Format;

/// What the signature is over; the payload type binds it to one format.
pub fn signing_input(format: Format, body: &[u8]) -> Vec<u8> {
    let ty = format.payload_type();
    let mut out = format!("DSSEv1 {} {} {} ", ty.len(), ty, body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

/// The first 16 hex of SHA-256 over the public key, as `image.json.sig` names its signer.
pub fn key_id(key: &PublicKey) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))[..16].to_string()
}

/// The detached sidecar's one line: `ed25519 <key id> <hex signature>`.
pub fn sign(format: Format, body: &[u8], key: &PrivateKey) -> String {
    let sig = pkg_sign::sign_bytes(key, &signing_input(format, body));
    format!("{} {} {}\n", pkg_sign::ALGORITHM, key_id(&key.public_key()), sig.to_hex())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    /// Not one `algorithm key-id signature` line.
    Malformed,
    UnsupportedAlgorithm(String),
    /// Signed by a key the verifier did not name.
    UntrustedKey(String),
    /// The body is neither SPDX nor CycloneDX JSON.
    UnknownFormat,
    /// The named key did not make this signature over these bytes.
    Invalid,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureError::Malformed => {
                f.write_str("the signature file is not one `ed25519 <key id> <signature>` line")
            }
            SignatureError::UnsupportedAlgorithm(a) => {
                write!(f, "signature algorithm '{a}' is not ed25519")
            }
            SignatureError::UntrustedKey(id) => {
                write!(f, "signed by key {id}, which is not a trusted key")
            }
            SignatureError::UnknownFormat => {
                f.write_str("the document is neither SPDX nor CycloneDX JSON")
            }
            SignatureError::Invalid => f.write_str("the signature does not verify"),
        }
    }
}

impl std::error::Error for SignatureError {}

/// Check a sidecar against the document it sits beside; the format is read
/// from the document, so a signature cannot be replayed onto the other one.
pub fn verify(
    body: &[u8],
    sidecar: &str,
    trusted: &[PublicKey],
) -> Result<PublicKey, SignatureError> {
    let format = Format::detect(body).ok_or(SignatureError::UnknownFormat)?;
    let fields: Vec<&str> = sidecar.split_ascii_whitespace().collect();
    let [algorithm, id, sig] = fields[..] else {
        return Err(SignatureError::Malformed);
    };
    if algorithm != pkg_sign::ALGORITHM {
        return Err(SignatureError::UnsupportedAlgorithm(algorithm.to_string()));
    }
    let sig = Signature::from_hex(sig).map_err(|_| SignatureError::Malformed)?;
    let key = trusted
        .iter()
        .find(|k| key_id(k) == id)
        .ok_or_else(|| SignatureError::UntrustedKey(id.to_string()))?;
    pkg_sign::verify_bytes(key, &signing_input(format, body), &sig)
        .map_err(|_| SignatureError::Invalid)?;
    Ok(key.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> PrivateKey {
        PrivateKey::from_bytes([b; 32])
    }

    const SPDX: &[u8] = br#"{"spdxVersion":"SPDX-2.3"}"#;
    const CDX: &[u8] = br#"{"bomFormat":"CycloneDX"}"#;

    #[test]
    fn the_signing_input_is_the_dsse_pae() {
        assert_eq!(
            signing_input(Format::Spdx, b"hi"),
            b"DSSEv1 21 application/spdx+json 2 hi".to_vec()
        );
    }

    #[test]
    fn a_signature_verifies_against_its_trusted_key() {
        let k = key(7);
        let line = sign(Format::Spdx, SPDX, &k);
        assert!(line.starts_with(&format!("ed25519 {} ", key_id(&k.public_key()))));
        assert_eq!(verify(SPDX, &line, &[key(1).public_key(), k.public_key()]), Ok(k.public_key()));
    }

    #[test]
    fn an_untrusted_key_is_refused_before_the_check() {
        let line = sign(Format::Spdx, SPDX, &key(7));
        let id = key_id(&key(7).public_key());
        assert_eq!(verify(SPDX, &line, &[key(1).public_key()]), Err(SignatureError::UntrustedKey(id)));
    }

    #[test]
    fn a_changed_byte_fails() {
        let k = key(7);
        let line = sign(Format::Spdx, SPDX, &k);
        let edited = br#"{"spdxVersion":"SPDX-2.4"}"#;
        assert_eq!(verify(edited, &line, &[k.public_key()]), Err(SignatureError::Invalid));
    }

    #[test]
    fn a_signature_is_bound_to_its_format() {
        let k = key(7);
        // Signed as CycloneDX, presented as an SPDX document.
        let line = sign(Format::CycloneDx, SPDX, &k);
        assert_eq!(verify(SPDX, &line, &[k.public_key()]), Err(SignatureError::Invalid));
        assert!(verify(CDX, &sign(Format::CycloneDx, CDX, &k), &[k.public_key()]).is_ok());
    }

    #[test]
    fn malformed_sidecars_say_so() {
        let k = [key(7).public_key()];
        assert_eq!(verify(SPDX, "", &k), Err(SignatureError::Malformed));
        assert_eq!(verify(SPDX, "ed25519 abc", &k), Err(SignatureError::Malformed));
        assert_eq!(verify(SPDX, "ed25519 abc zz", &k), Err(SignatureError::Malformed));
        assert_eq!(
            verify(SPDX, "rsa abc 00", &k),
            Err(SignatureError::UnsupportedAlgorithm("rsa".into()))
        );
        assert_eq!(verify(b"{}", "ed25519 a b", &k), Err(SignatureError::UnknownFormat));
        assert_eq!(verify(b"not json", "ed25519 a b", &k), Err(SignatureError::UnknownFormat));
    }

    #[test]
    fn every_error_reads_as_a_sentence() {
        for e in [
            SignatureError::Malformed,
            SignatureError::UnsupportedAlgorithm("rsa".into()),
            SignatureError::UntrustedKey("ab".into()),
            SignatureError::UnknownFormat,
            SignatureError::Invalid,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
