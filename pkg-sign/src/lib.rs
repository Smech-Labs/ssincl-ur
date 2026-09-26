#![forbid(unsafe_code)]

//! Ed25519 signing and verification over pkg-format canonical bytes.
//!
//! Signing input is the canonical-form bytes of the manifest with the
//! `[signature].value` field cleared. Algorithm and public_key are part of the
//! signed bytes and bind the signature to a specific algorithm/key pair.

mod error;

use ed25519_dalek::{Signature as DalekSig, Signer, SigningKey, VerifyingKey};
use pkg_format::Manifest;
use zeroize::Zeroizing;

pub use error::Error;

pub const ALGORITHM: &str = "ed25519";

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&hex::encode(self.0))
            .finish()
    }
}

impl PublicKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Result<PublicKey, Error> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidPublicKey)?;
        Ok(PublicKey(bytes))
    }
}

#[derive(Clone)]
pub struct PrivateKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

impl PrivateKey {
    pub fn from_bytes(bytes: [u8; 32]) -> PrivateKey {
        PrivateKey(Zeroizing::new(bytes))
    }

    /// Seed buffers stay Zeroizing end to end; errors never echo input.
    pub fn from_seed_hex(seed_hex: &str) -> Result<PrivateKey, Error> {
        let bytes = Zeroizing::new(hex::decode(seed_hex).map_err(|_| Error::InvalidSeedEncoding)?);
        if bytes.len() != 32 {
            return Err(Error::InvalidSeedLength);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        Ok(PrivateKey(seed))
    }

    /// Stays Zeroizing; deref explicitly to opt out.
    pub fn to_bytes(self) -> Zeroizing<[u8; 32]> {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn public_key(&self) -> PublicKey {
        let sk = SigningKey::from_bytes(&self.0);
        PublicKey(sk.verifying_key().to_bytes())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature([u8; 64]);

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Signature")
            .field(&hex::encode(self.0))
            .finish()
    }
}

impl Signature {
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Signature {
        Signature(bytes)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Signature, Error> {
        let bytes = hex::decode(s).map_err(|_| Error::InvalidSignatureEncoding)?;
        if bytes.len() != 64 {
            return Err(Error::InvalidSignatureLength);
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Signature(arr))
    }
}

pub fn sign(privkey: &PrivateKey, manifest: &Manifest) -> Signature {
    let bytes = signing_bytes(manifest);
    sign_bytes(privkey, &bytes)
}

pub fn verify(pubkey: &PublicKey, manifest: &Manifest, sig: &Signature) -> Result<(), Error> {
    if manifest.signature.algorithm != ALGORITHM {
        return Err(Error::UnsupportedAlgorithm);
    }
    let bytes = signing_bytes(manifest);
    verify_bytes(pubkey, &bytes, sig)?;
    // Callers derive trust from the embedded field, so it must name the verifying key.
    match decode_pubkey(&manifest.signature.public_key) {
        Ok(named) if named == *pubkey => Ok(()),
        _ => Err(Error::SignerKeyMismatch),
    }
}

pub fn sign_bytes(privkey: &PrivateKey, bytes: &[u8]) -> Signature {
    let sk = SigningKey::from_bytes(&privkey.0);
    Signature(sk.sign(bytes).to_bytes())
}

pub fn verify_bytes(pubkey: &PublicKey, bytes: &[u8], sig: &Signature) -> Result<(), Error> {
    let vk = VerifyingKey::from_bytes(&pubkey.0).map_err(|_| Error::InvalidPublicKey)?;
    let dalek_sig = DalekSig::from_bytes(&sig.0);
    // Strict: cofactorless verify accepts forgeries for small-order keys.
    vk.verify_strict(bytes, &dalek_sig)
        .map_err(|_| Error::VerificationFailed)
}

pub fn generate() -> (PublicKey, PrivateKey) {
    use rand_core::RngCore;
    // from_bytes(*seed) would leave an unzeroed stack copy.
    let mut seed = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(seed.as_mut_slice());
    let sk = PrivateKey(seed);
    (sk.public_key(), sk)
}

pub fn encode_pubkey(k: &PublicKey) -> String {
    hex::encode(k.0)
}

pub fn decode_pubkey(s: &str) -> Result<PublicKey, Error> {
    let bytes = hex::decode(s).map_err(|_| Error::InvalidPublicKeyEncoding)?;
    if bytes.len() != 32 {
        return Err(Error::InvalidPublicKeyLength);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    PublicKey::from_bytes(arr)
}

fn signing_bytes(manifest: &Manifest) -> Vec<u8> {
    let mut clone = manifest.clone();
    clone.signature.value = String::new();
    pkg_format::canonical_bytes(&clone)
}
