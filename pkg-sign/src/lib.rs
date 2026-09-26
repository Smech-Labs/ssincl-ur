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

    /// Construct a key from a hex-encoded 32-byte Ed25519 seed.
    /// Every intermediate seed buffer -- the Vec from hex::decode and
    /// the [u8; 32] staging array -- is Zeroizing-wrapped, and the
    /// staging wrapper moves intact into the PrivateKey field (same
    /// rationale as `generate`: routing through `from_bytes` would
    /// leave an unprotected `[u8; 32]` temporary on the stack).
    /// Errors never echo input bytes.
    pub fn from_seed_hex(seed_hex: &str) -> Result<PrivateKey, Error> {
        let bytes = Zeroizing::new(hex::decode(seed_hex).map_err(|_| Error::InvalidSeedEncoding)?);
        if bytes.len() != 32 {
            return Err(Error::InvalidSeedLength);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        Ok(PrivateKey(seed))
    }

    /// Consume the key and return its inner bytes, still wrapped in
    /// `Zeroizing` so the bytes are zeroed when the returned wrapper is
    /// dropped. Callers who write the bytes to disk (the signing-farm
    /// and bootstrap-keystore paths) pass `&*self.to_bytes()` or
    /// `self.to_bytes().as_slice()` and the Zeroize protection survives
    /// to the very last point at which the bytes exist in memory.
    /// Callers who genuinely need an unprotected `[u8; 32]` must
    /// deref-and-copy explicitly (`*self.to_bytes()`), which makes the
    /// opt-out visible at the call site.
    pub fn to_bytes(self) -> Zeroizing<[u8; 32]> {
        self.0
    }

    /// Borrow the inner bytes without consuming the key. The reference
    /// is tied to `self`'s lifetime, so the bytes remain protected
    /// inside the `Zeroizing` wrapper.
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
    // Wrap the seed buffer in Zeroizing from the start, then MOVE the
    // wrapper intact into the PrivateKey field. Pre-fix, this local
    // was a raw [u8; 32] -- PrivateKey::from_bytes memcpy'd into a
    // fresh Zeroizing inside the new PrivateKey, but the local was
    // dropped without zeroing and the raw seed lingered in the stack
    // frame until later activity overwrote it. A naive fix that
    // wraps the local in Zeroizing but still calls from_bytes(*secret)
    // doesn't help: the deref produces a temporary [u8; 32] copy on
    // the stack that has no Zeroize protection of its own. Bypassing
    // from_bytes here keeps the wrapper alive through the move.
    let mut secret = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(secret.as_mut_slice());
    let sk = SigningKey::from_bytes(&secret);
    let pk = PublicKey(sk.verifying_key().to_bytes());
    (pk, PrivateKey(secret))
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
