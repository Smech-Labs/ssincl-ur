//! Shared test scaffolding: an in-memory [`Fetcher`], OpenPGP key +
//! detached-signature generation, and PASETO token minting. Compiled
//! only for `cargo test`.

use std::collections::HashMap;

use crate::error::Error;
use crate::probe::{Fetcher, Head};

/// In-memory fetcher: a URL present in the map responds 200 with its
/// bytes (Oversize past the cap), absent URLs respond 404.
#[derive(Default)]
pub struct FakeFetcher {
    entries: HashMap<String, Vec<u8>>,
}

impl FakeFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_text(mut self, url: &str, body: &str) -> Self {
        self.entries
            .insert(url.to_string(), body.as_bytes().to_vec());
        self
    }
}

impl Fetcher for FakeFetcher {
    fn head(&self, url: &str) -> Result<Head, Error> {
        let present = self.entries.contains_key(url);
        Ok(Head {
            status: if present { 200 } else { 404 },
            exists: present,
            content_length: self.entries.get(url).map(|b| b.len() as u64),
        })
    }

    fn get_text(&self, url: &str, max_bytes: u64) -> Result<Option<String>, Error> {
        Ok(self
            .get_bytes(url, max_bytes)?
            .map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    fn get_bytes(&self, url: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, Error> {
        match self.entries.get(url) {
            Some(b) if b.len() as u64 > max_bytes => Err(Error::Oversize {
                url: url.to_string(),
                limit: max_bytes,
            }),
            other => Ok(other.cloned()),
        }
    }
}

// ---- OpenPGP fixtures (mirror pkg-fetch's self-contained pattern) ----

/// Generate a fresh signing keypair. Returns
/// `(signing_secret, armored_public_key, uppercase_fingerprint_hex)`.
pub fn make_test_key() -> (pgp::composed::SignedSecretKey, String, String) {
    use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
    use pgp::crypto::hash::HashAlgorithm;
    use pgp::crypto::sym::SymmetricKeyAlgorithm;
    use pgp::types::{CompressionAlgorithm, PublicKeyTrait, SecretKeyTrait};
    use smallvec::smallvec;

    let mut rng = rand::thread_rng();
    let params = SecretKeyParamsBuilder::default()
        .key_type(KeyType::EdDSALegacy)
        .can_sign(true)
        .primary_user_id("upstream-resolver test key <test@example.invalid>".into())
        .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
        .preferred_hash_algorithms(smallvec![HashAlgorithm::SHA2_256])
        .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
        .build()
        .unwrap();
    let secret = params.generate(&mut rng).unwrap();
    let signed_secret = secret.sign(&mut rng, String::new).unwrap();
    let signed_public = signed_secret.public_key();
    let signed_public = signed_public
        .sign(&mut rng, &signed_secret, String::new)
        .unwrap();
    let armored = signed_public
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    let fpr = hex::encode(signed_public.primary_key.fingerprint().as_bytes()).to_uppercase();
    (signed_secret, armored, fpr)
}

/// Armored detached binary signature over `data`.
pub fn sign_detached(signing_key: &pgp::composed::SignedSecretKey, data: &[u8]) -> String {
    use pgp::composed::{ArmorOptions, StandaloneSignature};
    use pgp::crypto::hash::HashAlgorithm;
    use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
    use pgp::types::PublicKeyTrait;

    let mut cfg = SignatureConfig::v4(
        SignatureType::Binary,
        signing_key.algorithm(),
        HashAlgorithm::SHA2_256,
    );
    cfg.hashed_subpackets = vec![Subpacket::regular(SubpacketData::SignatureCreationTime(
        std::time::SystemTime::now().into(),
    ))];
    cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
        signing_key.key_id(),
    ))];
    let sig = cfg
        .sign(signing_key, String::new, std::io::Cursor::new(data))
        .unwrap();
    StandaloneSignature::new(sig)
        .to_armored_string(ArmorOptions::default())
        .unwrap()
}

// ---- PASETO token fixtures (mirror designer's http tests) ----

pub const TEST_SEED_HEX: &str = "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

pub fn verifier() -> dispatch_token::verify::PasetoVerifier {
    let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
    let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    dispatch_token::verify::PasetoVerifier::from_bytes(vk.to_bytes())
}

pub fn token(role: autobuilder_api::Role, sub: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = autobuilder_api::TokenClaims {
        sub: sub.into(),
        role,
        scope: autobuilder_api::Scope::unrestricted(),
        iat: now - 30,
        exp: now + 3600,
        aud: autobuilder_api::TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
    };
    dispatch_token::mint_with_claims(TEST_SEED_HEX, &claims).unwrap()
}
