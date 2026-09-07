//! Hot-key [`SigningService`] implementation.
//!
//! Holds up to one Ed25519 [`SigningKey`] per [`SigningKeyRole`].
//! Construction is by-role explicit (`with_stage_hot_seed`,
//! `with_release_target_seed`, `with_attestation_seed`) so a missing
//! key is a constructor-side decision, not a sign-time surprise.
//! Signing produces a [`Signature`] with `algorithm = "ed25519"` and
//! `key_id` set to the first 16 hex chars of SHA-256 over the public
//! key bytes -- a stable, short, identifying suffix for operators
//! reading log lines.
//!
//! v0 keeps every key in-memory on the daemon host (hot signing).
//! Airgap retrofit replaces this implementation with a service that
//! delegates to an offline signer; the trait surface stays put.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::signing::{Signature, SigningKeyRole, SigningService};

/// In-memory Ed25519 signing service.
pub struct HotSigningService {
    stage_hot: Option<KeyEntry>,
    release_target: Option<KeyEntry>,
    attestation: Option<KeyEntry>,
    image: Option<KeyEntry>,
}

struct KeyEntry {
    signing: SigningKey,
    key_id: String,
}

impl std::fmt::Debug for HotSigningService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotSigningService")
            .field("stage_hot", &self.stage_hot.as_ref().map(|e| &e.key_id))
            .field("release_target", &self.release_target.as_ref().map(|e| &e.key_id))
            .field("attestation", &self.attestation.as_ref().map(|e| &e.key_id))
            .field("image", &self.image.as_ref().map(|e| &e.key_id))
            .finish()
    }
}

impl Default for HotSigningService {
    fn default() -> Self {
        HotSigningService::new()
    }
}

impl HotSigningService {
    pub fn new() -> Self {
        HotSigningService {
            stage_hot: None,
            release_target: None,
            attestation: None,
            image: None,
        }
    }

    /// Install the stage-hot key from a 32-byte Ed25519 seed. Replaces
    /// any prior stage-hot key.
    pub fn with_stage_hot_seed(mut self, seed: [u8; 32]) -> Self {
        self.stage_hot = Some(KeyEntry::from_seed(seed));
        self
    }

    pub fn with_release_target_seed(mut self, seed: [u8; 32]) -> Self {
        self.release_target = Some(KeyEntry::from_seed(seed));
        self
    }

    pub fn with_image_seed(mut self, seed: [u8; 32]) -> Self {
        self.image = Some(KeyEntry::from_seed(seed));
        self
    }

    pub fn with_attestation_seed(mut self, seed: [u8; 32]) -> Self {
        self.attestation = Some(KeyEntry::from_seed(seed));
        self
    }

    /// 32-byte public key bytes for the given role, if a key is
    /// configured. Useful for operators rendering a key fingerprint
    /// and for tests verifying produced signatures.
    pub fn public_key(&self, role: SigningKeyRole) -> Option<[u8; 32]> {
        self.entry(role)
            .map(|e| e.signing.verifying_key().to_bytes())
    }

    /// `key_id` for the configured key under `role`, if any.
    pub fn key_id(&self, role: SigningKeyRole) -> Option<&str> {
        self.entry(role).map(|e| e.key_id.as_str())
    }

    fn entry(&self, role: SigningKeyRole) -> Option<&KeyEntry> {
        match role {
            SigningKeyRole::StageHot => self.stage_hot.as_ref(),
            SigningKeyRole::ReleaseTarget => self.release_target.as_ref(),
            SigningKeyRole::Attestation => self.attestation.as_ref(),
            SigningKeyRole::Image => self.image.as_ref(),
        }
    }
}

impl KeyEntry {
    fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes();
        let mut hasher = Sha256::new();
        hasher.update(pub_bytes);
        let digest = hasher.finalize();
        let key_id = hex::encode(&digest[..8]);
        KeyEntry { signing, key_id }
    }
}

impl SigningService for HotSigningService {
    fn sign_manifest(
        &self,
        key_role: SigningKeyRole,
        canonical_bytes: &[u8],
    ) -> Result<Signature, Error> {
        let entry = self.entry(key_role).ok_or_else(|| Error::Signing {
            message: format!("no key configured for role {key_role:?}"),
        })?;
        let sig = entry.signing.sign(canonical_bytes);
        Ok(Signature {
            algorithm: "ed25519".to_string(),
            key_id: entry.key_id.clone(),
            bytes: sig.to_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_service_has_no_keys() {
        let s = HotSigningService::new();
        assert!(s.public_key(SigningKeyRole::StageHot).is_none());
        assert!(s.public_key(SigningKeyRole::ReleaseTarget).is_none());
        assert!(s.public_key(SigningKeyRole::Attestation).is_none());
        assert!(s.key_id(SigningKeyRole::StageHot).is_none());
    }

    #[test]
    fn with_key_replaces_prior() {
        let s = HotSigningService::new()
            .with_stage_hot_seed([1u8; 32])
            .with_stage_hot_seed([2u8; 32]);
        let pk = s.public_key(SigningKeyRole::StageHot).unwrap();
        // Verify the replaced key is the second one by checking its
        // pubkey matches what we'd derive from [2u8; 32] directly.
        let direct = SigningKey::from_bytes(&[2u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(pk, direct);
    }

    #[test]
    fn key_id_is_first_8_bytes_of_sha256_pubkey_in_hex() {
        let seed = [9u8; 32];
        let s = HotSigningService::new().with_stage_hot_seed(seed);
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let mut h = Sha256::new();
        h.update(pk);
        let d = h.finalize();
        let expected = hex::encode(&d[..8]);
        assert_eq!(s.key_id(SigningKeyRole::StageHot).unwrap(), expected);
        assert_eq!(expected.len(), 16);
    }

    #[test]
    fn debug_names_the_service() {
        assert!(format!("{:?}", HotSigningService::new()).contains("HotSigningService"));
    }
}
