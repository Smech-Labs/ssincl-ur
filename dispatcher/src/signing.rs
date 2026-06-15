use crate::Error;

/// Logical role for a signing key. The signing service maps each role
/// to a concrete key (hot, offline, or remote-service-backed).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum SigningKeyRole {
    /// Per-stage hot signing key. Used for TUF metadata and
    /// per-manifest signatures inside a stage repo.
    StageHot,
    /// Release target key. v0 deferred (no airgap retrofit yet); this
    /// variant exists so the API is shaped for the eventual airgap
    /// move.
    ReleaseTarget,
    /// Bootstrap fixed-point attestation key. Distinct from any
    /// per-stage key.
    Attestation,
}

/// Concrete signature bytes returned by the signing service.
///
/// Algorithm is implicit at the API boundary (Ed25519 in v0); the
/// algorithm tag is recorded in the manifest's `[signature]` block by
/// the caller, not here.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Signature {
    pub algorithm: String,
    pub key_id: String,
    pub bytes: Vec<u8>,
}

/// Trait for the signing service interface. The crate ships a hot-key
/// implementation; the airgap retrofit swaps the implementation
/// without changing the trait.
///
/// Live implementation: `HotSigningService` (`signing_hot`).
pub trait SigningService: Send + Sync {
    fn sign_manifest(
        &self,
        key_role: SigningKeyRole,
        canonical_bytes: &[u8],
    ) -> Result<Signature, Error>;
}
