//! Dispatcher-side [`TokenVerifier`] backed by the shared
//! `dispatch-token` PASETO verifier.
//!
//! The verification + authorization logic (signature, audience,
//! expiry, role hierarchy, scope globs) lives in
//! `dispatch_token::verify` so the dispatcher and the designer HTTP
//! API share one implementation against one key. This module is a
//! thin adapter: it wraps the shared verifier, maps its errors onto
//! the dispatcher's [`Error`], and bridges the shared
//! `AuthorizationDecision` onto the dispatcher's own
//! [`crate::auth::AuthorizationDecision`] so [`crate::AppState`] is
//! unchanged.
//!
//! Auth model: `docs/design/autobuilder-pipeline.md#auth-model` and
//! `docs/design/rbac.md`.

use autobuilder_api::{Role, TokenClaims};
use dispatch_token::verify::{self, PasetoVerifier};

use crate::Error;
use crate::auth::{AuthorizationDecision, TokenVerifier};

/// Verifier holding the daemon's PASETO v4 public verification key.
#[derive(Debug)]
pub struct PasetoTokenVerifier {
    inner: PasetoVerifier,
}

impl PasetoTokenVerifier {
    /// Construct a verifier from a 64-character hex string (32 bytes
    /// decoded).
    pub fn from_hex_key(hex_str: &str) -> Result<Self, Error> {
        let inner = PasetoVerifier::from_hex_key(hex_str).map_err(|e| Error::ConfigInvalid {
            message: format!("auth_verify_key_hex: {e}"),
        })?;
        Ok(PasetoTokenVerifier { inner })
    }

    /// Return the public key as a fresh 32-byte array.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.inner.public_key_bytes()
    }
}

impl TokenVerifier for PasetoTokenVerifier {
    fn verify(&self, bearer: &str) -> Result<TokenClaims, Error> {
        self.inner.verify(bearer).map_err(|e| Error::Unauthorized {
            message: e.to_string(),
        })
    }

    fn authorize(
        &self,
        claims: &TokenClaims,
        required_role: Role,
        target_registry: Option<&str>,
        target_stage_repo: Option<&str>,
    ) -> AuthorizationDecision {
        match verify::authorize(claims, required_role, target_registry, target_stage_repo) {
            verify::AuthorizationDecision::Granted => AuthorizationDecision::Granted,
            verify::AuthorizationDecision::Denied { reason } => {
                AuthorizationDecision::Denied { reason }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_hex_key_rejects_invalid_hex() {
        let err = PasetoTokenVerifier::from_hex_key("not-hex").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
    }

    #[test]
    fn from_hex_key_rejects_wrong_length() {
        let err = PasetoTokenVerifier::from_hex_key(&"ab".repeat(16)).unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
    }

    #[test]
    fn from_hex_key_accepts_exactly_32_bytes() {
        let key = PasetoTokenVerifier::from_hex_key(&"00".repeat(32)).unwrap();
        assert_eq!(key.public_key_bytes(), [0u8; 32]);
    }

    #[test]
    fn public_key_bytes_returns_the_decoded_nonzero_key() {
        let v = PasetoTokenVerifier::from_hex_key(&"ab".repeat(32)).unwrap();
        assert_eq!(v.public_key_bytes(), [0xab; 32]);
    }
}
