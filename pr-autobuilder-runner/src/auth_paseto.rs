//! PASETO v4 public [`TokenVerifier`].
//!
//! Verifies bearer tokens signed by a long-lived issuer's Ed25519
//! secret key. The daemon holds only the corresponding 32-byte
//! public key (hex-encoded in the runner config); the secret stays
//! offline. There is no token minting in this crate.
//!
//! Token shape (per `docs/design/autobuilder-pipeline.md#auth-model`):
//!
//! ```text
//!   v4.public.<base64url-payload>.<base64url-sig>
//! ```
//!
//! The payload is a JSON object whose fields deserialise to
//! [`TokenClaims`] (sub, role, scope, iat, exp, aud). Verification
//! steps, in order:
//!
//! 1. Strip an optional `"Bearer "` prefix from the bearer string.
//! 2. Verify the PASETO v4 public signature via `rusty_paseto`.
//! 3. Deserialise the payload as [`TokenClaims`].
//! 4. Check `aud == TOKEN_AUDIENCE`.
//! 5. Check `exp` is in the future and `iat` is not (much) in the
//!    future, with a small skew tolerance.
//!
//! Authorization (the [`TokenVerifier::authorize`] half of the trait)
//! uses a role hierarchy: admin satisfies admin/operator/viewer,
//! operator satisfies operator/viewer, viewer satisfies viewer only,
//! and signer is orthogonal (a token with role=Signer satisfies only
//! signer endpoints).

use std::time::{SystemTime, UNIX_EPOCH};

use autobuilder_api::{Role, TOKEN_AUDIENCE, TokenClaims};
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPublicKey, Public, V4};

use crate::Error;
use crate::auth::{AuthorizationDecision, TokenVerifier};

/// Allow this many seconds of clock skew for `iat` (issued-at) being
/// slightly in the future. Token expiry (`exp`) is checked strictly
/// against `now`.
const IAT_SKEW_TOLERANCE_SECS: i64 = 60;

/// Verifier holding the daemon's PASETO v4 public verification key.
pub struct PasetoTokenVerifier {
    public_key_bytes: [u8; 32],
}

impl std::fmt::Debug for PasetoTokenVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasetoTokenVerifier")
            .field("public_key_fingerprint", &short_hex(&self.public_key_bytes))
            .finish()
    }
}

fn short_hex(bytes: &[u8; 32]) -> String {
    let full = hex::encode(bytes);
    format!("{}...", &full[..16])
}

impl PasetoTokenVerifier {
    /// Construct a verifier from a 64-character hex string (32 bytes
    /// decoded).
    pub fn from_hex_key(hex_str: &str) -> Result<Self, Error> {
        let bytes = hex::decode(hex_str).map_err(|e| Error::ConfigInvalid {
            message: format!("auth_verify_key_hex is not valid hex: {e}"),
        })?;
        if bytes.len() != 32 {
            return Err(Error::ConfigInvalid {
                message: format!(
                    "auth_verify_key_hex must decode to 32 bytes; got {}",
                    bytes.len()
                ),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(PasetoTokenVerifier {
            public_key_bytes: arr,
        })
    }

    /// Return the public key as a fresh 32-byte array.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key_bytes
    }
}

impl TokenVerifier for PasetoTokenVerifier {
    fn verify(&self, bearer: &str) -> Result<TokenClaims, Error> {
        let token_str = bearer.strip_prefix("Bearer ").unwrap_or(bearer);

        let key_bytes = self.public_key_bytes;
        let key = Key::<32>::from(key_bytes);
        let public_key = PasetoAsymmetricPublicKey::<V4, Public>::from(&key);

        let payload = Paseto::<V4, Public>::try_verify(token_str, &public_key, None, None)
            .map_err(|e| Error::Unauthorized {
                message: format!("paseto verify: {e}"),
            })?;

        let claims: TokenClaims = serde_json::from_str(&payload).map_err(|e| Error::Unauthorized {
            message: format!("token payload not deserializable as claims: {e}"),
        })?;

        if claims.aud != TOKEN_AUDIENCE {
            return Err(Error::Unauthorized {
                message: format!(
                    "audience '{}' does not match expected '{}'",
                    claims.aud, TOKEN_AUDIENCE
                ),
            });
        }

        let now = unix_seconds_now();
        if claims.exp <= now {
            return Err(Error::Unauthorized {
                message: format!("token expired ({} <= {})", claims.exp, now),
            });
        }
        if claims.iat > now + IAT_SKEW_TOLERANCE_SECS {
            return Err(Error::Unauthorized {
                message: format!(
                    "token issued in the future ({} > {} + {})",
                    claims.iat, now, IAT_SKEW_TOLERANCE_SECS
                ),
            });
        }

        Ok(claims)
    }

    fn authorize(
        &self,
        claims: &TokenClaims,
        required_role: Role,
        target_registry: Option<&str>,
        target_stage_repo: Option<&str>,
    ) -> AuthorizationDecision {
        if !role_satisfies(claims.role, required_role) {
            return AuthorizationDecision::Denied {
                reason: format!(
                    "token role {:?} does not satisfy required {:?}",
                    claims.role, required_role
                ),
            };
        }
        if let Some(reg) = target_registry {
            if !claims.scope.matches_registry(reg) {
                return AuthorizationDecision::Denied {
                    reason: format!("token scope does not include registry '{reg}'"),
                };
            }
        }
        if let Some(repo) = target_stage_repo {
            if !claims.scope.matches_stage_repo(repo) {
                return AuthorizationDecision::Denied {
                    reason: format!("token scope does not include stage repo '{repo}'"),
                };
            }
        }
        AuthorizationDecision::Granted
    }
}

/// Role hierarchy:
///
/// - `admin`    -> admin | operator | viewer
/// - `operator` -> operator | viewer
/// - `viewer`   -> viewer
/// - `signer`   -> signer  (orthogonal; not implied by admin)
fn role_satisfies(have: Role, want: Role) -> bool {
    use Role::*;
    match (have, want) {
        (Admin, Admin) | (Admin, Operator) | (Admin, Viewer) => true,
        (Operator, Operator) | (Operator, Viewer) => true,
        (Viewer, Viewer) => true,
        (Signer, Signer) => true,
        _ => false,
    }
}

fn unix_seconds_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_hierarchy_admin_satisfies_lower() {
        assert!(role_satisfies(Role::Admin, Role::Admin));
        assert!(role_satisfies(Role::Admin, Role::Operator));
        assert!(role_satisfies(Role::Admin, Role::Viewer));
        assert!(!role_satisfies(Role::Admin, Role::Signer));
    }

    #[test]
    fn role_hierarchy_operator_satisfies_viewer_only() {
        assert!(role_satisfies(Role::Operator, Role::Operator));
        assert!(role_satisfies(Role::Operator, Role::Viewer));
        assert!(!role_satisfies(Role::Operator, Role::Admin));
        assert!(!role_satisfies(Role::Operator, Role::Signer));
    }

    #[test]
    fn role_hierarchy_viewer_satisfies_viewer_only() {
        assert!(role_satisfies(Role::Viewer, Role::Viewer));
        assert!(!role_satisfies(Role::Viewer, Role::Operator));
        assert!(!role_satisfies(Role::Viewer, Role::Admin));
        assert!(!role_satisfies(Role::Viewer, Role::Signer));
    }

    #[test]
    fn role_hierarchy_signer_is_orthogonal() {
        assert!(role_satisfies(Role::Signer, Role::Signer));
        assert!(!role_satisfies(Role::Signer, Role::Admin));
        assert!(!role_satisfies(Role::Signer, Role::Operator));
        assert!(!role_satisfies(Role::Signer, Role::Viewer));
        assert!(!role_satisfies(Role::Admin, Role::Signer));
    }

    #[test]
    fn from_hex_key_rejects_invalid_hex() {
        let err = PasetoTokenVerifier::from_hex_key("not-hex").unwrap_err();
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
    }

    #[test]
    fn from_hex_key_rejects_wrong_length() {
        let err = PasetoTokenVerifier::from_hex_key(&"ab".repeat(16))
            .unwrap_err(); // 16 bytes != 32
        assert!(matches!(err, Error::ConfigInvalid { .. }), "{err:?}");
    }

    #[test]
    fn from_hex_key_accepts_exactly_32_bytes() {
        let key = PasetoTokenVerifier::from_hex_key(&"00".repeat(32)).unwrap();
        assert_eq!(key.public_key_bytes(), [0u8; 32]);
    }

    #[test]
    fn short_hex_truncates_to_16_chars_plus_ellipsis() {
        let bytes = [0xab; 32];
        let s = short_hex(&bytes);
        assert!(s.ends_with("..."));
        assert_eq!(s.len(), 19); // 16 + "..."
    }
}
