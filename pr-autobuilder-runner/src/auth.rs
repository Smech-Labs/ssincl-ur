use autobuilder_api::{Role, TokenClaims};

use crate::Error;

/// Authorization decision: granted or denied with a reason.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AuthorizationDecision {
    Granted,
    Denied { reason: String },
}

/// Token verifier trait. Concrete implementation verifies PASETO v4
/// public tokens against a long-lived verification key, then checks
/// audience, expiry, and role/scope.
///
/// Scaffold: every method returns [`Error::NotImplemented`].
pub trait TokenVerifier: Send + Sync {
    /// Verify a bearer token's signature and standard claims. On
    /// success, return the parsed claim set.
    fn verify(&self, bearer: &str) -> Result<TokenClaims, Error>;

    /// Check that the given claims authorize the named action against
    /// the named target. Action and target are free-form strings
    /// matching the audit-log shape; the runner uses them to mirror
    /// the audit entry on every decision.
    fn authorize(
        &self,
        claims: &TokenClaims,
        required_role: Role,
        target_registry: Option<&str>,
        target_stage_repo: Option<&str>,
    ) -> AuthorizationDecision;
}
