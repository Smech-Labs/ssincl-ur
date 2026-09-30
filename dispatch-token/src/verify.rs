//! PASETO v4 public token verification and role/scope authorization.
//!
//! Verifies bearer tokens signed by the offline issuer's Ed25519
//! secret key. A verifier holds only the 32-byte public key. There is
//! no negotiation: V4 public, fixed.
//!
//! Verification steps, in order:
//!
//! 1. Strip an optional `"Bearer "` prefix.
//! 2. Verify the PASETO v4 public signature.
//! 3. Deserialise the payload as [`TokenClaims`].
//! 4. Check `aud == TOKEN_AUDIENCE`.
//! 5. Check `exp` is in the future (strict) and `iat` is not far in
//!    the future (small skew tolerance).
//!
//! Authorization layers a role hierarchy plus a scope (registry /
//! stage-repo glob) check on top of a verified claim set. The
//! hierarchy (see [`role_satisfies`]):
//!
//! - `admin`     -> admin | curator | submitter | operator | viewer
//! - `operator`  -> operator | viewer
//! - `curator`   -> curator | submitter | viewer   (designer-domain approvals)
//! - `submitter` -> submitter | viewer   (designer authoring, no decisions)
//! - `viewer`    -> viewer
//! - `signer`    -> signer  (orthogonal; not implied by admin)
//! - `tester`    -> tester  (orthogonal; one test host's credential)

use std::panic::AssertUnwindSafe;
use std::time::{SystemTime, SystemTimeError, UNIX_EPOCH};

use autobuilder_api::{Role, TOKEN_AUDIENCE, TokenClaims};
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPublicKey, Public, V4};

use crate::Error;

/// Allow this many seconds of clock skew for `iat` (issued-at) being
/// slightly in the future. Token expiry (`exp`) is checked strictly.
const IAT_SKEW_TOLERANCE_SECS: i64 = 60;

/// Unpadded base64url length of a bare 64-byte Ed25519 signature.
const MIN_V4_PUBLIC_BODY_CHARS: usize = 86;

/// Authorization decision: granted, or denied with a human-readable
/// reason suitable for an error body.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AuthorizationDecision {
    Granted,
    Denied { reason: String },
}

/// Verifier holding the issuer's PASETO v4 public verification key.
pub struct PasetoVerifier {
    public_key_bytes: [u8; 32],
}

impl std::fmt::Debug for PasetoVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasetoVerifier")
            .field("public_key_fingerprint", &short_hex(&self.public_key_bytes))
            .finish()
    }
}

fn short_hex(bytes: &[u8; 32]) -> String {
    let full = hex::encode(bytes);
    format!("{}...", &full[..16])
}

impl PasetoVerifier {
    /// Construct a verifier from a 64-character hex string (32 bytes
    /// decoded).
    pub fn from_hex_key(hex_str: &str) -> Result<Self, Error> {
        let bytes = hex::decode(hex_str.trim()).map_err(Error::VerifyKeyHex)?;
        let got = bytes.len();
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::VerifyKeyLength { got })?;
        Ok(PasetoVerifier {
            public_key_bytes: arr,
        })
    }

    /// Construct a verifier directly from 32 raw public-key bytes.
    pub fn from_bytes(public_key_bytes: [u8; 32]) -> Self {
        PasetoVerifier { public_key_bytes }
    }

    /// Return the public key as a fresh 32-byte array.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key_bytes
    }

    /// Verify a bearer token's signature and standard claims. On
    /// success, return the parsed claim set.
    pub fn verify(&self, bearer: &str) -> Result<TokenClaims, Error> {
        let token_str = bearer.strip_prefix("Bearer ").unwrap_or(bearer);

        if !well_formed_v4_public(token_str) {
            return Err(Error::Verify {
                reason: "malformed token".into(),
            });
        }

        let key = Key::<32>::from(self.public_key_bytes);
        let public_key = PasetoAsymmetricPublicKey::<V4, Public>::from(&key);

        let payload = std::panic::catch_unwind(AssertUnwindSafe(|| {
            Paseto::<V4, Public>::try_verify(token_str, &public_key, None, None)
        }))
        .map_err(|_| Error::Verify {
            reason: "paseto verify panicked".into(),
        })?
        .map_err(|e| Error::Verify {
            reason: format!("paseto verify: {e}"),
        })?;

        let claims: TokenClaims = serde_json::from_str(&payload).map_err(|e| Error::Verify {
            reason: format!("token payload not deserializable as claims: {e}"),
        })?;

        if claims.aud != TOKEN_AUDIENCE {
            return Err(Error::Verify {
                reason: format!(
                    "audience '{}' does not match expected '{}'",
                    claims.aud, TOKEN_AUDIENCE
                ),
            });
        }

        let now = unix_seconds_now().map_err(|e| Error::Verify {
            reason: format!("system clock before UNIX epoch: {e}"),
        })?;
        if !exp_valid(claims.exp, now) {
            return Err(Error::Verify {
                reason: format!("token expired ({} <= {})", claims.exp, now),
            });
        }
        if !iat_within_skew(claims.iat, now) {
            return Err(Error::Verify {
                reason: format!(
                    "token issued in the future ({} > {} + {})",
                    claims.iat, now, IAT_SKEW_TOLERANCE_SECS
                ),
            });
        }

        Ok(claims)
    }
}

/// Whether a token carrying role `have` satisfies a requirement for
/// role `want`. See the module-level hierarchy.
pub fn role_satisfies(have: Role, want: Role) -> bool {
    use Role::*;
    have == want
        || matches!(
            (have, want),
            (Admin, Curator | Submitter | Operator | Viewer)
                | (Operator | Curator | Submitter, Viewer)
                | (Curator, Submitter)
        )
}

/// Authorize a verified claim set against a required role and optional
/// scope targets. `target_registry` / `target_stage_repo` are checked
/// against the token's scope globs when present.
pub fn authorize(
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

/// Whether an issued-at timestamp is acceptable: at or before now plus
/// the small clock-skew tolerance. A token issued further in the future
/// than the tolerance is rejected.
fn iat_within_skew(iat: i64, now: i64) -> bool {
    iat <= now + IAT_SKEW_TOLERANCE_SECS
}

// rusty_paseto 0.7 slices off a 64-byte signature without a length check.
fn well_formed_v4_public(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    (3..=4).contains(&parts.len())
        && parts[0] == "v4"
        && parts[1] == "public"
        && parts[2].len() >= MIN_V4_PUBLIC_BODY_CHARS
}

fn exp_valid(exp: i64, now: i64) -> bool {
    exp > now
}

fn unix_seconds_now() -> Result<i64, SystemTimeError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mint_identified, mint_token, mint_with_claims};
    use autobuilder_api::Scope;
    use ed25519_dalek::SigningKey;

    const TEST_SEED_HEX: &str =
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    fn verifier_for_seed(seed_hex: &str) -> PasetoVerifier {
        let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
        let vk = SigningKey::from_bytes(&seed).verifying_key();
        PasetoVerifier::from_bytes(vk.to_bytes())
    }

    fn now() -> i64 {
        unix_seconds_now().unwrap()
    }

    #[test]
    fn mint_then_verify_round_trips_claims() {
        let token = mint_token(TEST_SEED_HEX, Role::Curator, "auke", 3600).unwrap();
        let v = verifier_for_seed(TEST_SEED_HEX);
        let claims = v.verify(&token).unwrap();
        assert_eq!(claims.sub, "auke");
        assert_eq!(claims.role, Role::Curator);
        assert_eq!(claims.aud, TOKEN_AUDIENCE);
    }

    #[test]
    fn an_identified_token_round_trips_its_name_and_email() {
        let token = mint_identified(
            TEST_SEED_HEX,
            Role::Curator,
            "auke",
            Some("Auke Kok"),
            Some("sofar@foo-projects.org"),
            3600,
        )
        .unwrap();
        let claims = verifier_for_seed(TEST_SEED_HEX).verify(&token).unwrap();
        assert_eq!(
            claims.identity(),
            Some(("Auke Kok", "sofar@foo-projects.org"))
        );
    }

    #[test]
    fn a_token_minted_before_the_identity_claims_still_verifies() {
        // The fields are optional on purpose: the long-lived tokens
        // already in operators' hands were minted without them.
        let token = mint_token(TEST_SEED_HEX, Role::Curator, "auke", 3600).unwrap();
        let claims = verifier_for_seed(TEST_SEED_HEX).verify(&token).unwrap();
        assert_eq!(claims.sub, "auke");
        assert_eq!(claims.identity(), None);
    }

    #[test]
    fn a_half_identified_or_blank_identity_is_no_identity() {
        for (name, email) in [
            (Some("Auke Kok"), None),
            (None, Some("sofar@foo-projects.org")),
            (Some("   "), Some("sofar@foo-projects.org")),
        ] {
            let token =
                mint_identified(TEST_SEED_HEX, Role::Curator, "auke", name, email, 3600).unwrap();
            let claims = verifier_for_seed(TEST_SEED_HEX).verify(&token).unwrap();
            assert_eq!(claims.identity(), None, "{name:?} / {email:?}");
        }
    }

    #[test]
    fn verify_strips_bearer_prefix() {
        let token = mint_token(TEST_SEED_HEX, Role::Viewer, "x", 3600).unwrap();
        let v = verifier_for_seed(TEST_SEED_HEX);
        let bearer = format!("Bearer {token}");
        assert!(v.verify(&bearer).is_ok());
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let token = mint_token(TEST_SEED_HEX, Role::Viewer, "x", 3600).unwrap();
        let other = verifier_for_seed(
            "0000000000000000000000000000000000000000000000000000000000000001",
        );
        assert!(matches!(other.verify(&token), Err(Error::Verify { .. })));
    }

    #[test]
    fn verify_rejects_expired() {
        let claims = TokenClaims {
            sub: "x".into(),
            role: Role::Viewer,
            scope: Scope::unrestricted(),
            iat: now() - 7200,
            exp: now() - 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        let token = mint_with_claims(TEST_SEED_HEX, &claims).unwrap();
        let v = verifier_for_seed(TEST_SEED_HEX);
        let err = v.verify(&token).unwrap_err();
        assert!(matches!(err, Error::Verify { ref reason } if reason.contains("expired")));
    }

    #[test]
    fn verify_rejects_future_iat() {
        let claims = TokenClaims {
            sub: "x".into(),
            role: Role::Viewer,
            scope: Scope::unrestricted(),
            iat: now() + 3600,
            exp: now() + 7200,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        let token = mint_with_claims(TEST_SEED_HEX, &claims).unwrap();
        let v = verifier_for_seed(TEST_SEED_HEX);
        let err = v.verify(&token).unwrap_err();
        assert!(matches!(err, Error::Verify { ref reason } if reason.contains("future")));
    }

    #[test]
    fn verify_rejects_bad_audience() {
        let claims = TokenClaims {
            sub: "x".into(),
            role: Role::Viewer,
            scope: Scope::unrestricted(),
            iat: now() - 30,
            exp: now() + 3600,
            aud: "some-other-audience".into(),
            name: None,
            email: None,
        };
        let token = mint_with_claims(TEST_SEED_HEX, &claims).unwrap();
        let v = verifier_for_seed(TEST_SEED_HEX);
        let err = v.verify(&token).unwrap_err();
        assert!(matches!(err, Error::Verify { ref reason } if reason.contains("audience")));
    }

    #[test]
    fn short_or_malformed_tokens_are_errors_not_panics() {
        let v = verifier_for_seed(TEST_SEED_HEX);
        let short_body = "A".repeat(MIN_V4_PUBLIC_BODY_CHARS - 1);
        let long_body = "A".repeat(MIN_V4_PUBLIC_BODY_CHARS);
        for t in [
            "v4.public.".to_string(),
            "Bearer v4.public.".to_string(),
            "v4.public.AAAA".to_string(),
            "v4.public.AAAA.".to_string(),
            format!("v4.public.{short_body}"),
            format!("v4.public.{long_body}"),
            format!("v4.public.{long_body}."),
        ] {
            assert!(matches!(v.verify(&t), Err(Error::Verify { .. })), "{t}");
        }
    }

    fn sign_raw(payload: &str, footer: Option<&str>) -> String {
        use rusty_paseto::core::{Footer, PasetoAsymmetricPrivateKey, Payload};
        let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
        let key = Key::<64>::from(SigningKey::from_bytes(&seed).to_keypair_bytes());
        let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
        let mut b = Paseto::<V4, Public>::builder();
        b.set_payload(Payload::from(payload));
        if let Some(f) = footer {
            b.set_footer(Footer::from(f));
        }
        b.try_sign(&private).unwrap()
    }

    #[test]
    fn adversarial_tokens_are_rejected() {
        let v = verifier_for_seed(TEST_SEED_HEX);
        let good = mint_token(TEST_SEED_HEX, Role::Admin, "x", 3600).unwrap();
        let body_at = "v4.public.".len() + 10;
        let flipped_char = if &good[body_at..body_at + 1] == "A" { "B" } else { "A" };
        let mut flipped = good.clone();
        flipped.replace_range(body_at..body_at + 1, flipped_char);
        for t in [
            flipped,
            good.replacen("v4.public.", "v4.local.", 1),
            good.replacen("v4.public.", "v3.public.", 1),
            sign_raw(&serde_json::to_string(&TokenClaims {
                sub: "x".into(),
                role: Role::Admin,
                scope: Scope::unrestricted(),
                iat: now() - 30,
                exp: now() + 3600,
                aud: TOKEN_AUDIENCE.into(),
                name: None,
                email: None,
            }).unwrap(), Some("foo")),
            String::new(),
            "Bearer ".into(),
            "v4.public.".into(),
            "Bearer v4.public.!!!!".into(),
            format!("Bearer v4.public.{}", "!".repeat(MIN_V4_PUBLIC_BODY_CHARS)),
        ] {
            assert!(matches!(v.verify(&t), Err(Error::Verify { .. })), "{t}");
        }
        assert!(v.verify(&good).is_ok());
    }

    #[test]
    fn a_signed_payload_that_is_not_claims_is_rejected() {
        let v = verifier_for_seed(TEST_SEED_HEX);
        for payload in ["{}", r#"{"sub":"x"}"#] {
            let err = v.verify(&sign_raw(payload, None)).unwrap_err();
            assert!(
                matches!(err, Error::Verify { ref reason } if reason.contains("token payload not deserializable as claims")),
                "{payload}: {err:?}"
            );
        }
    }

    #[test]
    fn a_minted_token_is_well_formed() {
        let token = mint_token(TEST_SEED_HEX, Role::Viewer, "x", 3600).unwrap();
        assert!(well_formed_v4_public(&token));
        assert!(!well_formed_v4_public(&token.replacen("v4.", "v3.", 1)));
        assert!(!well_formed_v4_public(&token.replacen(".public.", ".local.", 1)));
        assert!(!well_formed_v4_public(&format!("{token}.a.b")));
    }

    #[test]
    fn from_hex_key_rejects_invalid_hex() {
        assert!(matches!(
            PasetoVerifier::from_hex_key("not-hex"),
            Err(Error::VerifyKeyHex(_))
        ));
    }

    #[test]
    fn from_hex_key_rejects_wrong_length() {
        assert!(matches!(
            PasetoVerifier::from_hex_key(&"ab".repeat(16)),
            Err(Error::VerifyKeyLength { got: 16 })
        ));
    }

    #[test]
    fn role_hierarchy_admin_satisfies_all_but_signer_and_tester() {
        for want in [Role::Admin, Role::Curator, Role::Submitter, Role::Operator, Role::Viewer] {
            assert!(role_satisfies(Role::Admin, want), "admin !>= {want:?}");
        }
        assert!(!role_satisfies(Role::Admin, Role::Signer));
        assert!(!role_satisfies(Role::Admin, Role::Tester));
    }

    #[test]
    fn role_hierarchy_curator_satisfies_curator_submitter_viewer() {
        assert!(role_satisfies(Role::Curator, Role::Curator));
        assert!(role_satisfies(Role::Curator, Role::Submitter));
        assert!(role_satisfies(Role::Curator, Role::Viewer));
        assert!(!role_satisfies(Role::Curator, Role::Operator));
        assert!(!role_satisfies(Role::Curator, Role::Admin));
        assert!(!role_satisfies(Role::Curator, Role::Signer));
    }

    #[test]
    fn role_hierarchy_submitter_satisfies_submitter_and_viewer_only() {
        assert!(role_satisfies(Role::Submitter, Role::Submitter));
        assert!(role_satisfies(Role::Submitter, Role::Viewer));
        for want in [Role::Curator, Role::Admin, Role::Operator, Role::Signer, Role::Tester] {
            assert!(!role_satisfies(Role::Submitter, want), "submitter !>= {want:?}");
        }
        assert!(!role_satisfies(Role::Operator, Role::Submitter));
        assert!(!role_satisfies(Role::Viewer, Role::Submitter));
    }

    #[test]
    fn role_hierarchy_operator_does_not_satisfy_curator() {
        assert!(role_satisfies(Role::Operator, Role::Operator));
        assert!(role_satisfies(Role::Operator, Role::Viewer));
        assert!(!role_satisfies(Role::Operator, Role::Curator));
        assert!(!role_satisfies(Role::Operator, Role::Admin));
    }

    #[test]
    fn role_hierarchy_signer_is_orthogonal() {
        assert!(role_satisfies(Role::Signer, Role::Signer));
        for want in [Role::Admin, Role::Curator, Role::Operator, Role::Viewer] {
            assert!(!role_satisfies(Role::Signer, want));
        }
    }

    #[test]
    fn role_hierarchy_tester_is_orthogonal() {
        assert!(role_satisfies(Role::Tester, Role::Tester));
        for want in [Role::Admin, Role::Curator, Role::Operator, Role::Viewer, Role::Signer] {
            assert!(!role_satisfies(Role::Tester, want), "tester !>= {want:?}");
            assert!(!role_satisfies(want, Role::Tester), "{want:?} !>= tester");
        }
    }

    const ALL_ROLES: [Role; 7] = [
        Role::Admin,
        Role::Operator,
        Role::Curator,
        Role::Submitter,
        Role::Viewer,
        Role::Signer,
        Role::Tester,
    ];

    fn expected_satisfied(have: Role) -> &'static [Role] {
        use Role::*;
        match have {
            Admin => &[Admin, Curator, Submitter, Operator, Viewer],
            Operator => &[Operator, Viewer],
            Curator => &[Curator, Submitter, Viewer],
            Submitter => &[Submitter, Viewer],
            Viewer => &[Viewer],
            Signer => &[Signer],
            Tester => &[Tester],
        }
    }

    #[test]
    fn role_satisfies_matches_the_full_matrix() {
        for have in ALL_ROLES {
            for want in ALL_ROLES {
                assert_eq!(
                    role_satisfies(have, want),
                    expected_satisfied(have).contains(&want),
                    "{have:?} >= {want:?}"
                );
            }
        }
    }

    #[test]
    fn authorize_checks_role_before_scope_and_every_target() {
        let claims = TokenClaims {
            sub: "x".into(),
            role: Role::Viewer,
            scope: Scope {
                registries: vec!["dev-*".into()],
                stage_repos: vec!["bootstrap-*".into()],
            },
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        let d = authorize(&claims, Role::Operator, Some("dev-core"), Some("bootstrap-core"));
        assert!(matches!(d, AuthorizationDecision::Denied { ref reason } if reason.contains("role")), "{d:?}");
        let d = authorize(&claims, Role::Viewer, Some("dev-core"), Some("release"));
        assert!(matches!(d, AuthorizationDecision::Denied { ref reason } if reason.contains("stage repo")), "{d:?}");
        assert_eq!(
            authorize(&claims, Role::Viewer, Some("dev-core"), Some("bootstrap-core")),
            AuthorizationDecision::Granted
        );
    }

    #[test]
    fn authorize_grants_curator_for_curator_role() {
        let claims = TokenClaims {
            sub: "auke".into(),
            role: Role::Curator,
            scope: Scope::unrestricted(),
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        assert_eq!(
            authorize(&claims, Role::Curator, None, None),
            AuthorizationDecision::Granted
        );
        assert_eq!(
            authorize(&claims, Role::Viewer, None, None),
            AuthorizationDecision::Granted
        );
        assert!(matches!(
            authorize(&claims, Role::Admin, None, None),
            AuthorizationDecision::Denied { .. }
        ));
    }

    #[test]
    fn short_hex_is_sixteen_chars_plus_ellipsis() {
        assert_eq!(short_hex(&[0xab; 32]), "abababababababab...");
    }

    #[test]
    fn debug_renders_the_key_fingerprint() {
        let v = PasetoVerifier::from_bytes([0xab; 32]);
        let s = format!("{v:?}");
        assert!(s.contains("PasetoVerifier"), "got {s:?}");
        assert!(s.contains("abababababababab"), "got {s:?}");
    }

    #[test]
    fn public_key_bytes_returns_the_stored_key() {
        let key = [7u8; 32];
        assert_eq!(PasetoVerifier::from_bytes(key).public_key_bytes(), key);
    }

    #[test]
    fn iat_within_skew_accepts_up_to_the_tolerance_boundary() {
        assert!(iat_within_skew(100, 100));
        assert!(iat_within_skew(100 + IAT_SKEW_TOLERANCE_SECS, 100));
        assert!(!iat_within_skew(100 + IAT_SKEW_TOLERANCE_SECS + 1, 100));
    }

    #[test]
    fn exp_valid_is_strict_at_now() {
        assert!(!exp_valid(100, 100));
        assert!(exp_valid(101, 100));
        assert!(!exp_valid(99, 100));
    }

    #[test]
    fn role_hierarchy_viewer_satisfies_viewer_only() {
        assert!(role_satisfies(Role::Viewer, Role::Viewer));
        assert!(!role_satisfies(Role::Viewer, Role::Curator));
        assert!(!role_satisfies(Role::Viewer, Role::Operator));
    }

    #[test]
    fn authorize_denies_out_of_scope_stage_repo() {
        let claims = TokenClaims {
            sub: "auke".into(),
            role: Role::Operator,
            scope: Scope {
                registries: vec!["*".into()],
                stage_repos: vec!["bootstrap-*".into()],
            },
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        assert_eq!(
            authorize(&claims, Role::Operator, None, Some("bootstrap-core")),
            AuthorizationDecision::Granted
        );
        assert!(matches!(
            authorize(&claims, Role::Operator, None, Some("release")),
            AuthorizationDecision::Denied { .. }
        ));
    }

    #[test]
    fn authorize_denies_out_of_scope_registry() {
        let claims = TokenClaims {
            sub: "auke".into(),
            role: Role::Curator,
            scope: Scope {
                registries: vec!["dev-*".into()],
                stage_repos: vec!["*".into()],
            },
            iat: now() - 30,
            exp: now() + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        assert_eq!(
            authorize(&claims, Role::Curator, Some("dev-core"), None),
            AuthorizationDecision::Granted
        );
        assert!(matches!(
            authorize(&claims, Role::Curator, Some("release"), None),
            AuthorizationDecision::Denied { .. }
        ));
    }
}
