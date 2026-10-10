#![forbid(unsafe_code)]
//! PASETO v4 public mint/verify for the autobuilder auth model; spec: docs/design/autobuilder-pipeline.md#auth-model, docs/design/rbac.md

pub mod keyfile;
pub mod verify;

pub use verify::{AuthorizationDecision, PasetoVerifier, authorize, role_satisfies};

use std::time::{SystemTime, SystemTimeError, UNIX_EPOCH};

use autobuilder_api::{Role, Scope, TOKEN_AUDIENCE, TokenClaims};
use ed25519_dalek::SigningKey;
use rusty_paseto::core::{
    Key, Paseto, PasetoAsymmetricPrivateKey, PasetoError, Payload, Public, V4,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("seed: invalid hex: {0}")]
    SeedHex(#[from] hex::FromHexError),

    #[error("seed: must decode to exactly 32 bytes, got {got}")]
    SeedLength { got: usize },

    #[error("system clock before UNIX epoch: {0}")]
    Clock(#[from] SystemTimeError),

    /// A lifetime that is not positive, or runs past the end of time.
    #[error("token lifetime must be 1..; got {exp_secs}s")]
    Lifetime { exp_secs: i64 },

    #[error("encode claims: {0}")]
    Encode(#[from] serde_json::Error),

    #[error("paseto sign: {0}")]
    Sign(#[from] PasetoError),

    #[error("verify key: not valid hex: {0}")]
    VerifyKeyHex(hex::FromHexError),

    #[error("verify key: must decode to exactly 32 bytes, got {got}")]
    VerifyKeyLength { got: usize },

    #[error("token verification failed: {reason}")]
    Verify { reason: String },
}

/// Mint `claims` verbatim with the hex Ed25519 seed; the caller sets iat, exp and aud.
pub fn mint_with_claims(seed_hex: &str, claims: &TokenClaims) -> Result<String, Error> {
    let seed = decode_seed(seed_hex)?;
    let signing = SigningKey::from_bytes(&seed);
    let keypair = signing.to_keypair_bytes();
    let payload_json = serde_json::to_string(claims)?;
    let key = Key::<64>::from(keypair);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload = Payload::from(payload_json.as_str());
    let token = Paseto::<V4, Public>::builder()
        .set_payload(payload)
        .try_sign(&private)?;
    Ok(token)
}

/// Mint a PASETO v4 public token with default claim shape: scope
/// unrestricted, `aud = TOKEN_AUDIENCE`, `iat = now - 30s` (clock
/// skew slack), `exp = now + exp_secs`.
///
/// Callers needing a restricted scope or non-default skew should
/// build a [`TokenClaims`] explicitly and call [`mint_with_claims`].
pub fn mint_token(
    seed_hex: &str,
    role: Role,
    sub: &str,
    exp_secs: i64,
) -> Result<String, Error> {
    mint_identified(seed_hex, role, sub, None, None, exp_secs)
}

/// As [`mint_token`], plus the optional name and email of the human behind `sub`.
pub fn mint_identified(
    seed_hex: &str,
    role: Role,
    sub: &str,
    name: Option<&str>,
    email: Option<&str>,
    exp_secs: i64,
) -> Result<String, Error> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs() as i64;
    let mut claims = default_claims(role, sub, exp_secs, now)?;
    claims.name = name.map(str::to_string);
    claims.email = email.map(str::to_string);
    mint_with_claims(seed_hex, &claims)
}

/// Clock-skew slack (seconds) subtracted from `now` for `iat`, so a
/// verifier with no slack still accepts a token at the issuing instant.
const IAT_SKEW_SECS: i64 = 30;

fn default_claims(role: Role, sub: &str, exp_secs: i64, now: i64) -> Result<TokenClaims, Error> {
    // A minted-dead token fails every verify while the caller reports it live.
    let exp = Some(exp_secs)
        .filter(|s| *s > 0)
        .and_then(|s| now.checked_add(s))
        .ok_or(Error::Lifetime { exp_secs })?;
    Ok(TokenClaims {
        sub: sub.to_string(),
        role,
        scope: Scope::unrestricted(),
        iat: now - IAT_SKEW_SECS,
        exp,
        aud: TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
    })
}

fn decode_seed(seed_hex: &str) -> Result<[u8; 32], Error> {
    let bytes = hex::decode(seed_hex.trim())?;
    let got = bytes.len();
    bytes
        .try_into()
        .map_err(|_| Error::SeedLength { got })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SEED_HEX: &str =
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    #[test]
    fn mint_token_returns_v4_public() {
        let t = mint_token(TEST_SEED_HEX, Role::Viewer, "dispatch-web", 3600).unwrap();
        assert!(t.starts_with("v4.public."), "got {t}");
    }

    fn verifier() -> PasetoVerifier {
        let seed = decode_seed(TEST_SEED_HEX).unwrap();
        PasetoVerifier::from_bytes(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
    }

    #[test]
    fn mint_token_carries_each_role() {
        for role in [Role::Viewer, Role::Operator, Role::Admin, Role::Signer] {
            let t = mint_token(TEST_SEED_HEX, role, "x", 3600).unwrap();
            assert_eq!(verifier().verify(&t).unwrap().role, role);
        }
    }

    #[test]
    fn mint_with_claims_round_trips_via_verify() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let claims = TokenClaims {
            sub: "operator-7".into(),
            role: Role::Operator,
            scope: Scope {
                registries: vec!["dev-*".into()],
                stage_repos: vec!["bootstrap-core".into()],
            },
            iat: now - 30,
            exp: now + 3600,
            aud: TOKEN_AUDIENCE.into(),
            name: Some("Auke Kok".into()),
            email: Some("sofar@foo-projects.org".into()),
        };
        let token = mint_with_claims(TEST_SEED_HEX, &claims).unwrap();
        assert_eq!(verifier().verify(&token).unwrap(), claims);
    }

    #[test]
    fn rejects_seed_with_odd_hex() {
        let err = mint_token("abc", Role::Viewer, "x", 60).unwrap_err();
        assert!(matches!(err, Error::SeedHex(_)), "got {err:?}");
    }

    #[test]
    fn rejects_seed_of_wrong_length() {
        let err = mint_token("deadbeef", Role::Viewer, "x", 60).unwrap_err();
        match err {
            Error::SeedLength { got } => assert_eq!(got, 4),
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn rejects_non_hex_seed() {
        let err = mint_token("zzzz", Role::Viewer, "x", 60).unwrap_err();
        assert!(matches!(err, Error::SeedHex(_)), "got {err:?}");
    }

    #[test]
    fn default_claims_set_iat_skew_and_exp_window() {
        // Pin the time arithmetic directly (PASETO output can't be
        // re-inspected here without the verify key): iat is exactly
        // IAT_SKEW_SECS before `now`, exp is exactly `now + exp_secs`.
        let c = default_claims(Role::Viewer, "x", 60, 1_000_000).unwrap();
        assert_eq!(c.iat, 999_970);
        assert_eq!(c.exp, 1_000_060);
        // A different window must move exp, not iat.
        let c2 = default_claims(Role::Operator, "y", 7200, 1_000_000).unwrap();
        assert_eq!(c2.iat, 999_970);
        assert_eq!(c2.exp, 1_007_200);
    }

    #[test]
    fn a_dead_or_overflowing_lifetime_is_refused() {
        for bad in [0, -5, i64::MAX] {
            assert!(
                matches!(default_claims(Role::Viewer, "x", bad, 1_000_000), Err(Error::Lifetime { exp_secs }) if exp_secs == bad),
                "{bad}"
            );
        }
        assert_eq!(default_claims(Role::Viewer, "x", 1, 1_000_000).unwrap().exp, 1_000_001);
        assert!(matches!(
            mint_token(TEST_SEED_HEX, Role::Viewer, "x", 0),
            Err(Error::Lifetime { exp_secs: 0 })
        ));
        assert!(matches!(
            mint_identified(TEST_SEED_HEX, Role::Viewer, "x", None, None, i64::MAX),
            Err(Error::Lifetime { exp_secs: i64::MAX })
        ));
    }
}
