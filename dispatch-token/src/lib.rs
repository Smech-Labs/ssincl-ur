#![forbid(unsafe_code)]
//! Mint PASETO v4 public tokens for the autobuilder pipeline auth
//! model.
//!
//! The two consumer call sites:
//!
//! - `dispatcher`'s `token-mint` subcommand (operator-driven, mints
//!   tokens of any role given the offline-held auth seed).
//! - `dispatch-web`'s trivial-startup mode (in-process mint of a
//!   short-lived Viewer-role token when the data tree carries an
//!   auth seed and no pre-minted token is on disk).
//!
//! This crate holds both the signing path (mint) and the
//! verification + authorization path ([`verify`]). Both the daemon
//! (`dispatcher`) and the designer HTTP API verify the same tokens
//! against the same public key, so the verify/authorize logic lives
//! here once rather than being duplicated per consumer. Claim types
//! live in `autobuilder-api` (types only, no crypto).
//!
//! Authoritative spec for the auth model:
//! `docs/design/autobuilder-pipeline.md#auth-model` and
//! `docs/design/rbac.md`.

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

/// Mint a PASETO v4 public token signed by the 32-byte Ed25519 seed
/// `seed_hex` (whitespace-trimmed, hex-encoded). The minted token
/// carries `claims` verbatim; the caller is responsible for setting
/// `iat`, `exp`, and `aud = TOKEN_AUDIENCE`.
///
/// This is the low-level entry point used by callers that want
/// fine-grained control of the claim set. The vast majority of
/// callers want [`mint_token`] instead, which constructs claims for
/// the (role, sub, exp) tuple.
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs() as i64;
    mint_with_claims(seed_hex, &default_claims(role, sub, exp_secs, now))
}

/// As [`mint_token`], with the human behind the subject.
///
/// A decision that ends up in a durable record outside the journal --
/// a promotion commit, whose author is the approver -- needs a name and
/// an email, and `sub` is an account id rather than a person. Both are
/// optional here so machine tokens stay as they were; the surface that
/// requires them refuses at use time, where it can say what to do.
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
    let mut claims = default_claims(role, sub, exp_secs, now);
    claims.name = name.map(str::to_string);
    claims.email = email.map(str::to_string);
    mint_with_claims(seed_hex, &claims)
}

/// Clock-skew slack (seconds) subtracted from `now` for `iat`, so a
/// verifier with no slack still accepts a token at the issuing instant.
const IAT_SKEW_SECS: i64 = 30;

fn default_claims(role: Role, sub: &str, exp_secs: i64, now: i64) -> TokenClaims {
    TokenClaims {
        sub: sub.to_string(),
        role,
        scope: Scope::unrestricted(),
        iat: now - IAT_SKEW_SECS,
        exp: now + exp_secs,
        aud: TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
    }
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

    #[test]
    fn mint_token_each_role_is_distinct_token() {
        let viewer = mint_token(TEST_SEED_HEX, Role::Viewer, "x", 3600).unwrap();
        let operator = mint_token(TEST_SEED_HEX, Role::Operator, "x", 3600).unwrap();
        let admin = mint_token(TEST_SEED_HEX, Role::Admin, "x", 3600).unwrap();
        let signer = mint_token(TEST_SEED_HEX, Role::Signer, "x", 3600).unwrap();
        assert_ne!(viewer, operator);
        assert_ne!(viewer, admin);
        assert_ne!(viewer, signer);
        assert_ne!(operator, admin);
    }

    #[test]
    fn mint_with_claims_round_trips_via_decode() {
        let claims = TokenClaims {
            sub: "operator-7".into(),
            role: Role::Operator,
            scope: Scope::unrestricted(),
            iat: 1_000_000,
            exp: 1_003_600,
            aud: TOKEN_AUDIENCE.into(),
            name: None,
            email: None,
        };
        let token = mint_with_claims(TEST_SEED_HEX, &claims).unwrap();
        // Surface check only; full verifier round-trip is exercised by
        // dispatcher::auth_paseto's tests.
        assert!(token.starts_with("v4.public."), "got {token}");
        assert!(token.len() > 60, "suspiciously short: {token}");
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
        let c = default_claims(Role::Viewer, "x", 60, 1_000_000);
        assert_eq!(c.iat, 999_970);
        assert_eq!(c.exp, 1_000_060);
        // A different window must move exp, not iat.
        let c2 = default_claims(Role::Operator, "y", 7200, 1_000_000);
        assert_eq!(c2.iat, 999_970);
        assert_eq!(c2.exp, 1_007_200);
    }
}
