//! In-process mint of a short-lived Viewer-role PASETO v4 public
//! token. Used only when `dispatch-web serve <data-dir>` finds an
//! auth seed on disk and there is no pre-minted viewer token to
//! load. Production deployments where the auth seed is offline
//! drop a pre-minted token at `<data-dir>/keys/viewer.token`
//! instead, and this path is never taken.
//!
//! The same minting logic lives in `dispatcher/src/main.rs` under
//! the `token-mint` subcommand. Factoring it into `autobuilder-api`
//! is the right long-term move; it stays duplicated here to keep
//! this slice in-lane.

use std::time::{SystemTime, UNIX_EPOCH};

use autobuilder_api::{Role, Scope, TOKEN_AUDIENCE, TokenClaims};
use ed25519_dalek::SigningKey;
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPrivateKey, Payload, Public, V4};

use crate::error::Error;

pub fn mint_viewer_token(seed_hex: &str, exp_secs: i64) -> Result<String, Error> {
    let seed_bytes = hex::decode(seed_hex.trim())
        .map_err(|e| Error::Server(format!("auth seed: invalid hex: {e}")))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| Error::Server("auth seed: must decode to 32 bytes".into()))?;
    let signing = SigningKey::from_bytes(&seed);
    let keypair = signing.to_keypair_bytes();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| Error::Server(format!("system clock: {e}")))?
        .as_secs() as i64;
    let claims = TokenClaims {
        sub: "dispatch-web".into(),
        role: Role::Viewer,
        scope: Scope::unrestricted(),
        iat: now - 30,
        exp: now + exp_secs,
        aud: TOKEN_AUDIENCE.into(),
    };

    let key = Key::<64>::from(keypair);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload_json = serde_json::to_string(&claims)
        .map_err(|e| Error::Server(format!("encode claims: {e}")))?;
    let payload = Payload::from(payload_json.as_str());
    Paseto::<V4, Public>::builder()
        .set_payload(payload)
        .try_sign(&private)
        .map_err(|e| Error::Server(format!("paseto sign: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SEED_HEX: &str =
        "21a0d63be9b11875478252cc443b5bdd9759b214f0df92e160a9b7a7ec6ca933";

    #[test]
    fn mints_a_v4_public_token() {
        let token = mint_viewer_token(TEST_SEED_HEX, 3600).expect("mint");
        assert!(token.starts_with("v4.public."), "got {token}");
    }

    #[test]
    fn rejects_short_seed() {
        let err = mint_viewer_token("deadbeef", 3600).unwrap_err();
        assert!(matches!(err, Error::Server(_)));
    }

    #[test]
    fn rejects_non_hex_seed() {
        let err = mint_viewer_token("zzzz", 3600).unwrap_err();
        assert!(matches!(err, Error::Server(_)));
    }
}
