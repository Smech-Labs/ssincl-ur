//! Integration tests for [`PasetoTokenVerifier`]: mint PASETO v4
//! public tokens against a deterministic Ed25519 keypair, verify
//! happy path + every rejection class, and exercise the role-
//! hierarchy + scope-glob authorization decisions.

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use dispatcher::{
    AuthorizationDecision, Error, PasetoTokenVerifier, Role, Scope, TOKEN_AUDIENCE, TokenClaims,
    TokenVerifier,
};
use rusty_paseto::core::{Key, Paseto, PasetoAsymmetricPrivateKey, Payload, Public, V4};

/// Fixed seed so every test run produces the same keypair.
const TEST_SEED: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];

fn test_keypair() -> ([u8; 64], [u8; 32]) {
    let signing = SigningKey::from_bytes(&TEST_SEED);
    let public = signing.verifying_key().to_bytes();
    let secret_64 = signing.to_keypair_bytes();
    (secret_64, public)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn mint(secret_64: &[u8; 64], claims: &TokenClaims) -> String {
    let key = Key::<64>::from(*secret_64);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload_json = serde_json::to_string(claims).unwrap();
    let payload = Payload::from(payload_json.as_str());
    Paseto::<V4, Public>::builder()
        .set_payload(payload)
        .try_sign(&private)
        .expect("sign")
}

fn verifier(public_bytes: &[u8; 32]) -> PasetoTokenVerifier {
    PasetoTokenVerifier::from_hex_key(&hex::encode(public_bytes)).unwrap()
}

fn fresh_claims() -> TokenClaims {
    let now = now_secs();
    TokenClaims {
        sub: "alice".into(),
        role: Role::Operator,
        scope: Scope::unrestricted(),
        iat: now - 30,
        exp: now + 3600,
        aud: TOKEN_AUDIENCE.into(),
        name: None,
        email: None,
    }
}

#[test]
fn valid_token_verifies_and_returns_claims() {
    let (sk, pk) = test_keypair();
    let claims = fresh_claims();
    let token = mint(&sk, &claims);

    let got = verifier(&pk).verify(&token).expect("verify");
    assert_eq!(got.sub, "alice");
    assert_eq!(got.role, Role::Operator);
    assert_eq!(got.aud, TOKEN_AUDIENCE);
}

#[test]
fn bearer_prefix_is_stripped() {
    let (sk, pk) = test_keypair();
    let token = mint(&sk, &fresh_claims());

    let bearer = format!("Bearer {token}");
    let got = verifier(&pk).verify(&bearer).expect("verify");
    assert_eq!(got.sub, "alice");
}

#[test]
fn expired_token_rejected() {
    let (sk, pk) = test_keypair();
    let now = now_secs();
    let claims = TokenClaims {
        exp: now - 1,
        iat: now - 3600,
        ..fresh_claims()
    };
    let token = mint(&sk, &claims);
    let err = verifier(&pk).verify(&token).expect_err("expired");
    assert!(
        matches!(&err, Error::Unauthorized { message } if message.contains("expired")),
        "{err:?}"
    );
}

#[test]
fn token_issued_far_in_future_rejected() {
    let (sk, pk) = test_keypair();
    let now = now_secs();
    let claims = TokenClaims {
        iat: now + 3600,
        exp: now + 7200,
        ..fresh_claims()
    };
    let token = mint(&sk, &claims);
    let err = verifier(&pk).verify(&token).expect_err("future iat");
    assert!(
        matches!(&err, Error::Unauthorized { message } if message.contains("future")),
        "{err:?}"
    );
}

#[test]
fn iat_within_skew_tolerance_accepted() {
    let (sk, pk) = test_keypair();
    let now = now_secs();
    let claims = TokenClaims {
        iat: now + 30, // within 60-sec tolerance
        exp: now + 3600,
        ..fresh_claims()
    };
    let token = mint(&sk, &claims);
    let _ = verifier(&pk).verify(&token).expect("accept skew");
}

#[test]
fn wrong_audience_rejected() {
    let (sk, pk) = test_keypair();
    let claims = TokenClaims {
        aud: "other-pipeline".into(),
        name: None,
        email: None,
        ..fresh_claims()
    };
    let token = mint(&sk, &claims);
    let err = verifier(&pk).verify(&token).expect_err("wrong aud");
    assert!(
        matches!(&err, Error::Unauthorized { message } if message.contains("audience")),
        "{err:?}"
    );
}

#[test]
fn tampered_signature_rejected() {
    let (sk, pk) = test_keypair();
    let token = mint(&sk, &fresh_claims());
    // Flip a byte in the signature half by mutating the last
    // character; PASETO is base64url, any change invalidates the sig.
    let mut tampered = token.clone();
    let last_idx = tampered.len() - 1;
    let last = tampered.as_bytes()[last_idx];
    let replacement = if last == b'A' { 'B' } else { 'A' };
    tampered.replace_range(last_idx..last_idx + 1, &replacement.to_string());
    let err = verifier(&pk).verify(&tampered).expect_err("tampered");
    assert!(matches!(err, Error::Unauthorized { .. }), "{err:?}");
}

#[test]
fn wrong_public_key_rejected() {
    let (sk, _pk) = test_keypair();
    let token = mint(&sk, &fresh_claims());

    // Use a different keypair's public key.
    let other_seed = [99u8; 32];
    let other_signing = SigningKey::from_bytes(&other_seed);
    let other_pk = other_signing.verifying_key().to_bytes();

    let err = verifier(&other_pk).verify(&token).expect_err("wrong key");
    assert!(matches!(err, Error::Unauthorized { .. }), "{err:?}");
}

#[test]
fn malformed_token_string_rejected() {
    let (_sk, pk) = test_keypair();
    let err = verifier(&pk).verify("not-a-paseto-token").expect_err("malformed");
    assert!(matches!(err, Error::Unauthorized { .. }), "{err:?}");
}

#[test]
fn empty_bearer_rejected() {
    let (_sk, pk) = test_keypair();
    let err = verifier(&pk).verify("").expect_err("empty");
    assert!(matches!(err, Error::Unauthorized { .. }), "{err:?}");
}

#[test]
fn malformed_payload_rejected() {
    // Construct a syntactically valid v4 public token whose payload is
    // valid PASETO but not a JSON claim set. Easiest path: use the
    // signing key to mint a non-claims string, verify rejects.
    let (sk, pk) = test_keypair();
    let key = Key::<64>::from(sk);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload = Payload::from("this is not a json claim set");
    let token = Paseto::<V4, Public>::builder()
        .set_payload(payload)
        .try_sign(&private)
        .unwrap();
    let err = verifier(&pk).verify(&token).expect_err("non-json");
    assert!(matches!(err, Error::Unauthorized { .. }), "{err:?}");
}

// -- authorize() coverage --

#[test]
fn authorize_admin_grants_lower_role_endpoints() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Admin,
        ..fresh_claims()
    };
    for r in [Role::Admin, Role::Operator, Role::Viewer] {
        assert!(matches!(
            v.authorize(&claims, r, None, None),
            AuthorizationDecision::Granted
        ));
    }
    assert!(matches!(
        v.authorize(&claims, Role::Signer, None, None),
        AuthorizationDecision::Denied { .. }
    ));
}

#[test]
fn authorize_operator_grants_operator_and_viewer() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Operator,
        ..fresh_claims()
    };
    assert!(matches!(
        v.authorize(&claims, Role::Operator, None, None),
        AuthorizationDecision::Granted
    ));
    assert!(matches!(
        v.authorize(&claims, Role::Viewer, None, None),
        AuthorizationDecision::Granted
    ));
    assert!(matches!(
        v.authorize(&claims, Role::Admin, None, None),
        AuthorizationDecision::Denied { .. }
    ));
}

#[test]
fn authorize_viewer_grants_viewer_only() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Viewer,
        ..fresh_claims()
    };
    assert!(matches!(
        v.authorize(&claims, Role::Viewer, None, None),
        AuthorizationDecision::Granted
    ));
    for r in [Role::Operator, Role::Admin, Role::Signer] {
        assert!(matches!(
            v.authorize(&claims, r, None, None),
            AuthorizationDecision::Denied { .. }
        ));
    }
}

#[test]
fn authorize_signer_orthogonal_to_hierarchy() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Signer,
        ..fresh_claims()
    };
    assert!(matches!(
        v.authorize(&claims, Role::Signer, None, None),
        AuthorizationDecision::Granted
    ));
    for r in [Role::Admin, Role::Operator, Role::Viewer] {
        assert!(matches!(
            v.authorize(&claims, r, None, None),
            AuthorizationDecision::Denied { .. }
        ));
    }
}

#[test]
fn authorize_scope_mismatch_registry_denied() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Operator,
        scope: Scope {
            registries: vec!["dev-*".into()],
            stage_repos: vec!["*".into()],
        },
        ..fresh_claims()
    };
    assert!(matches!(
        v.authorize(&claims, Role::Operator, Some("release"), None),
        AuthorizationDecision::Denied { .. }
    ));
    assert!(matches!(
        v.authorize(&claims, Role::Operator, Some("dev-foo"), None),
        AuthorizationDecision::Granted
    ));
}

#[test]
fn authorize_scope_mismatch_stage_repo_denied() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Operator,
        scope: Scope {
            registries: vec!["*".into()],
            stage_repos: vec!["bootstrap-stage1".into()],
        },
        ..fresh_claims()
    };
    assert!(matches!(
        v.authorize(&claims, Role::Operator, None, Some("native")),
        AuthorizationDecision::Denied { .. }
    ));
    assert!(matches!(
        v.authorize(&claims, Role::Operator, None, Some("bootstrap-stage1")),
        AuthorizationDecision::Granted
    ));
}

#[test]
fn authorize_unrestricted_scope_matches_anything() {
    let v = verifier(&test_keypair().1);
    let claims = TokenClaims {
        role: Role::Operator,
        scope: Scope::unrestricted(),
        ..fresh_claims()
    };
    assert!(matches!(
        v.authorize(&claims, Role::Operator, Some("anything"), Some("anywhere")),
        AuthorizationDecision::Granted
    ));
}

fn mint_json(secret_64: &[u8; 64], json: &str) -> String {
    let key = Key::<64>::from(*secret_64);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    Paseto::<V4, Public>::builder()
        .set_payload(Payload::from(json))
        .try_sign(&private)
        .expect("sign")
}

fn assert_unauthorized(token: &str, why: &str) {
    let (_, pk) = test_keypair();
    let err = verifier(&pk).verify(token).expect_err(why);
    assert!(matches!(err, Error::Unauthorized { .. }), "{why}: {err:?}");
}

#[test]
fn wrong_version_or_purpose_header_rejected() {
    let (sk, _) = test_keypair();
    let token = mint(&sk, &fresh_claims());
    let body = token.strip_prefix("v4.public.").expect("v4.public prefix");
    for header in ["v4.local.", "v3.public.", "v2.public.", "v4.secret."] {
        assert_unauthorized(&format!("{header}{body}"), header);
    }
}

#[test]
fn token_with_an_unexpected_footer_rejected() {
    use rusty_paseto::core::Footer;
    let (sk, _) = test_keypair();
    let key = Key::<64>::from(sk);
    let private = PasetoAsymmetricPrivateKey::<V4, Public>::from(key.as_slice());
    let payload = serde_json::to_string(&fresh_claims()).unwrap();
    let token = Paseto::<V4, Public>::builder()
        .set_payload(Payload::from(payload.as_str()))
        .set_footer(Footer::from("kid"))
        .try_sign(&private)
        .expect("sign");
    assert_unauthorized(&token, "footer");
}

#[test]
fn payload_missing_a_required_claim_or_with_an_unknown_role_rejected() {
    let (sk, _) = test_keypair();
    let now = now_secs();
    let full = serde_json::to_value(fresh_claims()).unwrap();
    for drop in ["exp", "iat", "aud", "role", "sub"] {
        let mut v = full.clone();
        v.as_object_mut().unwrap().remove(drop);
        assert_unauthorized(&mint_json(&sk, &v.to_string()), drop);
    }
    let mut root = full.clone();
    root["role"] = serde_json::Value::from("root");
    assert_unauthorized(&mint_json(&sk, &root.to_string()), "role root");
    let mut stringly = full;
    stringly["exp"] = serde_json::Value::from((now + 3600).to_string());
    assert_unauthorized(&mint_json(&sk, &stringly.to_string()), "string exp");
}

#[test]
fn exp_equal_to_now_rejected() {
    let (sk, pk) = test_keypair();
    let now = now_secs();
    let token = mint(&sk, &TokenClaims { exp: now, ..fresh_claims() });
    let err = verifier(&pk).verify(&token).expect_err("exp == now");
    assert!(
        matches!(&err, Error::Unauthorized { message } if message.contains("expired")),
        "{err:?}"
    );
}

#[test]
fn iat_at_the_skew_boundary_accepted_and_past_it_rejected() {
    let (sk, pk) = test_keypair();
    let now = now_secs();
    let at = mint(&sk, &TokenClaims { iat: now + 60, ..fresh_claims() });
    verifier(&pk).verify(&at).expect("iat == now + 60");
    let past = mint(&sk, &TokenClaims { iat: now + 65, ..fresh_claims() });
    let err = verifier(&pk).verify(&past).expect_err("iat beyond the skew");
    assert!(
        matches!(&err, Error::Unauthorized { message } if message.contains("future")),
        "{err:?}"
    );
}

#[test]
fn oversized_bearer_rejected_without_panic() {
    assert_unauthorized(&format!("Bearer v4.public.{}", "A".repeat(1 << 20)), "1 MiB body");
    assert_unauthorized(&format!("v4.public.{}.{}", "A".repeat(86), "B".repeat(1 << 20)), "1 MiB footer");
}
