//! Integration tests for [`HotSigningService`]: round-trip every
//! configured role's signature against ed25519-dalek's verifier,
//! pin the signature shape, exercise the unconfigured-role error
//! path, and verify the trait can be used through `&dyn`.

use std::sync::Arc;

use ed25519_dalek::{Signature as DalekSignature, Verifier, VerifyingKey};
use pr_autobuilder_runner::{
    Error, HotSigningService, Signature, SigningKeyRole, SigningService,
};

fn verify(
    pub_bytes: [u8; 32],
    message: &[u8],
    sig: &Signature,
) -> Result<(), ed25519_dalek::SignatureError> {
    let verifying = VerifyingKey::from_bytes(&pub_bytes).expect("pub");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig.bytes);
    let dalek_sig = DalekSignature::from_bytes(&sig_arr);
    verifying.verify(message, &dalek_sig)
}

#[test]
fn sign_with_unconfigured_role_errors() {
    let svc = HotSigningService::new();
    let err = svc
        .sign_manifest(SigningKeyRole::StageHot, b"hello")
        .expect_err("unconfigured");
    assert!(
        matches!(&err, Error::Signing { message } if message.contains("StageHot")),
        "{err:?}"
    );
}

#[test]
fn signature_round_trips_via_dalek_verify() {
    let svc = HotSigningService::new().with_stage_hot_seed([5u8; 32]);
    let pk = svc.public_key(SigningKeyRole::StageHot).unwrap();
    let msg = b"canonical manifest bytes here";
    let sig = svc.sign_manifest(SigningKeyRole::StageHot, msg).unwrap();
    verify(pk, msg, &sig).expect("verify");
}

#[test]
fn signature_algorithm_is_ed25519() {
    let svc = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    let sig = svc.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    assert_eq!(sig.algorithm, "ed25519");
}

#[test]
fn signature_bytes_are_64() {
    let svc = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    let sig = svc.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    assert_eq!(sig.bytes.len(), 64);
}

#[test]
fn key_id_stable_across_signs() {
    let svc = HotSigningService::new().with_stage_hot_seed([3u8; 32]);
    let a = svc.sign_manifest(SigningKeyRole::StageHot, b"a").unwrap();
    let b = svc.sign_manifest(SigningKeyRole::StageHot, b"b").unwrap();
    assert_eq!(a.key_id, b.key_id);
    assert_eq!(a.key_id.len(), 16);
}

#[test]
fn key_id_differs_between_roles() {
    let svc = HotSigningService::new()
        .with_stage_hot_seed([1u8; 32])
        .with_release_target_seed([2u8; 32]);
    let s1 = svc
        .sign_manifest(SigningKeyRole::StageHot, b"x")
        .unwrap();
    let s2 = svc
        .sign_manifest(SigningKeyRole::ReleaseTarget, b"x")
        .unwrap();
    assert_ne!(s1.key_id, s2.key_id);
}

#[test]
fn deterministic_signature_for_same_seed_and_message() {
    // Ed25519 is deterministic: same key + same message -> same signature.
    let svc_a = HotSigningService::new().with_stage_hot_seed([42u8; 32]);
    let svc_b = HotSigningService::new().with_stage_hot_seed([42u8; 32]);
    let a = svc_a
        .sign_manifest(SigningKeyRole::StageHot, b"same-message")
        .unwrap();
    let b = svc_b
        .sign_manifest(SigningKeyRole::StageHot, b"same-message")
        .unwrap();
    assert_eq!(a.bytes, b.bytes);
    assert_eq!(a.key_id, b.key_id);
}

#[test]
fn different_seeds_produce_different_signatures() {
    let svc_a = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    let svc_b = HotSigningService::new().with_stage_hot_seed([2u8; 32]);
    let a = svc_a.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    let b = svc_b.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    assert_ne!(a.bytes, b.bytes);
    assert_ne!(a.key_id, b.key_id);
}

#[test]
fn different_messages_produce_different_signatures() {
    let svc = HotSigningService::new().with_stage_hot_seed([7u8; 32]);
    let a = svc.sign_manifest(SigningKeyRole::StageHot, b"a").unwrap();
    let b = svc.sign_manifest(SigningKeyRole::StageHot, b"b").unwrap();
    assert_ne!(a.bytes, b.bytes);
    // Same key, so same key_id.
    assert_eq!(a.key_id, b.key_id);
}

#[test]
fn all_three_roles_signable_in_one_service() {
    let svc = HotSigningService::new()
        .with_stage_hot_seed([1u8; 32])
        .with_release_target_seed([2u8; 32])
        .with_attestation_seed([3u8; 32]);
    for role in [
        SigningKeyRole::StageHot,
        SigningKeyRole::ReleaseTarget,
        SigningKeyRole::Attestation,
    ] {
        let pk = svc.public_key(role).unwrap();
        let sig = svc.sign_manifest(role, b"msg").unwrap();
        verify(pk, b"msg", &sig).expect("each role verifies");
    }
}

#[test]
fn one_role_unconfigured_in_partial_service() {
    let svc = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    // Configured: signs.
    let _ = svc.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    // Not configured: errors.
    let err = svc
        .sign_manifest(SigningKeyRole::Attestation, b"x")
        .expect_err("no attestation key");
    assert!(matches!(err, Error::Signing { .. }), "{err:?}");
}

#[test]
fn dyn_signing_service_usable() {
    let svc: Arc<dyn SigningService> =
        Arc::new(HotSigningService::new().with_stage_hot_seed([1u8; 32]));
    let sig = svc.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    assert_eq!(sig.bytes.len(), 64);
}

#[test]
fn signature_dropped_on_message_tamper() {
    // Sign a message; verify against a tampered message must fail.
    let svc = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    let pk = svc.public_key(SigningKeyRole::StageHot).unwrap();
    let sig = svc.sign_manifest(SigningKeyRole::StageHot, b"original").unwrap();
    assert!(verify(pk, b"tampered", &sig).is_err());
}

#[test]
fn signature_dropped_on_wrong_pubkey() {
    let signer = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    let other = HotSigningService::new().with_stage_hot_seed([2u8; 32]);
    let other_pk = other.public_key(SigningKeyRole::StageHot).unwrap();
    let sig = signer.sign_manifest(SigningKeyRole::StageHot, b"x").unwrap();
    assert!(verify(other_pk, b"x", &sig).is_err());
}

#[test]
fn empty_payload_signs() {
    let svc = HotSigningService::new().with_stage_hot_seed([1u8; 32]);
    let pk = svc.public_key(SigningKeyRole::StageHot).unwrap();
    let sig = svc.sign_manifest(SigningKeyRole::StageHot, b"").unwrap();
    verify(pk, b"", &sig).expect("empty payload still verifies");
}
