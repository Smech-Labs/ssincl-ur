mod common;

use common::{sample_snapshot, sample_targets, sample_timestamp, signer_from_seed};
use pkg_tuf::{Error, Sig, Signed, validate_snapshot};

fn signed_roles() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let signer = signer_from_seed(7);
    let tg = signer.sign_role(sample_targets()).unwrap();
    let ss = signer.sign_role(sample_snapshot()).unwrap();
    let ts = signer.sign_role(sample_timestamp()).unwrap();
    (
        tg.to_json_bytes().unwrap(),
        ss.to_json_bytes().unwrap(),
        ts.to_json_bytes().unwrap(),
    )
}

#[test]
fn valid_three_role_snapshot_passes() {
    let (tg, ss, ts) = signed_roles();
    validate_snapshot(&tg, &ss, &ts).unwrap();
}

#[test]
fn empty_targets_is_missing_role() {
    let (_, ss, ts) = signed_roles();
    match validate_snapshot(&[], &ss, &ts) {
        Err(Error::MissingRoleBytes { role }) => assert_eq!(role, "targets"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn empty_snapshot_is_missing_role() {
    let (tg, _, ts) = signed_roles();
    match validate_snapshot(&tg, &[], &ts) {
        Err(Error::MissingRoleBytes { role }) => assert_eq!(role, "snapshot"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn empty_timestamp_is_missing_role() {
    let (tg, ss, _) = signed_roles();
    match validate_snapshot(&tg, &ss, &[]) {
        Err(Error::MissingRoleBytes { role }) => assert_eq!(role, "timestamp"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn malformed_targets_rejected_with_role() {
    let (_, ss, ts) = signed_roles();
    match validate_snapshot(b"not-json", &ss, &ts) {
        Err(Error::InvalidRoleEnvelope { role, .. }) => assert_eq!(role, "targets"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn malformed_snapshot_rejected_with_role() {
    let (tg, _, ts) = signed_roles();
    match validate_snapshot(&tg, b"not-json", &ts) {
        Err(Error::InvalidRoleEnvelope { role, .. }) => assert_eq!(role, "snapshot"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn malformed_timestamp_rejected_with_role() {
    let (tg, ss, _) = signed_roles();
    match validate_snapshot(&tg, &ss, b"not-json") {
        Err(Error::InvalidRoleEnvelope { role, .. }) => assert_eq!(role, "timestamp"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn role_bytes_swapped_into_wrong_slot_rejected() {
    // Snapshot and Timestamp are field-identical, so the swap survives
    // deserialization and the _type discriminator catches it.
    let (tg, ss, ts) = signed_roles();
    match validate_snapshot(&tg, &ts, &ss) {
        Err(Error::InvalidRoleEnvelope { role, source }) => {
            assert_eq!(role, "snapshot");
            assert!(matches!(*source, Error::WrongRoleType { .. }));
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn field_incompatible_swap_still_attributed_to_slot() {
    // Snapshot bytes in the targets slot fail at deserialization
    // (missing `targets` field) -- still attributed to the slot.
    let (_, ss, ts) = signed_roles();
    match validate_snapshot(&ss, &ss, &ts) {
        Err(Error::InvalidRoleEnvelope { role, .. }) => assert_eq!(role, "targets"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn unsupported_spec_version_rejected_with_role() {
    let (tg, ss, _) = signed_roles();
    let mut ts = sample_timestamp();
    ts.spec_version = "9.9.9".to_string();
    let signer = signer_from_seed(7);
    let ts_bytes = signer.sign_role(ts).unwrap().to_json_bytes().unwrap();
    match validate_snapshot(&tg, &ss, &ts_bytes) {
        Err(Error::InvalidRoleEnvelope { role, source }) => {
            assert_eq!(role, "timestamp");
            assert!(matches!(*source, Error::UnsupportedSpecVersion(_)));
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn first_failure_wins_in_targets_snapshot_timestamp_order() {
    match validate_snapshot(b"bad", b"bad", b"bad") {
        Err(Error::InvalidRoleEnvelope { role, .. }) => assert_eq!(role, "targets"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn signature_verification_is_out_of_scope() {
    // Structural contract only: an envelope with zero signatures
    // parses and passes; verify_chain owns signature checking.
    let tg = Signed {
        signed: sample_targets(),
        signatures: Vec::<Sig>::new(),
    }
    .to_json_bytes()
    .unwrap();
    let (_, ss, ts) = signed_roles();
    validate_snapshot(&tg, &ss, &ts).unwrap();
}

#[test]
fn errors_name_the_role_in_display() {
    let (tg, ss, _) = signed_roles();
    let err = validate_snapshot(&tg, &ss, &[]).unwrap_err();
    assert!(err.to_string().contains("timestamp"));
    let err = validate_snapshot(b"bad", &ss, &tg).unwrap_err();
    assert!(err.to_string().contains("targets"));
}
