//! Per-byte tampering: any change to the signed body invalidates the
//! signature. The signed bytes are canonical-JSON of `signed`, so even a
//! semantic-equivalent rewrite that perturbs the canonicalization will fail
//! verification.

mod common;

use common::{fresh_root_single_signer, sample_targets, signer_from_seed};
use pkg_tuf::{Error, Targets, TargetFile, verify_role};
use std::collections::BTreeMap;

#[test]
fn flipping_a_target_path_invalidates_signature() {
    let signer = signer_from_seed(100);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(sample_targets()).unwrap();
    verify_role::<Targets>(&root, &env).unwrap();

    let mut tampered = env.clone();
    let (_old_path, file) = tampered.signed.targets.iter().next().unwrap();
    let file = file.clone();
    tampered.signed.targets.clear();
    tampered
        .signed
        .targets
        .insert("pkgs/evil/bin/1.0.0/1/x86_64/pkg-meta".to_string(), file);

    let err = verify_role::<Targets>(&root, &tampered).unwrap_err();
    matches!(err, Error::ThresholdNotMet { .. })
        .then_some(())
        .expect("tampered envelope should fail threshold");
}

#[test]
fn flipping_a_target_hash_invalidates_signature() {
    let signer = signer_from_seed(101);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(sample_targets()).unwrap();

    let mut tampered = env.clone();
    let key = tampered
        .signed
        .targets
        .keys()
        .next()
        .cloned()
        .unwrap();
    let mut bad_hashes = BTreeMap::new();
    bad_hashes.insert(
        "sha256".to_string(),
        "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
    );
    tampered.signed.targets.insert(
        key,
        TargetFile {
            length: 42,
            hashes: bad_hashes,
            custom: None,
        },
    );

    let err = verify_role::<Targets>(&root, &tampered).unwrap_err();
    matches!(err, Error::ThresholdNotMet { .. })
        .then_some(())
        .expect("tampered envelope should fail threshold");
}

#[test]
fn corrupted_signature_hex_is_skipped() {
    let signer = signer_from_seed(102);
    let root = fresh_root_single_signer(&signer);
    let mut env = signer.sign_role(sample_targets()).unwrap();
    env.signatures[0].sig = "not-a-valid-hex-string".to_string();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    matches!(err, Error::ThresholdNotMet { .. })
        .then_some(())
        .expect("corrupted sig should not count");
}

#[test]
fn empty_signature_list_fails_threshold() {
    let signer = signer_from_seed(103);
    let root = fresh_root_single_signer(&signer);
    let mut env = signer.sign_role(sample_targets()).unwrap();
    env.signatures.clear();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "targets",
            got: 0,
            threshold: 1,
            ..
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn wrong_type_field_in_envelope_is_rejected_at_parse() {
    let signer = signer_from_seed(104);
    let env = signer.sign_role(sample_targets()).unwrap();
    let mut bytes = serde_json::to_value(&env).unwrap();
    bytes["signed"]["_type"] = serde_json::Value::String("snapshot".to_string());
    let raw = serde_json::to_vec(&bytes).unwrap();
    let err = pkg_tuf::Signed::<Targets>::parse(&raw).unwrap_err();
    match err {
        Error::WrongRoleType {
            expected: "targets",
            got,
        } if got == "snapshot" => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn wrong_type_field_rejected_when_parsing_as_root() {
    // Construct bytes that look like a Root structurally (keys + roles + the
    // other root fields) but carry _type = "targets". Parsing as Signed<Root>
    // must fail at the type-tag check, exercising Root::check_type.
    let signer = signer_from_seed(105);
    let mut root = pkg_tuf::Root::new(1, "2099-12-31T23:59:59Z".to_string());
    pkg_tuf::enroll(&mut root, pkg_tuf::RoleName::Root, &signer).unwrap();
    let env = signer.sign_role(root).unwrap();
    let mut bytes = serde_json::to_value(&env).unwrap();
    bytes["signed"]["_type"] = serde_json::Value::String("targets".to_string());
    let raw = serde_json::to_vec(&bytes).unwrap();
    let err = pkg_tuf::Signed::<pkg_tuf::Root>::parse(&raw).unwrap_err();
    match err {
        Error::WrongRoleType {
            expected: "root",
            got,
        } if got == "targets" => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn wrong_type_field_rejected_when_parsing_as_snapshot() {
    let signer = signer_from_seed(106);
    let mut snap = pkg_tuf::Snapshot::new(1, "2099-12-31T23:59:59Z".to_string());
    snap.meta.insert(
        "targets.json".to_string(),
        pkg_tuf::MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let env = signer.sign_role(snap).unwrap();
    let mut bytes = serde_json::to_value(&env).unwrap();
    bytes["signed"]["_type"] = serde_json::Value::String("timestamp".to_string());
    let raw = serde_json::to_vec(&bytes).unwrap();
    let err = pkg_tuf::Signed::<pkg_tuf::Snapshot>::parse(&raw).unwrap_err();
    match err {
        Error::WrongRoleType {
            expected: "snapshot",
            got,
        } if got == "timestamp" => {}
        other => panic!("unexpected error: {other:?}"),
    }
}
