//! Threshold-N edge cases. The TUF spec component requires explicit coverage
//! of M=1, M=N, M<N, M>N. Here:
//!   - M is the number of keyids enrolled for the role (`role.keyids.len()`).
//!   - N is the number of signatures actually attached to the envelope.
//!   - threshold is the required count of valid distinct-keyid signatures.

mod common;

use common::{root_with_role, sample_targets, signer_from_seed};
use pkg_tuf::{Error, RoleEntry, RoleName, Root, Signed, Targets, keyid_for, verify_role};

#[test]
fn threshold_one_of_one() {
    let s1 = signer_from_seed(11);
    let root = root_with_role(&s1, RoleName::Targets, &[&s1], 1);
    let env = s1.sign_role(sample_targets()).unwrap();
    assert_eq!(verify_role::<Targets>(&root, &env).unwrap(), 1);
}

#[test]
fn threshold_two_of_two_both_signed() {
    let default_s = signer_from_seed(20);
    let s1 = signer_from_seed(21);
    let s2 = signer_from_seed(22);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1, &s2], 2);
    let env1 = s1.sign_role(sample_targets()).unwrap();
    let env2 = s2.cosign(env1).unwrap();
    assert_eq!(verify_role::<Targets>(&root, &env2).unwrap(), 2);
}

#[test]
fn threshold_two_of_two_only_one_signed_fails() {
    let default_s = signer_from_seed(30);
    let s1 = signer_from_seed(31);
    let s2 = signer_from_seed(32);
    let _ = &s2; // s2 is enrolled but does not sign
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1, &s2], 2);
    let env = s1.sign_role(sample_targets()).unwrap();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "targets",
            got: 1,
            threshold: 2,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn threshold_two_of_three_meets_with_two_signers() {
    let default_s = signer_from_seed(40);
    let s1 = signer_from_seed(41);
    let s2 = signer_from_seed(42);
    let s3 = signer_from_seed(43);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1, &s2, &s3], 2);
    let env = s1.sign_role(sample_targets()).unwrap();
    let env = s3.cosign(env).unwrap();
    assert_eq!(verify_role::<Targets>(&root, &env).unwrap(), 2);
}

#[test]
fn threshold_two_of_three_with_three_signers_passes() {
    let default_s = signer_from_seed(50);
    let s1 = signer_from_seed(51);
    let s2 = signer_from_seed(52);
    let s3 = signer_from_seed(53);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1, &s2, &s3], 2);
    let env = s1.sign_role(sample_targets()).unwrap();
    let env = s2.cosign(env).unwrap();
    let env = s3.cosign(env).unwrap();
    assert_eq!(verify_role::<Targets>(&root, &env).unwrap(), 3);
}

#[test]
fn threshold_greater_than_keyids_is_rejected() {
    let default_s = signer_from_seed(60);
    let s1 = signer_from_seed(61);
    let s2 = signer_from_seed(62);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1, &s2], 3);
    let env = s1.sign_role(sample_targets()).unwrap();
    let env = s2.cosign(env).unwrap();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::ThresholdExceedsKeyids {
            role: "targets",
            threshold: 3,
            keyids: 2,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn threshold_zero_is_rejected() {
    let default_s = signer_from_seed(70);
    let s1 = signer_from_seed(71);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1], 0);
    let env = s1.sign_role(sample_targets()).unwrap();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::ZeroThreshold("targets") => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn signer_outside_role_keyids_does_not_count() {
    // s1 enrolled, s2 not enrolled. s2's signature must be ignored.
    let default_s = signer_from_seed(80);
    let s1 = signer_from_seed(81);
    let s2 = signer_from_seed(82);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1], 1);
    let env = s2.sign_role(sample_targets()).unwrap();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "targets",
            got: 0,
            threshold: 1,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn duplicate_signatures_from_same_keyid_count_once() {
    // Cosign with the same signer twice; threshold = 2 must not be satisfied
    // by a doubled-up single signer.
    let default_s = signer_from_seed(90);
    let s1 = signer_from_seed(91);
    let s2 = signer_from_seed(92);
    let root = root_with_role(&default_s, RoleName::Targets, &[&s1, &s2], 2);
    let env = s1.sign_role(sample_targets()).unwrap();
    let env = s1.cosign(env).unwrap();
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "targets",
            got: 1,
            threshold: 2,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

/// One physical key registered under two labels must not satisfy threshold 2.
/// TUF binds a keyid to the digest of the key it names; verification re-derives
/// that binding, so the alias label is rejected outright.
#[test]
fn one_key_under_two_labels_cannot_meet_threshold_two() {
    let default_s = signer_from_seed(100);
    let s1 = signer_from_seed(101);
    let canonical = s1.keyid().to_string();
    let alias = "aliasL2".to_string();

    let mut root = root_with_role(&default_s, RoleName::Targets, &[&s1], 2);
    root.keys.insert(alias.clone(), s1.key());
    root.roles.insert(
        RoleName::Targets.as_str().to_string(),
        RoleEntry {
            keyids: vec![canonical.clone(), alias.clone()],
            threshold: 2,
        },
    );

    let mut env = s1.sign_role(sample_targets()).unwrap();
    let mut aliased = env.signatures[0].clone();
    aliased.keyid = alias.clone();
    env.signatures.push(aliased);

    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    match err {
        Error::KeyidMismatch {
            role: "targets",
            keyid,
            derived,
        } => {
            assert_eq!(keyid, alias);
            assert_eq!(derived, canonical);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// Same aliasing attack, but delivered as JSON rather than built in memory --
/// `Signed::parse` must not launder it.
#[test]
fn one_key_under_two_labels_rejected_after_json_round_trip() {
    let default_s = signer_from_seed(110);
    let s1 = signer_from_seed(111);
    let alias = "aliasL2".to_string();

    let mut root = root_with_role(&default_s, RoleName::Targets, &[&s1], 2);
    root.keys.insert(alias.clone(), s1.key());
    root.roles.insert(
        RoleName::Targets.as_str().to_string(),
        RoleEntry {
            keyids: vec![s1.keyid().to_string(), alias.clone()],
            threshold: 2,
        },
    );

    let mut env = s1.sign_role(sample_targets()).unwrap();
    let mut aliased = env.signatures[0].clone();
    aliased.keyid = alias;
    env.signatures.push(aliased);

    let bytes = env.to_json_bytes().unwrap();
    let parsed: Signed<Targets> = Signed::parse(&bytes).unwrap();
    match verify_role::<Targets>(&root, &parsed).unwrap_err() {
        Error::KeyidMismatch { role: "targets", .. } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

/// A keyid that names the wrong key material is rejected even at threshold 1,
/// where no aliasing is involved -- the binding is checked for its own sake.
#[test]
fn keyid_naming_the_wrong_key_is_rejected() {
    let default_s = signer_from_seed(120);
    let s1 = signer_from_seed(121);
    let s2 = signer_from_seed(122);

    let mut root = root_with_role(&default_s, RoleName::Targets, &[&s1], 1);
    root.keys.insert(s1.keyid().to_string(), s2.key());

    let env = s1.sign_role(sample_targets()).unwrap();
    match verify_role::<Targets>(&root, &env).unwrap_err() {
        Error::KeyidMismatch {
            role: "targets",
            keyid,
            derived,
        } => {
            assert_eq!(keyid, s1.keyid());
            assert_eq!(derived, keyid_for(&s2.key()).unwrap());
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// Aliasing the root role's own key must not satisfy root self-verification
/// either -- root custody uses the same counting path.
#[test]
fn root_self_verification_rejects_aliased_key() {
    let s1 = signer_from_seed(130);
    let alias = "aliasRoot".to_string();

    let mut root = Root::new(1, common::future_expires());
    for n in [
        RoleName::Root,
        RoleName::Targets,
        RoleName::Snapshot,
        RoleName::Timestamp,
    ] {
        pkg_tuf::enroll(&mut root, n, &s1).unwrap();
    }
    root.keys.insert(alias.clone(), s1.key());
    root.roles.insert(
        RoleName::Root.as_str().to_string(),
        RoleEntry {
            keyids: vec![s1.keyid().to_string(), alias.clone()],
            threshold: 2,
        },
    );

    let mut env = s1.sign_role(root).unwrap();
    let mut aliased = env.signatures[0].clone();
    aliased.keyid = alias;
    env.signatures.push(aliased);

    match pkg_tuf::verify_root_self(&env).unwrap_err() {
        Error::KeyidMismatch { role: "root", .. } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}
