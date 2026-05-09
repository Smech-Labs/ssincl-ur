//! Threshold-N edge cases. The TUF spec component requires explicit coverage
//! of M=1, M=N, M<N, M>N. Here:
//!   - M is the number of keyids enrolled for the role (`role.keyids.len()`).
//!   - N is the number of signatures actually attached to the envelope.
//!   - threshold is the required count of valid distinct-keyid signatures.

mod common;

use common::{root_with_role, sample_targets, signer_from_seed};
use pkg_tuf::{Error, RoleName, Targets, verify_role};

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
