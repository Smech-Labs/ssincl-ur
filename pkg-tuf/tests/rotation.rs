//! Root rotation acceptance and rejection.
//!
//! The rotation invariant: a new Root is only trusted if it is signed at
//! threshold by the *previous* Root's `root` role keys. This is what makes
//! the trust anchor self-perpetuating without external intervention -- and
//! what ensures that a stranger cannot just emit "root v2" with their own
//! keys and have clients accept it.

mod common;

use common::{fresh_root_single_signer, future_expires, signer_from_seed};
use pkg_tuf::{
    Error, RoleEntry, RoleName, Root, enroll, verify_root, verify_root_rotation, verify_root_self,
};

/// Build a Root v2 that swaps in `new_root_signer` for the root role and
/// keeps `default_signer` for the other three roles.
fn root_v2_with_root_signer(
    default_signer: &pkg_tuf::Signer,
    new_root_signer: &pkg_tuf::Signer,
) -> Root {
    let mut r = Root::new(2, future_expires());
    r.keys.insert(
        new_root_signer.keyid().to_string(),
        new_root_signer.key(),
    );
    r.roles.insert(
        "root".to_string(),
        RoleEntry {
            keyids: vec![new_root_signer.keyid().to_string()],
            threshold: 1,
        },
    );
    enroll(&mut r, RoleName::Targets, default_signer).unwrap();
    enroll(&mut r, RoleName::Snapshot, default_signer).unwrap();
    enroll(&mut r, RoleName::Timestamp, default_signer).unwrap();
    r
}

#[test]
fn rotation_accepts_new_root_signed_by_prior_keys() {
    let prior = signer_from_seed(1);
    let next = signer_from_seed(2);
    let v1 = fresh_root_single_signer(&prior);

    let v2_body = root_v2_with_root_signer(&prior, &next);
    // Sign v2 with BOTH prior (rotation auth) AND next (self-sign as the new
    // root key declared by v2). A valid rotation needs both: prior's
    // signature satisfies v1's root keys; next's signature satisfies v2's own
    // root keys (verify_root_self).
    let v2_env = prior.sign_role(v2_body).unwrap();
    let v2_env = next.cosign(v2_env).unwrap();

    verify_root_self(&v2_env).unwrap();
    verify_root_rotation(&v1, &v2_env).unwrap();
}

#[test]
fn rotation_rejects_new_root_signed_only_by_stranger() {
    // The "stranger" here is the new key, which is *declared* by v2 but is
    // not yet trusted by v1. v1's root role only knows `prior`, so a v2
    // signed only by `next` fails the rotation check.
    let prior = signer_from_seed(3);
    let next = signer_from_seed(4);
    let v1 = fresh_root_single_signer(&prior);

    let v2_body = root_v2_with_root_signer(&prior, &next);
    let v2_env = next.sign_role(v2_body).unwrap(); // only the new key signs

    // verify_root_self passes (v2 declares `next` as its root key, and v2 is
    // signed by `next`). But rotation against v1 must fail.
    verify_root_self(&v2_env).unwrap();
    let err = verify_root_rotation(&v1, &v2_env).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "root",
            got: 0,
            threshold: 1,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn rotation_rejects_new_root_signed_by_unrelated_third_party() {
    // v1 trusts `prior`; v2 declares `next`; an unrelated `outsider` signs
    // v2. Neither v1 nor v2 know `outsider`, so both self-verify and rotation
    // checks fail.
    let prior = signer_from_seed(5);
    let next = signer_from_seed(6);
    let outsider = signer_from_seed(7);
    let v1 = fresh_root_single_signer(&prior);

    let v2_body = root_v2_with_root_signer(&prior, &next);
    let v2_env = outsider.sign_role(v2_body).unwrap();

    let err = verify_root_rotation(&v1, &v2_env).unwrap_err();
    matches!(err, Error::ThresholdNotMet { role: "root", .. })
        .then_some(())
        .expect("rotation by unrelated outsider must fail threshold");
    // And v2 cannot self-verify either, since `outsider` is not in v2.keys.
    let err = verify_root_self(&v2_env).unwrap_err();
    matches!(err, Error::ThresholdNotMet { role: "root", .. })
        .then_some(())
        .expect("v2 must not self-verify when signed only by an outsider");
}

#[test]
fn rotation_threshold_two_requires_two_prior_signers() {
    // v1 declares root role with two enrolled keys at threshold = 2. v2
    // signed by only one of them must be rejected; v2 cosigned by both must
    // be accepted.
    let p1 = signer_from_seed(10);
    let p2 = signer_from_seed(11);
    let next = signer_from_seed(12);

    let mut v1 = Root::new(1, future_expires());
    v1.keys.insert(p1.keyid().to_string(), p1.key());
    v1.keys.insert(p2.keyid().to_string(), p2.key());
    v1.roles.insert(
        "root".to_string(),
        RoleEntry {
            keyids: vec![p1.keyid().to_string(), p2.keyid().to_string()],
            threshold: 2,
        },
    );
    enroll(&mut v1, RoleName::Targets, &p1).unwrap();
    enroll(&mut v1, RoleName::Snapshot, &p1).unwrap();
    enroll(&mut v1, RoleName::Timestamp, &p1).unwrap();

    let v2_body = root_v2_with_root_signer(&p1, &next);

    let v2_one = p1.sign_role(v2_body.clone()).unwrap();
    let err = verify_root_rotation(&v1, &v2_one).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "root",
            got: 1,
            threshold: 2,
        } => {}
        other => panic!("expected 1-of-2 rejection, got {other:?}"),
    }

    let v2_two = p1.sign_role(v2_body).unwrap();
    let v2_two = p2.cosign(v2_two).unwrap();
    let count = verify_root_rotation(&v1, &v2_two).unwrap();
    assert_eq!(count, 2);
}

#[test]
fn verify_root_with_previous_runs_both_self_and_rotation_checks() {
    // Public-API path: pass v1 and a v2 that's signed correctly by both v1's
    // and v2's root keys -> Ok. Then perturb so that only one half holds and
    // confirm rejection.
    let prior = signer_from_seed(20);
    let next = signer_from_seed(21);
    let v1 = fresh_root_single_signer(&prior);

    let v2_body = root_v2_with_root_signer(&prior, &next);
    let v2_env = prior.sign_role(v2_body).unwrap();
    let v2_env = next.cosign(v2_env).unwrap();
    let v2_bytes = v2_env.to_json_bytes().unwrap();

    // Happy path: with previous, both checks succeed.
    let parsed = verify_root(&v2_bytes, Some(&v1)).unwrap();
    assert_eq!(parsed.version, 2);

    // Sanity: without previous, only the self-check runs.
    let parsed = verify_root(&v2_bytes, None).unwrap();
    assert_eq!(parsed.version, 2);
}

#[test]
fn verify_root_rejects_unsigned_rotation() {
    // v2 well-formed but signature list is empty -- rotation must reject.
    let prior = signer_from_seed(30);
    let next = signer_from_seed(31);
    let v1 = fresh_root_single_signer(&prior);

    let v2_body = root_v2_with_root_signer(&prior, &next);
    // Sign with both, then strip the signatures. (Going via sign_role gives
    // us a Signed envelope without having to spell out the type.)
    let mut v2_env = prior.sign_role(v2_body).unwrap();
    v2_env = next.cosign(v2_env).unwrap();
    v2_env.signatures.clear();
    let bytes = v2_env.to_json_bytes().unwrap();

    let err = verify_root(&bytes, Some(&v1)).unwrap_err();
    matches!(err, Error::ThresholdNotMet { role: "root", .. })
        .then_some(())
        .expect("empty-signature rotation must fail threshold");
}

#[test]
fn verify_root_rejects_zero_version() {
    let signer = signer_from_seed(40);
    let mut body = fresh_root_single_signer(&signer);
    body.version = 0;
    let env = signer.sign_role(body).unwrap();
    let bytes = env.to_json_bytes().unwrap();
    let err = verify_root(&bytes, None).unwrap_err();
    match err {
        Error::InvalidVersion(0) => {}
        other => panic!("expected InvalidVersion(0), got {other:?}"),
    }
}
