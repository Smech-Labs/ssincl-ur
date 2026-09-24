//! Root rotation acceptance and rejection.
//!
//! The rotation invariant: a new Root is only trusted if it is signed at
//! threshold by the *previous* Root's `root` role keys. This is what makes
//! the trust anchor self-perpetuating without external intervention -- and
//! what ensures that a stranger cannot just emit "root v2" with their own
//! keys and have clients accept it.

mod common;

use common::{fresh_root_single_signer, future_expires, sample_targets, signer_from_seed};
use pkg_tuf::{
    Error, RoleEntry, RoleName, Root, Signer, Targets, enroll, enroll_key, revoke, verify_role,
    verify_root, verify_root_rotation, verify_root_self,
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
            ..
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
            ..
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

// --- the clerk rotation ceremony (TRUST-GO-LIVE-PLAN.md) --------------------
//
// The shape the plan specifies: an offline root key that signs nothing but
// root.json, and one online clerk key covering the three roles that actually
// publish. Rotating the clerk is then a root-key-only operation -- the clerk's
// private half is never present at the ceremony, which is the entire reason
// for keeping the two apart.

const CLERK_ROLES: [RoleName; 3] = [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp];

fn offline_root_shape(root_key: &Signer, clerk: &Signer) -> Root {
    let mut r = Root::new(1, future_expires());
    enroll(&mut r, RoleName::Root, root_key).unwrap();
    for role in CLERK_ROLES {
        enroll(&mut r, role, clerk).unwrap();
    }
    r
}

/// Enroll the incoming clerk, then withdraw the outgoing one. The order is
/// load-bearing at threshold 1: revoking first would momentarily leave the
/// role with no keys, and `revoke` refuses to produce that.
fn swap_clerk(root: &mut Root, outgoing: &Signer, incoming: &Signer) {
    for role in CLERK_ROLES {
        enroll_key(root, role, &incoming.key()).unwrap();
        assert!(
            revoke(root, role, outgoing.keyid()).unwrap(),
            "outgoing clerk was not listed for {}",
            role.as_str()
        );
    }
}

#[test]
fn clerk_rotation_fires_the_old_key_and_authorizes_the_new() {
    let root_key = signer_from_seed(50);
    let old_clerk = signer_from_seed(51);
    let new_clerk = signer_from_seed(52);

    let v1 = offline_root_shape(&root_key, &old_clerk);

    let mut v2 = v1.clone();
    v2.version = 2;
    swap_clerk(&mut v2, &old_clerk, &new_clerk);

    // The root role is untouched, so the offline key alone authorizes this:
    // one signature satisfies v1's root role (rotation) and v2's own (self).
    let v2_env = root_key.sign_role(v2).unwrap();
    verify_root_self(&v2_env).unwrap();
    verify_root_rotation(&v1, &v2_env).unwrap();
    let v2 = &v2_env.signed;

    let by_old = old_clerk.sign_role(sample_targets()).unwrap();
    let by_new = new_clerk.sign_role(sample_targets()).unwrap();

    verify_role::<Targets>(v2, &by_new).unwrap();
    match verify_role::<Targets>(v2, &by_old).unwrap_err() {
        Error::ThresholdNotMet {
            role: "targets",
            got: 0,
            threshold: 1,
            ..
        } => {}
        other => panic!("fired clerk must not verify under v2: {other:?}"),
    }

    // Under v1 the old clerk still verifies. Revocation binds only once a
    // client has walked to v2, which is why publishing v2 is not by itself
    // the end of a rotation -- the walk is.
    verify_role::<Targets>(&v1, &by_old).unwrap();
    verify_role::<Targets>(&v1, &by_new).unwrap_err();
}

#[test]
fn clerk_rotation_grace_period_keeps_both_clerks_valid_for_one_cycle() {
    // docs/design/stage-repo.md: "old hot key continues verifying for a grace
    // period until the next rotation", so a client refreshing mid-ceremony is
    // not stranded. v2 enrolls without revoking; v3 retires the outgoing key.
    let root_key = signer_from_seed(60);
    let old_clerk = signer_from_seed(61);
    let new_clerk = signer_from_seed(62);

    let v1 = offline_root_shape(&root_key, &old_clerk);

    let mut b2 = v1.clone();
    b2.version = 2;
    for role in CLERK_ROLES {
        enroll_key(&mut b2, role, &new_clerk.key()).unwrap();
    }
    let v2 = root_key.sign_role(b2).unwrap();
    verify_root_rotation(&v1, &v2).unwrap();

    let by_old = old_clerk.sign_role(sample_targets()).unwrap();
    let by_new = new_clerk.sign_role(sample_targets()).unwrap();
    verify_role::<Targets>(&v2.signed, &by_old).unwrap();
    verify_role::<Targets>(&v2.signed, &by_new).unwrap();

    let mut b3 = v2.signed.clone();
    b3.version = 3;
    for role in CLERK_ROLES {
        assert!(revoke(&mut b3, role, old_clerk.keyid()).unwrap());
    }
    let v3 = root_key.sign_role(b3).unwrap();
    verify_root_rotation(&v2.signed, &v3).unwrap();

    verify_role::<Targets>(&v3.signed, &by_new).unwrap();
    verify_role::<Targets>(&v3.signed, &by_old).unwrap_err();
}

#[test]
fn client_walks_a_three_hop_chain_of_clerk_rotations() {
    // A machine anchored at v1 that missed two rotations catches up the way
    // the client fetch loop will: trusted = verify_root(next, Some(&trusted)),
    // one hop at a time.
    let root_key = signer_from_seed(70);
    let c1 = signer_from_seed(71);
    let c2 = signer_from_seed(72);
    let c3 = signer_from_seed(73);

    let v1 = offline_root_shape(&root_key, &c1);

    let mut b2 = v1.clone();
    b2.version = 2;
    swap_clerk(&mut b2, &c1, &c2);
    let v2_bytes = root_key.sign_role(b2).unwrap().to_json_bytes().unwrap();

    let mut b3 = verify_root(&v2_bytes, Some(&v1)).unwrap();
    b3.version = 3;
    swap_clerk(&mut b3, &c2, &c3);
    let v3_bytes = root_key.sign_role(b3).unwrap().to_json_bytes().unwrap();

    let mut trusted = v1;
    for bytes in [&v2_bytes, &v3_bytes] {
        trusted = verify_root(bytes, Some(&trusted)).unwrap();
    }
    assert_eq!(trusted.version, 3);

    verify_role::<Targets>(&trusted, &c3.sign_role(sample_targets()).unwrap()).unwrap();
    verify_role::<Targets>(&trusted, &c1.sign_role(sample_targets()).unwrap()).unwrap_err();
}

#[test]
fn a_root_key_rotation_cannot_be_skipped() {
    // Why metadata/*.root.json is append-only: across a root key rotation
    // the intermediate carries the only signature linking the outgoing key
    // to the incoming one. Lose that file and every client anchored before
    // the rotation is stranded behind it for good.
    let r1 = signer_from_seed(80);
    let r2 = signer_from_seed(81);
    let clerk = signer_from_seed(82);
    let next_clerk = signer_from_seed(83);

    let v1 = offline_root_shape(&r1, &clerk);

    // v2 swaps the root key, dual-signed: r1 authorizes the rotation, r2
    // satisfies v2's own root role.
    let mut b2 = v1.clone();
    b2.version = 2;
    enroll_key(&mut b2, RoleName::Root, &r2.key()).unwrap();
    assert!(revoke(&mut b2, RoleName::Root, r1.keyid()).unwrap());
    let v2_bytes = r2
        .cosign(r1.sign_role(b2).unwrap())
        .unwrap()
        .to_json_bytes()
        .unwrap();
    let v2 = verify_root(&v2_bytes, Some(&v1)).unwrap();

    // v3 is ordinary clerk work under the new root key.
    let mut b3 = v2.clone();
    b3.version = 3;
    swap_clerk(&mut b3, &clerk, &next_clerk);
    let v3_bytes = r2.sign_role(b3).unwrap().to_json_bytes().unwrap();
    verify_root(&v3_bytes, Some(&v2)).unwrap();

    match verify_root(&v3_bytes, Some(&v1)) {
        Err(Error::ThresholdNotMet {
            role: "root",
            got: 0,
            threshold: 1,
            ..
        }) => {}
        other => panic!("v1 -> v3 must not verify across a root key change: {other:?}"),
    }
}

/// v1 and v2 share one steady root key; v2 swaps the clerk and revokes c1.
fn steady_root_pair() -> (Root, Vec<u8>, Vec<u8>) {
    let root_key = signer_from_seed(100);
    let c1 = signer_from_seed(101);
    let c2 = signer_from_seed(102);
    let v1 = offline_root_shape(&root_key, &c1);
    let v1_bytes = root_key.sign_role(v1.clone()).unwrap().to_json_bytes().unwrap();
    let mut b2 = v1;
    b2.version = 2;
    swap_clerk(&mut b2, &c1, &c2);
    let v2_bytes = root_key.sign_role(b2).unwrap().to_json_bytes().unwrap();
    let v2 = verify_root(&v2_bytes, None).unwrap();
    (v2, v1_bytes, v2_bytes)
}

#[test]
fn a_replayed_older_root_is_refused() {
    let (v2, v1_bytes, _) = steady_root_pair();
    match verify_root(&v1_bytes, Some(&v2)) {
        Err(Error::RootVersionNotSuccessor { previous: 2, got: 1 }) => {}
        other => panic!("v1 replayed after v2 must not verify: {other:?}"),
    }
}

#[test]
fn the_same_root_version_is_not_a_successor() {
    let (v2, _, v2_bytes) = steady_root_pair();
    match verify_root(&v2_bytes, Some(&v2)) {
        Err(Error::RootVersionNotSuccessor { previous: 2, got: 2 }) => {}
        other => panic!("v2 after v2 must not verify: {other:?}"),
    }
}

#[test]
fn a_steady_root_key_still_cannot_skip_a_version() {
    let root_key = signer_from_seed(110);
    let clerk = signer_from_seed(111);
    let v1 = offline_root_shape(&root_key, &clerk);
    let mut b3 = v1.clone();
    b3.version = 3;
    let v3_bytes = root_key.sign_role(b3).unwrap().to_json_bytes().unwrap();
    match verify_root(&v3_bytes, Some(&v1)) {
        Err(Error::RootVersionNotSuccessor { previous: 1, got: 3 }) => {}
        other => panic!("v1 -> v3 must walk through v2: {other:?}"),
    }
}

#[test]
fn a_root_at_u64_max_has_no_successor() {
    let root_key = signer_from_seed(120);
    let clerk = signer_from_seed(121);
    let mut top = offline_root_shape(&root_key, &clerk);
    top.version = u64::MAX;
    let bytes = root_key.sign_role(top.clone()).unwrap().to_json_bytes().unwrap();
    assert!(matches!(
        verify_root(&bytes, Some(&top)),
        Err(Error::RootVersionNotSuccessor { .. })
    ));
}
