//! Rollback resistance: a candidate role with a strictly lower version than
//! a previously trusted role of the same kind must be rejected. Equal-version
//! candidates pass this check; the equal-version "no-op vs protocol violation"
//! distinction is byte-equality territory and lives outside this primitive.

mod common;

use common::{future_expires, sample_targets, signer_from_seed};
use pkg_tuf::{
    Error, Root, RoleEntry, RoleName, Snapshot, Targets, Timestamp, check_no_rollback, enroll,
    enroll_key, revoke, role_keys_changed, role_keys_revoked,
};
use std::collections::BTreeMap;

#[test]
fn higher_version_passes() {
    let mut a = sample_targets();
    a.version = 5;
    let mut b = sample_targets();
    b.version = 6;
    check_no_rollback::<Targets>(&a, &b).unwrap();
}

#[test]
fn equal_version_passes() {
    // The no-op-vs-violation distinction is not this primitive's job.
    let mut a = sample_targets();
    a.version = 7;
    let mut b = sample_targets();
    b.version = 7;
    check_no_rollback::<Targets>(&a, &b).unwrap();
}

#[test]
fn lower_version_is_rollback() {
    let mut trusted = sample_targets();
    trusted.version = 10;
    let mut candidate = sample_targets();
    candidate.version = 9;
    let err = check_no_rollback::<Targets>(&trusted, &candidate).unwrap_err();
    match err {
        Error::Rollback {
            role: "targets",
            trusted: 10,
            candidate: 9,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn rollback_check_works_for_snapshot() {
    let trusted = Snapshot {
        _type: "snapshot".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version: 100,
        expires: future_expires(),
        meta: BTreeMap::new(),
    };
    let candidate = Snapshot {
        _type: "snapshot".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version: 99,
        expires: future_expires(),
        meta: BTreeMap::new(),
    };
    let err = check_no_rollback::<Snapshot>(&trusted, &candidate).unwrap_err();
    match err {
        Error::Rollback {
            role: "snapshot", ..
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn rollback_check_works_for_timestamp() {
    let trusted = Timestamp {
        _type: "timestamp".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version: 4,
        expires: future_expires(),
        meta: BTreeMap::new(),
    };
    let candidate = Timestamp {
        _type: "timestamp".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version: 3,
        expires: future_expires(),
        meta: BTreeMap::new(),
    };
    let err = check_no_rollback::<Timestamp>(&trusted, &candidate).unwrap_err();
    match err {
        Error::Rollback {
            role: "timestamp", ..
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn rollback_check_works_for_root() {
    // Root rotation is also subject to monotonic version: a v1 trusted root
    // must not accept a candidate "v0" Root, even if that candidate carries a
    // valid prior-keys signature.
    let signer = signer_from_seed(50);
    let mut trusted = Root::new(2, future_expires());
    enroll(&mut trusted, pkg_tuf::RoleName::Root, &signer).unwrap();
    let mut candidate = Root::new(1, future_expires());
    candidate.keys.insert(signer.keyid().to_string(), signer.key());
    candidate.roles.insert(
        "root".to_string(),
        RoleEntry {
            keyids: vec![signer.keyid().to_string()],
            threshold: 1,
        },
    );
    let err = check_no_rollback::<Root>(&trusted, &candidate).unwrap_err();
    match err {
        Error::Rollback {
            role: "root",
            trusted: 2,
            candidate: 1,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

fn clerk_root(clerk_seed: u8) -> Root {
    let mut r = Root::new(1, future_expires());
    enroll(&mut r, RoleName::Root, &signer_from_seed(200)).unwrap();
    for role in [RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        enroll(&mut r, role, &signer_from_seed(clerk_seed)).unwrap();
    }
    r
}

#[test]
fn role_keys_unchanged_when_only_the_order_differs() {
    let mut old = clerk_root(201);
    enroll_key(&mut old, RoleName::Targets, &signer_from_seed(202).key()).unwrap();
    let mut new = old.clone();
    new.version = 2;
    new.roles.get_mut("targets").unwrap().keyids.reverse();
    assert!(!role_keys_changed(&old, &new, RoleName::Targets));
}

#[test]
fn role_keys_changed_when_a_key_is_swapped() {
    let old = clerk_root(203);
    let mut new = old.clone();
    enroll_key(&mut new, RoleName::Timestamp, &signer_from_seed(204).key()).unwrap();
    assert!(revoke(&mut new, RoleName::Timestamp, signer_from_seed(203).keyid()).unwrap());
    assert!(role_keys_changed(&old, &new, RoleName::Timestamp));
    assert!(!role_keys_changed(&old, &new, RoleName::Targets));
}

#[test]
fn role_keys_changed_when_the_threshold_changes() {
    let mut old = clerk_root(205);
    enroll_key(&mut old, RoleName::Snapshot, &signer_from_seed(206).key()).unwrap();
    let mut new = old.clone();
    new.roles.get_mut("snapshot").unwrap().threshold = 2;
    assert!(role_keys_changed(&old, &new, RoleName::Snapshot));
}

#[test]
fn a_role_missing_from_one_root_counts_as_changed() {
    let old = clerk_root(207);
    let mut new = old.clone();
    new.roles.remove("targets");
    assert!(role_keys_changed(&old, &new, RoleName::Targets));
}

#[test]
fn only_dropping_a_key_counts_as_revoked() {
    let old = clerk_root(209);
    let mut added = old.clone();
    enroll_key(&mut added, RoleName::Timestamp, &signer_from_seed(210).key()).unwrap();
    assert!(!role_keys_revoked(&old, &added, RoleName::Timestamp));
    let mut raised = added.clone();
    raised.roles.get_mut("timestamp").unwrap().threshold = 2;
    assert!(!role_keys_revoked(&added, &raised, RoleName::Timestamp));
    assert!(revoke(&mut added, RoleName::Timestamp, signer_from_seed(209).keyid()).unwrap());
    assert!(role_keys_revoked(&old, &added, RoleName::Timestamp));
    let mut gone = old.clone();
    gone.roles.remove("targets");
    assert!(role_keys_revoked(&old, &gone, RoleName::Targets));
}
