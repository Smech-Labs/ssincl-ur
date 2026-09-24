//! Named TUF attack negative tests.
//!
//! The mix-and-match attack class is covered in `chain.rs` (cross-role
//! version + length + hash binding). This file covers the remaining named
//! attacks from the TUF spec that need to be combined with the freshness and
//! rollback primitives to defeat:
//!
//! - Freeze attack: replay the latest valid timestamp to keep the client
//!   stuck on an old view. Defeated by short timestamp expiry.
//! - Rollback attack: replay a strictly older valid signed envelope to
//!   downgrade the client. Defeated by monotonic version comparison.
//! - Key compromise: stolen key cannot keep producing accepted metadata
//!   after the root has rotated to remove that key.
//!
//! Each test demonstrates that the attacker's substituted bytes pass
//! signature verification on their own (so the threat is real) and are
//! nevertheless rejected by the appropriate higher-level check.

mod common;

use common::{
    at, at_offset, build_chain, fresh_root_single_signer, future_expires, sample_targets,
    signer_from_seed,
};
use pkg_tuf::{
    Error, MetaFile, RoleEntry, RoleName, Root, Signed, Snapshot, Targets, Timestamp,
    check_no_rollback, check_not_expired, enroll, verify_chain, verify_role,
};

#[test]
fn freeze_attack_caught_by_timestamp_expiry() {
    // The attacker has a perfectly valid timestamp from last week and is
    // replaying it to keep the client from learning about a security update.
    // Signature verification cannot tell us anything is wrong; only freshness
    // can.
    let signer = signer_from_seed(1);

    // Build a chain where the timestamp expires at a known short-horizon
    // instant. The other roles get the long future expiry from the helper.
    let (root, _ts_long, ss, tg) = build_chain(&signer, 1, 1, 1);
    let mut short_ts = Timestamp::new(1, "2026-01-01T00:00:00Z".to_string());
    short_ts.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: Some(ss.len() as u64),
            hashes: Some(common::sha256_map(&ss)),
        },
    );
    let env = signer.sign_role(short_ts).unwrap();
    let ts_bytes = env.to_json_bytes().unwrap();

    // Chain verification still passes -- signatures and bindings are intact.
    let v = verify_chain(&root, &ts_bytes, &ss, &tg).unwrap();

    // But the freshness check rejects it once "now" is past the expiry,
    // which is what defeats the freeze.
    let now = at("2026-05-10T00:00:00Z");
    let err = check_not_expired::<Timestamp>(&v.timestamp, now).unwrap_err();
    match err {
        Error::Expired { role: "timestamp", .. } => {}
        other => panic!("expected Expired/timestamp, got {other:?}"),
    }

    // And had the client checked one second before expiry, the timestamp
    // would have been accepted.
    let earlier = at_offset("2026-01-01T00:00:00Z", -1);
    check_not_expired::<Timestamp>(&v.timestamp, earlier).unwrap();
}

#[test]
fn rollback_attack_caught_by_version_comparison() {
    // Trusted state holds timestamp v5. Attacker presents a validly signed
    // timestamp v4 from the past. Chain verification cannot defeat this on
    // its own -- v4 is genuinely well-formed. Only the version comparison
    // against trusted state catches the downgrade.
    let signer = signer_from_seed(2);

    let (_root5, _ts5, _ss5, _tg5) = build_chain(&signer, 5, 5, 5);
    let trusted_ts = Timestamp {
        _type: "timestamp".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version: 5,
        expires: future_expires(),
        meta: Default::default(),
    };

    let (root, ts_v4_bytes, _ss4, _tg4) = build_chain(&signer, 4, 4, 4);
    let env: Signed<Timestamp> = Signed::parse(&ts_v4_bytes).unwrap();
    verify_role::<Timestamp>(&root, &env).unwrap(); // sig is valid

    let err = check_no_rollback::<Timestamp>(&trusted_ts, &env.signed).unwrap_err();
    match err {
        Error::Rollback {
            role: "timestamp",
            trusted: 5,
            candidate: 4,
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn snapshot_rollback_attack_caught() {
    // Same shape as the timestamp case but for the snapshot role: the
    // attacker signs a real, well-formed v9 snapshot and tries to slip it in
    // when the client's trusted state is v10.
    let signer = signer_from_seed(3);

    let trusted = Snapshot {
        _type: "snapshot".to_string(),
        spec_version: pkg_tuf::SPEC_VERSION.to_string(),
        version: 10,
        expires: future_expires(),
        meta: Default::default(),
    };
    let (root, _ts, ss_v9, _tg) = build_chain(&signer, 9, 9, 9);
    let env: Signed<Snapshot> = Signed::parse(&ss_v9).unwrap();
    verify_role::<Snapshot>(&root, &env).unwrap();

    let err = check_no_rollback::<Snapshot>(&trusted, &env.signed).unwrap_err();
    matches!(
        err,
        Error::Rollback {
            role: "snapshot",
            trusted: 10,
            candidate: 9
        }
    )
    .then_some(())
    .expect("snapshot rollback must be rejected");
}

#[test]
fn key_compromise_isolated_by_root_rotation() {
    // Scenario: the targets-role private key for `compromised` is stolen.
    // Operators rotate root from v1 (with `compromised` enrolled for
    // targets) to v2 (with `fresh` enrolled for targets, `compromised`
    // removed). After the client trusts v2, any targets envelope that the
    // attacker emits with `compromised`'s key is no longer accepted, even
    // though the signature is mathematically valid.
    let root_signer = signer_from_seed(10);
    let compromised = signer_from_seed(11);
    let fresh = signer_from_seed(12);

    let mut v1 = Root::new(1, future_expires());
    enroll(&mut v1, RoleName::Root, &root_signer).unwrap();
    enroll(&mut v1, RoleName::Targets, &compromised).unwrap();
    enroll(&mut v1, RoleName::Snapshot, &root_signer).unwrap();
    enroll(&mut v1, RoleName::Timestamp, &root_signer).unwrap();

    // Pre-rotation: targets signed by `compromised` is accepted.
    let env = compromised.sign_role(sample_targets()).unwrap();
    verify_role::<Targets>(&v1, &env).unwrap();

    // Rotation: build v2 that replaces `compromised` with `fresh` for the
    // targets role only. The root role itself stays under `root_signer`.
    let mut v2 = Root::new(2, future_expires());
    enroll(&mut v2, RoleName::Root, &root_signer).unwrap();
    v2.keys.insert(fresh.keyid().to_string(), fresh.key());
    v2.roles.insert(
        "targets".to_string(),
        RoleEntry {
            keyids: vec![fresh.keyid().to_string()],
            threshold: 1,
        },
    );
    enroll(&mut v2, RoleName::Snapshot, &root_signer).unwrap();
    enroll(&mut v2, RoleName::Timestamp, &root_signer).unwrap();

    // The rotation is itself authorised by v1's root key.
    let v2_env = root_signer.sign_role(v2).unwrap();
    pkg_tuf::verify_root_self(&v2_env).unwrap();
    pkg_tuf::verify_root_rotation(&v1, &v2_env).unwrap();
    let v2 = v2_env.signed;

    // Post-rotation: targets envelope from `compromised` is rejected.
    let err = verify_role::<Targets>(&v2, &env).unwrap_err();
    match err {
        Error::ThresholdNotMet {
            role: "targets",
            got: 0,
            threshold: 1,
            ..
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }

    // And targets signed by the new key is accepted.
    let env_fresh = fresh.sign_role(sample_targets()).unwrap();
    verify_role::<Targets>(&v2, &env_fresh).unwrap();
}

#[test]
fn signature_alone_cannot_defeat_rollback_or_freeze() {
    // Sanity check that the attacker scenarios above are *real* threats, not
    // tests where signature verification was already rejecting the bytes for
    // an unrelated reason. Both attacker bodies must signature-verify cleanly.
    let signer = signer_from_seed(20);
    let root = fresh_root_single_signer(&signer);

    // A "stale" timestamp with a long-past expires is still signature-valid.
    let mut stale_ts = Timestamp::new(1, "2000-01-01T00:00:00Z".to_string());
    stale_ts.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let env = signer.sign_role(stale_ts).unwrap();
    verify_role::<Timestamp>(&root, &env).unwrap();

    // An "old version" snapshot is also signature-valid.
    let mut old_snap = Snapshot::new(1, future_expires());
    old_snap.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let env = signer.sign_role(old_snap).unwrap();
    verify_role::<Snapshot>(&root, &env).unwrap();
}
