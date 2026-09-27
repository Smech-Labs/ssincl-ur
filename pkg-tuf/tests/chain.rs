//! End-to-end chain verification.
//!
//! Each test builds a self-consistent chain (root + signed targets + signed
//! snapshot binding targets + signed timestamp binding snapshot) and then
//! either verifies the happy path or perturbs one component to assert the
//! resulting failure mode. The cross-role binding checks are what defeat
//! mix-and-match attacks against an attacker who can substitute any single
//! signed role's bytes with a different signed role of the same kind.

mod common;

use common::{
    build_chain, build_chain_version_only, future_expires, sample_targets, sha256_map,
    signer_from_seed,
};
use pkg_tuf::{Error, MetaFile, Signed, Snapshot, Targets, Timestamp, verify_chain};

#[test]
fn happy_path_chain_verifies() {
    let signer = signer_from_seed(1);
    let (root, ts, ss, tg) = build_chain(&signer, 1, 1, 1);
    let v = verify_chain(&root, &ts, &ss, &tg).unwrap();
    assert_eq!(v.timestamp.version, 1);
    assert_eq!(v.snapshot.version, 1);
    assert_eq!(v.targets.version, 1);
}

#[test]
fn happy_path_with_version_only_meta() {
    // TUF spec: in snapshot/timestamp, length and hashes are optional --
    // version is the only mandatory binding. verify_chain must accept that.
    let signer = signer_from_seed(2);
    let (root, ts, ss, tg) = build_chain_version_only(&signer, 5, 7, 11);
    let v = verify_chain(&root, &ts, &ss, &tg).unwrap();
    assert_eq!(v.timestamp.version, 11);
    assert_eq!(v.snapshot.version, 7);
    assert_eq!(v.targets.version, 5);
}

#[test]
fn timestamp_signature_failure_stops_the_chain() {
    let signer = signer_from_seed(3);
    let (root, mut ts, ss, tg) = build_chain(&signer, 1, 1, 1);
    // Flip one hex digit inside the signature value: the body still parses
    // and passes every structural check, so only signature verification can
    // refuse it.
    let marker = b"\"sig\":\"";
    let i = ts
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("envelope must carry a sig value")
        + marker.len();
    ts[i] = if ts[i] == b'0' { b'f' } else { b'0' };
    match verify_chain(&root, &ts, &ss, &tg).unwrap_err() {
        Error::ThresholdNotMet {
            role: "timestamp",
            got: 0,
            threshold: 1,
            ..
        } => {}
        other => panic!("corrupted timestamp signature: {other:?}"),
    }
}

#[test]
fn snapshot_signature_failure_stops_the_chain() {
    let signer = signer_from_seed(4);
    let (root, ts, _ss_orig, tg) = build_chain(&signer, 1, 1, 1);
    // Build a snapshot signed by an unenrolled key: the body is well-formed
    // and self-consistent with targets, but the signature is from a stranger.
    let stranger = signer_from_seed(99);
    let mut snapshot = Snapshot::new(1, future_expires());
    snapshot.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let bad_env = stranger.sign_role(snapshot).unwrap();
    let bad_ss = bad_env.to_json_bytes().unwrap();
    let err = verify_chain(&root, &ts, &bad_ss, &tg).unwrap_err();
    match err {
        Error::ThresholdNotMet { role: "snapshot", .. } => {}
        other => panic!("expected snapshot threshold failure, got {other:?}"),
    }
}

#[test]
fn targets_signature_failure_stops_the_chain() {
    let signer = signer_from_seed(5);
    let (root, ts, ss, _tg_orig) = build_chain(&signer, 1, 1, 1);
    let stranger = signer_from_seed(98);
    let bad_env = stranger.sign_role(sample_targets()).unwrap();
    let bad_tg = bad_env.to_json_bytes().unwrap();
    let err = verify_chain(&root, &ts, &ss, &bad_tg).unwrap_err();
    match err {
        Error::ThresholdNotMet { role: "targets", .. } => {}
        other => panic!("expected targets threshold failure, got {other:?}"),
    }
}

#[test]
fn snapshot_substitution_caught_by_version_mismatch() {
    // Build chain at v1, then independently build a v2 snapshot, sign with
    // the same enrolled signer, and try to swap it in: the timestamp from v1
    // declares snapshot.version=1 but the substituted body has version=2.
    let signer = signer_from_seed(6);
    let (root, ts, _ss_v1, tg) = build_chain(&signer, 1, 1, 1);
    let (_root2, _ts2, ss_v2, _tg2) = build_chain(&signer, 2, 2, 2);
    let err = verify_chain(&root, &ts, &ss_v2, &tg).unwrap_err();
    match err {
        Error::MetaVersionMismatch {
            role: "timestamp",
            filename: "snapshot.json",
            expected: 1,
            got: 2,
        } => {}
        other => panic!("expected timestamp->snapshot version mismatch, got {other:?}"),
    }
}

#[test]
fn targets_substitution_caught_by_version_mismatch() {
    let signer = signer_from_seed(7);
    let (root, ts, ss, _tg_v1) = build_chain(&signer, 1, 1, 1);
    let (_, _, _, tg_v2) = build_chain(&signer, 2, 2, 2);
    let err = verify_chain(&root, &ts, &ss, &tg_v2).unwrap_err();
    match err {
        Error::MetaVersionMismatch {
            role: "snapshot",
            filename: "targets.json",
            expected: 1,
            got: 2,
        } => {}
        other => panic!("expected snapshot->targets version mismatch, got {other:?}"),
    }
}

#[test]
fn snapshot_byte_substitution_caught_by_hash_when_versions_collide() {
    // Versions match, but the snapshot bytes differ: we re-emit a v1
    // snapshot with a different (still-valid) targets meta entry. The
    // timestamp pins the original by hash only, so the hash compare is
    // the one thing that can catch it.
    let signer = signer_from_seed(8);
    let (root, _ts, ss_orig, tg) = build_chain(&signer, 1, 1, 1);
    let mut pin = Timestamp::new(1, future_expires());
    pin.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: Some(sha256_map(&ss_orig)),
        },
    );
    let ts = signer.sign_role(pin).unwrap().to_json_bytes().unwrap();

    let mut tampered = Snapshot::new(1, future_expires());
    tampered.meta.insert(
        "targets.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: Some(sha256_map(&tg)),
        },
    );
    let env = signer.sign_role(tampered).unwrap();
    let bad_ss = env.to_json_bytes().unwrap();
    match verify_chain(&root, &ts, &bad_ss, &tg).unwrap_err() {
        Error::MetaHashMismatch {
            role: "timestamp",
            filename: "snapshot.json",
            algorithm,
        } => assert_eq!(algorithm, "sha256"),
        other => panic!("substituted same-version snapshot: {other:?}"),
    }
}

#[test]
fn snapshot_byte_substitution_caught_by_length_when_no_hashes_are_pinned() {
    let signer = signer_from_seed(8);
    let (root, _ts, ss_orig, tg) = build_chain(&signer, 1, 1, 1);
    let mut pin = Timestamp::new(1, future_expires());
    pin.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: Some(ss_orig.len() as u64),
            hashes: None,
        },
    );
    let ts = signer.sign_role(pin).unwrap().to_json_bytes().unwrap();

    let bad_ss = signer
        .sign_role(Snapshot::new(1, future_expires()))
        .unwrap()
        .to_json_bytes()
        .unwrap();
    assert_ne!(bad_ss.len(), ss_orig.len());
    match verify_chain(&root, &ts, &bad_ss, &tg).unwrap_err() {
        Error::MetaLengthMismatch {
            role: "timestamp",
            filename: "snapshot.json",
            expected,
            got,
        } => assert_eq!((expected, got), (ss_orig.len() as u64, bad_ss.len() as u64)),
        other => panic!("substituted snapshot of another length: {other:?}"),
    }
}

#[test]
fn timestamp_missing_snapshot_meta_entry() {
    let signer = signer_from_seed(9);
    let (root, _ts_orig, ss, tg) = build_chain(&signer, 1, 1, 1);
    let bad_env = signer.sign_role(Timestamp::new(1, future_expires())).unwrap();
    let bad_ts = bad_env.to_json_bytes().unwrap();
    let err = verify_chain(&root, &bad_ts, &ss, &tg).unwrap_err();
    match err {
        Error::MissingMetaEntry {
            role: "timestamp",
            filename: "snapshot.json",
        } => {}
        other => panic!("expected MissingMetaEntry, got {other:?}"),
    }
}

#[test]
fn snapshot_missing_targets_meta_entry() {
    let signer = signer_from_seed(10);
    let (root, _ts, _ss_orig, tg) = build_chain(&signer, 1, 1, 1);
    let bad_env = signer.sign_role(Snapshot::new(1, future_expires())).unwrap();
    let bad_ss = bad_env.to_json_bytes().unwrap();
    // Re-derive a timestamp that points to this empty snapshot, otherwise
    // the timestamp->snapshot length/hash binding would fail first and mask
    // the test we actually want to make.
    let mut timestamp = Timestamp::new(1, future_expires());
    timestamp.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: Some(bad_ss.len() as u64),
            hashes: Some(sha256_map(&bad_ss)),
        },
    );
    let ts_env = signer.sign_role(timestamp).unwrap();
    let ts_bytes = ts_env.to_json_bytes().unwrap();

    let err = verify_chain(&root, &ts_bytes, &bad_ss, &tg).unwrap_err();
    match err {
        Error::MissingMetaEntry {
            role: "snapshot",
            filename: "targets.json",
        } => {}
        other => panic!("expected MissingMetaEntry, got {other:?}"),
    }
}

#[test]
fn role_swap_at_input_caught_at_parse_by_type_tag() {
    // Snapshot and Timestamp share the same structural shape ({version,
    // expires, meta...}), so serde happily deserialises one as the other.
    // The '_type' tag is what rejects the swap. Pass snapshot bytes where
    // verify_chain expects a timestamp.
    let signer = signer_from_seed(11);
    let (root, _ts, ss, tg) = build_chain(&signer, 1, 1, 1);
    let err = verify_chain(&root, &ss, &ss, &tg).unwrap_err();
    match err {
        Error::WrongRoleType {
            expected: "timestamp",
            got,
        } if got == "snapshot" => {}
        other => panic!("expected role-type rejection at parse, got {other:?}"),
    }
}

#[test]
fn structural_mismatch_swap_caught_at_json_parse() {
    // The complementary case: snapshot bytes passed where Targets are
    // expected. Targets has 'targets', snapshot has 'meta', so serde
    // catches the swap before the '_type' check fires.
    let signer = signer_from_seed(14);
    let (root, ts, ss, _tg) = build_chain(&signer, 1, 1, 1);
    let err = verify_chain(&root, &ts, &ss, &ss).unwrap_err();
    assert!(matches!(err, Error::Json(_)), "{err:?}");
}

#[test]
fn unsupported_hash_algorithm_in_meta_is_rejected() {
    let signer = signer_from_seed(12);
    let (root, _ts_orig, ss, tg) = build_chain(&signer, 1, 1, 1);
    // Re-emit a timestamp whose snapshot.json meta carries a hash under an
    // unknown algorithm name; verify_chain must surface the algorithm error
    // rather than silently accept.
    let mut timestamp = Timestamp::new(1, future_expires());
    let mut hashes = std::collections::BTreeMap::new();
    hashes.insert("blake2b-512".to_string(), "deadbeef".to_string());
    timestamp.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: Some(ss.len() as u64),
            hashes: Some(hashes),
        },
    );
    let env = signer.sign_role(timestamp).unwrap();
    let ts_bytes = env.to_json_bytes().unwrap();
    let err = verify_chain(&root, &ts_bytes, &ss, &tg).unwrap_err();
    match err {
        Error::UnsupportedHashAlgorithm(name) if name == "blake2b-512" => {}
        other => panic!("expected UnsupportedHashAlgorithm, got {other:?}"),
    }
}

#[test]
fn full_envelope_round_trip_through_chain() {
    // Reparse each layer through Signed::parse to confirm bytes survive a
    // round trip exactly: any non-determinism in canonical-JSON would show
    // up as a signature failure on the second pass.
    let signer = signer_from_seed(13);
    let (root, ts, ss, tg) = build_chain(&signer, 1, 1, 1);
    verify_chain(&root, &ts, &ss, &tg).unwrap();

    let ts_env: Signed<Timestamp> = Signed::parse(&ts).unwrap();
    let ss_env: Signed<Snapshot> = Signed::parse(&ss).unwrap();
    let tg_env: Signed<Targets> = Signed::parse(&tg).unwrap();
    let ts2 = ts_env.to_json_bytes().unwrap();
    let ss2 = ss_env.to_json_bytes().unwrap();
    let tg2 = tg_env.to_json_bytes().unwrap();
    verify_chain(&root, &ts2, &ss2, &tg2).unwrap();
}

#[test]
fn an_empty_expected_meta_hash_matches_nothing() {
    let signer = signer_from_seed(15);
    let (root, _ts, ss, tg) = build_chain(&signer, 1, 1, 1);
    let mut pin = Timestamp::new(1, future_expires());
    pin.meta.insert(
        "snapshot.json".to_string(),
        MetaFile {
            version: 1,
            length: None,
            hashes: Some([("sha256".to_string(), String::new())].into_iter().collect()),
        },
    );
    let ts = signer.sign_role(pin).unwrap().to_json_bytes().unwrap();
    match verify_chain(&root, &ts, &ss, &tg).unwrap_err() {
        Error::MetaHashMismatch {
            role: "timestamp",
            filename: "snapshot.json",
            ..
        } => {}
        other => panic!("{other:?}"),
    }
}
