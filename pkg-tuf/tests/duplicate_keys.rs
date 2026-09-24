//! JSON duplicate-key attack regression.
//!
//! `serde_json` resolves a JSON object with duplicate keys by silently
//! keeping the last value. For role-body BTreeMaps that is a TUF
//! "ambiguous parse" vector: a producer can ship
//! `{"targets": {good}, "targets": {bad}}` and have different parsers
//! resolve the duplicate differently. Every BTreeMap field on Root /
//! Targets / TargetFile / MetaFile / Snapshot / Timestamp is keyed by
//! attacker-controlled strings, so each must reject duplicates.

use pkg_tuf::{Error, Signed, Snapshot, Targets, Timestamp};

fn assert_duplicate_rejected<T>(json: &str, expected_dup_key: &str)
where
    T: for<'de> serde::Deserialize<'de> + pkg_tuf::Role,
{
    match Signed::<T>::parse(json.as_bytes()) {
        Err(Error::Json(e)) => {
            let msg = e.to_string();
            assert!(
                msg.contains("duplicate key") && msg.contains(expected_dup_key),
                "expected duplicate-key rejection mentioning {expected_dup_key:?}, got: {msg}"
            );
        }
        Err(other) => panic!("expected Error::Json, got {other:?}"),
        Ok(_) => panic!("duplicate key {expected_dup_key:?} was silently accepted"),
    }
}

#[test]
fn duplicate_key_in_root_keys_rejected() {
    // Two entries both named "abc" -- the canonical TUF dup-key vector.
    let json = r#"{
        "signed": {
            "_type": "root",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "consistent_snapshot": true,
            "keys": {
                "abc": {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": "00"}},
                "abc": {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": "11"}}
            },
            "roles": {}
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<pkg_tuf::Root>(json, "abc");
}

#[test]
fn duplicate_key_in_root_roles_rejected() {
    let json = r#"{
        "signed": {
            "_type": "root",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "consistent_snapshot": true,
            "keys": {},
            "roles": {
                "targets": {"keyids": [], "threshold": 1},
                "targets": {"keyids": [], "threshold": 2}
            }
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<pkg_tuf::Root>(json, "targets");
}

#[test]
fn duplicate_key_in_targets_targets_rejected() {
    let json = r#"{
        "signed": {
            "_type": "targets",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "targets": {
                "pkgs/foo": {"length": 1, "hashes": {"sha256": "aa"}},
                "pkgs/foo": {"length": 2, "hashes": {"sha256": "bb"}}
            }
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<Targets>(json, "pkgs/foo");
}

#[test]
fn duplicate_algorithm_in_target_file_hashes_rejected() {
    let json = r#"{
        "signed": {
            "_type": "targets",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "targets": {
                "pkgs/foo": {
                    "length": 1,
                    "hashes": {"sha256": "aa", "sha256": "bb"}
                }
            }
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<Targets>(json, "sha256");
}

#[test]
fn duplicate_key_in_snapshot_meta_rejected() {
    let json = r#"{
        "signed": {
            "_type": "snapshot",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "meta": {
                "targets.json": {"version": 1},
                "targets.json": {"version": 2}
            }
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<Snapshot>(json, "targets.json");
}

#[test]
fn duplicate_key_in_timestamp_meta_rejected() {
    let json = r#"{
        "signed": {
            "_type": "timestamp",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "meta": {
                "snapshot.json": {"version": 1},
                "snapshot.json": {"version": 2}
            }
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<Timestamp>(json, "snapshot.json");
}

#[test]
fn duplicate_algorithm_in_meta_file_hashes_rejected() {
    // hashes is Option<BTreeMap<_, _>> -- exercises the
    // unique_btreemap_opt path.
    let json = r#"{
        "signed": {
            "_type": "timestamp",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "meta": {
                "snapshot.json": {
                    "version": 1,
                    "length": 1,
                    "hashes": {"sha256": "aa", "sha256": "bb"}
                }
            }
        },
        "signatures": []
    }"#;
    assert_duplicate_rejected::<Timestamp>(json, "sha256");
}

#[test]
fn unsupported_spec_version_is_rejected_at_parse() {
    // Regression: pre-fix, role bodies parsed and round-tripped a
    // spec_version field but no code ever compared it against the
    // build's SPEC_VERSION. A producer shipping spec_version
    // "9.9.9" / "" / "bogus" verified cleanly and behavior would
    // diverge silently from whatever the future spec says.
    // check_type now also calls check_spec_version, so Signed::parse
    // (which already runs check_type for the type-discriminator)
    // catches it at the earliest possible moment.
    let json = r#"{
        "signed": {
            "_type": "snapshot",
            "spec_version": "9.9.9",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "meta": {}
        },
        "signatures": []
    }"#;
    match Signed::<Snapshot>::parse(json.as_bytes()) {
        Err(Error::UnsupportedSpecVersion(got)) => assert_eq!(got, "9.9.9"),
        other => panic!("expected UnsupportedSpecVersion, got {other:?}"),
    }
}

#[test]
fn non_object_for_unique_map_field_names_the_expected_shape() {
    // When a field that uses the unique-keys visitor receives a non-object
    // (here `keys` is a string), serde surfaces the visitor's `expecting`
    // description in the error. Pins that the visitor actually describes
    // "a JSON object with unique keys" rather than emitting an empty
    // expectation -- a wrong-type root must still produce an actionable
    // diagnostic, not a blank "expected ".
    let json = r#"{
        "signed": {
            "_type": "root",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "consistent_snapshot": true,
            "keys": "not-an-object",
            "roles": {}
        },
        "signatures": []
    }"#;
    match Signed::<pkg_tuf::Root>::parse(json.as_bytes()) {
        Err(Error::Json(e)) => {
            let msg = e.to_string();
            assert!(
                msg.contains("a JSON object with unique keys"),
                "error must carry the visitor's expecting description, got: {msg}"
            );
        }
        other => panic!("expected Error::Json type error, got {other:?}"),
    }
}

#[test]
fn unique_keys_still_parse_cleanly() {
    // Negative test: ensure the new validation doesn't reject the
    // canonical no-duplicate shape.
    let json = r#"{
        "signed": {
            "_type": "snapshot",
            "spec_version": "1.0.30",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "meta": {
                "targets.json": {"version": 1},
                "root.json": {"version": 2}
            }
        },
        "signatures": []
    }"#;
    let signed = Signed::<Snapshot>::parse(json.as_bytes()).expect("unique keys must parse");
    assert_eq!(signed.signed.meta.len(), 2);
}

#[test]
fn a_null_meta_hashes_reads_as_absent() {
    let mf: pkg_tuf::MetaFile = serde_json::from_str(r#"{"version":3,"hashes":null}"#).unwrap();
    assert_eq!(mf.version, 3);
    assert_eq!(mf.hashes, None);
}
