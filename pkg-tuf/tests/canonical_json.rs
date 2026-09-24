//! Canonical-JSON output is what gets signed, so its determinism is a
//! load-bearing property: anything that breaks deterministic byte output
//! breaks signature verification.

use serde::Serialize;
use std::collections::BTreeMap;

#[test]
fn keys_emitted_in_lexicographic_order() {
    #[derive(Serialize)]
    struct Mixed {
        z: u32,
        a: u32,
        m: u32,
    }
    let v = Mixed { z: 3, a: 1, m: 2 };
    let bytes = pkg_tuf::canonical_json::to_bytes(&v).unwrap();
    assert_eq!(bytes, br#"{"a":1,"m":2,"z":3}"#);
}

#[test]
fn no_insignificant_whitespace() {
    let mut m: BTreeMap<String, u32> = BTreeMap::new();
    m.insert("b".to_string(), 2);
    m.insert("a".to_string(), 1);
    let bytes = pkg_tuf::canonical_json::to_bytes(&m).unwrap();
    assert_eq!(bytes, br#"{"a":1,"b":2}"#);
}

#[test]
fn only_quote_and_backslash_are_escaped_in_strings() {
    let s = "hello\nworld\t\"quoted\" \\back".to_string();
    let bytes = pkg_tuf::canonical_json::to_bytes(&s).unwrap();
    // Newline and tab pass through unescaped; quote and backslash are escaped.
    assert_eq!(bytes, b"\"hello\nworld\t\\\"quoted\\\" \\\\back\"");
}

#[test]
fn floats_are_rejected() {
    let v = 1.5_f64;
    let err = pkg_tuf::canonical_json::to_bytes(&v).unwrap_err();
    match err {
        pkg_tuf::Error::NonIntegerNumber => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn nested_objects_are_canonicalized_recursively() {
    let mut inner: BTreeMap<String, u32> = BTreeMap::new();
    inner.insert("y".to_string(), 2);
    inner.insert("x".to_string(), 1);
    let mut outer: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
    outer.insert("b".to_string(), inner.clone());
    outer.insert("a".to_string(), inner);
    let bytes = pkg_tuf::canonical_json::to_bytes(&outer).unwrap();
    assert_eq!(bytes, br#"{"a":{"x":1,"y":2},"b":{"x":1,"y":2}}"#);
}

#[test]
fn arrays_preserve_order() {
    let v = vec![3u32, 1, 2];
    let bytes = pkg_tuf::canonical_json::to_bytes(&v).unwrap();
    assert_eq!(bytes, b"[3,1,2]");
}

#[test]
fn key_order_does_not_depend_on_input_iteration_order() {
    // Regression: pre-fix, write_value's Object arm iterated
    // serde_json::Map directly. That map IS a BTreeMap only when the
    // workspace's serde_json feature graph does not include
    // preserve_order; any transitive feature flip would turn it into
    // IndexMap (insertion-ordered) and the canonical encoder would
    // silently emit non-canonical bytes -- signatures generated on
    // one machine would no longer verify on another with a different
    // feature graph. Sorting in the encoder makes the output robust.
    //
    // Feed a JSON object whose serialized form has a deliberate
    // insertion order that disagrees with sorted order; sorted is
    // what must come out.
    let v: serde_json::Value = serde_json::json!({
        "zebra": 1,
        "apple": 2,
        "mango": 3
    });
    let bytes = pkg_tuf::canonical_json::to_bytes(&v).unwrap();
    // Must emit alphabetical regardless of the input's iteration order.
    assert_eq!(bytes, br#"{"apple":2,"mango":3,"zebra":1}"#);
}

#[test]
fn nested_objects_also_sort_their_keys() {
    // Recursion check: a nested object's keys are sorted too. Pinning
    // this prevents a future refactor from sorting only at the top
    // level.
    let v: serde_json::Value = serde_json::json!({
        "outer_z": { "inner_z": 1, "inner_a": 2 },
        "outer_a": { "inner_z": 3, "inner_a": 4 }
    });
    let bytes = pkg_tuf::canonical_json::to_bytes(&v).unwrap();
    assert_eq!(
        bytes,
        br#"{"outer_a":{"inner_a":4,"inner_z":3},"outer_z":{"inner_a":2,"inner_z":1}}"#
    );
}

#[test]
fn signing_bytes_are_deterministic_across_two_emissions() {
    use pkg_sign::PrivateKey;
    use pkg_tuf::{Signer, Targets};
    let signer = Signer::new(PrivateKey::from_bytes([42u8; 32])).unwrap();

    let t1 = Targets::new(1, "2099-12-31T23:59:59Z".to_string());
    let t2 = t1.clone();
    let env1 = signer.sign_role(t1).unwrap();
    let env2 = signer.sign_role(t2).unwrap();
    assert_eq!(
        env1.signing_bytes().unwrap(),
        env2.signing_bytes().unwrap()
    );
    // Ed25519 is deterministic, so identical signing bytes => identical sig.
    assert_eq!(env1.signatures[0].sig, env2.signatures[0].sig);
}

#[test]
fn null_false_and_large_u64_encode_literally() {
    use pkg_tuf::canonical_json::to_bytes;
    assert_eq!(to_bytes(&serde_json::json!(null)).unwrap(), b"null");
    assert_eq!(
        to_bytes(&serde_json::json!({"b": false, "a": true})).unwrap(),
        br#"{"a":true,"b":false}"#
    );
    assert_eq!(to_bytes(&u64::MAX).unwrap(), b"18446744073709551615");
}

#[test]
fn custom_with_null_and_false_survives_sign_and_verify() {
    use pkg_tuf::{RoleName, Root, Signer, TargetFile, Targets, enroll, verify_role};
    let signer = Signer::new(pkg_sign::PrivateKey::from_bytes([61; 32])).unwrap();
    let mut root = Root::new(1, "2099-12-31T23:59:59Z".to_string());
    for role in [RoleName::Root, RoleName::Targets, RoleName::Snapshot, RoleName::Timestamp] {
        enroll(&mut root, role, &signer).unwrap();
    }
    let mut t = Targets::new(1, "2099-12-31T23:59:59Z".to_string());
    t.targets.insert(
        "pkgs/x/bin/1/1/x86_64/pkg-meta".to_string(),
        TargetFile {
            length: 1,
            hashes: [("sha256".to_string(), "00".repeat(32))].into_iter().collect(),
            custom: Some(serde_json::json!({"x": null, "y": false, "z": u64::MAX})),
        },
    );
    let bytes = signer.sign_role(t).unwrap().to_json_bytes().unwrap();
    let env = pkg_tuf::Signed::<Targets>::parse(&bytes).unwrap();
    assert_eq!(verify_role::<Targets>(&root, &env).unwrap(), 1);
}
