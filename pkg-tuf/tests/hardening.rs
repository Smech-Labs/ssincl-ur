//! Envelopes that verify on signature alone but claim more than they check.

mod common;

use std::collections::BTreeMap;

use common::{
    fresh_root_single_signer, sample_snapshot, sample_targets, sample_timestamp, signer_from_seed,
};
use pkg_tuf::{Error, Sig, Signed, Timestamp, verify_chain, verify_role};

#[test]
fn a_snapshot_cannot_pass_as_a_timestamp_outside_parse() {
    let s = signer_from_seed(7);
    let root = fresh_root_single_signer(&s);
    let snap = s.sign_role(sample_snapshot()).unwrap().to_json_bytes().unwrap();
    assert!(Signed::<Timestamp>::parse(&snap).is_err());
    let raw: Signed<Timestamp> = serde_json::from_slice(&snap).unwrap();
    assert!(verify_role(&root, &raw).is_err());
}

#[test]
fn an_empty_meta_hash_map_is_refused() {
    let s = signer_from_seed(7);
    let root = fresh_root_single_signer(&s);
    let targets = s.sign_role(sample_targets()).unwrap().to_json_bytes().unwrap();
    let mut snap = sample_snapshot();
    snap.meta.get_mut("targets.json").unwrap().hashes = Some(BTreeMap::new());
    let snap = s.sign_role(snap).unwrap().to_json_bytes().unwrap();
    let mut ts = sample_timestamp();
    ts.meta.get_mut("snapshot.json").unwrap().hashes = Some(BTreeMap::new());
    let ts = s.sign_role(ts).unwrap().to_json_bytes().unwrap();
    assert!(matches!(
        verify_chain(&root, &ts, &snap, &targets),
        Err(Error::MetaHashesEmpty { .. })
    ));
}

#[test]
fn a_key_repeated_with_bad_signatures_is_tried_a_bounded_number_of_times() {
    let s = signer_from_seed(7);
    let root = fresh_root_single_signer(&s);
    let mut env = s.sign_role(sample_timestamp()).unwrap();
    let bogus = Sig { keyid: s.keyid().into(), sig: "00".repeat(64) };
    env.signatures = vec![bogus; 5000];
    match verify_role(&root, &env) {
        Err(Error::ThresholdNotMet { rejected, .. }) => assert_eq!(rejected.len(), 4),
        other => panic!("{other:?}"),
    }
}

// The bound must not let a bad copy placed first hide the good signature.
#[test]
fn a_bad_signature_before_a_good_one_does_not_hide_it() {
    let s = signer_from_seed(7);
    let root = fresh_root_single_signer(&s);
    let mut env = s.sign_role(sample_timestamp()).unwrap();
    env.signatures.insert(0, Sig { keyid: s.keyid().into(), sig: "00".repeat(64) });
    assert_eq!(verify_role(&root, &env).unwrap(), 1);
}
