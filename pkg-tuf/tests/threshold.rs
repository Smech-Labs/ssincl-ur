//! Threshold-N edge cases. The TUF spec component requires explicit coverage
//! of M=1, M=N, M<N, M>N. Here:
//!   - M is the number of keyids enrolled for the role (`role.keyids.len()`).
//!   - N is the number of signatures actually attached to the envelope.
//!   - threshold is the required count of valid distinct-keyid signatures.

mod common;

use common::{root_with_role, sample_targets, sample_timestamp, signer_from_seed};
use pkg_tuf::{
    Error, Key, RoleEntry, RoleName, Root, Sig, Signed, Targets, Timestamp, keyid_for,
    verify_chain, verify_role,
};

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
            ..
        } => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn an_unsigned_envelope_names_no_rejected_signatures() {
    let s1 = signer_from_seed(11);
    let root = root_with_role(&s1, RoleName::Targets, &[&s1], 1);
    let env = Signed {
        signed: sample_targets(),
        signatures: Vec::new(),
    };
    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    assert_eq!(
        err.to_string(),
        "threshold not met for role targets: have 0 valid signatures, need 1"
    );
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
            ..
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
            ..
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

/// One key listed twice: once as lowercase hex, once as uppercase. Each keyid
/// is the true digest of what it names, so the keyid binding alone does not
/// catch it, and one signature filed under both keyids would count twice.
fn root_with_hex_case_alias(signer: &pkg_tuf::Signer) -> (Root, String, String) {
    let mut root = root_with_role(signer, RoleName::Targets, &[signer], 2);
    let lower_kid = signer.keyid().to_string();
    let upper = Key::ed25519(signer.key().keyval.public.to_uppercase());
    let upper_kid = keyid_for(&upper).unwrap();
    assert_ne!(lower_kid, upper_kid);
    root.keys.insert(upper_kid.clone(), upper);
    root.roles.get_mut("targets").unwrap().keyids.push(upper_kid.clone());
    (root, lower_kid, upper_kid)
}

#[test]
fn a_hex_case_alias_of_one_key_is_refused() {
    let s1 = signer_from_seed(90);
    let (root, _, upper_kid) = root_with_hex_case_alias(&s1);
    let mut env = s1.sign_role(sample_targets()).unwrap();
    let sig = env.signatures[0].sig.clone();
    env.signatures.push(Sig { keyid: upper_kid, sig });

    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    assert!(matches!(err, Error::InvalidKeyEncoding(_)), "{err:?}");
}

#[test]
fn a_hex_case_alias_is_refused_after_a_json_round_trip() {
    let s1 = signer_from_seed(91);
    let (root, _, upper_kid) = root_with_hex_case_alias(&s1);
    let root: Root = serde_json::from_slice(&serde_json::to_vec(&root).unwrap()).unwrap();
    let mut env = s1.sign_role(sample_targets()).unwrap();
    let sig = env.signatures[0].sig.clone();
    env.signatures.push(Sig { keyid: upper_kid, sig });

    assert!(verify_role::<Targets>(&root, &env).is_err());
}

#[test]
fn a_malformed_key_beside_valid_ones_fails_the_role() {
    let s1 = signer_from_seed(92);
    let s2 = signer_from_seed(93);
    let mut root = root_with_role(&s1, RoleName::Targets, &[&s1, &s2], 1);
    let mut rsa = s2.key();
    rsa.keytype = "rsa".to_string();
    let rsa_kid = keyid_for(&rsa).unwrap();
    root.keys.insert(rsa_kid.clone(), rsa);
    let entry = root.roles.get_mut("targets").unwrap();
    entry.keyids.retain(|k| k != s2.keyid());
    entry.keyids.push(rsa_kid);
    let env = s1.sign_role(sample_targets()).unwrap();

    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    assert!(matches!(err, Error::UnsupportedKeyType(_)), "{err:?}");
}

#[test]
fn a_small_order_key_cannot_carry_a_forged_signature() {
    // Under a cofactorless verify the identity key accepts R = identity,
    // s = 0 over any message. Nobody holds a private key for it.
    let s1 = signer_from_seed(94);
    let identity = Key::ed25519(format!("01{}", "00".repeat(31)));
    let kid = keyid_for(&identity).unwrap();
    let mut root = root_with_role(&s1, RoleName::Targets, &[&s1], 1);
    root.keys.insert(kid.clone(), identity);
    root.roles.get_mut("targets").unwrap().keyids = vec![kid.clone()];
    let env = Signed {
        signed: sample_targets(),
        signatures: vec![Sig {
            keyid: kid,
            sig: format!("01{}", "00".repeat(63)),
        }],
    };

    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    assert!(matches!(err, Error::InvalidKeyEncoding(_)), "{err:?}");
}

#[test]
fn a_keyid_listed_twice_is_refused() {
    let s1 = signer_from_seed(95);
    let mut root = root_with_role(&s1, RoleName::Targets, &[&s1], 1);
    root.roles.get_mut("targets").unwrap().keyids.push(s1.keyid().to_string());
    let env = s1.sign_role(sample_targets()).unwrap();

    match verify_role::<Targets>(&root, &env) {
        Err(Error::DuplicateKeyid { role: "targets", keyid }) => assert_eq!(keyid, s1.keyid()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_keyid_with_no_key_is_refused_even_when_the_threshold_is_met() {
    let s1 = signer_from_seed(96);
    let missing = "00".repeat(32);
    let mut root = root_with_role(&s1, RoleName::Targets, &[&s1], 1);
    root.roles.get_mut("targets").unwrap().keyids.push(missing.clone());
    let env = s1.sign_role(sample_targets()).unwrap();

    match verify_role::<Targets>(&root, &env) {
        Err(Error::UnknownKeyid { role: "targets", keyid }) => assert_eq!(keyid, missing),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_root_without_the_role_is_refused() {
    let s1 = signer_from_seed(97);
    let mut root = root_with_role(&s1, RoleName::Targets, &[&s1], 1);
    root.roles.remove("timestamp");
    let ts = s1.sign_role(sample_timestamp()).unwrap();

    assert!(matches!(
        verify_role::<Timestamp>(&root, &ts),
        Err(Error::MissingRole("timestamp"))
    ));
    let ts_bytes = ts.to_json_bytes().unwrap();
    assert!(matches!(
        verify_chain(&root, &ts_bytes, b"{}", b"{}"),
        Err(Error::MissingRole("timestamp"))
    ));
}

#[test]
fn threshold_not_met_names_each_signature_that_did_not_count() {
    let s1 = signer_from_seed(98);
    let s2 = signer_from_seed(99);
    let stranger = signer_from_seed(100);
    let root = root_with_role(&s1, RoleName::Targets, &[&s1, &s2], 2);
    let mut env = s1.sign_role(sample_targets()).unwrap();
    env.signatures[0].sig.truncate(100);
    let env = stranger.cosign(env).unwrap();
    let mut env = s2.cosign(env).unwrap();
    env.signed.version += 1;

    let err = verify_role::<Targets>(&root, &env).unwrap_err();
    let Error::ThresholdNotMet { got: 0, ref rejected, .. } = err else {
        panic!("{err:?}");
    };
    assert_eq!(
        rejected,
        &[
            format!("{}: signature is not 64 bytes of hex", &s1.keyid()[..16]),
            format!("{}: not a targets key", &stranger.keyid()[..16]),
            format!("{}: signature does not verify", &s2.keyid()[..16]),
        ]
    );
    assert!(err.to_string().contains("signature does not verify"), "{err}");
}
