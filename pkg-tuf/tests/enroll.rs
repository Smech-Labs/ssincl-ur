//! Authorizing and withdrawing keys on a Root.
//!
//! `enroll_key` and `revoke` are the write half of the rotation ceremony: the
//! offline root signer authorizes a clerk key it holds only the public half
//! of, and later withdraws it. Everything here is about the shape of the Root
//! that produces -- `rotation.rs` covers what verification then makes of it.

mod common;

use common::{fresh_root_single_signer, future_expires, signer_from_seed};
use pkg_tuf::{Error, Key, KeyVal, RoleName, Root, enroll, enroll_key, keyid_for, revoke};

fn key_of(seed: u8) -> Key {
    signer_from_seed(seed).key()
}

#[test]
fn enroll_key_authorizes_without_the_private_half() {
    let key = key_of(1);
    let kid = keyid_for(&key).unwrap();
    let mut root = Root::new(1, future_expires());

    enroll_key(&mut root, RoleName::Targets, &key).unwrap();

    assert_eq!(root.keys.get(&kid), Some(&key));
    assert_eq!(root.role(RoleName::Targets).unwrap().keyids, vec![kid]);
    assert_eq!(root.role(RoleName::Targets).unwrap().threshold, 1);
}

#[test]
fn enroll_key_is_idempotent() {
    let key = key_of(2);
    let mut root = Root::new(1, future_expires());

    enroll_key(&mut root, RoleName::Targets, &key).unwrap();
    enroll_key(&mut root, RoleName::Targets, &key).unwrap();

    assert_eq!(root.role(RoleName::Targets).unwrap().keyids.len(), 1);
    assert_eq!(root.keys.len(), 1);
}

#[test]
fn enroll_key_and_enroll_produce_the_same_root() {
    // enroll delegates to enroll_key, and a divergence between the two would
    // mean the ceremony path and the bootstrap path disagree about identity.
    let signer = signer_from_seed(3);

    let mut by_signer = Root::new(1, future_expires());
    enroll(&mut by_signer, RoleName::Snapshot, &signer).unwrap();

    let mut by_key = Root::new(1, future_expires());
    enroll_key(&mut by_key, RoleName::Snapshot, &signer.key()).unwrap();

    assert_eq!(by_signer, by_key);
}

#[test]
fn enroll_key_rejects_a_public_key_that_is_not_hex() {
    let mut root = Root::new(1, future_expires());
    let key = Key::ed25519("zz".repeat(32));
    match enroll_key(&mut root, RoleName::Targets, &key) {
        Err(Error::InvalidKeyEncoding(_)) => {}
        other => panic!("expected InvalidKeyEncoding, got {other:?}"),
    }
    assert!(root.keys.is_empty());
    assert!(root.roles.is_empty());
}

#[test]
fn enroll_key_rejects_a_transcription_that_lost_a_byte() {
    // The realistic operator error: a pubkey read off paper, one byte short.
    let good = key_of(4).keyval.public;
    let short = Key::ed25519(good[..good.len() - 2].to_string());
    let mut root = Root::new(1, future_expires());
    match enroll_key(&mut root, RoleName::Targets, &short) {
        Err(Error::InvalidKeyEncoding(msg)) => assert!(msg.contains("31")),
        other => panic!("expected InvalidKeyEncoding, got {other:?}"),
    }
    assert!(root.keys.is_empty());
}

#[test]
fn enroll_key_rejects_an_unsupported_keytype() {
    let mut root = Root::new(1, future_expires());
    let key = Key {
        keytype: "rsa".to_string(),
        scheme: "rsassa-pss-sha256".to_string(),
        keyval: KeyVal {
            public: key_of(5).keyval.public,
        },
    };
    match enroll_key(&mut root, RoleName::Targets, &key) {
        Err(Error::UnsupportedKeyType(t)) => assert_eq!(t, "rsa"),
        other => panic!("expected UnsupportedKeyType, got {other:?}"),
    }
}

#[test]
fn revoke_withdraws_the_keyid_and_reports_it_did() {
    let keep = key_of(10);
    let drop = key_of(11);
    let drop_kid = keyid_for(&drop).unwrap();
    let mut root = Root::new(1, future_expires());
    enroll_key(&mut root, RoleName::Targets, &keep).unwrap();
    enroll_key(&mut root, RoleName::Targets, &drop).unwrap();

    assert!(revoke(&mut root, RoleName::Targets, &drop_kid).unwrap());

    let keep_kid = keyid_for(&keep).unwrap();
    assert_eq!(root.role(RoleName::Targets).unwrap().keyids, vec![keep_kid]);
}

#[test]
fn revoke_reports_false_for_a_keyid_the_role_never_had() {
    // The mistyped-keyid case. Nothing changes, and the caller can tell.
    let key = key_of(12);
    let mut root = Root::new(1, future_expires());
    enroll_key(&mut root, RoleName::Targets, &key).unwrap();
    let before = root.clone();

    assert!(!revoke(&mut root, RoleName::Targets, "not-a-real-keyid").unwrap());
    assert_eq!(root, before);
}

#[test]
fn revoke_errors_on_a_role_that_does_not_exist() {
    let mut root = Root::new(1, future_expires());
    match revoke(&mut root, RoleName::Targets, "whatever") {
        Err(Error::MissingRole("targets")) => {}
        other => panic!("expected MissingRole, got {other:?}"),
    }
}

#[test]
fn revoke_refuses_to_leave_a_role_below_its_threshold() {
    // Sole key at threshold 1: removing it would publish a root whose targets
    // role can never verify. Refused here rather than at the client.
    let signer = signer_from_seed(13);
    let mut root = fresh_root_single_signer(&signer);
    let kid = signer.keyid().to_string();

    match revoke(&mut root, RoleName::Targets, &kid) {
        Err(Error::ThresholdExceedsKeyids {
            role: "targets",
            threshold: 1,
            keyids: 0,
        }) => {}
        other => panic!("expected ThresholdExceedsKeyids, got {other:?}"),
    }
    assert_eq!(root.role(RoleName::Targets).unwrap().keyids, vec![kid]);
}

#[test]
fn revoke_refuses_to_drop_a_two_of_two_role_to_one_key() {
    let a = signer_from_seed(14);
    let b = signer_from_seed(15);
    let mut root = common::root_with_role(&a, RoleName::Targets, &[&a, &b], 2);

    match revoke(&mut root, RoleName::Targets, b.keyid()) {
        Err(Error::ThresholdExceedsKeyids {
            role: "targets",
            threshold: 2,
            keyids: 1,
        }) => {}
        other => panic!("expected ThresholdExceedsKeyids, got {other:?}"),
    }
    assert_eq!(root.role(RoleName::Targets).unwrap().keyids.len(), 2);
}

#[test]
fn revoke_keeps_the_key_while_another_role_still_names_it() {
    // The single-key bootstrap shape: one key across all four roles. Retiring
    // it from one role must not pull it out from under the other three, or
    // they start naming a keyid that root.keys no longer has.
    let signer = signer_from_seed(16);
    let spare = key_of(17);
    let mut root = fresh_root_single_signer(&signer);
    let kid = signer.keyid().to_string();
    enroll_key(&mut root, RoleName::Targets, &spare).unwrap();

    assert!(revoke(&mut root, RoleName::Targets, &kid).unwrap());

    assert!(root.keys.contains_key(&kid), "still used by three roles");
    assert!(root.role(RoleName::Snapshot).unwrap().keyids.contains(&kid));
    assert!(!root.role(RoleName::Targets).unwrap().keyids.contains(&kid));
}

#[test]
fn revoke_drops_the_key_once_the_last_role_releases_it() {
    let signer = signer_from_seed(18);
    let spare = key_of(19);
    let mut root = fresh_root_single_signer(&signer);
    let kid = signer.keyid().to_string();
    for role in [
        RoleName::Root,
        RoleName::Targets,
        RoleName::Snapshot,
        RoleName::Timestamp,
    ] {
        enroll_key(&mut root, role, &spare).unwrap();
        assert!(revoke(&mut root, role, &kid).unwrap());
    }

    assert!(!root.keys.contains_key(&kid), "no role references it now");
    assert_eq!(root.keys.len(), 1);
}

#[test]
fn enroll_key_refuses_uppercase_hex() {
    let lower = key_of(7);
    let upper = Key::ed25519(lower.keyval.public.to_uppercase());
    let mut root = Root::new(1, future_expires());

    let err = enroll_key(&mut root, RoleName::Targets, &upper).unwrap_err();

    assert!(matches!(err, Error::InvalidKeyEncoding(_)), "{err:?}");
    assert!(root.keys.is_empty());
}
