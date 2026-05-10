//! Direct Key::check_ed25519 unit tests.
//!
//! verify_role calls check_ed25519 as a guard before passing a key to the
//! pkg-sign verifier, but a key with a malformed shape is *skipped* there
//! (continue), not surfaced as an error -- so an end-to-end test cannot
//! distinguish "the guard rejected it" from "the verifier rejected it"
//! without setting up an awkward signed envelope. Direct unit tests are the
//! cleanest way to pin the guard's behaviour.

use pkg_tuf::{Error, Key, KeyVal};

#[test]
fn check_ed25519_accepts_well_formed_key() {
    let k = Key::ed25519(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".to_string(),
    );
    k.check_ed25519().unwrap();
}

#[test]
fn check_ed25519_rejects_wrong_keytype() {
    let k = Key {
        keytype: "rsa".to_string(),
        scheme: "ed25519".to_string(),
        keyval: KeyVal {
            public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                .to_string(),
        },
    };
    let err = k.check_ed25519().unwrap_err();
    match err {
        Error::UnsupportedKeyType(t) if t == "rsa" => {}
        other => panic!("expected UnsupportedKeyType, got {other:?}"),
    }
}

#[test]
fn check_ed25519_rejects_wrong_scheme() {
    let k = Key {
        keytype: "ed25519".to_string(),
        scheme: "rsa-pss".to_string(),
        keyval: KeyVal {
            public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                .to_string(),
        },
    };
    let err = k.check_ed25519().unwrap_err();
    match err {
        Error::UnsupportedKeyScheme(s) if s == "rsa-pss" => {}
        other => panic!("expected UnsupportedKeyScheme, got {other:?}"),
    }
}

#[test]
fn check_ed25519_rejects_non_hex_pubkey() {
    let k = Key::ed25519("not-hex-at-all".to_string());
    let err = k.check_ed25519().unwrap_err();
    matches!(err, Error::InvalidKeyEncoding(_))
        .then_some(())
        .expect("non-hex pubkey must be InvalidKeyEncoding");
}

#[test]
fn check_ed25519_rejects_short_pubkey() {
    let k = Key::ed25519("d75a98".to_string());
    let err = k.check_ed25519().unwrap_err();
    match err {
        Error::InvalidKeyEncoding(reason) if reason.contains("got 3") => {}
        other => panic!("expected InvalidKeyEncoding citing length, got {other:?}"),
    }
}

#[test]
fn check_ed25519_rejects_long_pubkey() {
    // 33 bytes = 66 hex chars
    let k = Key::ed25519("ab".repeat(33));
    let err = k.check_ed25519().unwrap_err();
    match err {
        Error::InvalidKeyEncoding(reason) if reason.contains("got 33") => {}
        other => panic!("expected InvalidKeyEncoding citing length, got {other:?}"),
    }
}
