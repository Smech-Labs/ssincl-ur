//! Direct Key::check_ed25519 unit tests. verify_role and enroll_key both run
//! this guard, so a malformed key is refused before any signature is counted.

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

#[test]
fn check_ed25519_rejects_uppercase_hex() {
    let k = Key::ed25519(
        "D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A".to_string(),
    );
    assert!(matches!(k.check_ed25519(), Err(Error::InvalidKeyEncoding(_))));
}

#[test]
fn check_ed25519_rejects_mixed_case_hex() {
    let k = Key::ed25519(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511A".to_string(),
    );
    assert!(matches!(k.check_ed25519(), Err(Error::InvalidKeyEncoding(_))));
}

#[test]
fn check_ed25519_returns_the_decoded_key() {
    let hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let bytes = Key::ed25519(hex.to_string()).check_ed25519().unwrap();
    assert_eq!(hex::encode(bytes), hex);
}
