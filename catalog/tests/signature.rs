//! Signature-verification tests. Every path through
//! `verify_signature`: good, missing file, malformed encoding,
//! wrong-length, wrong-key, signed-over-wrong-bytes.

mod common;

use catalog::Error;
use common::Fixture;

#[test]
fn good_signature_verifies() {
    let fx = Fixture::build();
    catalog::load(fx.root(), &fx.owner_pk, 1).expect("good sig");
}

#[test]
fn missing_signature_file() {
    let fx = Fixture::build();
    fx.remove_signature();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("sig missing");
    assert!(matches!(err, Error::SignatureMissing), "{err:?}");
}

#[test]
fn signature_malformed_hex() {
    let fx = Fixture::build();
    fx.write_signature_raw("not-hex-at-all-zz");
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("bad hex");
    assert!(matches!(err, Error::SignatureInvalid(_)), "{err:?}");
}

#[test]
fn signature_wrong_length() {
    let fx = Fixture::build();
    // 30-byte hex; valid hex chars but wrong length for an Ed25519 sig
    fx.write_signature_raw(
        "abababababababababababababababababababababababababababababab",
    );
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("wrong-length sig");
    assert!(matches!(err, Error::SignatureInvalid(_)), "{err:?}");
}

#[test]
fn signature_by_wrong_key() {
    let fx = Fixture::build();
    let _other_pk = fx.resign_with_other_key();
    // catalog.toml's owner_key_fingerprint still names fx.owner_pk;
    // the sig now verifies against a different key. Signature
    // verification runs before the fingerprint comparison so this
    // surfaces as SignatureUntrusted.
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("sig by wrong key");
    assert!(matches!(err, Error::SignatureUntrusted), "{err:?}");
}

#[test]
fn signature_over_modified_bytes_fails() {
    let fx = Fixture::build();
    // Tamper with catalog.toml *without* re-signing.
    let tampered = fx.catalog_toml.replace("urlinux-test", "urlinux-attacker");
    fx.replace_catalog_no_resign(&tampered);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("sig over old bytes");
    assert!(matches!(err, Error::SignatureUntrusted), "{err:?}");
}

#[test]
fn load_with_unrelated_owner_key_fails_sig() {
    let fx = Fixture::build();
    let (other_pk, _other_sk) = pkg_sign::generate();
    // Catalog is signed by fx.owner_sk; supplying a different
    // public key for verification rejects at the signature step.
    let err = catalog::load(fx.root(), &other_pk, 1).expect_err("unrelated key");
    assert!(matches!(err, Error::SignatureUntrusted), "{err:?}");
}

#[test]
fn unreadable_signature_file_surfaces_as_io_not_missing() {
    // Pairs with `missing_signature_file` to constrain the match
    // guard `e.kind() == io::ErrorKind::NotFound` against the mutant
    // that turns it into `true` (which would collapse every IO
    // failure into SignatureMissing).
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    if unsafe { geteuid() } == 0 {
        eprintln!("skip: running as root would bypass the unreadable-file check");
        return;
    }
    let fx = Fixture::build();
    let sig = fx.sig_path();
    fs::set_permissions(&sig, fs::Permissions::from_mode(0o000)).unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("expected IO error");
    let _ = fs::set_permissions(&sig, fs::Permissions::from_mode(0o600));
    assert!(
        matches!(err, Error::Io(_)),
        "expected Error::Io for unreadable sig, got {err:?}"
    );
}

unsafe extern "C" {
    fn geteuid() -> u32;
}
