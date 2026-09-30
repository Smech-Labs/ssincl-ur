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
    let tampered = fx.catalog_toml.replace("ur-test", "ur-attacker");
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
    // A directory in place of the file gives EISDIR even as root, unlike a 0o000 mode.
    let fx = Fixture::build();
    fx.remove_signature();
    std::fs::create_dir(fx.sig_path()).unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("expected IO error");
    assert!(
        matches!(err, Error::Io(_)),
        "expected Error::Io for unreadable sig, got {err:?}"
    );
}
