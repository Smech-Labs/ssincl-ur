//! Trust-root verification tests: correct sha, mismatched sha,
//! missing file, content that isn't valid TUF root JSON.

mod common;

use catalog::Error;
use common::Fixture;

#[test]
fn correct_sha_loads() {
    let fx = Fixture::build();
    catalog::load(fx.root(), &fx.owner_pk, 1).expect("correct sha");
}

#[test]
fn mismatched_sha_rejected() {
    let mut fx = Fixture::build();
    // Re-hash with extra bytes to change the trust root content.
    let new_bytes = serde_json::to_vec(&pkg_tuf::Root::new(
        99,
        "2040-12-31T00:00:00Z".into(),
    ))
    .unwrap();
    fx.write_trust_root("trust/stage-bootstrap.root.json", &new_bytes);
    // catalog.toml still pins the old sha -- mismatch.
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("sha mismatch");
    assert!(matches!(err, Error::TrustRootHashMismatch { .. }), "{err:?}");
    // Suppress the otherwise-unused mut warning.
    fx.catalog_toml.clear();
}

#[test]
fn missing_trust_root_file_rejected() {
    let fx = Fixture::build();
    fx.remove_trust_root("trust/stage-bootstrap.root.json");
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("trust root missing");
    assert!(matches!(err, Error::TrustRootMissing(_)), "{err:?}");
}

#[test]
fn unreadable_trust_root_surfaces_as_io_not_missing() {
    // Pairs with `missing_trust_root_file_rejected` to constrain the
    // match guard `e.kind() == io::ErrorKind::NotFound` against the
    // mutant that rewrites it to `true` (which would collapse every
    // IO failure into TrustRootMissing).
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    if unsafe { geteuid() } == 0 {
        eprintln!("skip: running as root would bypass the unreadable-file check");
        return;
    }
    let fx = Fixture::build();
    let p = fx.root().join("trust/stage-bootstrap.root.json");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("expected IO error");
    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    assert!(
        matches!(err, Error::Io(_)),
        "expected Error::Io for unreadable trust root, got {err:?}"
    );
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

#[test]
fn invalid_trust_root_json_rejected() {
    let mut fx = Fixture::build();
    let garbage = b"\xff\xfe\x00not json at all";
    fx.write_trust_root("trust/stage-bootstrap.root.json", garbage);
    // Update the sha to match the garbage so we exercise the JSON
    // path, not the hash path.
    let new_sha = common::sha256_hex(garbage);
    let bad = fx.catalog_toml.replacen(&fx.trust_root_sha, &new_sha, 1);
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("invalid TUF root JSON");
    assert!(matches!(err, Error::TrustRootInvalid(_)), "{err:?}");
}

#[test]
fn trust_root_sha_case_insensitive() {
    let mut fx = Fixture::build();
    // Declared sha is lowercase by default; uppercase it and verify
    // load still succeeds. The catalog code compares against the
    // computed lowercase sha after normalizing the declared value.
    let upper = fx.trust_root_sha.to_uppercase();
    let bad = fx.catalog_toml.replacen(&fx.trust_root_sha, &upper, 1);
    fx.replace_catalog(bad);
    catalog::load(fx.root(), &fx.owner_pk, 1)
        .expect("uppercase sha should match after case normalization");
}
