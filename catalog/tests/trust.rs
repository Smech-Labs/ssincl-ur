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
fn trust_root_path_with_parent_component_rejected() {
    // `trust/../sneaky.root.json` resolves inside `root` but escapes the
    // documented `trust/` confinement via a `..` component. Plant the
    // real trust-root bytes at the escaped location and keep the pinned
    // sha so the only thing standing between the catalog and an
    // out-of-trust read is the path check -- not the hash.
    let mut fx = Fixture::build();
    fx.write_trust_root("sneaky.root.json", &fx.trust_root_bytes);
    let bad = fx
        .catalog_toml
        .replacen("trust/stage-bootstrap.root.json", "trust/../sneaky.root.json", 1);
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("parent component");
    assert!(matches!(err, Error::TrustRootOutsideTrustDir(_)), "{err:?}");
}

#[test]
fn trust_root_path_outside_trust_dir_rejected() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replacen("trust/stage-bootstrap.root.json", "sneaky.root.json", 1);
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("not under trust/");
    assert!(matches!(err, Error::TrustRootOutsideTrustDir(_)), "{err:?}");
}

#[test]
fn absolute_trust_root_path_rejected() {
    let mut fx = Fixture::build();
    let bad = fx
        .catalog_toml
        .replacen("trust/stage-bootstrap.root.json", "/etc/passwd", 1);
    fx.replace_catalog(bad);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("absolute path");
    assert!(matches!(err, Error::TrustRootOutsideTrustDir(_)), "{err:?}");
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
fn duplicate_tuf_root_path_with_conflicting_shas_rejected() {
    // Regression: pre-fix, build trust_root_shas via chain(...).collect()
    // into a BTreeMap silently kept whichever (path, sha) pair landed
    // last when two repos declared the same tuf_root_path with
    // different sha256 values. The on-disk file was then checked
    // against one declared sha while the other was silently dropped --
    // a misaligned trust root went unnoticed.
    //
    // Post-fix the loader detects same-path different-sha and returns
    // DuplicateTrustRootPath naming both sha values.
    let mut fx = Fixture::build();
    // Point release_repo at the stage trust root path (collision) while
    // declaring a different sha. Same-path identical-sha is accepted as
    // legitimate dedup of a shared anchor and is covered by its own
    // test below; only declared-shas in disagreement should refuse.
    let stage_path = "trust/stage-bootstrap.root.json";
    let real_sha = fx.trust_root_sha.clone();
    let conflicting_sha = "1".repeat(64);
    let new_catalog = fx.catalog_toml.replace(
        &format!(
            "tuf_root_path = \"trust/release.root.json\"\ntuf_root_sha256 = \"{real_sha}\""
        ),
        &format!(
            "tuf_root_path = \"{stage_path}\"\ntuf_root_sha256 = \"{conflicting_sha}\""
        ),
    );
    assert_ne!(
        new_catalog, fx.catalog_toml,
        "test setup: release_repo block was not rewritten"
    );
    fx.replace_catalog(new_catalog);

    let err = catalog::load(fx.root(), &fx.owner_pk, 1)
        .expect_err("expected DuplicateTrustRootPath on conflicting shas");
    match err {
        Error::DuplicateTrustRootPath { path, sha_a, sha_b } => {
            assert_eq!(path.to_string_lossy(), stage_path);
            // sha_a is whichever came first in iteration (stage's real
            // sha); sha_b is the conflicting release-side value.
            assert!(
                (sha_a == *real_sha && sha_b == "1".repeat(64))
                    || (sha_a == "1".repeat(64) && sha_b == *real_sha),
                "unexpected shas: {sha_a} vs {sha_b}"
            );
        }
        other => panic!("expected DuplicateTrustRootPath, got {other:?}"),
    }
}

#[test]
fn duplicate_tuf_root_path_with_identical_sha_is_accepted() {
    // Conservative dedup: two repos may legitimately share a single
    // trust anchor. Same path + same sha is not a conflict, it's a
    // valid deduplication target. Only declared-shas in disagreement
    // should refuse.
    let mut fx = Fixture::build();
    let stage_path = "trust/stage-bootstrap.root.json";
    let real_sha = fx.trust_root_sha.clone();
    let new_catalog = fx.catalog_toml.replace(
        &format!(
            "tuf_root_path = \"trust/release.root.json\"\ntuf_root_sha256 = \"{real_sha}\""
        ),
        &format!(
            "tuf_root_path = \"{stage_path}\"\ntuf_root_sha256 = \"{real_sha}\""
        ),
    );
    assert_ne!(
        new_catalog, fx.catalog_toml,
        "test setup: release_repo block was not rewritten"
    );
    fx.replace_catalog(new_catalog);

    catalog::load(fx.root(), &fx.owner_pk, 1).expect(
        "shared trust anchor (same path + same sha) should load without DuplicateTrustRootPath",
    );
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
