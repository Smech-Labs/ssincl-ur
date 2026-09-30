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
    let fx = Fixture::build();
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
    // A directory in place of the file gives EISDIR even as root, unlike a 0o000 mode.
    let fx = Fixture::build();
    fx.remove_trust_root(common::STAGE_TRUST_PATH);
    std::fs::create_dir(fx.root().join(common::STAGE_TRUST_PATH)).unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("expected IO error");
    assert!(
        matches!(err, Error::Io(_)),
        "expected Error::Io for unreadable trust root, got {err:?}"
    );
}

#[test]
fn trust_dir_as_regular_file_surfaces_as_io() {
    let fx = Fixture::build();
    let trust = fx.root().join("trust");
    std::fs::remove_dir_all(&trust).unwrap();
    std::fs::write(&trust, b"not a dir").unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("ENOTDIR");
    assert!(matches!(err, Error::Io(_)), "{err:?}");
}

#[test]
fn self_referential_trust_root_symlink_surfaces_as_io() {
    let fx = Fixture::build();
    let link = fx.root().join(common::STAGE_TRUST_PATH);
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&link, &link).unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("ELOOP");
    assert!(matches!(err, Error::Io(_)), "{err:?}");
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
    assert!(matches!(err, Error::TrustRootInvalid { .. }), "{err:?}");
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

// -- TUF verification of the trust root ------------------------------
//
// Pre-fix, load_trust_root deserialized the bare inner role object with
// serde_json and never called pkg_tuf::verify_root, so Signed::parse,
// Role::check_type, the version >= 1 gate and verify_root_self never
// ran. The skew ran both ways: the envelope-shaped root.json that
// dispatcher, pkg-cli and pkg-fetch-blob all read was rejected here.

fn tuf_reason(err: Error) -> String {
    match err {
        Error::TrustRootInvalid { reason, .. } => reason,
        other => panic!("expected TrustRootInvalid, got {other:?}"),
    }
}

#[test]
fn valid_signed_root_loads() {
    let fx = Fixture::build();
    let cat = catalog::load(fx.root(), &fx.owner_pk, 1).expect("well-formed signed root");
    let stage = &cat.stage_repos[&catalog::RepoName::new("bootstrap")];
    assert_eq!(stage.tuf_root.root_json.version, 1);
    assert_eq!(stage.tuf_root.root_json._type, "root");
    assert!(stage.tuf_root.root_json.role(pkg_tuf::RoleName::Root).is_ok());
}

#[test]
fn bare_root_document_rejected() {
    let mut fx = Fixture::build();
    let signer = common::new_signer();
    let bare = serde_json::to_vec(&common::root_body(1, &signer)).unwrap();
    fx.repin_stage_trust_root(&bare);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("bare root is not an envelope");
    assert!(matches!(err, Error::TrustRootInvalid { .. }), "{err:?}");
}

#[test]
fn snapshot_typed_document_is_not_a_trust_anchor() {
    // The filed defect verbatim: _type = "snapshot", spec_version
    // "99.0.0", unsigned. Pre-fix it loaded cleanly as a trust anchor.
    let mut fx = Fixture::build();
    let signer = common::new_signer();
    let mut body = common::root_body(1, &signer);
    body._type = "snapshot".to_string();
    body.spec_version = "99.0.0".to_string();
    let doc = serde_json::to_vec(&body).unwrap();
    fx.repin_stage_trust_root(&doc);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("snapshot-typed document");
    assert!(matches!(err, Error::TrustRootInvalid { .. }), "{err:?}");
}

#[test]
fn wrong_role_type_rejected() {
    let mut fx = Fixture::build();
    let signer = common::new_signer();
    let mut body = common::root_body(1, &signer);
    body._type = "snapshot".to_string();
    let env = signer.sign_role(body).unwrap();
    fx.repin_stage_trust_root(&env.to_json_bytes().unwrap());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("wrong _type");
    let reason = tuf_reason(err);
    assert!(reason.contains("unexpected role type"), "{reason}");
}

#[test]
fn unsupported_spec_version_rejected() {
    let mut fx = Fixture::build();
    let signer = common::new_signer();
    let mut body = common::root_body(1, &signer);
    body.spec_version = "99.0.0".to_string();
    let env = signer.sign_role(body).unwrap();
    fx.repin_stage_trust_root(&env.to_json_bytes().unwrap());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("spec_version 99.0.0");
    let reason = tuf_reason(err);
    assert!(reason.contains("unsupported spec_version"), "{reason}");
}

#[test]
fn version_below_one_rejected() {
    let mut fx = Fixture::build();
    fx.repin_stage_trust_root(&common::signed_root_bytes(0));
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("version 0");
    let reason = tuf_reason(err);
    assert!(reason.contains("invalid version"), "{reason}");
}

#[test]
fn unsigned_root_rejected() {
    let mut fx = Fixture::build();
    let signer = common::new_signer();
    let env = pkg_tuf::Signed {
        signed: common::root_body(1, &signer),
        signatures: Vec::new(),
    };
    fx.repin_stage_trust_root(&env.to_json_bytes().unwrap());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("no signatures");
    let reason = tuf_reason(err);
    assert!(reason.contains("threshold not met"), "{reason}");
}

#[test]
fn root_signed_by_unenrolled_key_rejected() {
    let mut fx = Fixture::build();
    let enrolled = common::new_signer();
    let stranger = common::new_signer();
    let env = stranger.sign_role(common::root_body(1, &enrolled)).unwrap();
    fx.repin_stage_trust_root(&env.to_json_bytes().unwrap());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("signed by a stranger");
    let reason = tuf_reason(err);
    assert!(reason.contains("threshold not met"), "{reason}");
}

#[test]
fn corrupt_signature_bytes_rejected() {
    let mut fx = Fixture::build();
    let mut doc: serde_json::Value =
        serde_json::from_slice(&common::signed_root_bytes(1)).unwrap();
    doc["signatures"][0]["sig"] = serde_json::json!("0".repeat(128));
    fx.repin_stage_trust_root(&serde_json::to_vec(&doc).unwrap());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("zeroed signature");
    let reason = tuf_reason(err);
    assert!(reason.contains("threshold not met"), "{reason}");
}

#[test]
fn body_tampered_after_signing_rejected() {
    let mut fx = Fixture::build();
    let mut doc: serde_json::Value =
        serde_json::from_slice(&common::signed_root_bytes(1)).unwrap();
    doc["signed"]["version"] = serde_json::json!(7);
    fx.repin_stage_trust_root(&serde_json::to_vec(&doc).unwrap());
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("body no longer signed");
    let reason = tuf_reason(err);
    assert!(reason.contains("threshold not met"), "{reason}");
}

#[test]
fn sha_pin_still_fires_for_a_root_that_would_tuf_verify() {
    // Independence, direction 1: TUF verification passing must not
    // excuse a root the catalog owner never pinned.
    let fx = Fixture::build();
    fx.write_trust_root(common::STAGE_TRUST_PATH, &common::signed_root_bytes(1));
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("unpinned bytes");
    assert!(matches!(err, Error::TrustRootHashMismatch { .. }), "{err:?}");
}

#[test]
fn tuf_verification_still_fires_for_a_correctly_pinned_root() {
    // Independence, direction 2: a matching sha256 is the catalog
    // owner's statement about the bytes, not a statement that the bytes
    // are a verifiable TUF root.
    let mut fx = Fixture::build();
    let signer = common::new_signer();
    let env = pkg_tuf::Signed {
        signed: common::root_body(1, &signer),
        signatures: Vec::new(),
    };
    let bytes = env.to_json_bytes().unwrap();
    fx.repin_stage_trust_root(&bytes);
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("pinned but unverifiable");
    let reason = tuf_reason(err);
    assert!(reason.contains("threshold not met"), "{reason}");
    assert!(
        fx.catalog_toml.contains(&common::sha256_hex(&bytes)),
        "test setup: the hash gate must have passed for this to prove anything"
    );
}

#[test]
fn symlinked_trust_root_rejected() {
    // Lexical confinement passes -- the declared path is still
    // trust/<file> -- and the pinned sha still matches, so filesystem
    // containment is the only thing standing between the catalog and
    // bytes from outside the checkout.
    let fx = Fixture::build();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("elsewhere.root.json");
    std::fs::write(&target, &fx.trust_root_bytes).unwrap();
    let link = fx.root().join(common::STAGE_TRUST_PATH);
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let err = catalog::load(fx.root(), &fx.owner_pk, 1).expect_err("symlink out of the tree");
    assert!(matches!(err, Error::TrustRootOutsideTrustDir(_)), "{err:?}");
}

#[test]
fn symlink_within_trust_dir_still_loads() {
    // Containment, not a ban on symlinks: a link that resolves inside
    // trust/ is still a file under root.
    let fx = Fixture::build();
    let link = fx.root().join(common::STAGE_TRUST_PATH);
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("release.root.json", &link).unwrap();
    catalog::load(fx.root(), &fx.owner_pk, 1).expect("link resolving inside trust/");
}
