//! Surface smoke tests. Confirm the public API links, the newtypes
//! parse and round-trip, and the scaffold's NotImplemented error path
//! is reachable.

use std::path::Path;

#[test]
fn newtypes_construct() {
    let _ = catalog::Arch::X86_64;
    let _ = catalog::RepoName::new("bootstrap-stage1");
    let _ = catalog::RegistryName::new("bootstrap");
    let _ = catalog::RepoSnapshotRef::new("release@2026-05-15");
    let _ = catalog::Stage::Native;
    let _ = catalog::RegistryShape::Local;
}

#[test]
fn key_fingerprint_parse_roundtrip() {
    let lower = "ed25519:0000000000000000000000000000000000000000000000000000000000000000";
    let fp = catalog::KeyFingerprint::parse(lower).expect("valid lowercase fingerprint");
    assert_eq!(fp.as_str(), lower);

    let mixed = "ed25519:DEADBEEF00000000000000000000000000000000000000000000000000000000";
    let fp = catalog::KeyFingerprint::parse(mixed).expect("valid mixed-case fingerprint");
    assert_eq!(
        fp.as_str(),
        "ed25519:deadbeef00000000000000000000000000000000000000000000000000000000",
    );
}

#[test]
fn key_fingerprint_rejects_malformed() {
    assert!(catalog::KeyFingerprint::parse("ed25519:short").is_none());
    assert!(catalog::KeyFingerprint::parse("rsa:abcd").is_none());
    assert!(catalog::KeyFingerprint::parse("0000").is_none());
    let nonhex = "ed25519:zz00000000000000000000000000000000000000000000000000000000000000";
    assert!(catalog::KeyFingerprint::parse(nonhex).is_none());
}

#[test]
fn key_fingerprint_from_generated_pubkey() {
    let (pk, _sk) = pkg_sign::generate();
    let fp = catalog::KeyFingerprint::from_pubkey(&pk);
    assert!(fp.as_str().starts_with("ed25519:"));
    let reparsed = catalog::KeyFingerprint::parse(fp.as_str()).expect("round-trips");
    assert_eq!(reparsed, fp);
}

#[test]
fn arch_parse() {
    assert_eq!(catalog::Arch::parse("x86_64"), Some(catalog::Arch::X86_64));
    assert_eq!(catalog::Arch::parse("aarch64"), None);
    assert_eq!(catalog::Arch::parse(""), None);
}

#[test]
fn stage_parse() {
    for s in ["stage0", "stage1", "stage2", "native"] {
        assert!(catalog::Stage::parse(s).is_some(), "stage {} should parse", s);
    }
    assert!(catalog::Stage::parse("stage3").is_none());
    assert!(catalog::Stage::parse("STAGE0").is_none());
}

#[test]
fn registry_shape_parse() {
    assert_eq!(
        catalog::RegistryShape::parse("local"),
        Some(catalog::RegistryShape::Local),
    );
    assert_eq!(
        catalog::RegistryShape::parse("federated"),
        Some(catalog::RegistryShape::Federated),
    );
    assert_eq!(catalog::RegistryShape::parse("hybrid"), None);
}

#[test]
fn repo_snapshot_ref_repo_name() {
    assert_eq!(
        catalog::RepoSnapshotRef::new("release@2026-05-15").repo_name(),
        Some("release"),
    );
    assert_eq!(
        catalog::RepoSnapshotRef::new("stage:bootstrap-stage1@01J6XYZ").repo_name(),
        Some("bootstrap-stage1"),
    );
    assert_eq!(catalog::RepoSnapshotRef::new("@no-lhs").repo_name(), None);
}

#[test]
fn load_returns_not_implemented_in_scaffold() {
    let (pk, _sk) = pkg_sign::generate();
    let err = catalog::load(Path::new("/nonexistent"), &pk, 1)
        .expect_err("scaffold load() should not yet succeed");
    let msg = format!("{}", err);
    assert!(
        msg.contains("not yet implemented"),
        "unexpected error: {}",
        msg,
    );
}
