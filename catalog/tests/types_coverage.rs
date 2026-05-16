//! Coverage tests for the newtypes and enums in types.rs. The smoke
//! suite hits the parse paths; this file exercises Display, as_str,
//! and the remaining variants.

use catalog::{Arch, KeyFingerprint, RegistryName, RegistryShape, RepoName, RepoSnapshotRef, Stage};

#[test]
fn repo_name_display_and_as_str() {
    let r = RepoName::new("foo");
    assert_eq!(r.as_str(), "foo");
    assert_eq!(format!("{r}"), "foo");
    assert_eq!(r.clone(), r);
    let r2 = RepoName::new("bar");
    assert_ne!(r, r2);
    // Ord
    let mut v = vec![RepoName::new("c"), RepoName::new("a"), RepoName::new("b")];
    v.sort();
    assert_eq!(v[0].as_str(), "a");
    assert_eq!(v[2].as_str(), "c");
}

#[test]
fn registry_name_display_and_as_str() {
    let r = RegistryName::new("gnome");
    assert_eq!(r.as_str(), "gnome");
    assert_eq!(format!("{r}"), "gnome");
}

#[test]
fn key_fingerprint_display() {
    let fp = KeyFingerprint::parse(
        "ed25519:1111111111111111111111111111111111111111111111111111111111111111",
    )
    .unwrap();
    assert_eq!(
        format!("{fp}"),
        "ed25519:1111111111111111111111111111111111111111111111111111111111111111",
    );
    assert_eq!(fp.as_str(), format!("{fp}"));
}

#[test]
fn arch_as_str_and_display() {
    assert_eq!(Arch::X86_64.as_str(), "x86_64");
    assert_eq!(format!("{}", Arch::X86_64), "x86_64");
}

#[test]
fn stage_as_str_and_display_for_every_variant() {
    for (variant, s) in [
        (Stage::Stage0, "stage0"),
        (Stage::Stage1, "stage1"),
        (Stage::Stage2, "stage2"),
        (Stage::Native, "native"),
    ] {
        assert_eq!(variant.as_str(), s);
        assert_eq!(format!("{variant}"), s);
        assert_eq!(Stage::parse(s), Some(variant));
    }
}

#[test]
fn registry_shape_as_str_and_display() {
    assert_eq!(RegistryShape::Local.as_str(), "local");
    assert_eq!(RegistryShape::Federated.as_str(), "federated");
    assert_eq!(format!("{}", RegistryShape::Local), "local");
    assert_eq!(format!("{}", RegistryShape::Federated), "federated");
}

#[test]
fn repo_snapshot_ref_display_and_as_str() {
    let r = RepoSnapshotRef::new("release@2026-05-15");
    assert_eq!(r.as_str(), "release@2026-05-15");
    assert_eq!(format!("{r}"), "release@2026-05-15");
}

#[test]
fn repo_snapshot_ref_handles_no_at() {
    // No '@': split('@').next() returns the whole string;
    // repo_name() returns it unchanged after stage: strip attempt.
    let r = RepoSnapshotRef::new("justaname");
    assert_eq!(r.repo_name(), Some("justaname"));
    // With stage: prefix and no '@', still strips the prefix.
    let r = RepoSnapshotRef::new("stage:foo");
    assert_eq!(r.repo_name(), Some("foo"));
}
