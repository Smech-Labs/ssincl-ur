mod common;

use common::manifest;
use pkg_install::{Error, Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex};
use tempfile::TempDir;

fn fresh_engine_dir() -> TempDir {
    tempfile::tempdir().expect("tempdir")
}

#[test]
fn open_against_fresh_root_succeeds() {
    let root = fresh_engine_dir();
    let repo = RepoIndex::new();
    let _engine = pkg_install::open(root.path(), &repo).expect("open");
}

#[test]
fn plan_install_emits_one_fetch_per_selected() {
    let root = fresh_engine_dir();
    let repo = RepoIndex::from_manifests([manifest("hello", "main", "1.0.0", 4096)]);
    let engine = pkg_install::open(root.path(), &repo).expect("open");

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "main",
        )))])
        .expect("plan");

    assert_eq!(plan.closure.install.len(), 1);
    assert_eq!(plan.fetches.len(), 1);
    let f = &plan.fetches[0];
    assert_eq!(f.selected.id, PackageId::new("hello", "main"));
    assert_eq!(f.selected.version, "1.0.0");
    assert_eq!(f.data_size, 4096);
    assert_eq!(f.data_sha256, "11".repeat(32));
    assert_eq!(f.meta_sha256.len(), 64);
    assert!(plan.gc_checks.is_empty());
}

#[test]
fn plan_unresolvable_returns_resolve_error() {
    let root = fresh_engine_dir();
    let repo = RepoIndex::new();
    let engine = pkg_install::open(root.path(), &repo).expect("open");

    let err = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "missing", "main",
        )))])
        .unwrap_err();
    assert!(matches!(err, Error::Resolve(_)));
}

#[test]
fn apply_is_not_implemented_yet() {
    let root = fresh_engine_dir();
    let repo = RepoIndex::from_manifests([manifest("hello", "main", "1.0.0", 0)]);
    let mut engine = pkg_install::open(root.path(), &repo).expect("open");

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "main",
        )))])
        .expect("plan");
    let err = engine.apply(plan).unwrap_err();
    assert!(matches!(err, Error::NotImplemented(1)));
}
