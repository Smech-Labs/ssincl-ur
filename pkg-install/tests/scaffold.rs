mod common;

use common::{MapStore, manifest};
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
    let store = MapStore::new();
    let _engine = pkg_install::open(root.path(), &repo, &store).expect("open");
}

#[test]
fn plan_install_emits_one_fetch_per_selected() {
    let root = fresh_engine_dir();
    let repo = RepoIndex::from_manifests([manifest("hello", "bin", "1.0.0", 4096)]);
    let store = MapStore::new();
    let engine = pkg_install::open(root.path(), &repo, &store).expect("open");

    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "bin",
        )))])
        .expect("plan");

    assert_eq!(plan.closure.install.len(), 1);
    assert_eq!(plan.fetches.len(), 1);
    let f = &plan.fetches[0];
    assert_eq!(f.selected.id, PackageId::new("hello", "bin"));
    assert_eq!(f.selected.version, "1.0.0");
    assert_eq!(f.data_size, 4096);
    assert_eq!(f.data_sha256, common::payload_digest("hello", "bin", "1.0.0"));
    assert_eq!(f.meta_sha256.len(), 64);
    assert!(plan.gc_checks.is_empty());
}

#[test]
fn plan_unresolvable_returns_resolve_error() {
    let root = fresh_engine_dir();
    let repo = RepoIndex::new();
    let store = MapStore::new();
    let engine = pkg_install::open(root.path(), &repo, &store).expect("open");

    let err = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "missing", "bin",
        )))])
        .unwrap_err();
    assert!(matches!(err, Error::Resolve(_)));
}
