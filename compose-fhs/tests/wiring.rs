//! End-to-end wiring tests. Drive the FHS composer through both the
//! direct trait API and the `compose_core::compose` pipeline.
//!
//! The closures here are empty -- non-empty closures need real
//! signed manifests + actual zstd-tar payload bytes; that fixture
//! work follows in the next chunk along with the buildroot trigger
//! gate. The empty-closure path proves the integration shape
//! (pkg-install Engine open, Plan::from_closure, apply, trigger
//! merge) without that fixture surface.

use std::io::{Cursor, Read};

use compose_core::{TriggerMode, compose};
use compose_fhs::{FhsComposer, PayloadStore, RepoIndex};
use pkg_resolve::Closure;

struct EmptyStore;

impl PayloadStore for EmptyStore {
    fn open(&self, _sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }
}

#[test]
fn empty_closure_drives_pipeline_end_to_end() {
    // compose_core::compose() runs the full pipeline: verify_install_side
    // (no-op on empty closure), write_files, apply_drops, run_triggers,
    // finalize. Plan::from_closure is exercised inside finalize; the
    // pkg-install Engine opens against state_root + target_root and
    // apply commits an empty transaction. CompositionOutput should
    // surface with artifact = target_root and empty triggers.
    let state_root = tempfile::tempdir().unwrap();
    let target_root = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let store = EmptyStore;

    let composer =
        FhsComposer::open_at(state_root.path(), target_root.path(), &repo, &store).unwrap();

    let out = compose(
        composer,
        Closure::default(),
        TriggerMode::Online,
        &repo,
        &[],
    )
    .expect("compose() over empty closure should succeed");

    assert_eq!(out.artifact, target_root.path());
    assert!(out.triggers.results.is_empty());
}

#[test]
fn direct_trait_call_write_then_finalize_succeeds() {
    use compose_core::Composer;

    let state_root = tempfile::tempdir().unwrap();
    let target_root = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let store = EmptyStore;

    let mut composer =
        FhsComposer::open_at(state_root.path(), target_root.path(), &repo, &store).unwrap();

    let closure = Closure::default();
    composer.write_files(&closure).unwrap();
    composer.apply_drops(&closure).unwrap();
    let mid_triggers = composer.run_triggers(TriggerMode::Online).unwrap();
    assert!(
        mid_triggers.results.is_empty(),
        "run_triggers always returns empty; finalize attaches the real results"
    );

    let out = composer.finalize().expect("finalize after write_files");
    assert_eq!(out.artifact, target_root.path());
    assert!(out.triggers.results.is_empty());
}

#[test]
fn finalize_without_write_files_errors() {
    // Pin the WriteFilesSkipped contract. compose-core's pipeline never
    // produces this path, but direct callers / test harnesses can.
    use compose_core::Composer;

    let state_root = tempfile::tempdir().unwrap();
    let target_root = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let store = EmptyStore;

    let composer =
        FhsComposer::open_at(state_root.path(), target_root.path(), &repo, &store).unwrap();

    let err = composer
        .finalize()
        .expect_err("finalize before write_files should error");
    let compose_core::Error::Backend(inner) = &err else {
        panic!("expected Backend, got {err:?}");
    };
    let fhs = inner.downcast_ref::<compose_fhs::Error>().expect("compose_fhs::Error");
    assert!(matches!(fhs, compose_fhs::Error::WriteFilesSkipped), "got {fhs:?}");
    assert_eq!(
        fhs.to_string(),
        "compose-fhs: finalize called before write_files (no closure buffered)"
    );
}

#[test]
fn empty_closure_against_buildroot_target_still_succeeds() {
    // Buildroot target_root (not "/") with empty closure. finalize
    // passes skip_triggers, and pkg-install's dispatch_triggers returns
    // empty when changed_paths is empty, so this pins buildroot safety
    // from both directions.
    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();
    let repo = RepoIndex::new();
    let store = EmptyStore;

    let composer =
        FhsComposer::open_at(state_root.path(), buildroot.path(), &repo, &store).unwrap();
    assert!(!composer.is_online());

    let out = compose(
        composer,
        Closure::default(),
        TriggerMode::Online,
        &repo,
        &[],
    )
    .expect("buildroot + empty closure should succeed");

    assert_eq!(out.artifact, buildroot.path());
    assert!(out.triggers.results.is_empty());
}
