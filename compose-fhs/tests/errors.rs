mod common;

use std::error::Error as _;
use std::path::Path;

use compose_core::Composer;
use compose_fhs::{FhsComposer, RepoIndex};
use pkg_resolve::{Closure, Selected};

use common::{MapStore, build_payload, lib_manifest};

const LIB_PATH: &str = "/usr/lib/libfoo.so.1";
const LIB_BYTES: &[u8] = b"\x7fELF\x02\x01\x01\x00mock";

fn finalize(
    state_root: &Path,
    target_root: &Path,
    repo: &RepoIndex,
    store: &MapStore,
    closure: Closure,
) -> compose_core::Error {
    let mut composer = FhsComposer::open_at(state_root, target_root, repo, store).unwrap();
    composer.write_files(&closure).unwrap();
    composer.finalize().expect_err("finalize must fail")
}

fn pkg_install_source(err: &compose_core::Error) -> &compose_fhs::Error {
    let compose_core::Error::Backend(inner) = err else {
        panic!("expected Backend, got {err:?}");
    };
    let fhs = inner
        .downcast_ref::<compose_fhs::Error>()
        .expect("Backend must wrap compose_fhs::Error");
    assert!(
        matches!(fhs, compose_fhs::Error::PkgInstall(_)),
        "expected PkgInstall, got {fhs:?}"
    );
    assert!(
        fhs.to_string().starts_with("compose-fhs: pkg-install:"),
        "display: {fhs}"
    );
    assert!(fhs.source().is_some(), "PkgInstall must chain its source");
    assert!(err.source().is_some(), "Backend must chain its source");
    fhs
}

fn one_lib_closure() -> (RepoIndex, MapStore, Closure, String, Vec<u8>) {
    let (manifest, payload) =
        build_payload(lib_manifest(LIB_PATH, LIB_BYTES), &[(LIB_PATH, LIB_BYTES)]);
    let closure = Closure {
        install: vec![Selected::from_manifest(&manifest)],
        ..Closure::default()
    };
    let store = MapStore::default();
    let sha = manifest.payload.sha256.clone();
    let repo = RepoIndex::from_manifests([manifest]);
    store.insert(sha.clone(), payload.clone());
    (repo, store, closure, sha, payload)
}

fn dir_is_empty_or_absent(p: &Path) -> bool {
    match std::fs::read_dir(p) {
        Ok(mut it) => it.next().is_none(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

#[test]
fn closure_member_missing_from_repo_is_pkg_install_error() {
    let (_, store, closure, _, _) = one_lib_closure();
    let empty_repo = RepoIndex::new();
    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();

    let err = finalize(state_root.path(), buildroot.path(), &empty_repo, &store, closure);
    pkg_install_source(&err);
    assert!(!buildroot.path().join("usr").exists());
}

#[test]
fn corrupt_payload_leaves_no_partial_tree_and_no_manifest() {
    let (repo, _, closure, sha, payload) = one_lib_closure();
    let store = MapStore::default();
    let mut corrupt = payload;
    corrupt.truncate(corrupt.len() / 2);
    store.insert(sha, corrupt);
    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();

    let err = finalize(state_root.path(), buildroot.path(), &repo, &store, closure);
    pkg_install_source(&err);
    assert!(!buildroot.path().join("usr/lib/libfoo.so.1").exists());
    assert!(dir_is_empty_or_absent(&state_root.path().join("installed")));
}

#[test]
fn state_root_that_is_a_file_fails_open() {
    let (repo, store, closure, _, _) = one_lib_closure();
    let scratch = tempfile::tempdir().unwrap();
    let state_file = scratch.path().join("state");
    std::fs::write(&state_file, b"not a directory").unwrap();
    let buildroot = tempfile::tempdir().unwrap();

    let err = finalize(&state_file, buildroot.path(), &repo, &store, closure);
    let fhs = pkg_install_source(&err);
    assert!(fhs.to_string().contains("state at"), "display: {fhs}");
}
