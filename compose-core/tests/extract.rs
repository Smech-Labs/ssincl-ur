//! Direct coverage for the shared `extract_closure` step. The happy path
//! (real payload bytes extracted into a staging tree) is exercised
//! end-to-end by the compose-slice / compose-disk backend tests; here we
//! pin the two error arms, which need no payload bytes.

use std::io::Read;
use std::path::Path;

use compose_core::{Closure, Error, RepoIndex, extract_closure};
use pkg_install::PayloadStore;
use pkg_resolve::Selected;

mod fixtures;
use fixtures::sample_manifest;

/// A store whose every `open` fails -- drives the `PayloadStore` arm
/// without needing real payload bytes on disk.
struct FailStore;
impl PayloadStore for FailStore {
    fn open(&self, _sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no payload"))
    }
}

#[test]
fn manifest_missing_when_repo_lacks_selected() {
    let sel = Selected::from_manifest(&sample_manifest("ghost", "1.0"));
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    let err = extract_closure(&closure, &RepoIndex::new(), &FailStore, Path::new("/staging"))
        .expect_err("empty repo must miss");
    assert!(matches!(err, Error::ManifestMissing(_)), "got: {err}");
}

#[test]
fn payload_store_error_surfaces() {
    let manifest = sample_manifest("pkg", "1.0");
    let sel = Selected::from_manifest(&manifest);
    let mut repo = RepoIndex::new();
    repo.insert(manifest);
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    let err = extract_closure(&closure, &repo, &FailStore, Path::new("/staging"))
        .expect_err("store open must fail");
    assert!(matches!(err, Error::PayloadStore { .. }), "got: {err}");
}

#[test]
fn empty_closure_extracts_nothing() {
    extract_closure(&Closure::default(), &RepoIndex::new(), &FailStore, Path::new("/staging"))
        .expect("an empty closure is a no-op");
}
