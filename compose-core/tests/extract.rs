//! Direct coverage for the shared `extract_closure` step.

use std::io::Read;
use std::path::Path;

use compose_core::{Closure, Error, RepoIndex, extract_closure};
use pkg_format::{DirectoryEntry, FileEntry, SymlinkEntry};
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

/// Serves one fixed payload for any hash.
struct OneStore(Vec<u8>);
impl PayloadStore for OneStore {
    fn open(&self, _sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(&self.0[..]))
    }
}

/// Serves each payload by its hash.
struct MapStore(Vec<(String, Vec<u8>)>);
impl PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        match self.0.iter().find(|(h, _)| h == sha256) {
            Some((_, b)) => Ok(Box::new(&b[..])),
            None => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        }
    }
}

fn dir_and_link_manifest(name: &str, version: &str) -> (pkg_format::Manifest, Vec<u8>) {
    link_manifest(name, version, version)
}

fn link_manifest(name: &str, version: &str, target: &str) -> (pkg_format::Manifest, Vec<u8>) {
    let mut m = sample_manifest(name, version);
    m.files = vec![
        FileEntry::Directory(DirectoryEntry {
            path: format!("/usr/share/{name}"),
            mode: 0o755,
            uid: 0,
            gid: 0,
        }),
        FileEntry::Symlink(SymlinkEntry {
            path: format!("/usr/share/{name}/link"),
            target: target.into(),
            uid: 0,
            gid: 0,
        }),
    ];
    let mut buf = Vec::new();
    pkg_payload::write_payload(Path::new("/nonexistent"), &m, &mut buf).unwrap();
    m.payload.size = buf.len() as u64;
    // No sha2 in this crate's deps: take the digest from the reader's own mismatch report.
    match pkg_payload::open(&buf[..], &m).verify_only() {
        Err(pkg_payload::Error::OuterSha256Mismatch { actual, .. }) => m.payload.sha256 = actual,
        other => panic!("expected a digest mismatch, got {other:?}"),
    }
    (m, buf)
}

#[test]
fn installs_and_upgrade_new_side_land_in_staging() {
    let (a, a_bytes) = dir_and_link_manifest("a", "1.0");
    let (b, b_bytes) = dir_and_link_manifest("b", "2.0");
    let a_sel = Selected::from_manifest(&a);
    let b_sel = Selected::from_manifest(&b);
    let b_old = Selected::from_manifest(&sample_manifest("b", "1.0"));
    let mut repo = RepoIndex::new();
    repo.insert(a);
    repo.insert(b);
    let d = tempfile::tempdir().unwrap();

    let only_a = Closure {
        install: vec![a_sel],
        ..Closure::default()
    };
    extract_closure(&only_a, &repo, &OneStore(a_bytes), d.path()).unwrap();
    let only_b_upgrade = Closure {
        upgrade: vec![(b_old, b_sel)],
        ..Closure::default()
    };
    extract_closure(&only_b_upgrade, &repo, &OneStore(b_bytes), d.path()).unwrap();

    let link = |n: &str| std::fs::read_link(d.path().join(format!("usr/share/{n}/link"))).unwrap();
    assert_eq!(link("a"), Path::new("1.0"));
    assert_eq!(link("b"), Path::new("2.0"));
}

#[test]
fn the_selected_release_is_extracted_not_a_same_version_sibling() {
    let (first, first_bytes) = link_manifest("a", "1.0", "first");
    let (mut second, second_bytes) = link_manifest("a", "1.0", "second");
    second.package.release = 2;
    let sel = Selected::from_manifest(&second);
    let store = MapStore(vec![
        (first.payload.sha256.clone(), first_bytes),
        (second.payload.sha256.clone(), second_bytes),
    ]);
    let mut repo = RepoIndex::new();
    repo.insert(first);
    repo.insert(second);
    let d = tempfile::tempdir().unwrap();

    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    extract_closure(&closure, &repo, &store, d.path()).unwrap();
    let link = std::fs::read_link(d.path().join("usr/share/a/link")).unwrap();
    assert_eq!(link, Path::new("second"));
}

#[test]
fn a_corrupt_payload_is_payload_extract() {
    let manifest = sample_manifest("pkg", "1.0");
    let sel = Selected::from_manifest(&manifest);
    let mut repo = RepoIndex::new();
    repo.insert(manifest);
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    let d = tempfile::tempdir().unwrap();
    let err = extract_closure(&closure, &repo, &OneStore(b"not zstd".to_vec()), d.path())
        .expect_err("garbage payload must fail");
    assert!(matches!(err, Error::PayloadExtract(_)), "got: {err}");
}

#[test]
fn empty_closure_extracts_nothing() {
    extract_closure(&Closure::default(), &RepoIndex::new(), &FailStore, Path::new("/staging"))
        .expect("an empty closure is a no-op");
}
