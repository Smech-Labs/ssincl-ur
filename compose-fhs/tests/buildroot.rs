//! Behavior tests for the buildroot path: target_root != "/" must
//! suppress trigger dispatch even when the installed file paths
//! would otherwise match a default trigger rule.
//!
//! The contract is established at the pkg-install layer
//! (apply_with_skip_triggers_suppresses_post_commit_dispatch);
//! this suite verifies that compose-fhs wires skip_triggers =
//! !is_online() into Engine::apply_with so the spec invariant
//! "triggers run only when target_root == /" actually holds.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::Mutex;

use compose_core::Composer;
use compose_fhs::{FhsComposer, PayloadStore, RepoIndex};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_resolve::{Closure, Selected};
use sha2::{Digest, Sha256};

#[derive(Default)]
struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
    fn new() -> Self {
        Self::default()
    }

    fn insert(&self, sha256: impl Into<String>, bytes: Vec<u8>) {
        self.by_sha.lock().unwrap().insert(sha256.into(), bytes);
    }
}

impl PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let bytes = self
            .by_sha
            .lock()
            .unwrap()
            .get(sha256)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no payload for sha256={}", sha256),
                )
            })?;
        Ok(Box::new(Cursor::new(bytes)))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn lib_manifest(abs_path: &str, content: &[u8]) -> Manifest {
    named_manifest("foo", "1.0.0", abs_path, content)
}

fn named_manifest(name: &str, version: &str, abs_path: &str, content: &[u8]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o644,
            sha256: sha256_hex(content),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let rel = abs_path.trim_start_matches('/');
    let staged = staging.path().join(rel);
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

#[test]
fn buildroot_with_triggering_install_produces_no_triggers() {
    // Install /usr/lib/libfoo.so.1 into a buildroot tmpdir. That path
    // matches the default ldconfig rule, so the online path would
    // record an ldconfig TriggerResult here (verified by pkg-install's
    // install_of_lib_path_matches_ldconfig_rule_and_records_result).
    // Buildroot (target_root != "/") must suppress trigger dispatch
    // entirely; CompositionOutput.triggers comes back empty.
    let lib_bytes = b"\x7fELF\x02\x01\x01\x00mock";
    let lib_path = "/usr/lib/libfoo.so.1";
    let (manifest, payload_bytes) = build_payload(lib_manifest(lib_path, lib_bytes), lib_path, lib_bytes);

    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);

    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();
    let selected = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);

    let mut composer =
        FhsComposer::open_at(state_root.path(), buildroot.path(), &repo, &store).unwrap();
    assert!(!composer.is_online(), "test precondition: buildroot target");

    let closure = Closure {
        install: vec![selected],
        ..Closure::default()
    };
    composer.write_files(&closure).unwrap();
    composer.apply_drops(&closure).unwrap();
    composer.run_triggers(compose_core::TriggerMode::Online).unwrap();

    let out = composer.finalize().expect("buildroot apply");

    // Two assertions in one: the buildroot actually got the file
    // (the payload extracted into the staged tree), and triggers
    // were suppressed (the spec invariant holds).
    let extracted = buildroot.path().join("usr/lib/libfoo.so.1");
    assert!(extracted.exists(), "payload should have extracted into the buildroot");
    assert!(
        out.triggers.results.is_empty(),
        "buildroot must suppress trigger dispatch, got: {:?}",
        out.triggers.results
    );
}

/// Materialize a closure into `target_root` and return the
/// composer's resulting payload-extraction tree (no STATUS / state
/// metadata; only the staged files). Convenience for the
/// path-prefix-invariance test below.
fn materialize_once(
    state_root: &std::path::Path,
    target_root: &std::path::Path,
    repo: &RepoIndex,
    store: &MapStore,
    closure: Closure,
) {
    let mut composer = FhsComposer::open_at(state_root, target_root, repo, store).unwrap();
    composer.write_files(&closure).unwrap();
    composer.apply_drops(&closure).unwrap();
    composer.run_triggers(compose_core::TriggerMode::Online).unwrap();
    composer.finalize().expect("buildroot apply");
}

/// Walk `root` and return a sorted list of (relative_path,
/// file_kind_marker, content_sha256_or_target, mode) tuples. The
/// relative path is the bytewise path under `root`. This is the
/// "prefix-normalized" view: the absolute `root` prefix is stripped
/// so two trees materialized into different tmpdirs can be compared
/// directly. atime / ctime are ignored (they aren't in the manifest
/// either). The whole thing hashes to a single sha256 the caller
/// compares for equality.
fn prefix_normalized_hash(root: &std::path::Path) -> String {
    let mut entries: Vec<(String, &'static str, String, u32)> = Vec::new();
    walk(root, root, &mut entries);
    entries.sort();

    let mut h = Sha256::new();
    for (rel, kind, sig, mode) in &entries {
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(kind.as_bytes());
        h.update(b"\0");
        h.update(sig.as_bytes());
        h.update(b"\0");
        h.update(mode.to_le_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

fn walk(
    root: &std::path::Path,
    dir: &std::path::Path,
    entries: &mut Vec<(String, &'static str, String, u32)>,
) {
    use std::os::unix::fs::PermissionsExt;
    for ent in std::fs::read_dir(dir).unwrap() {
        let ent = ent.unwrap();
        let path = ent.path();
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        let mode = meta.permissions().mode();
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path).unwrap();
            entries.push((rel, "symlink", target.to_string_lossy().into_owned(), mode));
        } else if meta.is_dir() {
            entries.push((rel, "dir", String::new(), mode));
            walk(root, &path, entries);
        } else {
            let bytes = std::fs::read(&path).unwrap();
            entries.push((rel, "file", sha256_hex(&bytes), mode));
        }
    }
}

#[test]
fn path_prefix_invariance_two_buildroots_hash_identically() {
    // Spec acceptance criterion (docs/components/compose-fhs.md):
    // "the materialized tree under target_root = /tmp/a and
    // target_root = /tmp/b must hash identically after path-prefix
    // normalization."
    //
    // Materialize the same closure into two independently-named
    // tmpdir targets with independent state_roots, walk each tree
    // with the absolute prefix stripped, and assert byte-equal
    // hashes. This is the load-bearing reproducibility claim for
    // pkg-build's hermetic-build mode -- a closure that produces
    // the same buildroot tree regardless of where the tree lives.
    let lib_bytes = b"\x7fELF\x02\x01\x01\x00mock-libfoo";
    let lib_path = "/usr/lib/libfoo.so.1";
    let (manifest, payload_bytes) =
        build_payload(lib_manifest(lib_path, lib_bytes), lib_path, lib_bytes);

    let store = MapStore::new();
    store.insert(manifest.payload.sha256.clone(), payload_bytes);
    let selected = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);
    let closure = Closure {
        install: vec![selected],
        ..Closure::default()
    };

    let state_a = tempfile::tempdir().unwrap();
    let state_b = tempfile::tempdir().unwrap();
    let root_a = tempfile::tempdir().unwrap();
    let root_b = tempfile::tempdir().unwrap();

    // Sanity: the tmpdirs are at different absolute paths -- the
    // whole point of this test is materializing under distinct
    // prefixes and confirming the contents are still equal.
    assert_ne!(root_a.path(), root_b.path());

    materialize_once(state_a.path(), root_a.path(), &repo, &store, closure.clone());
    materialize_once(state_b.path(), root_b.path(), &repo, &store, closure);

    let hash_a = prefix_normalized_hash(root_a.path());
    let hash_b = prefix_normalized_hash(root_b.path());

    assert_eq!(
        hash_a, hash_b,
        "path-prefix-invariance violated: two buildroots from the same closure hashed differently\n  {:?} -> {hash_a}\n  {:?} -> {hash_b}",
        root_a.path(),
        root_b.path(),
    );
}

#[test]
fn multi_package_install_extracts_all_files() {
    // Two packages, two distinct files, one closure. The composer
    // drives one apply through pkg-install which iterates the
    // fetches and extracts each payload under target_root. Verifies
    // multi-package shape: derive_fetches inside Plan::from_closure
    // returns one entry per Selected, and the apply loop honors them
    // all. Files must land independently of order.
    let a_bytes = b"package-A-content\n";
    let b_bytes = b"package-B-content-different\n";
    let a_path = "/usr/bin/aa";
    let b_path = "/usr/bin/bb";
    let (m_a, p_a) = build_payload(named_manifest("aa", "1.0.0", a_path, a_bytes), a_path, a_bytes);
    let (m_b, p_b) = build_payload(named_manifest("bb", "1.0.0", b_path, b_bytes), b_path, b_bytes);

    let store = MapStore::new();
    store.insert(m_a.payload.sha256.clone(), p_a);
    store.insert(m_b.payload.sha256.clone(), p_b);

    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();
    let sel_a = Selected::from_manifest(&m_a);
    let sel_b = Selected::from_manifest(&m_b);
    let repo = RepoIndex::from_manifests([m_a, m_b]);

    let closure = Closure {
        install: vec![sel_a, sel_b],
        ..Closure::default()
    };
    materialize_once(state_root.path(), buildroot.path(), &repo, &store, closure);

    let aa = buildroot.path().join("usr/bin/aa");
    let bb = buildroot.path().join("usr/bin/bb");
    assert!(aa.exists(), "package aa's file must extract");
    assert!(bb.exists(), "package bb's file must extract");
    assert_eq!(std::fs::read(&aa).unwrap(), a_bytes, "aa content survives extraction");
    assert_eq!(std::fs::read(&bb).unwrap(), b_bytes, "bb content survives extraction");
}

#[test]
fn upgrade_replaces_payload_and_removes_orphaned_files() {
    // Two-step transaction sequence under the same state_root:
    //
    //   1. install foo-1.0.0 shipping /usr/bin/foo + /usr/share/foo/v1.dat
    //   2. upgrade to foo-2.0.0 shipping /usr/bin/foo (new content) +
    //      /usr/share/foo/v2.dat
    //
    // Assertions after step 2:
    //   - /usr/bin/foo holds v2's bytes (the new manifest's owner_of
    //     wins; pkg-install's unlink walk skips paths the new package
    //     now owns)
    //   - /usr/share/foo/v2.dat exists (new-side file extracted)
    //   - /usr/share/foo/v1.dat is gone (orphaned by the upgrade; the
    //     post-commit unlink walk removed it because no installed
    //     package owns it anymore)
    let state_root = tempfile::tempdir().unwrap();
    let buildroot = tempfile::tempdir().unwrap();

    // ---- Build v1 + v2 manifests with two files each. ----
    let foo_v1 = b"foo binary v1 contents\n";
    let foo_v2 = b"foo binary v2 contents, different\n";
    let v1_data = b"v1 datafile\n";
    let v2_data = b"v2 datafile\n";

    let m_v1 = two_file_manifest(
        "foo", "1.0.0", "/usr/bin/foo", foo_v1, "/usr/share/foo/v1.dat", v1_data,
    );
    let m_v2 = two_file_manifest(
        "foo", "2.0.0", "/usr/bin/foo", foo_v2, "/usr/share/foo/v2.dat", v2_data,
    );

    let (m_v1, p_v1) = build_two_file_payload(
        m_v1, "/usr/bin/foo", foo_v1, "/usr/share/foo/v1.dat", v1_data,
    );
    let (m_v2, p_v2) = build_two_file_payload(
        m_v2, "/usr/bin/foo", foo_v2, "/usr/share/foo/v2.dat", v2_data,
    );

    let store = MapStore::new();
    store.insert(m_v1.payload.sha256.clone(), p_v1);
    store.insert(m_v2.payload.sha256.clone(), p_v2);

    let sel_v1 = Selected::from_manifest(&m_v1);
    let sel_v2 = Selected::from_manifest(&m_v2);
    let repo = RepoIndex::from_manifests([m_v1, m_v2]);

    // ---- Step 1: install v1. ----
    materialize_once(
        state_root.path(),
        buildroot.path(),
        &repo,
        &store,
        Closure {
            install: vec![sel_v1.clone()],
            ..Closure::default()
        },
    );
    assert!(
        buildroot.path().join("usr/share/foo/v1.dat").exists(),
        "v1 datafile must land on first install"
    );

    // ---- Step 2: upgrade to v2. ----
    materialize_once(
        state_root.path(),
        buildroot.path(),
        &repo,
        &store,
        Closure {
            upgrade: vec![(sel_v1, sel_v2)],
            ..Closure::default()
        },
    );

    let foo_bin = buildroot.path().join("usr/bin/foo");
    let v1_dat = buildroot.path().join("usr/share/foo/v1.dat");
    let v2_dat = buildroot.path().join("usr/share/foo/v2.dat");

    assert!(foo_bin.exists(), "/usr/bin/foo must still exist post-upgrade");
    assert_eq!(
        std::fs::read(&foo_bin).unwrap(),
        foo_v2,
        "/usr/bin/foo bytes must be v2's, not v1's"
    );
    assert!(v2_dat.exists(), "v2 datafile must be present after upgrade");
    assert!(
        !v1_dat.exists(),
        "v1 datafile must be unlinked post-upgrade (orphaned -- no installed package owns it)"
    );
}

fn two_file_manifest(
    name: &str,
    version: &str,
    p1: &str,
    c1: &[u8],
    p2: &str,
    c2: &[u8],
) -> Manifest {
    let mut m = named_manifest(name, version, p1, c1);
    m.files.push(FileEntry::Regular(RegularFile {
        path: p2.into(),
        mode: 0o644,
        sha256: sha256_hex(c2),
        size: c2.len() as u64,
        uid: 0,
        gid: 0,
        build_id: None,
    }));
    m
}

fn build_two_file_payload(
    mut manifest: Manifest,
    p1: &str,
    c1: &[u8],
    p2: &str,
    c2: &[u8],
) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    for (path, bytes) in [(p1, c1), (p2, c2)] {
        let rel = path.trim_start_matches('/');
        let staged = staging.path().join(rel);
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, bytes).unwrap();
    }
    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}
