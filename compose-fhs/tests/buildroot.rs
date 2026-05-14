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
    Manifest {
        package: PackageHeader {
            name: "foo".into(),
            subpkg: "main".into(),
            version: "1.0.0".into(),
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
        h.update(&mode.to_le_bytes());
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
