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
