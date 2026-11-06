//! compose-slice behavior tests.
//!
//! erofs-dependent tests skip when `mkfs.erofs` is absent, unless
//! REQUIRE_MKFS_EROFS=1 (set it in CI) turns the skip into a failure.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use compose_core::{Composer, TriggerMode, compose};
use compose_slice::{
    Error, RepoIndex, SliceManifest, SliceMode, SliceRef, build_erofs, open, open_at, sign_slice,
};
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_resolve::{Closure, Selected};
use sha2::{Digest, Sha256};

fn mkfs_available() -> bool {
    let found = Command::new("mkfs.erofs").arg("--help").output().is_ok();
    if !found && std::env::var_os("REQUIRE_MKFS_EROFS").is_some_and(|v| v == "1") {
        panic!("REQUIRE_MKFS_EROFS=1 but mkfs.erofs is not on PATH");
    }
    found
}

#[derive(Default)]
struct MapStore {
    by_sha: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapStore {
    fn insert(&self, sha256: impl Into<String>, bytes: Vec<u8>) {
        self.by_sha.lock().unwrap().insert(sha256.into(), bytes);
    }
}

impl compose_slice::PayloadStore for MapStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let b = self
            .by_sha
            .lock()
            .unwrap()
            .get(sha256)
            .cloned()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, format!("no payload {sha256}"))
            })?;
        Ok(Box::new(Cursor::new(b)))
    }
}

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

fn manifest_with(name: &str, files: &[(&str, &[u8], u32)]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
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
        files: files
            .iter()
            .map(|(p, c, m)| {
                FileEntry::Regular(RegularFile {
                    path: (*p).into(),
                    mode: *m,
                    sha256: sha256_hex(c),
                    size: c.len() as u64,
                    uid: 0,
                    gid: 0,
                    build_id: None,
                })
            })
            .collect(),
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_payload(mut m: Manifest, files: &[(&str, &[u8], u32)]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    for (p, c, _) in files {
        let staged = staging.path().join(p.trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, c).unwrap();
    }
    let mut buf = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut buf).unwrap();
    m.payload.size = buf.len() as u64;
    m.payload.sha256 = sha256_hex(&buf);
    (m, buf)
}

/// Sign `m` in place so compose-core's verify step accepts it, and
/// return the trust anchor key alongside.
fn sign(m: &mut Manifest) -> pkg_sign::PublicKey {
    let (pk, sk) = pkg_sign::generate();
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, m).to_hex();
    pk
}

const LIB: &str = "/usr/lib/libfoo.so.1";
const BIN: &str = "/usr/bin/foo-tool";

fn fixture() -> (Manifest, Vec<u8>, pkg_sign::PublicKey) {
    let files: &[(&str, &[u8], u32)] = &[
        (LIB, b"\x7fELF\x02\x01\x01\x00slice-fixture-lib", 0o644),
        (BIN, b"#!/bin/sh\necho hi\n", 0o755),
    ];
    let (m, payload) = build_payload(manifest_with("foo", files), files);
    let mut m = m;
    let pk = sign(&mut m);
    (m, payload, pk)
}

#[test]
fn compose_base_slice_via_pipeline_builds_signed_image_and_dispatches_prebake() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let (manifest, payload, pk) = fixture();
    let store = MapStore::default();
    store.insert(manifest.payload.sha256.clone(), payload);
    let sel = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };

    let staging = tempfile::tempdir().unwrap();
    let stage_root = staging.path().join("base");
    std::fs::create_dir_all(&stage_root).unwrap();

    let composer = open(&stage_root, SliceMode::Base, &repo, &store).unwrap();
    let out = compose(composer, closure, TriggerMode::Prebake, &repo, &[pk]).expect("compose");

    let img = std::fs::metadata(&out.artifact).expect("erofs image exists");
    assert!(img.len() > 0, "erofs image must be non-empty");
    assert_eq!(out.artifact.extension().unwrap(), "erofs");

    // Prebake wiring: the fixture ships /usr/lib/libfoo.so.1, which
    // matches the default ldconfig rule, so the pipeline must have
    // dispatched it. We assert dispatch (a result row for the rule),
    // not exec success -- the sandbox launcher may not have privileges
    // in every test environment, but the rule-match + dispatch path
    // is what compose-slice owns.
    assert!(
        out.triggers
            .results
            .iter()
            .any(|r| r.rule_name.contains("ldconfig")),
        "prebake must dispatch the ldconfig trigger; got {:?}",
        out.triggers
            .results
            .iter()
            .map(|r| &r.rule_name)
            .collect::<Vec<_>>()
    );

    if Command::new("fsck.erofs").arg("--help").output().is_err() {
        eprintln!("skip content check: fsck.erofs not present");
        return;
    }
    let x = staging.path().join("extracted");
    let st = Command::new("fsck.erofs")
        .arg(format!("--extract={}", x.display()))
        .arg(&out.artifact)
        .output()
        .unwrap();
    assert!(st.status.success(), "fsck.erofs: {}", String::from_utf8_lossy(&st.stderr));
    assert_eq!(
        std::fs::read(x.join(LIB.trim_start_matches('/'))).unwrap(),
        b"\x7fELF\x02\x01\x01\x00slice-fixture-lib"
    );
    assert_eq!(
        std::fs::read(x.join(BIN.trim_start_matches('/'))).unwrap(),
        b"#!/bin/sh\necho hi\n"
    );
    let ldconfig_ran = out
        .triggers
        .results
        .iter()
        .any(|r| r.rule_name.contains("ldconfig") && format!("{:?}", r.status) == "Success");
    if ldconfig_ran {
        assert!(x.join("etc/ld.so.cache").exists(), "prebake output must be in the image");
    }
}

/// Hand-stage a fixed tree (no payload path) so this isolates erofs
/// determinism from extraction.
fn stage_fixed(dir: &Path) {
    std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
    std::fs::create_dir_all(dir.join("usr/lib")).unwrap();
    std::fs::write(dir.join("usr/bin/a"), b"alpha").unwrap();
    std::fs::write(dir.join("usr/lib/b.so"), b"beta-bytes").unwrap();
    std::os::unix::fs::symlink("a", dir.join("usr/bin/a-link")).unwrap();
}

#[test]
fn build_erofs_is_byte_identical_across_runs() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let s1 = t.path().join("s1");
    let s2 = t.path().join("s2");
    stage_fixed(&s1);
    stage_fixed(&s2);
    let o1 = t.path().join("one.erofs");
    let o2 = t.path().join("two.erofs");

    let m1 = build_erofs(&s1, &o1).expect("build 1");
    let m2 = build_erofs(&s2, &o2).expect("build 2");

    assert_eq!(m1.entries, m2.entries, "ownership map must match");
    assert_eq!(
        m1.erofs_sha256, m2.erofs_sha256,
        "erofs image bytes must be reproducible across runs"
    );
    assert_eq!(m1.erofs_size, m2.erofs_size);
    assert_eq!(
        std::fs::read(&o1).unwrap(),
        std::fs::read(&o2).unwrap(),
        "on-disk images must be byte-identical"
    );
    // Ownership set excludes directories; includes file + symlink.
    assert!(m1.entries.contains_key(Path::new("usr/bin/a")));
    assert!(m1.entries.contains_key(Path::new("usr/bin/a-link")));
    assert!(!m1.entries.keys().any(|p| p == Path::new("usr")));
}

#[test]
fn additive_slice_conflicting_with_base_is_rejected_before_image_build() {
    let t = tempfile::tempdir().unwrap();
    let add_stage = t.path().join("add");
    std::fs::create_dir_all(add_stage.join("usr/bin")).unwrap();
    std::fs::write(add_stage.join("usr/bin/a"), b"different").unwrap();

    let msg = additive_finalize_err(&add_stage, &base_owning(&["usr/bin/a", "usr/lib/b.so"]));
    assert!(
        msg.contains("conflicts with base") && msg.contains("usr/bin/a"),
        "expected additive-conflict on usr/bin/a, got: {msg}"
    );
    assert!(!t.path().join("add.erofs").exists());
}

#[test]
fn additive_slice_disjoint_from_a_built_base_composes() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let base_stage = t.path().join("base");
    stage_fixed(&base_stage);
    let base_manifest = build_erofs(&base_stage, &t.path().join("base.erofs")).unwrap();

    let add2 = t.path().join("add2");
    std::fs::create_dir_all(add2.join("usr/share")).unwrap();
    std::fs::write(add2.join("usr/share/new.dat"), b"fresh").unwrap();
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let c2 = open(
        &add2,
        SliceMode::Additive {
            base: SliceRef::from_manifest(&base_manifest),
        },
        &repo,
        &store,
    )
    .unwrap();
    let out = c2.finalize().expect("non-overlapping additive composes");
    assert!(out.artifact.exists());
}

#[test]
fn sign_slice_roundtrips_under_pkg_sign() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let s = t.path().join("s");
    stage_fixed(&s);
    let o = t.path().join("s.erofs");
    build_erofs(&s, &o).unwrap();

    let (pk, sk) = pkg_sign::generate();
    let sig = sign_slice(&o, &sk).expect("sign");
    let bytes = std::fs::read(&o).unwrap();
    pkg_sign::verify_bytes(&pk, &bytes, &sig).expect("signature must verify over erofs bytes");
}

#[test]
fn write_files_errors_when_repo_lacks_a_selected_manifest() {
    // Direct trait use: a Selected with no manifest in the repo. The
    // compose-core pipeline would catch this at verify; this guards
    // direct callers and pins the error mapping.
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("s");
    std::fs::create_dir_all(&stage).unwrap();
    let mut composer = open(&stage, SliceMode::Base, &repo, &store).unwrap();

    let sel = Selected::from_manifest(&manifest_with("ghost", &[]));
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    let err = composer.write_files(&closure).expect_err("missing manifest");
    // compose-core's shared extract maps a repo miss to its first-class
    // ManifestMissing (no longer boxed into a backend error).
    assert!(err.to_string().contains("manifest missing"), "got: {err}");
}

#[test]
fn open_rejects_a_staging_dir_without_a_parent() {
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let r = open(Path::new("/"), SliceMode::Base, &repo, &store);
    assert!(matches!(r, Err(Error::Io { .. })));
}

#[test]
fn online_mode_against_a_slice_yields_no_triggers() {
    // Slices are offline; an Online request is a defensive no-op.
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("s");
    std::fs::create_dir_all(&stage).unwrap();
    let mut composer = open(&stage, SliceMode::Base, &repo, &store).unwrap();
    let res = composer.run_triggers(TriggerMode::Online).unwrap();
    assert!(res.results.is_empty());
}

#[allow(dead_code)]
fn _types_are_public(_: SliceManifest) {}

#[test]
fn output_path_is_a_sibling_of_staging_dir() {
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("base");
    std::fs::create_dir_all(&stage).unwrap();
    let composer = open(&stage, SliceMode::Base, &repo, &store).unwrap();
    assert_eq!(composer.output_path(), t.path().join("base.erofs"));
}

#[test]
fn open_at_writes_the_image_at_the_output_path_taken_literally() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let (manifest, payload, pk) = fixture();
    let store = MapStore::default();
    store.insert(manifest.payload.sha256.clone(), payload);
    let sel = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("base.staging");
    std::fs::create_dir_all(&stage).unwrap();
    let image = t.path().join("base.erofs");

    let composer = open_at(&stage, &image, SliceMode::Base, &repo, &store).unwrap();
    assert_eq!(composer.output_path(), image);
    let out = compose(composer, closure, TriggerMode::Prebake, &repo, &[pk]).expect("compose");
    assert_eq!(out.artifact, image);
    assert!(std::fs::metadata(&image).unwrap().len() > 0);
    assert!(!t.path().join("base.staging.erofs").exists());
    assert!(stage.join(LIB.trim_start_matches('/')).is_file());
}

#[test]
fn open_at_refuses_an_output_inside_staging_however_it_is_spelled() {
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("base.staging");
    std::fs::create_dir_all(stage.join("usr")).unwrap();
    std::os::unix::fs::symlink(&stage, t.path().join("alias")).unwrap();
    for out in [
        stage.join("base.erofs"),
        stage.join("usr/../base.erofs"),
        t.path().join("alias/base.erofs"),
        stage.clone(),
    ] {
        match open_at(&stage, &out, SliceMode::Base, &repo, &store) {
            Err(Error::OutputInsideStaging { output, staging }) => {
                assert_eq!((output, staging), (out.clone(), stage.clone()))
            }
            Err(e) => panic!("{out:?}: expected OutputInsideStaging, got {e}"),
            Ok(_) => panic!("{out:?}: accepted"),
        }
    }
    let beside = t.path().join("base.staging/../base.erofs");
    let c = open_at(&stage, &beside, SliceMode::Base, &repo, &store).unwrap();
    assert_eq!(c.output_path(), beside);
}

#[test]
fn write_files_propagates_store_open_failure() {
    // The store maps every sha to NotFound. compose-core's shared
    // extract surfaces this as its first-class PayloadStore error.
    let (manifest, _payload, _pk) = fixture();
    let empty_store = MapStore::default(); // no inserts
    let sel = Selected::from_manifest(&manifest);
    let repo = RepoIndex::from_manifests([manifest]);
    let closure = Closure {
        install: vec![sel],
        ..Closure::default()
    };
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("s");
    std::fs::create_dir_all(&stage).unwrap();
    let mut composer = open(&stage, SliceMode::Base, &repo, &empty_store).unwrap();
    let err = composer
        .write_files(&closure)
        .expect_err("store miss must propagate");
    let msg = err.to_string();
    assert!(msg.contains("payload store open"), "got: {msg}");
}

#[test]
fn build_erofs_overwrites_a_stale_output_file() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let s = t.path().join("s");
    stage_fixed(&s);
    let o = t.path().join("s.erofs");
    // Pre-create a bogus image so the remove_file branch fires.
    std::fs::write(&o, b"stale-junk").unwrap();
    let m = build_erofs(&s, &o).expect("rebuild over stale");
    let on_disk = std::fs::read(&o).unwrap();
    assert_ne!(on_disk, b"stale-junk", "stale content must be replaced");
    assert_eq!(on_disk.len() as u64, m.erofs_size);
}

#[test]
fn sign_slice_errors_when_the_image_is_missing() {
    let t = tempfile::tempdir().unwrap();
    let (_pk, sk) = pkg_sign::generate();
    let r = sign_slice(&t.path().join("not-there.erofs"), &sk);
    assert!(matches!(r, Err(Error::Io { .. })));
}

#[test]
fn build_erofs_surfaces_mkfs_failure() {
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    // mkfs.erofs refuses to write inside a path whose parent does not
    // exist; this drives the non-zero-exit branch of build_erofs.
    let t = tempfile::tempdir().unwrap();
    let s = t.path().join("s");
    stage_fixed(&s);
    let bogus = t.path().join("does/not/exist/out.erofs");
    let err = build_erofs(&s, &bogus).expect_err("mkfs must fail on bad output path");
    assert!(
        matches!(&err, Error::Mkfs { .. }),
        "expected Mkfs failure, got: {err:?}"
    );
}

#[test]
fn build_erofs_pins_real_sha256_of_image_bytes() {
    // Kills mutants that replace `sha256_hex` with a constant: the
    // reported `erofs_sha256` must equal the actual sha256 of the
    // bytes on disk, not an empty string or other placeholder.
    if !mkfs_available() {
        eprintln!("skip: mkfs.erofs not present");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let s = t.path().join("s");
    stage_fixed(&s);
    let o = t.path().join("img.erofs");
    let m = build_erofs(&s, &o).expect("build");

    let bytes = std::fs::read(&o).unwrap();
    let expected = sha256_hex(&bytes);
    assert_eq!(
        m.erofs_sha256, expected,
        "manifest erofs_sha256 must equal the actual sha256 of the on-disk bytes"
    );
    assert_eq!(m.erofs_sha256.len(), 64, "sha256 hex must be 64 chars");

    // Entry hashes must also be real: pick one file with known
    // contents and verify the recorded hash matches.
    let file_path = s.join("usr/bin/a");
    let file_bytes = std::fs::read(&file_path).unwrap();
    let file_expected = format!("sha256:{}", sha256_hex(&file_bytes));
    let recorded = m
        .entries
        .get(Path::new("usr/bin/a"))
        .expect("usr/bin/a entry must exist");
    assert_eq!(
        recorded, &file_expected,
        "ownership-map entry hash must be the real sha256 of file bytes"
    );
}

fn base_owning(paths: &[&str]) -> SliceManifest {
    SliceManifest {
        entries: paths
            .iter()
            .map(|p| (p.into(), "sha256:00".to_string()))
            .collect(),
        erofs_sha256: String::new(),
        erofs_size: 0,
    }
}

fn additive_finalize_err(stage: &Path, base: &SliceManifest) -> String {
    let repo = RepoIndex::new();
    let store = MapStore::default();
    let c = open(
        stage,
        SliceMode::Additive {
            base: SliceRef::from_manifest(base),
        },
        &repo,
        &store,
    )
    .unwrap();
    c.finalize().expect_err("conflict must be rejected").to_string()
}

#[test]
fn additive_symlink_over_a_base_file_is_a_conflict() {
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("add");
    std::fs::create_dir_all(stage.join("usr/bin")).unwrap();
    std::os::unix::fs::symlink("elsewhere", stage.join("usr/bin/a")).unwrap();
    let msg = additive_finalize_err(&stage, &base_owning(&["usr/bin/a"]));
    assert!(msg.contains("conflicts with base on usr/bin/a"), "got: {msg}");
    assert!(!t.path().join("add.erofs").exists());
}

#[test]
fn additive_file_over_a_base_directory_is_a_conflict() {
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("add");
    std::fs::create_dir_all(stage.join("usr")).unwrap();
    std::fs::write(stage.join("usr/bin"), b"shadow").unwrap();
    let msg = additive_finalize_err(&stage, &base_owning(&["usr/bin/a"]));
    assert!(msg.contains("conflicts with base on usr/bin"), "got: {msg}");
}

#[test]
fn additive_directory_over_a_base_symlink_is_a_conflict() {
    let t = tempfile::tempdir().unwrap();
    let stage = t.path().join("add");
    std::fs::create_dir_all(stage.join("lib/firmware")).unwrap();
    std::fs::write(stage.join("lib/firmware/x.bin"), b"fw").unwrap();
    let msg = additive_finalize_err(&stage, &base_owning(&["lib"]));
    assert!(msg.contains("conflicts with base on lib"), "got: {msg}");
}
