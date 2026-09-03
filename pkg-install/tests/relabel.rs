// A pin can move a package to an N-V-R whose payload reproduced byte for
// byte -- routine for a small `data` subpkg, and what stranded util-linux/data
// at 2.42.2-13 under a `=2.42.3` require on ur-build (2026-09-02). The
// resolver hands such a move over as an upgrade pair sharing one digest; this
// crate must rewrite the manifest without moving any bytes.

mod common;

use common::MapStore;
use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_install::{Goal, PackageSpec};
use pkg_resolve::{PackageId, RepoIndex, Selected};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn manifest_at(version: &str, release: u32, abs_path: &str, content: &[u8]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "hello".into(),
            subpkg: "data".into(),
            version: version.into(),
            release,
            arch: "noarch".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License { spdx: "MIT".into(), files: vec![] },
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
    let staging = tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

fn installed_version(state_root: &std::path::Path) -> String {
    let text = std::fs::read_to_string(state_root.join("installed/hello/data/manifest.toml"))
        .expect("installed manifest");
    let v = text
        .lines()
        .find_map(|l| l.strip_prefix("version = "))
        .expect("version line");
    let r = text
        .lines()
        .find_map(|l| l.strip_prefix("release = "))
        .expect("release line");
    format!("{}-{}", v.trim().trim_matches('"'), r.trim())
}

#[test]
fn a_same_digest_upgrade_relabels_without_touching_the_payload() {
    let state_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let path = "/usr/share/hello/greeting";
    let content = b"hello\n";

    let (old, payload_bytes) = build_payload(manifest_at("1.0.0", 13, path, content), path, content);
    // The bump reproduced the payload exactly: same outer sha, same size.
    let mut new = manifest_at("1.0.1", 1, path, content);
    new.payload = old.payload.clone();

    // Install the old one for real.
    let store = MapStore::new();
    store.insert(old.payload.sha256.clone(), payload_bytes);
    let install_repo = RepoIndex::from_manifests([old.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &install_repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "data",
        )))])
        .unwrap();
    engine.apply(plan).unwrap();
    assert_eq!(installed_version(state_root.path()), "1.0.0-13");

    // Now converge onto the new label. `old` is listed first so a lookup that
    // keys on the digest alone would answer with the stale label.
    let converge_repo = RepoIndex::from_manifests([old.clone(), new.clone()]);
    // Empty store: any attempt to fetch a payload is a hard failure.
    let empty_store = MapStore::new();
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &converge_repo,
        &empty_store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();

    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&new))])
        .unwrap();

    assert_eq!(plan.closure.upgrade.len(), 1, "expected one relabel: {:?}", plan.closure);
    let (from, to) = &plan.closure.upgrade[0];
    assert_eq!(from.digest, to.digest);
    assert_eq!(to.nvr(), "1.0.1-1");
    assert!(plan.fetches.is_empty(), "a relabel fetches nothing");
    assert_eq!(plan.estimated_disk, 0, "a relabel costs no disk");
    assert!(plan.gc_checks.is_empty(), "nothing is being removed");

    let result = engine.apply(plan).unwrap();

    // The label moved.
    assert_eq!(installed_version(state_root.path()), "1.0.1-1");
    assert_eq!(result.installed.len(), 1);
    // The file is untouched -- never unlinked, never re-extracted.
    let on_disk = rootfs.path().join(path.trim_start_matches('/'));
    assert_eq!(std::fs::read(&on_disk).unwrap(), content);
}

// The no-op stays a no-op: same bytes under the same label is nothing to do.
#[test]
fn converging_onto_the_installed_label_plans_nothing() {
    let state_root = tempdir().unwrap();
    let rootfs = tempdir().unwrap();
    let proc_dir = tempdir().unwrap();
    let path = "/usr/share/hello/greeting";
    let content = b"hello\n";

    let (m, payload_bytes) = build_payload(manifest_at("1.0.0", 13, path, content), path, content);
    let store = MapStore::new();
    store.insert(m.payload.sha256.clone(), payload_bytes);
    let repo = RepoIndex::from_manifests([m.clone()]);
    let mut engine = pkg_install::Engine::open_with(
        state_root.path(),
        &repo,
        &store,
        rootfs.path().to_path_buf(),
        proc_dir.path().to_path_buf(),
    )
    .unwrap();
    let plan = engine
        .plan(&[Goal::Install(PackageSpec::any(PackageId::new(
            "hello", "data",
        )))])
        .unwrap();
    engine.apply(plan).unwrap();

    let plan = engine
        .plan(&[Goal::Converge(Selected::from_manifest(&m))])
        .unwrap();
    assert!(plan.closure.upgrade.is_empty(), "{:?}", plan.closure);
    assert!(plan.closure.install.is_empty());
    assert!(plan.fetches.is_empty());
}
