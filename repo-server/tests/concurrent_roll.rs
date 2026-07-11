//! Regression test for the lost-update race in the TUF metadata
//! roll. Many jobs publishing distinct packages to the same repo
//! concurrently must all survive in the final signed
//! `targets.json`; a missing entry means one roll clobbered
//! another's read-modify-write window.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use repo_server::{PublishItem, PublishOutcome, Repo};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_item(name: &str, payload: &[u8]) -> PublishItem {
    let sha = sha256_hex(payload);
    let m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: sha.clone(),
            size: payload.len() as u64,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: Vec::new(),
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: format!("/usr/share/{name}/marker"),
            mode: 0o644,
            sha256: "11".repeat(32),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    };
    PublishItem {
        name: m.package.name.clone(),
        subpkg: m.package.subpkg.clone(),
        version: m.package.version.clone(),
        release: m.package.release as u64,
        arch: m.package.arch.clone(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path: write_temp_payload(payload),
    }
}

fn write_temp_payload(payload: &[u8]) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "urlinux-reposrv-roll-{}-{n}.pkg-data",
        std::process::id()
    ));
    std::fs::write(&p, payload).unwrap();
    p
}

// Under the current/archive split, unpinned pkg-meta publishes land in the
// history index (archive.json), not the current targets.json. This test proves
// the roll lock loses no concurrent publish, so it reads the archive keys.
fn target_keys(root: &Path) -> Vec<String> {
    let bytes = std::fs::read(root.join("metadata/archive.json")).expect("archive.json");
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("parse archive.json");
    v["targets"]
        .as_object()
        .expect("archive targets map")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn concurrent_publishes_to_one_repo_do_not_lose_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    std::fs::create_dir_all(&root).unwrap();

    // One shared signing key across all jobs (single stage repo).
    let (_, priv_key) = pkg_sign::generate();
    let signer = Arc::new(pkg_tuf::Signer::new(priv_key).expect("tuf signer"));

    let n = 16;
    let handles: Vec<_> = (0..n)
        .map(|i| {
            let root = root.clone();
            let signer = Arc::clone(&signer);
            thread::spawn(move || {
                let item = build_item(&format!("pkg{i:02}"), format!("payload-{i}").as_bytes());
                let repo = Repo::open(&root).expect("open");
                match repo.publish_layer(&[item], None, Some(signer.as_ref())).unwrap() {
                    PublishOutcome::Committed { artefacts } => assert_eq!(artefacts, 1),
                    other => panic!("unexpected outcome: {other:?}"),
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let keys = target_keys(&root);
    let by_pkg: BTreeMap<&str, ()> = keys
        .iter()
        .filter_map(|k| k.strip_prefix("pkgs/"))
        .filter_map(|k| k.split('/').next())
        .map(|p| (p, ()))
        .collect();
    assert_eq!(
        by_pkg.len(),
        n,
        "every concurrent publish must survive in targets.json; got keys: {keys:?}"
    );
}
