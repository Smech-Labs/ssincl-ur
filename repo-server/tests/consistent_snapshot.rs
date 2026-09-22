//! Consistent snapshots (docs/design/repo.md): every file a `timestamp.json`
//! pins also lands under a write-once name, a superseded chain survives its
//! supersession by `METADATA_RETENTION`, and nothing a chain pins is ever
//! rewritten.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use repo_server::{Nvr, PinSet, PublishItem, Repo, METADATA_RETENTION};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_item(name: &str, version: &str, payload: &[u8]) -> PublishItem {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let sha = sha256_hex(payload);
    let m = Manifest {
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
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let payload_path =
        std::env::temp_dir().join(format!("ur-reposrv-cs-{}-{n}.pkg-data", std::process::id()));
    std::fs::write(&payload_path, payload).unwrap();
    PublishItem {
        name: m.package.name.clone(),
        subpkg: m.package.subpkg.clone(),
        version: m.package.version.clone(),
        release: m.package.release as u64,
        arch: m.package.arch.clone(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

fn fresh_signer() -> pkg_tuf::Signer {
    let (_, priv_key) = pkg_sign::generate();
    pkg_tuf::Signer::new(priv_key).expect("tuf signer")
}

fn pins(entries: &[(&str, &str)]) -> PinSet {
    PinSet {
        current: entries
            .iter()
            .map(|(n, v)| {
                (
                    (*n).to_string(),
                    Nvr {
                        version: (*v).to_string(),
                        release: 1,
                    },
                )
            })
            .collect(),
        ..Default::default()
    }
}

fn publish(repo: &Repo, signer: &pkg_tuf::Signer, name: &str, version: &str) {
    let item = build_item(name, version, format!("{name}-{version}").as_bytes());
    repo.publish_layer(&[item], Some(&pins(&[(name, version)])), Some(signer))
        .unwrap();
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Walk a chain from `timestamp_bytes` using only write-once names, verify it
/// against the repo's root, and return every file name it pins.
fn walk_chain(meta: &Path, timestamp_bytes: &[u8]) -> Vec<String> {
    let json = |b: &[u8]| serde_json::from_slice::<serde_json::Value>(b).unwrap();
    let ts = json(timestamp_bytes);
    let snap_v = ts["signed"]["meta"]["snapshot.json"]["version"]
        .as_u64()
        .unwrap();
    let snap_name = format!("{snap_v}.snapshot.json");
    let snapshot_bytes = read(&meta.join(&snap_name));
    let targets_v = json(&snapshot_bytes)["signed"]["meta"]["targets.json"]["version"]
        .as_u64()
        .unwrap();
    let targets_name = format!("{targets_v}.targets.json");
    let targets_bytes = read(&meta.join(&targets_name));

    let root = pkg_tuf::verify_root(&read(&meta.join("1.root.json")), None).unwrap();
    let verified =
        pkg_tuf::verify_chain(&root, timestamp_bytes, &snapshot_bytes, &targets_bytes).unwrap();

    let mut names = vec![snap_name, targets_name];
    for (key, tf) in &verified.targets.targets {
        let Some(base) = key.strip_prefix("metadata/") else {
            continue;
        };
        let sha = &tf.hashes["sha256"];
        let name = format!("{sha}.{base}");
        assert_eq!(&sha256_hex(&read(&meta.join(&name))), sha, "{name}");
        names.push(name);
    }
    names
}

fn backdate(path: &Path, by: Duration) {
    let when = filetime::FileTime::from_system_time(SystemTime::now() - by);
    filetime::set_file_mtime(path, when).unwrap();
}

fn metadata_names(meta: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(meta)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn setup() -> (tempfile::TempDir, Repo, pkg_tuf::Signer, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let meta = tmp.path().join("metadata");
    (tmp, repo, fresh_signer(), meta)
}

#[test]
fn every_file_the_timestamp_pins_has_a_write_once_name() {
    let (_tmp, repo, signer, meta) = setup();
    publish(&repo, &signer, "zlib", "1.3");

    let names = walk_chain(&meta, &read(&meta.join("timestamp.json")));
    for base in ["archive.json", "current.json", "provisional_pins.json", "resolve-index"] {
        assert!(
            names.iter().any(|n| n.ends_with(&format!(".{base}"))),
            "{base} missing from {names:?}"
        );
    }
    // The legacy names carry the same bytes, for clients that predate this.
    let v = |n: &str| names.iter().find(|x| x.ends_with(n)).unwrap().clone();
    assert_eq!(
        read(&meta.join(v(".snapshot.json"))),
        read(&meta.join("snapshot.json"))
    );
    assert_eq!(
        read(&meta.join(v(".targets.json"))),
        read(&meta.join("targets.json"))
    );
}

#[test]
fn an_older_timestamp_still_resolves_after_later_rolls() {
    let (_tmp, repo, signer, meta) = setup();
    publish(&repo, &signer, "zlib", "1.3");
    let held = read(&meta.join("timestamp.json"));
    publish(&repo, &signer, "zlib", "1.3.1");
    publish(&repo, &signer, "xz", "5.6");

    let old = walk_chain(&meta, &held);
    let new = walk_chain(&meta, &read(&meta.join("timestamp.json")));
    assert_ne!(old, new);
}

#[test]
fn retract_and_sets_rolls_write_the_chain_too() {
    let (_tmp, repo, signer, meta) = setup();
    publish(&repo, &signer, "zlib", "1.3");
    publish(&repo, &signer, "zlib", "1.3.1");
    repo.retract_package_nvra(&signer, "zlib", "1.3", 1, "x86_64")
        .unwrap();
    walk_chain(&meta, &read(&meta.join("timestamp.json")));

    let sets: pkg_set::SetsJson =
        serde_json::from_str(r#"{"schema":1,"sets":{"core":{"members":["zlib"]}}}"#).unwrap();
    assert!(repo.publish_sets(&sets, &signer).unwrap());
    let names = walk_chain(&meta, &read(&meta.join("timestamp.json")));
    assert!(names.iter().any(|n| n.ends_with(".sets.json")), "{names:?}");
}

#[test]
fn a_chain_superseded_longer_than_the_window_is_pruned() {
    let (_tmp, repo, signer, meta) = setup();
    publish(&repo, &signer, "zlib", "1.3");
    let first = walk_chain(&meta, &read(&meta.join("timestamp.json")));
    publish(&repo, &signer, "zlib", "1.3.1");
    let second = walk_chain(&meta, &read(&meta.join("timestamp.json")));

    // The first chain was superseded an hour and more ago; everything else,
    // roots and legacy names included, looks just as old.
    for name in metadata_names(&meta) {
        backdate(
            &meta.join(name),
            METADATA_RETENTION + Duration::from_secs(60),
        );
    }
    publish(&repo, &signer, "xz", "5.6");
    let third = walk_chain(&meta, &read(&meta.join("timestamp.json")));

    let left = metadata_names(&meta);
    for name in first
        .iter()
        .filter(|n| !second.contains(n) && !third.contains(n))
    {
        assert!(!left.contains(name), "{name} should have been pruned");
    }
    // The second chain was superseded just now, so it is still readable.
    for name in &second {
        assert!(left.contains(name), "{name} pruned while inside the window");
    }
    for keep in [
        "1.root.json",
        "timestamp.json",
        "snapshot.json",
        "targets.json",
    ] {
        assert!(
            left.iter().any(|n| n == keep),
            "{keep} must never be pruned"
        );
    }
}

#[test]
fn a_chain_that_stayed_current_for_long_outlives_its_supersession() {
    let (_tmp, repo, signer, meta) = setup();
    publish(&repo, &signer, "zlib", "1.3");
    let first = walk_chain(&meta, &read(&meta.join("timestamp.json")));
    for name in &first {
        backdate(&meta.join(name), METADATA_RETENTION * 24);
    }

    publish(&repo, &signer, "zlib", "1.3.1");
    let left = metadata_names(&meta);
    for name in &first {
        assert!(
            left.contains(name),
            "{name} pruned the moment it was superseded"
        );
    }
}

#[test]
fn a_divergent_versioned_file_is_refused_not_overwritten() {
    let (_tmp, repo, signer, meta) = setup();
    publish(&repo, &signer, "zlib", "1.3");
    let targets: serde_json::Value =
        serde_json::from_slice(&read(&meta.join("targets.json"))).unwrap();
    let next = targets["signed"]["version"].as_u64().unwrap() + 1;
    let planted = meta.join(format!("{next}.targets.json"));
    std::fs::write(&planted, b"not this roll").unwrap();

    let item = build_item("xz", "5.6", b"xz");
    let err = repo
        .publish_layer(&[item], Some(&pins(&[("xz", "5.6")])), Some(&signer))
        .unwrap_err();
    assert!(err.to_string().contains("write-once"), "{err}");
    assert_eq!(read(&planted), b"not this roll");
}
