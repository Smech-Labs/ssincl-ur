//! metadata/sets.json emission via Repo::publish_sets: written as a
//! hash-pinned target in the signed targets.json, idempotent by content,
//! preserved across later rolls, and guarded by signer enrollment.
//! See docs/design/repo.md "`sets.json`" and docs/design/package-sets.md.

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_set::SetsJson;
use pkg_tuf::Signer;
use repo_server::{PublishItem, Repo, SETS_FILE};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fresh_signer() -> Signer {
    let (_, priv_key) = pkg_sign::generate();
    Signer::new(priv_key).expect("tuf signer")
}

fn sets(defs: &[&str]) -> SetsJson {
    SetsJson::from_defs(defs.iter().map(|d| pkg_set::parse_set_toml(d).unwrap()))
}

fn read_json(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn targets_doc(root: &std::path::Path) -> serde_json::Value {
    read_json(&root.join("metadata/targets.json"))
}

fn sets_target_sha(targets: &serde_json::Value) -> Option<String> {
    targets["signed"]["targets"][SETS_FILE]["hashes"]["sha256"]
        .as_str()
        .map(str::to_string)
}

fn build_item(name: &str, payload: &[u8]) -> PublishItem {
    let sha = sha256_hex(payload);
    let m = Manifest {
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
    let manifest_bytes = pkg_format::canonical_bytes(&m);
    let payload_path = std::env::temp_dir().join(format!("sets-test-{name}-{sha}.payload"));
    std::fs::write(&payload_path, payload).unwrap();
    PublishItem {
        name: name.into(),
        subpkg: "bin".into(),
        version: "1.0.0".into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha,
        payload_path,
        manifest_bytes,
    }
}

#[test]
fn publish_sets_writes_a_signed_target() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    let doc = sets(&[
        "[set]\nname = \"dev\"\ndescription = \"compilers\"\nmembers = [\"gcc\", \"+base\"]\n",
        "[set]\nname = \"base\"\nmembers = [\"bash\"]\n",
    ]);
    assert!(repo.publish_sets(&doc, &signer).unwrap());

    // File on disk carries the schema envelope + the sets.
    let on_disk = read_json(&tmp.path().join(SETS_FILE));
    assert_eq!(on_disk["schema"].as_u64(), Some(1));
    assert_eq!(on_disk["sets"]["dev"]["description"].as_str(), Some("compilers"));
    let members: Vec<&str> = on_disk["sets"]["dev"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(members, vec!["gcc", "+base"]);

    // targets.json hash-pins it, and the hash matches the file bytes.
    let bytes = std::fs::read(tmp.path().join(SETS_FILE)).unwrap();
    let targets = targets_doc(tmp.path());
    assert_eq!(sets_target_sha(&targets), Some(sha256_hex(&bytes)));

    // The snapshot chain points at the freshly signed targets.
    let meta = tmp.path().join("metadata");
    let targets_bytes = std::fs::read(meta.join("targets.json")).unwrap();
    let snapshot = read_json(&meta.join("snapshot.json"));
    assert_eq!(
        snapshot["signed"]["meta"]["targets.json"]["hashes"]["sha256"].as_str(),
        Some(sha256_hex(&targets_bytes).as_str())
    );

    // On-disk bytes round-trip back to the same set membership (the schema
    // envelope key is ignored by the typed reader).
    let parsed = SetsJson::from_json(&String::from_utf8(bytes).unwrap()).unwrap();
    assert_eq!(parsed.sets["dev"].members, vec!["gcc", "+base"]);
}

#[test]
fn publish_sets_is_idempotent_by_content() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    let doc = sets(&["[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n"]);

    assert!(repo.publish_sets(&doc, &signer).unwrap());
    let v1 = targets_doc(tmp.path())["signed"]["version"].as_u64();

    // Same content -> no-op, no re-roll, targets version unchanged.
    assert!(!repo.publish_sets(&doc, &signer).unwrap());
    let v2 = targets_doc(tmp.path())["signed"]["version"].as_u64();
    assert_eq!(v1, v2);
}

#[test]
fn changing_sets_re_rolls_with_new_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    assert!(repo
        .publish_sets(&sets(&["[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n"]), &signer)
        .unwrap());
    let sha_a = sets_target_sha(&targets_doc(tmp.path())).unwrap();

    assert!(repo
        .publish_sets(
            &sets(&["[set]\nname = \"dev\"\nmembers = [\"gcc\", \"make\"]\n"]),
            &signer
        )
        .unwrap());
    let sha_b = sets_target_sha(&targets_doc(tmp.path())).unwrap();

    assert_ne!(sha_a, sha_b);
}

#[test]
fn sets_target_survives_a_later_pkgmeta_roll() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();

    repo.publish_sets(&sets(&["[set]\nname = \"dev\"\nmembers = [\"gcc\"]\n"]), &signer)
        .unwrap();
    let sha_before = sets_target_sha(&targets_doc(tmp.path())).unwrap();

    // A later pkg-meta publish rolls targets.json without restating sets.
    repo.publish_layer(&[build_item("zlib", b"zp")], None, Some(&signer))
        .unwrap();

    // The sets target is preserved (re-hashed from the untouched file).
    let sha_after = sets_target_sha(&targets_doc(tmp.path())).unwrap();
    assert_eq!(sha_before, sha_after);
    assert!(tmp.path().join(SETS_FILE).exists());
}

#[test]
fn refuses_unenrolled_signer() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let publisher = fresh_signer();
    // Establish metadata enrolled to `publisher`.
    repo.publish_sets(&sets(&["[set]\nname = \"a\"\nmembers = [\"x\"]\n"]), &publisher)
        .unwrap();

    // A different key must not be able to roll a set change.
    let stranger = fresh_signer();
    let err = repo
        .publish_sets(&sets(&["[set]\nname = \"a\"\nmembers = [\"y\"]\n"]), &stranger)
        .unwrap_err();
    assert!(
        matches!(err, repo_server::Error::SignerNotEnrolled { .. }),
        "expected SignerNotEnrolled, got {err:?}"
    );
}

// publish_sets writes sets.json before it rolls, so after a failed roll the
// file already matches; a retry must still roll, or the new sets stay unpinned.
#[test]
fn a_retry_after_a_failed_roll_pins_the_sets() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    repo.publish_sets(&sets(&["[set]\nname = \"a\"\nmembers = [\"x\"]\n"]), &signer)
        .unwrap();

    let next = targets_doc(tmp.path())["signed"]["version"].as_u64().unwrap() + 1;
    let planted = tmp.path().join(format!("metadata/{next}.targets.json"));
    std::fs::write(&planted, b"not this roll").unwrap();
    let changed = sets(&["[set]\nname = \"a\"\nmembers = [\"y\"]\n"]);
    repo.publish_sets(&changed, &signer).unwrap_err();
    std::fs::remove_file(&planted).unwrap();

    assert!(repo.publish_sets(&changed, &signer).unwrap(), "the retry did not roll");
    let on_disk = std::fs::read(tmp.path().join(SETS_FILE)).unwrap();
    assert_eq!(sets_target_sha(&targets_doc(tmp.path())).unwrap(), sha256_hex(&on_disk));
}
