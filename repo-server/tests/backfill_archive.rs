//! `Repo::backfill_archive` against a repo put back into the pre-split
//! shape: every pkg-meta in `targets.json`, no `archive.json` pinned. That
//! is Buildroot-1.5 on the live host, the last repo in that shape.

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use pkg_tuf::{Signed, Signer, Snapshot, Targets, Timestamp};
use repo_server::{ARCHIVE_FILE, Nvr, PinSet, PublishItem, Repo};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fresh_signer() -> Signer {
    let (_, priv_key) = pkg_sign::generate();
    Signer::new(priv_key).expect("tuf signer")
}

fn build_item(dir: &Path, version: &str) -> PublishItem {
    let payload = format!("zstd-{version}").into_bytes();
    let sha = sha256_hex(&payload);
    let m = Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: "zstd".into(),
            subpkg: "lib".into(),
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
            spdx: "BSD-3-Clause".into(),
            files: Vec::new(),
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: "/usr/lib/libzstd.so.1".into(),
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
    let payload_path = dir.join(format!("zstd-{version}.pkg-data"));
    std::fs::write(&payload_path, &payload).unwrap();
    PublishItem {
        name: "zstd".into(),
        subpkg: "lib".into(),
        version: version.into(),
        release: 1,
        arch: "x86_64".into(),
        claimed_sha256: sha,
        manifest_bytes: pkg_format::canonical_bytes(&m),
        payload_path,
    }
}

const OLD: &str = "pkgs/zstd/lib/1.5.6/1/x86_64/pkg-meta";
const NEW: &str = "pkgs/zstd/lib/1.5.7/1/x86_64/pkg-meta";

struct Fx {
    _tmp: tempfile::TempDir,
    repo: Repo,
    signer: Signer,
}

impl Fx {
    fn meta(&self, f: &str) -> Vec<u8> {
        std::fs::read(self.repo.root().join("metadata").join(f)).unwrap()
    }

    fn targets(&self) -> Targets {
        Signed::<Targets>::parse(&self.meta("targets.json"))
            .unwrap()
            .signed
    }

    /// The pkg-meta entries `targets.json` itself carries. Zero after the
    /// migration: the set moved to current.json.
    fn pkgs(&self) -> BTreeMap<String, serde_json::Value> {
        self.targets()
            .targets
            .into_iter()
            .filter(|(k, _)| k.starts_with("pkgs/"))
            .map(|(k, tf)| (k, serde_json::to_value(tf).unwrap()))
            .collect()
    }

    /// The current set as every reader resolves it: current.json when the repo
    /// publishes one, else the pkgs/ entries in targets.json.
    fn current(&self) -> BTreeMap<String, serde_json::Value> {
        let bytes = std::fs::read(self.repo.root().join(repo_server::CURRENT_FILE)).ok();
        pkg_tuf::current_set(&self.targets(), bytes.as_deref())
            .unwrap()
            .into_iter()
            .map(|(k, tf)| (k, serde_json::to_value(tf).unwrap()))
            .collect()
    }

    fn verify_chain(&self) {
        let root = pkg_tuf::verify_root(&self.meta("1.root.json"), None).unwrap();
        pkg_tuf::verify_chain(
            &root,
            &self.meta("timestamp.json"),
            &self.meta("snapshot.json"),
            &self.meta("targets.json"),
        )
        .expect("chain verifies");
    }
}

/// Publish two builds the split way, then undo the split: fold archive.json
/// back into targets.json, drop its pin and the file, and re-sign the chain.
fn pre_split() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Buildroot-1.5");
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let signer = fresh_signer();
    let items = [
        build_item(tmp.path(), "1.5.6"),
        build_item(tmp.path(), "1.5.7"),
    ];
    let pins = PinSet {
        current: [(
            "zstd".to_string(),
            Nvr {
                version: "1.5.7".into(),
                release: 1,
            },
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    repo.publish_layer(&items, Some(&pins), Some(&signer))
        .unwrap();

    let meta = root.join("metadata");
    let archive: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join(ARCHIVE_FILE)).unwrap()).unwrap();
    let mut targets = Signed::<Targets>::parse(&std::fs::read(meta.join("targets.json")).unwrap())
        .unwrap()
        .signed;
    for (k, tf) in archive["targets"].as_object().unwrap() {
        targets
            .targets
            .insert(k.clone(), serde_json::from_value(tf.clone()).unwrap());
    }
    targets.targets.remove(ARCHIVE_FILE);
    std::fs::remove_file(root.join(ARCHIVE_FILE)).unwrap();
    // current.json goes too, or this is not a pre-split repo -- publishing
    // wrote one, and a repo that has it answers from it rather than from the
    // targets.json entries this fixture exists to put back.
    targets.targets.remove(repo_server::CURRENT_FILE);
    std::fs::remove_file(root.join(repo_server::CURRENT_FILE)).unwrap();
    reseal(&meta, &signer, targets);

    Fx {
        _tmp: tmp,
        repo,
        signer,
    }
}

fn reseal(meta: &Path, signer: &Signer, mut targets: Targets) {
    targets.version += 1;
    let t = signer.sign_role(targets).unwrap();
    let tb = t.to_json_bytes().unwrap();
    std::fs::write(meta.join("targets.json"), &tb).unwrap();

    let mut snap = Signed::<Snapshot>::parse(&std::fs::read(meta.join("snapshot.json")).unwrap())
        .unwrap()
        .signed;
    snap.version += 1;
    let m = snap.meta.get_mut("targets.json").unwrap();
    m.version = t.signed.version;
    m.length = Some(tb.len() as u64);
    m.hashes = Some(
        [("sha256".to_string(), sha256_hex(&tb))]
            .into_iter()
            .collect(),
    );
    let s = signer.sign_role(snap).unwrap();
    let sb = s.to_json_bytes().unwrap();
    std::fs::write(meta.join("snapshot.json"), &sb).unwrap();

    let mut ts = Signed::<Timestamp>::parse(&std::fs::read(meta.join("timestamp.json")).unwrap())
        .unwrap()
        .signed;
    ts.version += 1;
    let m = ts.meta.get_mut("snapshot.json").unwrap();
    m.version = s.signed.version;
    m.length = Some(sb.len() as u64);
    m.hashes = Some(
        [("sha256".to_string(), sha256_hex(&sb))]
            .into_iter()
            .collect(),
    );
    let signed_ts = signer.sign_role(ts).unwrap();
    std::fs::write(
        meta.join("timestamp.json"),
        signed_ts.to_json_bytes().unwrap(),
    )
    .unwrap();
}

#[test]
fn the_fixture_is_the_pre_split_shape() {
    let f = pre_split();
    assert_eq!(
        f.pkgs().keys().cloned().collect::<Vec<_>>(),
        vec![OLD.to_string(), NEW.to_string()]
    );
    assert!(!f.repo.root().join(ARCHIVE_FILE).exists());
    f.verify_chain();
}

#[test]
fn a_dry_run_counts_and_writes_nothing() {
    let f = pre_split();
    let before = f.meta("targets.json");
    let out = f.repo.backfill_archive(&f.signer, true).unwrap();
    assert_eq!(out.archived, 2);
    assert!(!out.already_split);
    assert!(!out.rolled);
    assert_eq!(f.meta("targets.json"), before);
    assert!(!f.repo.root().join(ARCHIVE_FILE).exists());
}

/// The point of the migration: every reader of the current set sees the same
/// pkg-meta entries after it as before, and the archive is exactly those.
///
/// Where they are read from changed -- they move out of targets.json into
/// current.json, which is where every reader now looks -- so this asserts over
/// the resolved set rather than over one file. That targets.json itself is
/// left carrying none of them is the whole saving, and is asserted separately.
#[test]
fn commit_writes_the_archive_and_moves_the_current_set_to_current_json() {
    let f = pre_split();
    let before = f.current();
    assert_eq!(f.pkgs(), before, "a pre-split repo answers from targets.json");

    let out = f.repo.backfill_archive(&f.signer, false).unwrap();
    assert_eq!(out.archived, 2);
    assert!(out.rolled);

    assert_eq!(f.current(), before, "the current set a reader resolves changed");
    assert!(
        f.pkgs().is_empty(),
        "targets.json must stop carrying the set: {:?}",
        f.pkgs()
    );
    let archive_bytes = f.meta("archive.json");
    let archive: serde_json::Value = serde_json::from_slice(&archive_bytes).unwrap();
    let archived: BTreeMap<String, serde_json::Value> = archive["targets"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(archived, before);

    let pin = f
        .targets()
        .targets
        .remove(ARCHIVE_FILE)
        .expect("archive pinned");
    assert_eq!(pin.length, archive_bytes.len() as u64);
    assert_eq!(pin.hashes["sha256"], sha256_hex(&archive_bytes));
    f.verify_chain();
}

#[test]
fn a_second_run_is_a_no_op() {
    let f = pre_split();
    f.repo.backfill_archive(&f.signer, false).unwrap();
    let before = f.meta("targets.json");
    let again = f.repo.backfill_archive(&f.signer, false).unwrap();
    assert!(again.already_split);
    assert!(!again.rolled);
    assert_eq!(f.meta("targets.json"), before);
}

#[test]
fn a_split_repo_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = Repo::open(tmp.path()).unwrap();
    let signer = fresh_signer();
    repo.publish_layer(&[build_item(tmp.path(), "1.5.7")], None, Some(&signer))
        .unwrap();
    let out = repo.backfill_archive(&signer, false).unwrap();
    assert!(out.already_split);
    assert!(!out.rolled);
}

#[test]
fn an_archive_left_unpinned_by_an_interrupted_run_is_redone() {
    let f = pre_split();
    std::fs::write(f.repo.root().join(ARCHIVE_FILE), b"half a run").unwrap();
    let out = f.repo.backfill_archive(&f.signer, false).unwrap();
    assert!(out.rolled);
    let archive: serde_json::Value = serde_json::from_slice(&f.meta("archive.json")).unwrap();
    assert_eq!(archive["targets"].as_object().unwrap().len(), 2);
    f.verify_chain();
}

#[test]
fn refuses_an_unenrolled_signer_and_writes_nothing() {
    let f = pre_split();
    let before = f.meta("targets.json");
    let err = f.repo.backfill_archive(&fresh_signer(), false).unwrap_err();
    assert!(
        matches!(err, repo_server::Error::SignerNotEnrolled { .. }),
        "expected SignerNotEnrolled, got {err:?}"
    );
    assert_eq!(f.meta("targets.json"), before);
    assert!(!f.repo.root().join(ARCHIVE_FILE).exists());
}

/// Why the migration exists: retract matches only archive.json, so a
/// pre-split repo cannot retract a build until the archive is there.
#[test]
fn retract_matches_nothing_before_the_backfill_and_works_after_it() {
    let f = pre_split();
    let err = f
        .repo
        .retract_package_nvra(&f.signer, "zstd", "1.5.6", 1, "x86_64")
        .unwrap_err();
    assert!(
        matches!(err, repo_server::Error::RetractNoMatch { .. }),
        "{err:?}"
    );

    f.repo.backfill_archive(&f.signer, false).unwrap();
    let out = f
        .repo
        .retract_package_nvra(&f.signer, "zstd", "1.5.6", 1, "x86_64")
        .unwrap();
    assert_eq!(out.removed_target_keys, vec![OLD.to_string()]);
    // The retraction has to leave the set a reader resolves, which the
    // migration moved into current.json; targets.json carries none of it.
    assert_eq!(
        f.current().keys().cloned().collect::<Vec<_>>(),
        vec![NEW.to_string()]
    );
    assert!(f.pkgs().is_empty(), "targets.json still carries the set");
    let archive: serde_json::Value = serde_json::from_slice(&f.meta("archive.json")).unwrap();
    assert!(archive["targets"].get(OLD).is_none());
    f.verify_chain();
}

/// Drop the pins file and its target, as on the live Buildroot-1.5.
fn without_pins(f: &Fx) {
    let meta = f.repo.root().join("metadata");
    let mut targets = f.targets();
    targets.targets.remove(repo_server::PROVISIONAL_PINS_FILE);
    std::fs::remove_file(f.repo.root().join(repo_server::PROVISIONAL_PINS_FILE)).unwrap();
    reseal(&meta, &f.signer, targets);
}

// A backfilled repo has no pins, so its current set is only what the backfill
// moved to current.json; a later pins-less roll must carry it, not empty it.
#[test]
fn a_pins_less_roll_after_the_backfill_keeps_the_current_set() {
    let f = pre_split();
    without_pins(&f);
    f.repo.backfill_archive(&f.signer, false).unwrap();
    let backfilled = f.current();
    assert_eq!(backfilled.len(), 2);

    let sets = pkg_set::SetsJson::default();
    assert!(f.repo.publish_sets(&sets, &f.signer).unwrap());
    assert_eq!(f.current(), backfilled);
    f.verify_chain();
}

#[test]
fn a_pins_file_that_does_not_parse_fails_the_roll() {
    let f = pre_split();
    f.repo.backfill_archive(&f.signer, false).unwrap();
    std::fs::write(f.repo.root().join(repo_server::PROVISIONAL_PINS_FILE), b"{\"pins\":").unwrap();
    let before = f.meta("targets.json");

    let err = f
        .repo
        .publish_sets(&pkg_set::SetsJson::default(), &f.signer)
        .unwrap_err();
    assert!(matches!(err, repo_server::Error::TufFormat { .. }), "{err:?}");
    assert_eq!(f.meta("targets.json"), before);
}

// A missing "targets" key used to read as an empty history, which the next
// roll then signed.
#[test]
fn an_archive_a_client_would_refuse_fails_the_roll() {
    let f = pre_split();
    f.repo.backfill_archive(&f.signer, false).unwrap();
    let archive = f.repo.root().join(ARCHIVE_FILE);
    for bad in [&br#"{"schema":1}"#[..], br#"{"schema":2,"targets":{}}"#] {
        std::fs::write(&archive, bad).unwrap();
        let item = build_item(f._tmp.path(), "1.5.8");
        let err = f
            .repo
            .publish_layer(&[item], None, Some(&f.signer))
            .unwrap_err();
        assert!(matches!(err, repo_server::Error::TufFormat { .. }), "{err:?}");
        assert_eq!(std::fs::read(&archive).unwrap(), bad);
    }
}
