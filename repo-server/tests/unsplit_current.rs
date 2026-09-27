//! A repo whose archive is split out but whose current set is still the
//! `pkgs/` entries of `targets.json`: no `current.json`, no pins file. That is
//! Buildroot-1.5 on the live host, and every roll it next takes must keep its
//! current set.

use std::collections::BTreeMap;
use std::path::Path;

use pkg_tuf::{Signed, Signer, Snapshot, Targets, Timestamp};
use repo_server::{Repo, ARCHIVE_FILE, CURRENT_FILE, PROVISIONAL_PINS_FILE};

mod common;

struct Fx {
    tmp: tempfile::TempDir,
    repo: Repo,
    signer: Signer,
}

impl Fx {
    fn meta(&self, f: &str) -> Vec<u8> {
        std::fs::read(self.repo.root().join("metadata").join(f)).unwrap()
    }

    fn targets(&self) -> Targets {
        Signed::<Targets>::parse(&self.meta("targets.json")).unwrap().signed
    }

    /// The current set as every reader resolves it.
    fn current(&self) -> BTreeMap<String, serde_json::Value> {
        let bytes = std::fs::read(self.repo.root().join(CURRENT_FILE)).ok();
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

/// Publish two builds the current way, then put the current set back into
/// targets.json and drop current.json and the pins, re-signing the chain.
fn unsplit() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Buildroot-1.5");
    std::fs::create_dir_all(&root).unwrap();
    let repo = Repo::open(&root).unwrap();
    let signer = common::fresh_signer();
    let items = ["1.5.6", "1.5.7"]
        .map(|v| common::build_item(tmp.path(), "zstd", "lib", v, format!("zstd-{v}").as_bytes()));
    repo.publish_layer(&items, Some(&common::pins(&[("zstd", "1.5.7")])), Some(&signer))
        .unwrap();

    let meta = root.join("metadata");
    let mut targets = Signed::<Targets>::parse(&std::fs::read(meta.join("targets.json")).unwrap())
        .unwrap()
        .signed;
    let current = pkg_tuf::parse_target_map(&std::fs::read(root.join(CURRENT_FILE)).unwrap()).unwrap();
    targets.targets.extend(current);
    for f in [CURRENT_FILE, PROVISIONAL_PINS_FILE] {
        targets.targets.remove(f);
        std::fs::remove_file(root.join(f)).unwrap();
    }
    reseal(&meta, &signer, targets);
    Fx { tmp, repo, signer }
}

fn reseal(meta: &Path, signer: &Signer, mut targets: Targets) {
    let pin = |bytes: &[u8]| {
        Some(
            [("sha256".to_string(), common::sha256_hex(bytes))]
                .into_iter()
                .collect(),
        )
    };
    targets.version += 1;
    let t = signer.sign_role(targets).unwrap();
    let tb = t.to_json_bytes().unwrap();
    std::fs::write(meta.join("targets.json"), &tb).unwrap();
    std::fs::write(meta.join(format!("{}.targets.json", t.signed.version)), &tb).unwrap();

    let mut snap = Signed::<Snapshot>::parse(&std::fs::read(meta.join("snapshot.json")).unwrap())
        .unwrap()
        .signed;
    snap.version += 1;
    let m = snap.meta.get_mut("targets.json").unwrap();
    m.version = t.signed.version;
    m.length = Some(tb.len() as u64);
    m.hashes = pin(&tb);
    let s = signer.sign_role(snap).unwrap();
    let sb = s.to_json_bytes().unwrap();
    std::fs::write(meta.join("snapshot.json"), &sb).unwrap();
    std::fs::write(meta.join(format!("{}.snapshot.json", s.signed.version)), &sb).unwrap();

    let mut ts = Signed::<Timestamp>::parse(&std::fs::read(meta.join("timestamp.json")).unwrap())
        .unwrap()
        .signed;
    ts.version += 1;
    let m = ts.meta.get_mut("snapshot.json").unwrap();
    m.version = s.signed.version;
    m.length = Some(sb.len() as u64);
    m.hashes = pin(&sb);
    let signed_ts = signer.sign_role(ts).unwrap();
    std::fs::write(meta.join("timestamp.json"), signed_ts.to_json_bytes().unwrap()).unwrap();
}

#[test]
fn the_fixture_is_the_live_shape() {
    let f = unsplit();
    let t = f.targets();
    assert!(t.targets.contains_key(ARCHIVE_FILE));
    assert!(!t.targets.contains_key(CURRENT_FILE));
    assert!(!f.repo.root().join(PROVISIONAL_PINS_FILE).exists());
    assert_eq!(f.current().len(), 1, "the pinned 1.5.7 only");
    f.verify_chain();
}

// No pins file anywhere: rebuilding the set from an empty pin map would sign
// an empty repo.
#[test]
fn a_pins_less_roll_keeps_the_current_set_and_moves_it_to_current_json() {
    let f = unsplit();
    let before = f.current();

    assert!(f.repo.publish_sets(&pkg_set::SetsJson::default(), &f.signer).unwrap());
    assert_eq!(f.current(), before);
    assert!(
        !f.targets().targets.keys().any(|k| k.starts_with("pkgs/")),
        "the roll moves the set out of targets.json"
    );
    f.verify_chain();
}

#[test]
fn a_pins_file_that_does_not_parse_fails_the_roll() {
    let f = unsplit();
    std::fs::write(f.repo.root().join(PROVISIONAL_PINS_FILE), b"{\"pins\":").unwrap();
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
    let f = unsplit();
    let archive = f.repo.root().join(ARCHIVE_FILE);
    for bad in [&br#"{"schema":1}"#[..], br#"{"schema":2,"targets":{}}"#] {
        std::fs::write(&archive, bad).unwrap();
        let item = common::build_item(f.tmp.path(), "zstd", "lib", "1.5.8", b"zstd-1.5.8");
        let err = f
            .repo
            .publish_layer(&[item], None, Some(&f.signer))
            .unwrap_err();
        assert!(matches!(err, repo_server::Error::TufFormat { .. }), "{err:?}");
        assert_eq!(std::fs::read(&archive).unwrap(), bad);
    }
}

// Retract matches archive.json, which this shape already has.
#[test]
fn retract_works_on_the_live_shape() {
    let f = unsplit();
    f.repo
        .retract_package_nvra(&f.signer, "zstd", "1.5.7", 1, "x86_64")
        .unwrap();
    assert!(f.current().is_empty());
    f.verify_chain();
}
