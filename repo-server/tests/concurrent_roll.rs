//! Regression test for the lost-update race in the TUF metadata
//! roll. Many jobs publishing distinct packages to the same repo
//! concurrently must all survive in the final signed
//! `targets.json`; a missing entry means one roll clobbered
//! another's read-modify-write window.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::thread;

use repo_server::{PublishOutcome, Repo};

mod common;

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
                let payload = format!("payload-{i}");
                let name = format!("pkg{i:02}");
                let item = common::build_item(&root, &name, "bin", "1.0", payload.as_bytes());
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
