// A reader racing a writer must see exactly a committed state, never a
// mix, and must not fail because a manifest moved under its walk.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{manifest, regular};
use pkg_state::PackageId;

const COMMITS: usize = 400;

#[test]
fn open_readonly_never_sees_a_torn_swap() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let a = manifest("a", "bin", vec![regular("/usr/bin/a")]);
    let z = manifest("z", "bin", vec![regular("/usr/bin/z")]);
    {
        let mut state = pkg_state::open(&root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(a.clone()).unwrap();
        txn.commit().unwrap();
    }

    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let root = root.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            let mut state = pkg_state::open(&root).unwrap();
            let (mut have, mut want) = (a, z);
            for _ in 0..COMMITS {
                let mut txn = state.begin_transaction().unwrap();
                txn.remove(&PackageId::from_manifest(&have)).unwrap();
                txn.add(want.clone()).unwrap();
                txn.commit().unwrap();
                std::mem::swap(&mut have, &mut want);
            }
            done.store(true, Ordering::Release);
        })
    };

    let only = |n: &str| BTreeSet::from([PackageId::new(n, "bin")]);
    let (just_a, just_z) = (only("a"), only("z"));
    let mut reads = 0;
    while !done.load(Ordering::Acquire) {
        // Back-to-back commits under a loaded host can outlast every retry;
        // that refusal is the designed answer, a torn view is not.
        let s = match pkg_state::open_readonly(&root) {
            Err(pkg_state::Error::Io { source, .. })
                if source.kind() == std::io::ErrorKind::ResourceBusy =>
            {
                continue;
            }
            r => r.expect("a racing read must not fail"),
        };
        let ids: BTreeSet<PackageId> = s.list().map(|(id, _)| id.clone()).collect();
        assert!(ids == just_a || ids == just_z, "torn read: {ids:?}");
        reads += 1;
    }
    writer.join().unwrap();
    assert!(reads > 0);
}

// History readers take no lock, so a commit settling its record into
// history/ or a prune deleting old ones can move a file they listed.
#[test]
fn history_readers_never_fail_or_lose_a_snapshot_to_a_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let a = manifest("a", "bin", vec![regular("/usr/bin/a")]);
    let z = manifest("z", "bin", vec![regular("/usr/bin/z")]);
    {
        let mut state = pkg_state::open(&root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        txn.add(a.clone()).unwrap();
        txn.commit().unwrap();
    }

    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let root = root.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            let mut state = pkg_state::open(&root).unwrap();
            let (mut have, mut want) = (a, z);
            let keep = pkg_state::Retention {
                keep_records: 5,
                keep_snapshots: 2,
            };
            for i in 0..COMMITS {
                let mut txn = state.begin_transaction().unwrap();
                txn.remove(&PackageId::from_manifest(&have)).unwrap();
                txn.add(want.clone()).unwrap();
                txn.commit().unwrap();
                std::mem::swap(&mut have, &mut want);
                if i % 10 == 0 {
                    state.prune_history(keep).unwrap();
                }
            }
            done.store(true, Ordering::Release);
        })
    };

    let reader = pkg_state::open_readonly(&root).unwrap();
    loop {
        let finished = done.load(Ordering::Acquire);
        let h = reader.history().expect("history() must not fail");
        let newest = h.newest().expect("a record exists").seq;
        assert!(h.has_snapshot(newest), "newest record #{newest} has no snapshot");
        h.snapshot(newest).expect("its snapshot reads");
        reader.records_since(0).expect("records_since must not fail");
        if finished {
            break;
        }
    }
    writer.join().unwrap();
}
