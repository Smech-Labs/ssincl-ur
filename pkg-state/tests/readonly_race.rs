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
        let s = pkg_state::open_readonly(&root).expect("a racing read must not fail");
        let ids: BTreeSet<PackageId> = s.list().map(|(id, _)| id.clone()).collect();
        assert!(ids == just_a || ids == just_z, "torn read: {ids:?}");
        reads += 1;
    }
    writer.join().unwrap();
    assert!(reads > 0);
}
