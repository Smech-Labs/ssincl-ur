// Store-lock harness. Recovery on `State::open` decides what to roll back
// from the contents of a `txn-*` directory alone, so without mutual
// exclusion an ordinary second `pkg` invocation looks at another live
// process's half-written commit and undoes it. These tests pin that the
// lock exists, is held for the whole transaction, and is released after.
//
// The two-process test reuses `pkg-state-crash-helper`'s `park-after-add`
// mode: the helper begins a transaction, stages an add, and parks. That is
// exactly the state that pre-fix `State::open` would `remove_dir_all` out
// from under it.

mod common;

use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{manifest, regular};

const HELPER_BIN: &str = env!("CARGO_BIN_EXE_pkg-state-crash-helper");

fn wait_for_marker(path: &std::path::Path, timeout: Duration) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < timeout,
            "helper did not write ready marker at {path:?} within {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn lock_is_free(state_root: &std::path::Path) -> bool {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state_root.join(".lock"))
        .expect("open lockfile");
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let _ = rustix::fs::flock(&f, rustix::fs::FlockOperation::Unlock);
            true
        }
        Err(_) => false,
    }
}

/// "The lock is free" with a bounded wait, for assertions that expect it.
///
/// A single probe is not reliable here, and the reason is not this crate's
/// doing. `Command::spawn` forks, and the child inherits a duplicate of every
/// open file description in the process; `O_CLOEXEC` does not close them until
/// `exec`. An flock lives on the description, so a fork in ANY thread briefly
/// extends the lifetime of a lock held in ANY other thread -- past the point
/// where the holder dropped its `File`.
///
/// This binary has a test that spawns a helper process, so a sibling test
/// probing its own store lock would fail about one run in three, seeing
/// EWOULDBLOCK on a lock nobody holds. Measured: the lock came free 262us
/// later, which is the fork-to-exec window, not a leak. With that test
/// skipped, 30 runs passed.
///
/// The one-second bound is four orders of magnitude above that window, so a
/// genuinely stranded lock still fails the assertion rather than hanging.
///
/// Only the free direction needs this. A lock a live transaction really holds
/// is held continuously, so the `!lock_is_free` assertions can probe once.
fn wait_for_free_lock(state_root: &std::path::Path, timeout: Duration) -> bool {
    let start = Instant::now();
    loop {
        if lock_is_free(state_root) {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

const LOCK_FREE_TIMEOUT: Duration = Duration::from_secs(1);

#[test]
fn a_live_transaction_holds_the_store_lock() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut state = pkg_state::open(root).unwrap();
    assert!(wait_for_free_lock(root, LOCK_FREE_TIMEOUT), "no transaction yet");

    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest("held", "main", vec![regular("/usr/bin/held")]))
        .unwrap();
    assert!(
        !lock_is_free(root),
        "a staged transaction must hold the store lock"
    );

    txn.commit().unwrap();
    assert!(wait_for_free_lock(root, LOCK_FREE_TIMEOUT), "commit must release the lock");
}

#[test]
fn a_rolled_back_transaction_releases_the_store_lock() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut state = pkg_state::open(root).unwrap();

    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest(
        "dropped",
        "main",
        vec![regular("/usr/bin/dropped")],
    ))
    .unwrap();
    drop(txn);

    assert!(
        wait_for_free_lock(root, LOCK_FREE_TIMEOUT),
        "dropping a transaction must release the lock, not strand it"
    );
    // And the store is still usable afterwards.
    let mut state = pkg_state::open(root).unwrap();
    let txn = state.begin_transaction().unwrap();
    txn.commit().unwrap();
}

#[test]
fn open_does_not_destroy_another_processs_live_transaction() {
    // The blocker itself: process B is parked mid-transaction, process A
    // calls State::open() for entirely unrelated reasons. Pre-fix, A's
    // recovery scan saw B's txn dir as an orphan and deleted it.
    let workdir = tempfile::tempdir().unwrap();
    let state_root = workdir.path().join("state");
    let ready = workdir.path().join("ready");
    std::fs::create_dir_all(&state_root).unwrap();

    let mut child = Command::new(HELPER_BIN)
        .arg(&state_root)
        .arg(&ready)
        .arg("park-after-add")
        .spawn()
        .expect("spawn helper");
    wait_for_marker(&ready, Duration::from_secs(10));

    let staging = state_root.join("installed.staging");
    let txn_dirs: Vec<_> = staging
        .read_dir()
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(txn_dirs.len(), 1, "helper staged exactly one txn: {txn_dirs:?}");
    let helper_txn = txn_dirs.into_iter().next().unwrap();

    // A's open() must not return while B holds the lock.
    let (tx, rx) = mpsc::channel();
    let root_for_thread = state_root.clone();
    let opener = std::thread::spawn(move || {
        let r = pkg_state::open(&root_for_thread).map(|_| ());
        let _ = tx.send(());
        r
    });

    assert!(
        rx.recv_timeout(Duration::from_millis(500)).is_err(),
        "State::open must block while another process holds a transaction"
    );
    assert!(
        helper_txn.is_dir(),
        "the parked transaction's staging dir must survive a concurrent open"
    );
    assert!(
        helper_txn.join("add").is_dir(),
        "and so must its staged adds"
    );

    // B dies; the kernel drops its flock and A proceeds -- which is the
    // case recovery genuinely exists for.
    child.kill().expect("SIGKILL helper");
    let _ = child.wait();
    opener
        .join()
        .expect("opener thread")
        .expect("open succeeds once the lock is free");

    let s = pkg_state::open(&state_root).unwrap();
    assert_eq!(s.list().count(), 0, "the parked add was never committed");
    assert!(
        staging.read_dir().unwrap().next().is_none(),
        "and its txn dir is cleaned up now that it really is an orphan"
    );
}
