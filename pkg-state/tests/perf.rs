// Perf gates from the MVP spec. Marked #[ignore] so they don't run on
// every cargo test; CI invokes them with `cargo test -- --ignored`.

mod common;

use std::time::Instant;

use common::{manifest, regular};
use pkg_state::State;
use tempfile::TempDir;

const PACKAGES: usize = 5_000;
const OPEN_BUDGET_MS: u128 = 1_000;

#[test]
#[ignore]
fn open_5k_packages_under_one_second() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path();

    {
        let mut state = State::open(state_root).unwrap();
        let mut txn = state.begin_transaction().unwrap();
        for i in 0..PACKAGES {
            let name = format!("pkg{i:05}");
            let file = format!("/usr/bin/{name}");
            txn.add(manifest(&name, "main", vec![regular(&file)]))
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let start = Instant::now();
    let state = State::open(state_root).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(state.list().count(), PACKAGES);
    eprintln!("State::open on {PACKAGES}-package tree: {elapsed:?}");
    // MVP budget is for the release-mode runtime; debug builds are
    // typically several times slower because of unoptimized fs and
    // toml parsing. Run `cargo test --release` to verify the gate.
    if !cfg!(debug_assertions) {
        assert!(
            elapsed.as_millis() <= OPEN_BUDGET_MS,
            "State::open on {PACKAGES}-package tree took {:?} (release budget {OPEN_BUDGET_MS}ms)",
            elapsed
        );
    }
}
