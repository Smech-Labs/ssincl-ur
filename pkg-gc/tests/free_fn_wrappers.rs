//! The free `check_removable` / `needs_restart` wrappers hardcode
//! `Scanner::default()` (real `/proc`, rootfs `/`), so injected-root tests
//! cannot reach them. Drive them against the real system using a shared
//! library the test process itself maps -- a stub wrapper body (`Ok(())` /
//! `vec![]`) then disagrees with the real blocker/restart result.

mod common;

use std::path::PathBuf;

use common::{manifest, regular};
use pkg_gc::RemoveBlocker;
use pkg_state::{PackageId, State};
use tempfile::tempdir;

/// A shared library the running test process maps, read from
/// `/proc/self/maps`. The path string is exactly what `/proc/<pid>/maps`
/// reports, so it matches what the scanner sees for this same process.
fn a_self_mapped_library() -> PathBuf {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        if let Some(path) = line.split_whitespace().nth(5) {
            if (path.ends_with(".so") || path.contains(".so."))
                && std::path::Path::new(path).is_file()
            {
                return PathBuf::from(path);
            }
        }
    }
    panic!("no mapped shared library found in /proc/self/maps");
}

#[test]
fn check_removable_free_fn_blocks_a_self_mapped_library() {
    let lib = a_self_mapped_library();
    let pkg_root = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest(
        "holder",
        "lib",
        "1.0",
        vec![regular(lib.to_str().unwrap())],
    ))
    .unwrap();
    txn.commit().unwrap();

    // The test process maps `lib`, so removing the package that owns it must
    // surface a blocker -- the free wrapper cannot return Ok(()).
    // Unprivileged, other users' maps are unreadable and the scan fails
    // closed instead: still a refusal, never Ok.
    let result = pkg_gc::check_removable(&state, &PackageId::new("holder", "lib"));
    assert!(
        matches!(&result, Err(RemoveBlocker::RunningProcessHolds { mapped_path, .. }) if *mapped_path == lib)
            || matches!(&result, Err(RemoveBlocker::ScanUnavailable { what }) if what.contains("maps")),
        "a self-mapped library must block removal, got {result:?}"
    );
}

#[test]
fn needs_restart_free_fn_flags_a_self_mapped_library() {
    let lib = a_self_mapped_library();
    let pkg_root = tempdir().unwrap();
    let mut state = State::open(pkg_root.path()).unwrap();
    let mut txn = state.begin_transaction().unwrap();
    txn.add(manifest(
        "holder",
        "lib",
        "1.0",
        vec![regular(lib.to_str().unwrap())],
    ))
    .unwrap();

    // The staged add touches a path the test process maps, so at least one
    // process needs restart -- the free wrapper cannot return an empty vec.
    // Unprivileged, other users' maps are unreadable and the scan fails
    // closed; that is the contract, not a test failure.
    let restart = match pkg_gc::needs_restart(&txn) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("skipping: {e}");
            return;
        }
    };
    let me = std::process::id() as i32;
    assert!(
        restart.iter().any(|r| r.pid == me && r.stale_mappings.contains(&lib)),
        "a self-mapped staged path must need restart, got {restart:?}"
    );
}
