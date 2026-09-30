use std::path::PathBuf;

use pkg_build::{BuildPlan, NetMode};
use test_repro::{Error, MIN_N_REBUILDS, verify_repro};

#[test]
fn scratch_failure_surfaces_with_rebuild_index() {
    let gone = tempfile::tempdir().expect("tempdir").path().join("gone");
    tempfile::env::override_temp_dir(&gone).expect("override temp dir");
    let plan = BuildPlan {
        source_tree: PathBuf::from("/nonexistent"),
        phases: vec![],
        env: vec![],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    match verify_repro(&plan, MIN_N_REBUILDS) {
        Err(Error::Scratch { rebuild_index, source }) => {
            assert_eq!(rebuild_index, 0);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("expected Scratch(0, ..), got {other:?}"),
    }
}
