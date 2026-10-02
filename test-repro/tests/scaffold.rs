use std::path::PathBuf;

use pkg_build::{BuildPlan, NetMode};
use test_repro::{DEFAULT_N_REBUILDS, Error, MIN_N_REBUILDS, Mismatch, ReproReport, verify_repro};

fn minimal_plan() -> BuildPlan {
    BuildPlan {
        source_tree: PathBuf::from("/nonexistent"),
        phases: vec![],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    }
}

#[test]
fn min_equals_default() {
    assert_eq!(DEFAULT_N_REBUILDS, MIN_N_REBUILDS);
    assert_eq!(MIN_N_REBUILDS, 3);
}

#[test]
fn rejects_n_below_minimum() {
    let plan = minimal_plan();
    for n in 0..MIN_N_REBUILDS {
        match verify_repro(&plan, n) {
            Err(Error::InsufficientRebuilds { min, got }) => {
                assert_eq!(min, MIN_N_REBUILDS);
                assert_eq!(got, n);
            }
            other => panic!("expected InsufficientRebuilds for n={n}, got {other:?}"),
        }
    }
}

#[test]
fn repro_report_shape_deterministic() {
    let report = ReproReport {
        deterministic: true,
        mismatches: vec![],
        kept_trees: vec![],
    };
    assert!(report.deterministic);
    assert!(report.mismatches.is_empty());
}

#[test]
fn repro_report_shape_with_mismatch() {
    let report = ReproReport {
        deterministic: false,
        mismatches: vec![Mismatch {
            path: PathBuf::from("usr/bin/foo"),
            hash_a: [0xAA; 32],
            hash_b: [0xBB; 32],
        }],
        kept_trees: vec![PathBuf::from("/tmp/test-repro-a")],
    };
    assert!(!report.deterministic);
    assert_eq!(report.mismatches.len(), 1);
    assert_ne!(report.mismatches[0].hash_a, report.mismatches[0].hash_b);
}
