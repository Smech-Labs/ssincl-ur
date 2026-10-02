//! Real-kernel integration tests for the reproducibility CI gate.
//! Each test drives `pkg_build::run` through pkg-sandbox three times
//! and exercises `verify_repro` end-to-end. Tests skip cleanly when
//! unprivileged userns is not available on the host, matching the
//! pkg-sandbox / pkg-build test conventions, unless CI_REQUIRE_USERNS is set.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command as StdCommand;

use pkg_build::{BuildPlan, Command, NetMode, Phase};
use test_repro::{MIN_N_REBUILDS, verify_repro};

fn userns_available() -> bool {
    StdCommand::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "/bin/true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

macro_rules! skip_unless_userns {
    () => {
        if !userns_available() {
            assert!(
                std::env::var_os("CI_REQUIRE_USERNS").is_none(),
                "CI_REQUIRE_USERNS is set but unprivileged userns is not available"
            );
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

fn fresh_source_tree() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let source_tree = dir.path().join("src");
    std::fs::create_dir_all(&source_tree).unwrap();
    (dir, source_tree)
}

fn install_plan_writing(script: &str) -> (tempfile::TempDir, BuildPlan) {
    let (keep, source_tree) = fresh_source_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Install(Command::new("/usr/bin/sh").arg("-c").arg(script))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
        net: NetMode::None,
        sysroot: None,
        work_dir: None,
    };
    (keep, plan)
}

#[test]
fn known_reproducible_plan_passes() {
    skip_unless_userns!();
    let (_keep, plan) = install_plan_writing(
        "mkdir -p $DESTDIR/usr/share && \
         printf 'fixed bytes\\n' > $DESTDIR/usr/share/data",
    );
    let report = verify_repro(&plan, MIN_N_REBUILDS).expect("verify_repro");
    assert!(
        report.deterministic,
        "fixed-content plan should be deterministic, got mismatches: {:?}",
        report.mismatches
    );
    assert!(report.mismatches.is_empty());
    assert!(report.kept_trees.is_empty());
}

#[test]
fn known_nondeterministic_plan_fails() {
    skip_unless_userns!();
    if !Path::new("/dev/urandom").exists() {
        eprintln!("skipping: /dev/urandom not available");
        return;
    }
    let (_keep, plan) = install_plan_writing(
        "mkdir -p $DESTDIR/usr/share && \
         head -c 16 /dev/urandom > $DESTDIR/usr/share/random",
    );
    let report = verify_repro(&plan, MIN_N_REBUILDS).expect("verify_repro");
    assert!(
        !report.deterministic,
        "random-content plan should be nondeterministic"
    );
    assert!(
        !report.mismatches.is_empty(),
        "non-deterministic report must list mismatches"
    );
    let m = &report.mismatches[0];
    assert_eq!(m.path, PathBuf::from("/usr/share/random"));
    assert_ne!(m.hash_a, m.hash_b, "drift hashes must disagree");
    assert_eq!(report.kept_trees.len(), MIN_N_REBUILDS as usize);
    for t in &report.kept_trees {
        assert!(t.join("staging/usr/share/random").is_file(), "{t:?} should be kept");
        std::fs::remove_dir_all(t).unwrap();
    }
}

#[test]
fn mismatches_sorted_by_path() {
    skip_unless_userns!();
    if !Path::new("/dev/urandom").exists() {
        eprintln!("skipping: /dev/urandom not available");
        return;
    }
    let (_keep, plan) = install_plan_writing(
        "mkdir -p $DESTDIR/usr/share && \
         head -c 8 /dev/urandom > $DESTDIR/usr/share/b && \
         head -c 8 /dev/urandom > $DESTDIR/usr/share/a",
    );
    let report = verify_repro(&plan, MIN_N_REBUILDS).expect("verify_repro");
    assert!(!report.deterministic);
    let paths: Vec<_> = report.mismatches.iter().map(|m| m.path.clone()).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "mismatches must be sorted by path");
    for t in &report.kept_trees {
        std::fs::remove_dir_all(t).unwrap();
    }
}

#[test]
fn build_failure_surfaces_with_rebuild_index() {
    skip_unless_userns!();
    let (_keep, plan) = install_plan_writing("exit 1");
    match verify_repro(&plan, MIN_N_REBUILDS) {
        Err(test_repro::Error::BuildFailed {
            rebuild_index,
            kept_trees,
            ..
        }) => {
            assert_eq!(
                rebuild_index, 0,
                "first failing rebuild should be index 0"
            );
            assert_eq!(kept_trees.len(), 1);
            for t in &kept_trees {
                assert!(t.is_dir(), "{t:?} should be kept");
                std::fs::remove_dir_all(t).unwrap();
            }
        }
        other => panic!("expected BuildFailed(0, ..), got {other:?}"),
    }
}
