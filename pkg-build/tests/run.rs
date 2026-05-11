//! Real-kernel integration tests for `pkg_build::run`. Each test
//! actually drives `pkg-sandbox` (clone, unshare, landlock, seccomp,
//! exec). Tests skip cleanly when unprivileged userns is not available
//! on the host (CI pipeline rather than developer laptop), matching the
//! pkg-sandbox launcher and triggers-runner test conventions.

use std::path::PathBuf;
use std::process::Command as StdCommand;

use pkg_build::{BuildPlan, Command, NetMode, Phase, run};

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
            eprintln!("skipping: unprivileged userns not available on this host");
            return;
        }
    };
}

fn fresh_tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let source_tree = dir.path().join("src");
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&source_tree).unwrap();
    std::fs::create_dir_all(&staging).unwrap();
    (dir, source_tree, staging)
}

#[test]
fn build_phase_running_true_succeeds() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Build(Command::new("/usr/bin/true"))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
    };
    let out = run(plan, &staging).expect("run should succeed");
    assert_eq!(out.staging, staging);
    assert!(out.files.is_empty(), "staging walk not yet implemented");
    assert_eq!(out.env_hash.0.len(), 32);
    assert_ne!(out.env_hash.0, [0u8; 32]);
    assert!(
        out.log.windows(b"=== phase: build ===\n".len())
            .any(|w| w == b"=== phase: build ===\n"),
        "log should contain the phase banner"
    );
}

#[test]
fn install_phase_sees_destdir_pointing_at_staging() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let staging_str = staging.to_string_lossy().to_string();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Install(
            Command::new("/usr/bin/sh")
                .arg("-c")
                .arg(format!("test \"$DESTDIR\" = \"{staging_str}\"")),
        )],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
    };
    run(plan, &staging).expect("install phase should see DESTDIR equal to staging");
}

#[test]
fn nonzero_exit_surfaces_phase_failed() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Build(Command::new("/usr/bin/false"))],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
    };
    match run(plan, &staging) {
        Err(pkg_build::Error::PhaseFailed { phase, .. }) => assert_eq!(phase, "build"),
        other => panic!("expected PhaseFailed(build), got {other:?}"),
    }
}

#[test]
fn env_hash_is_stable_across_back_to_back_runs() {
    skip_unless_userns!();
    let (_keep_a, source_a, staging_a) = fresh_tree();
    let (_keep_b, source_b, staging_b) = fresh_tree();
    let plan_a = BuildPlan {
        source_tree: source_a,
        phases: vec![Phase::Build(Command::new("/usr/bin/true"))],
        env: vec![
            ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
            ("CFLAGS".into(), "-O2".into()),
        ],
        net: NetMode::None,
    };
    let plan_b = BuildPlan {
        source_tree: source_b,
        phases: vec![Phase::Build(Command::new("/usr/bin/true"))],
        env: vec![
            ("CFLAGS".into(), "-O2".into()),
            ("SOURCE_DATE_EPOCH".into(), "1700000000".into()),
        ],
        net: NetMode::None,
    };
    let a = run(plan_a, &staging_a).unwrap();
    let b = run(plan_b, &staging_b).unwrap();
    assert_eq!(
        a.env_hash, b.env_hash,
        "env_hash must be stable under env reordering and per-source-tree differences"
    );
}
