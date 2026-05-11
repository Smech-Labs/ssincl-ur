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
    assert!(
        out.files.is_empty(),
        "/usr/bin/true does not populate staging, expected no files"
    );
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
fn install_phase_populates_staging_and_walk_captures_it() {
    skip_unless_userns!();
    let (_keep, source_tree, staging) = fresh_tree();
    let plan = BuildPlan {
        source_tree,
        phases: vec![Phase::Install(
            Command::new("/usr/bin/sh").arg("-c").arg(
                "mkdir -p $DESTDIR/usr/bin && \
                 printf 'hello\\n' > $DESTDIR/usr/bin/greet && \
                 chmod 0755 $DESTDIR/usr/bin/greet && \
                 ln -s greet $DESTDIR/usr/bin/hi",
            ),
        )],
        env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
        net: NetMode::None,
    };
    let out = run(plan, &staging).expect("install should succeed");
    let paths: Vec<&str> = out.files.iter().map(|e| e.path()).collect();
    assert_eq!(paths, vec!["/usr", "/usr/bin", "/usr/bin/greet", "/usr/bin/hi"]);

    let greet = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Regular(r) if r.path == "/usr/bin/greet" => Some(r),
            _ => None,
        })
        .expect("regular file /usr/bin/greet");
    assert_eq!(greet.size, 6);
    assert_eq!(greet.mode, 0o755);
    assert_eq!(
        greet.sha256,
        "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
    );

    let hi = out
        .files
        .iter()
        .find_map(|e| match e {
            pkg_format::FileEntry::Symlink(s) if s.path == "/usr/bin/hi" => Some(s),
            _ => None,
        })
        .expect("symlink /usr/bin/hi");
    assert_eq!(hi.target, "greet");
}

#[test]
fn reproducibility_gate_n_3_with_explicit_umask() {
    skip_unless_userns!();

    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().unwrap();
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        let plan = BuildPlan {
            source_tree,
            phases: vec![Phase::Install(Command::new("/usr/bin/sh").arg("-c").arg(
                "umask 022 && \
                 mkdir -p $DESTDIR/usr/bin && \
                 mkdir -p $DESTDIR/usr/share/doc && \
                 printf 'fixed content\\n' > $DESTDIR/usr/bin/tool && \
                 chmod 0755 $DESTDIR/usr/bin/tool && \
                 printf 'README\\n' > $DESTDIR/usr/share/doc/README && \
                 chmod 0644 $DESTDIR/usr/share/doc/README && \
                 ln -s tool $DESTDIR/usr/bin/tool-link",
            ))],
            env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
            net: NetMode::None,
        };
        let out = run(plan, &staging).unwrap();
        std::mem::forget(dir);
        out
    }

    let a = run_once();
    let b = run_once();
    let c = run_once();

    assert_eq!(a.files, b.files, "files differ between run 1 and run 2");
    assert_eq!(b.files, c.files, "files differ between run 2 and run 3");
    assert_eq!(a.env_hash, b.env_hash);
    assert_eq!(b.env_hash, c.env_hash);

    let paths: Vec<&str> = a.files.iter().map(|e| e.path()).collect();
    assert_eq!(
        paths,
        vec![
            "/usr",
            "/usr/bin",
            "/usr/bin/tool",
            "/usr/bin/tool-link",
            "/usr/share",
            "/usr/share/doc",
            "/usr/share/doc/README",
        ]
    );
}

#[test]
fn back_to_back_install_runs_byte_compare_files_and_env_hash() {
    skip_unless_userns!();
    fn run_once() -> pkg_build::BuildOutput {
        let dir = tempfile::tempdir().unwrap();
        let source_tree = dir.path().join("src");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&source_tree).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        let plan = BuildPlan {
            source_tree,
            phases: vec![Phase::Install(
                Command::new("/usr/bin/sh").arg("-c").arg(
                    "mkdir -p $DESTDIR/usr/share && \
                     printf 'fixed bytes\\n' > $DESTDIR/usr/share/data",
                ),
            )],
            env: vec![("SOURCE_DATE_EPOCH".into(), "1700000000".into())],
            net: NetMode::None,
        };
        let out = run(plan, &staging).unwrap();
        std::mem::forget(dir);
        out
    }
    let a = run_once();
    let b = run_once();
    assert_eq!(a.env_hash, b.env_hash);
    assert_eq!(a.files, b.files, "files vector must be byte-identical");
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
