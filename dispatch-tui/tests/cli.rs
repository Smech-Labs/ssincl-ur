//! The binary's argument handling and exit codes, always under a temp-dir --root.

mod common;

use std::path::Path;
use std::process::{Command, Output};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dispatch-tui"))
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn deployment() -> (tempfile::TempDir, deploy_env::Layout) {
    let d = tempfile::tempdir().unwrap();
    let layout = deploy_env::Layout::under(d.path());
    std::fs::create_dir_all(layout.topology().parent().unwrap()).unwrap();
    std::fs::write(layout.topology(), "").unwrap();
    (d, layout)
}

fn round(layout: &deploy_env::Layout, name: &str, targets: &[&str]) {
    let root = layout.repos().join(name);
    std::fs::create_dir_all(root.join("pkgs")).unwrap();
    for t in targets {
        let sha = common::sha256_hex(t.as_bytes());
        let file = common::regular(&format!("/usr/bin/{t}"), 0o755, sha.clone(), 1);
        let m = common::manifest(t, "bin", "1.0", 1, sha, vec![file]);
        let dir = root.join(format!("pkgs/{t}/bin/1.0/1/x86_64"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }
}

#[test]
fn help_succeeds_and_an_unknown_command_fails() {
    let (d, _) = deployment();
    let o = run(d.path(), &["--help"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("usage: dispatch-tui"));

    let o = run(d.path(), &["frobnicate"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("unknown command 'frobnicate'"), "{}", stderr(&o));
}

#[test]
fn a_missing_argument_fails_before_anything_is_read() {
    let (d, _) = deployment();
    for (args, want) in [
        (&["provision"][..], "provision needs a repo name"),
        (&["detach"], "detach needs a repo name"),
        (&["bless"], "bless needs a generation number"),
        (&["bless", "5", "--tip"], "--tip needs a round"),
        (&["verify", "deep"], "unknown verify preset 'deep'"),
    ] {
        let o = run(d.path(), args);
        assert!(!o.status.success(), "{args:?}");
        assert!(stderr(&o).contains(want), "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn verify_fails_without_a_topology() {
    let d = tempfile::tempdir().unwrap();
    let o = run(d.path(), &["verify"]);
    assert!(!o.status.success(), "{}", stderr(&o));
}

#[test]
fn compare_exits_zero_only_when_the_triple_double_holds() {
    let (d, layout) = deployment();
    for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
        round(&layout, r, &["zstd", "perl"]);
    }
    let o = run(d.path(), &["compare"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("HOLDS"));

    let (d, layout) = deployment();
    for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
        round(&layout, r, &[]);
    }
    let o = run(d.path(), &["compare"]);
    assert!(!o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));

    let o = run(d.path(), &["compare", "9.3", "9.3", "9.3"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("in wave order"), "{}", stderr(&o));
}
