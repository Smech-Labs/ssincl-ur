//! The binary's argument handling and exit codes, always under a temp-dir --root.

mod common;

use std::path::Path;
use std::process::{Command, Output};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_smech-dispatch-tui"))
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
        (&["gc"], "gc needs <repo>"),
        (&["gc", "R", "--min-age"], "--min-age needs a value"),
        (&["gc", "R", "--min-age", "30m"], "is not a min-age"),
        (&["gc", "R", "--min-age", "0h"], "would reap a payload"),
        (&["gc", "R", "--tip=5.4"], "gc does not take --tip"),
        (&["bless", "5", "--force"], "bless does not take --force"),
        (&["verify", "--yes"], "verify does not take --yes"),
        (&["verify", "pins", "full"], "verify takes one preset"),
        (&["compare", "--yes"], "compare does not take --yes"),
        (&["retract", "R", "n", "--force"], "retract does not take --force"),
        (&["retract-missing", "--force"], "retract-missing does not take --force"),
        (&["retract-missing", "R"], "retract-missing takes no repo"),
        (&["detach", "R", "--tip", "5"], "detach does not take --tip"),
        (&["detach", "R", "S"], "detach needs a repo name"),
        (&["provision", "R", "--yes"], "provision does not take --yes"),
        (&["status", "--yes"], "status takes no arguments"),
        (&["services", "x"], "services takes no arguments"),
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

#[test]
fn gc_prints_its_plan_and_deletes_nothing_without_yes() {
    let (d, layout) = deployment();
    let root = layout.repos().join("Sandcastle-Common");
    std::fs::create_dir_all(root.join("pkgs")).unwrap();
    let orphan = root.join("data/ab/cd").join(format!("abcd{}", "0".repeat(60)));
    std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
    std::fs::write(&orphan, b"retracted payload").unwrap();
    let f = std::fs::File::options().write(true).open(&orphan).unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86400))
        .unwrap();
    std::fs::write(
        layout.topology(),
        format!("[[stage_repos]]\nname = \"Sandcastle-Common\"\nroot = \"{}\"\n", root.display()),
    )
    .unwrap();

    let o = run(d.path(), &["gc", "Sandcastle-Common", "--min-age", "2d"]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(out.contains("gc Sandcastle-Common (min-age 48h)"), "{out}");
    assert!(out.contains("1 orphan(s) to delete"), "{out}");
    assert!(out.contains("nothing done. add --yes"), "{out}");
    assert!(orphan.exists());

    let o = run(d.path(), &["gc", "Sandcastle-Common", "--yes"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("deleted 1 blob(s)"));
    assert!(!orphan.exists());

    let o = run(d.path(), &["gc", "Sandcastle-Common"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("nothing to delete"));
}

/// A repo tree is the daemon user's to write and this binary runs as root,
/// so a file name in it must not reach the operator's terminal as escapes.
#[test]
fn a_hostile_file_name_prints_without_its_escapes() {
    let (d, layout) = deployment();
    for r in ["Buildroot-9.1", "Buildroot-9.2", "Buildroot-9.3"] {
        round(&layout, r, &["zstd"]);
    }
    let evil = layout
        .repos()
        .join("Buildroot-9.1/pkgs/\x1b[2J\x1b]0;x\x07/bin/1.0/1/x86_64");
    std::fs::create_dir_all(&evil).unwrap();
    std::fs::write(evil.join("pkg-meta"), b"not a manifest").unwrap();

    let o = run(d.path(), &["compare"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("UNREADABLE"), "{out}");
    assert!(out.contains("pkgs/?[2J?]0;x?/bin"), "{out}");
    for s in [&o.stdout, &o.stderr] {
        assert!(!s.iter().any(|b| *b < 0x20 && *b != b'\n'), "{:?}", String::from_utf8_lossy(s));
    }

    let o = run(d.path(), &["frobnicate\x1b[2J"]);
    assert!(stderr(&o).contains("unknown command 'frobnicate?[2J'"), "{}", stderr(&o));
}

#[test]
fn no_command_without_a_terminal_fails_and_says_so() {
    let (d, _) = deployment();
    let o = run(d.path(), &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("not a terminal"), "{}", stderr(&o));
}
