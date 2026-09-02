//! The `-v` / `-vv` / `-vvv` contract in pkg-cli/VERBOSITY.md, enforced
//! against the real binary: the tiers are distinct, cumulative, stderr-only,
//! and no command is silent at `-v`.

use std::process::Command;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn fixture(tmp: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = tmp.join("repo");
    let state = tmp.join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    write_manifest_canonical(&repo, &fixture_manifest("libfoo", "1.0.0"));
    write_manifest_canonical(&repo, &fixture_manifest("libbar", "2.0.0"));
    (repo, state)
}

/// Run `pkg <level> ... <args>`, returning (stdout, stderr).
fn run(repo: &std::path::Path, state: &std::path::Path, level: &str, args: &[&str]) -> (String, String) {
    let mut argv: Vec<&str> = Vec::new();
    if !level.is_empty() {
        argv.push(level);
    }
    argv.extend_from_slice(&["--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap()]);
    argv.extend_from_slice(args);
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(&argv)
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{argv:?}: {}", String::from_utf8_lossy(&out.stderr));
    (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Every command that does real work says something at `-v`. Silence would
/// read as a broken flag rather than as "nothing happened".
#[test]
fn no_command_is_silent_at_dash_v() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    for args in [
        vec!["list", "--all"],
        vec!["list"],
        vec!["list-sets", "--all"],
        vec!["list-sets"],
        vec!["search", "libfoo"],
        vec!["search", "--file", "/usr/share/libfoo/marker"],
        vec!["install", "--dry-run", "libfoo"],
        vec!["autoremove", "--dry-run"],
        vec!["set", "list"],
    ] {
        let (_, err) = run(&repo, &state, "-v", &args);
        assert!(!err.trim().is_empty(), "{args:?} emitted nothing at -v");
    }
}

/// The default run is quiet: no trace on stderr at all.
#[test]
fn level_zero_traces_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let (_, err) = run(&repo, &state, "", &["list", "--all"]);
    assert!(!err.contains("[  "), "level 0 must not trace: {err}");
}

/// Each level is a superset of the one below, and each adds something of its
/// own: -vv adds the phase announcements, -vvv adds the per-item waterfall.
#[test]
fn the_tiers_are_cumulative_and_distinct() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let (_, v1) = run(&repo, &state, "-v", &["install", "--dry-run", "libfoo"]);
    let (_, v2) = run(&repo, &state, "-vv", &["install", "--dry-run", "libfoo"]);
    let (_, v3) = run(&repo, &state, "-vvv", &["install", "--dry-run", "libfoo"]);

    // -v: the phase outcomes, with durations.
    assert!(v1.contains("resolve + plan ("), "{v1}");
    assert!(!v1.contains("-> resolve + plan"), "announcements are -vv: {v1}");

    // -vv: the same outcomes, plus the announcements.
    assert!(v2.contains("resolve + plan ("), "{v2}");
    assert!(v2.contains("-> resolve + plan"), "{v2}");
    assert!(!v2.contains("goal: install"), "per-item lines are -vvv: {v2}");

    // -vvv: all of the above, plus per-item.
    assert!(v3.contains("resolve + plan ("), "{v3}");
    assert!(v3.contains("-> resolve + plan"), "{v3}");
    assert!(v3.contains("goal: install libfoo"), "{v3}");
    assert!(v3.contains("closure + libfoo/bin"), "{v3}");
    assert!(v3.contains("read "), "per-manifest waterfall: {v3}");

    let lines = |s: &str| s.lines().filter(|l| l.starts_with("[")).count();
    assert!(lines(&v2) > lines(&v1), "-vv must add lines: {} vs {}", lines(&v2), lines(&v1));
    assert!(lines(&v3) > lines(&v2), "-vvv must add lines: {} vs {}", lines(&v3), lines(&v2));
}

/// A fourth `v` is harmless: same output as `-vvv`, not an error.
#[test]
fn a_fourth_v_behaves_as_three() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    // Compare line shapes, not the numbers: timestamps and durations differ
    // between any two runs.
    let strip = |s: String| {
        s.lines()
            .map(|l| l.chars().map(|c| if c.is_ascii_digit() { '#' } else { c }).collect::<String>())
            .collect::<Vec<_>>()
    };
    let (_, v3) = run(&repo, &state, "-vvv", &["list", "--all"]);
    let (_, v4) = run(&repo, &state, "-vvvv", &["list", "--all"]);
    assert_eq!(strip(v3), strip(v4));
}

/// Trace never reaches stdout, at any level -- `--json | jq` has to keep
/// working with tracing on.
#[test]
fn json_stdout_is_untouched_by_the_level() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let mut seen: Option<String> = None;
    for level in ["", "-v", "-vv", "-vvv"] {
        let (out, _) = run(&repo, &state, level, &["--json", "list", "--all"]);
        serde_json::from_str::<serde_json::Value>(&out)
            .unwrap_or_else(|e| panic!("stdout at {level} is not JSON ({e}): {out}"));
        match &seen {
            None => seen = Some(out),
            Some(first) => assert_eq!(first, &out, "stdout changed at {level}"),
        }
    }
}

/// An early return that declines to act still explains itself at `-v`.
#[test]
fn a_declining_early_return_still_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let (_, err) = run(&repo, &state, "-v", &["autoremove", "--dry-run"]);
    assert!(err.contains("no selection roots"), "{err}");
}
