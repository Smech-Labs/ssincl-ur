//! End-to-end coverage for package sets through the real `pkg` binary:
//! `pkg set list/show`, and the selection-roots converge (`pkg autoremove`,
//! including the hold-on-unresolvable-set-root and empty-roots guards).

use std::process::Command;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).args(args).output().expect("spawn pkg")
}

/// Write `metadata/pins.json` naming each `(name, version, release)` current.
fn write_pins(repo: &std::path::Path, pins: &[(&str, &str, u32)]) {
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    let entries: Vec<String> = pins
        .iter()
        .map(|(n, v, r)| format!("\"{n}\":{{\"version\":\"{v}\",\"release\":{r}}}"))
        .collect();
    std::fs::write(
        meta.join("pins.json"),
        format!("{{\"pins\":{{{}}}}}", entries.join(",")),
    )
    .unwrap();
}

/// Write `metadata/sets.json` with the published schema envelope.
fn write_sets(repo: &std::path::Path, sets: &[(&str, &[&str])]) {
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    let entries: Vec<String> = sets
        .iter()
        .map(|(name, members)| {
            let m: Vec<String> = members.iter().map(|x| format!("\"{x}\"")).collect();
            format!("\"{name}\":{{\"members\":[{}]}}", m.join(","))
        })
        .collect();
    std::fs::write(
        meta.join("sets.json"),
        format!("{{\"schema\":1,\"sets\":{{{}}}}}", entries.join(",")),
    )
    .unwrap();
}

/// A repo carrying two dependency-free packages, both pinned, and a set that
/// names one of them plus a member no repo pins (held).
fn repo_with_set(repo: &std::path::Path) {
    write_manifest_canonical(repo, &fixture_manifest("libfoo", "1.0.0"));
    write_manifest_canonical(repo, &fixture_manifest("libbar", "2.0.0"));
    write_pins(repo, &[("libfoo", "1.0.0", 1), ("libbar", "2.0.0", 1)]);
    write_sets(repo, &[("demo", &["libfoo", "ghost"])]);
}

#[test]
fn set_list_prints_published_set_names() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    repo_with_set(repo);
    let out = run(&["--repo", repo.to_str().unwrap(), "set", "list"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("+demo"));
}

#[test]
fn set_show_resolves_a_member_and_flags_a_held_one() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    repo_with_set(repo);
    let out = run(&["--repo", repo.to_str().unwrap(), "set", "show", "+demo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("libfoo"), "{s}");
    assert!(s.contains("1.0.0-1"), "libfoo should resolve to its pin: {s}");
    // `ghost` is not pinned/carried anywhere -> held.
    assert!(s.contains("ghost"), "{s}");
    assert!(s.contains("held"), "{s}");
}

#[test]
fn set_show_unknown_set_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    repo_with_set(repo);
    let out = run(&["--repo", repo.to_str().unwrap(), "set", "show", "+nope"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown set"));
}

#[test]
fn set_show_rejects_repo_qualifier() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    repo_with_set(repo);
    let out = run(&["--repo", repo.to_str().unwrap(), "set", "show", "+demo@local"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("@repo qualifier"));
}

/// Install `m` straight into `state_root` (bypassing the CLI apply, which would
/// target the real filesystem). Optionally record it as a root.
fn seed_installed(state_root: &std::path::Path, manifests: &[pkg_format::Manifest]) {
    let mut state = pkg_state::open(state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    for m in manifests {
        tx.add(m.clone()).unwrap();
    }
    tx.commit().unwrap();
}

fn set_roots(state_root: &std::path::Path, packages: &[&str], sets: &[&str]) {
    let mut state = pkg_state::open(state_root).unwrap();
    let mut roots = state.roots().clone();
    for p in packages {
        roots.add_package(*p);
    }
    for s in sets {
        roots.add_set(*s);
    }
    state.write_roots(&roots).unwrap();
}

#[test]
fn autoremove_dry_run_orphans_the_unrooted_package() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    // libfoo is a root; libbar is an unrooted dependency -> orphan.
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0"), fixture_manifest("libbar", "2.0.0")]);
    set_roots(&state, &["libfoo"], &[]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("libbar"), "libbar should be planned for removal: {s}");
    assert!(!s.contains("libfoo/bin"), "libfoo is a root, must not be removed: {s}");
}

#[test]
fn autoremove_holds_on_unresolvable_set_root() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    // A set root the chain cannot resolve (no sets.json defines it) -> hold.
    set_roots(&state, &[], &["ghostset"]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove", "--dry-run",
    ]);
    assert!(!out.status.success(), "an unresolvable set root must hold the converge");
    assert!(String::from_utf8_lossy(&out.stderr).contains("holding the converge"));
}

#[test]
fn autoremove_refuses_when_no_roots_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    // No roots at all -- must NOT orphan everything.
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove",
    ]);
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("no selection roots"), "{s}");
    // libfoo is still installed.
    let state_open = pkg_state::open(&state).unwrap();
    assert_eq!(state_open.list().count(), 1);

    // --json emits the empty terminal envelope (not silence).
    let out = run(&[
        "--json",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], "autoremove");
    assert!(v["removed"].as_array().unwrap().is_empty());
}

// The install/remove *apply* path targets rootfs `/` (pkg-cli hardcodes it),
// so recording roots post-apply cannot be safely driven through the binary.
// The recording logic (add_roots / drop_roots) is unit-tested in
// src/common/roots.rs against a tempdir state instead.
