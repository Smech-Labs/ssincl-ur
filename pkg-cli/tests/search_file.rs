//! `pkg search --file` -- the reverse lookup "which package ships this path",
//! answered from the repo chain and the installed set in one query.

use std::process::Command;

mod support;
use support::{manifest_with_one_file, pkg_bin, write_manifest_canonical};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).args(args).output().expect("spawn pkg")
}

/// A repo publishing gzip (/usr/bin/gzip) and its debug sibling
/// (/usr/lib/debug/usr/bin/gzip.debug), with gzip installed in the state.
fn fixture(tmp: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = tmp.join("repo");
    let state = tmp.join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();

    let gzip = manifest_with_one_file("gzip", "1.14", "/usr/bin/gzip", b"x");
    let mut dbg = manifest_with_one_file("gzip", "1.14", "/usr/lib/debug/usr/bin/gzip.debug", b"y");
    dbg.package.subpkg = "debug".into();
    let mut lib = manifest_with_one_file("glibc", "2.42", "/usr/lib64/libc.so.6", b"z");
    lib.package.subpkg = "lib".into();
    for m in [&gzip, &dbg, &lib] {
        write_manifest_canonical(&repo, m);
    }

    let mut st = pkg_state::open(&state).unwrap();
    let mut tx = st.begin_transaction().unwrap();
    tx.add(gzip).unwrap();
    tx.commit().unwrap();
    (repo, state)
}

fn search(repo: &std::path::Path, state: &std::path::Path, extra: &[&str]) -> String {
    let mut args = vec![
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "search",
        "--file",
    ];
    args.extend_from_slice(extra);
    let out = run(&args);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn an_exact_path_reports_both_the_installed_and_the_repo_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let s = search(&repo, &state, &["/usr/bin/gzip"]);
    let installed = s.lines().find(|l| l.starts_with("installed")).unwrap_or_else(|| panic!("{s}"));
    assert!(installed.contains("gzip/bin"), "{s}");
    assert!(installed.contains("1.14-1"), "{s}");
    assert!(installed.contains("/usr/bin/gzip"), "{s}");
    // The repo row is the same path from the chain, under its own source.
    assert_eq!(s.lines().filter(|l| l.contains("/usr/bin/gzip")).count(), 2, "{s}");
    assert!(s.lines().any(|l| l.starts_with("local")), "the bare --repo source: {s}");
    // An exact path is not a substring match: the debug sibling stays out.
    assert!(!s.contains("gzip.debug"), "{s}");
}

#[test]
fn a_bare_token_matches_the_file_name_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let s = search(&repo, &state, &["gzip"]);
    assert!(s.contains("/usr/bin/gzip"), "{s}");
    assert!(!s.contains("gzip.debug"), "{s}");
    // The name dimension still fires alongside the file one -- `--file` is
    // additive, exactly like `--provides`.
    assert!(s.contains("gzip/debug"), "the name match should still list it: {s}");
}

#[test]
fn a_glob_matches_across_packages() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let s = search(&repo, &state, &["*.so.6"]);
    assert!(s.contains("glibc/lib"), "{s}");
    assert!(s.contains("/usr/lib64/libc.so.6"), "{s}");
    assert!(!s.contains("/usr/bin/gzip"), "{s}");
}

#[test]
fn a_path_nothing_ships_is_no_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let s = search(&repo, &state, &["/usr/bin/nope"]);
    assert!(s.contains("(no matches)"), "{s}");
}

#[test]
fn json_carries_source_and_path_per_hit() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let out = run(&[
        "--json",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "search", "--file", "/usr/bin/gzip",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    let fh = v["file_hits"].as_array().unwrap();
    assert_eq!(fh.len(), 2, "one installed + one repo hit: {fh:?}");
    assert_eq!(fh[0]["source"], "installed");
    assert_eq!(fh[0]["name"], "gzip");
    assert_eq!(fh[0]["subpkg"], "bin");
    assert_eq!(fh[0]["version"], "1.14");
    assert_eq!(fh[0]["release"], 1);
    assert_eq!(fh[0]["path"], "/usr/bin/gzip");
    assert_ne!(fh[1]["source"], "installed");
}

#[test]
fn without_the_flag_a_path_query_matches_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "search", "/usr/bin/gzip",
    ]);
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("(no matches)"), "file matching must be opt-in: {s}");
}
