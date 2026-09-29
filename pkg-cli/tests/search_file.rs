//! `pkg search --file` -- the reverse lookup "which package ships this path",
//! answered from the repo chain and the installed set in one query.

mod support;
use support::{manifest_with_one_file, write_manifest_canonical};

fn run(args: &[&str]) -> std::process::Output {
    support::pkg_cmd().arg("--repos-dir").arg(support::empty_repos_dir()).args(args).output().expect("spawn pkg")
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
    support::restamp(&mut dbg);
    let mut lib = manifest_with_one_file("glibc", "2.42", "/usr/lib64/libc.so.6", b"z");
    lib.package.subpkg = "lib".into();
    support::restamp(&mut lib);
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

/// Refused before the file table is printed, not after it.
#[test]
fn an_installed_set_collapse_level_is_refused_before_any_output() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "--collapse=sets", "search", "--file", "gzip",
    ]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--collapse=sets"));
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

/// `--installed` is a scope, not a filter: the whole answer comes from
/// pkg-state and the repo chain is never consulted. These pin the scope
/// itself, since the point of the flag is the index build it skips.
#[test]
fn installed_scope_drops_the_repo_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let s = search(&repo, &state, &["--installed", "/usr/bin/gzip"]);
    assert!(s.contains("installed"), "{s}");
    assert!(s.contains("gzip/bin"), "{s}");
    // Exactly one row for the path: the chain's copy is not consulted.
    assert_eq!(s.lines().filter(|l| l.contains("/usr/bin/gzip")).count(), 1, "{s}");
    assert!(!s.lines().any(|l| l.starts_with("local")), "no repo source row: {s}");
}

#[test]
fn installed_scope_hides_a_package_that_is_only_in_the_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    // glibc/lib and gzip/debug are published but not installed.
    let s = search(&repo, &state, &["--installed", "*.so.6"]);
    assert!(s.contains("(no matches)"), "{s}");
    let s = search(&repo, &state, &["--installed", "gzip"]);
    assert!(s.contains("gzip/bin"), "{s}");
    assert!(!s.contains("gzip/debug"), "the name dimension is scoped too: {s}");
}

#[test]
fn installed_scope_never_builds_the_repo_index() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());
    let out = run(&[
        "-v",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "search", "--installed", "--file", "/usr/bin/gzip",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let trace = String::from_utf8_lossy(&out.stderr);
    // The whole cost of a search is this phase. Its absence is the feature.
    assert!(!trace.contains("repo local"), "the chain index was built anyway: {trace}");
    assert!(trace.contains("scan installed set"), "{trace}");
}

#[test]
fn installed_scope_fails_loudly_when_the_state_is_unreadable() {
    // Without the flag an unreadable state warns and the chain still answers.
    // Scoped to installed there is no second source, so degrading to
    // "(no matches)" would report an empty answer for a query never run.
    //
    // A *missing* state root is not this case -- it legitimately means
    // nothing is installed, and pkg-state returns an empty set for it. The
    // unreadable one is installed/ present and not a directory (ENOTDIR),
    // which reproduces without depending on who the test runs as.
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _state) = fixture(tmp.path());
    let broken = tmp.path().join("broken-state");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(broken.join("installed"), b"not a directory").unwrap();
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", broken.to_str().unwrap(),
        "search", "--installed", "--file", "/usr/bin/gzip",
    ]);
    assert!(!out.status.success(), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(!s.contains("(no matches)"), "an unread state must not read as an empty one: {s}");
}

#[test]
fn a_missing_state_root_is_an_empty_install_set_not_a_failure() {
    // The other side of the line above: a machine with nothing installed
    // answers "(no matches)" and exits clean.
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _state) = fixture(tmp.path());
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", tmp.path().join("no-such-state").to_str().unwrap(),
        "search", "--installed", "--file", "/usr/bin/gzip",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("(no matches)"));
}

/// The two answers gdb's missing-debug handler parses. It shells out to pkg
/// per objfile, so a change to either shape breaks debugging on a live system
/// with nothing in this workspace noticing. Pinned here rather than in the
/// recipe, because the contract is pkg's to keep.
#[test]
fn the_debuginfo_hook_contract_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = fixture(tmp.path());

    // 1. Which installed package ships this objfile? Answered from pkg-state
    //    alone -- the handler cannot afford a chain index per objfile.
    let out = run(&[
        "--json",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "search", "--file", "--installed", "/usr/bin/gzip",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let fh = v["file_hits"].as_array().unwrap();
    assert_eq!(fh.len(), 1, "installed scope yields exactly the installed row: {fh:?}");
    assert_eq!(fh[0]["source"], "installed");
    assert_eq!(fh[0]["name"], "gzip", "the handler builds <name>/debug from this");
    assert_eq!(fh[0]["subpkg"], "bin");
    assert_eq!(fh[0]["path"], "/usr/bin/gzip", "search globs, so the handler re-checks this");

    // 2. Is that debug subpkg already installed? A hit is a package it should
    //    not try to install again; a miss must be a non-zero exit, not an
    //    empty hit list, or "already installed" and "not installed" look the
    //    same to a caller that only reads stdout.
    let query = |spec: &str| {
        run(&[
            "--json",
            "--state-root", state.to_str().unwrap(),
            "query", spec,
        ])
    };
    let out = query("gzip/bin");
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let hits = v["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["name"], "gzip");
    assert_eq!(hits[0]["subpkg"], "bin");

    let out = query("gzip/debug");
    assert!(!out.status.success(), "an uninstalled subpkg must exit non-zero");
}
