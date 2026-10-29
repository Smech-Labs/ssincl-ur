//! End-to-end coverage for package sets through the real `pkg` binary:
//! `pkg set list/show`, and the selection-roots converge (`pkg autoremove`,
//! including the hold-on-unresolvable-set-root and empty-roots guards).

mod support;
use support::{
    fixture_manifest, record_roots, seed_installed, write_manifest_canonical, write_sets,
};

fn run(args: &[&str]) -> std::process::Output {
    support::pkg_cmd().arg("--repos-dir").arg(support::empty_repos_dir()).args(args).output().expect("spawn pkg")
}

/// A repo carrying two dependency-free packages, both pinned, and a set that
/// names one of them plus a member no repo pins (held).
fn repo_with_set(repo: &std::path::Path) {
    publish_pinned_pair(repo);
    write_sets(repo, &[("demo", &["libfoo", "ghost"])]);
}

fn publish_pinned_pair(repo: &std::path::Path) {
    write_manifest_canonical(repo, &fixture_manifest("libfoo", "1.0.0"));
    write_manifest_canonical(repo, &fixture_manifest("libbar", "2.0.0"));
    support::write_pin_file(repo, "pins.json", &[("libfoo", "1.0.0", 1), ("libbar", "2.0.0", 1)]);
}

/// Empty `repo` and `state` dirs under `tmp`.
fn repo_state(tmp: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = tmp.join("repo");
    let state = tmp.join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    (repo, state)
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
fn set_show_lists_an_invalid_member_instead_of_failing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    repo_with_set(repo);
    write_sets(repo, &[("demo", &["libfoo", "ghost=1.0"])]);
    let out = run(&["--repo", repo.to_str().unwrap(), "set", "show", "+demo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("libfoo") && s.contains("1.0.0-1"), "{s}");
    assert!(s.contains("ghost=1.0") && s.contains("(invalid:"), "{s}");
}

#[test]
fn install_of_a_set_plans_every_pinned_member() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = (tmp.path().join("repo"), tmp.path().join("state"));
    std::fs::create_dir_all(&state).unwrap();
    repo_with_set(&repo);
    write_sets(&repo, &[("full", &["libfoo", "libbar"])]);
    let out = run(&[
        "--json", "--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap(),
        "install", "+full", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut names: Vec<&str> = v["install"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["libbar", "libfoo"]);
}

#[test]
fn install_of_a_set_holds_an_unpinned_member_and_carries_on() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = (tmp.path().join("repo"), tmp.path().join("state"));
    std::fs::create_dir_all(&state).unwrap();
    repo_with_set(&repo);
    let out = run(&[
        "--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap(),
        "install", "+demo", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("held (no repo in the chain pins these set members): ghost"), "{err}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("libfoo"));

    let out = run(&[
        "--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap(),
        "install", "+nope", "--dry-run",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown set: +nope"));
}

/// A composed image must be exactly what the set names, so a held member is
/// fatal there, before anything is fetched.
#[test]
fn compose_refuses_a_set_with_an_unpinned_member() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    repo_with_set(&repo);
    let (pk, _) = pkg_sign::generate();
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "compose", "slice", "--output", tmp.path().join("slice").to_str().unwrap(),
        "--closure", "+demo", "--trust-key", &pkg_sign::encode_pubkey(&pk), "--dry-run",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("set member(s) no repo in the chain pins: ghost"), "{err}");
}

/// Dropping a set root sweeps the members nothing else keeps, and only them.
#[test]
fn remove_of_a_set_root_plans_its_orphaned_members_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = (tmp.path().join("repo"), tmp.path().join("state"));
    std::fs::create_dir_all(&state).unwrap();
    repo_with_set(&repo);
    write_sets(&repo, &[("demo", &["libfoo", "libbar"])]);
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0"), fixture_manifest("libbar", "2.0.0")]);
    record_roots(&state, &["libbar"], &["demo"]);
    let args = |extra: &[&str]| {
        let mut a = vec!["--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap()];
        a.extend_from_slice(extra);
        a.iter().map(|s| s.to_string()).collect::<Vec<_>>()
    };
    let run_s = |extra: &[&str]| {
        let a = args(extra);
        run(&a.iter().map(String::as_str).collect::<Vec<_>>())
    };

    let out = run_s(&["--json", "remove", "+demo", "--dry-run"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let removed: Vec<&str> = v["remove"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(removed, ["libfoo"], "{v}");

    let out = run_s(&["remove", "+demo@local", "--dry-run"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("@repo qualifier"));

    // Not a root: said so, roots untouched, and nothing orphaned to sweep.
    record_roots(&state, &["libfoo"], &[]);
    let out = run_s(&["remove", "+notaroot"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("+notaroot was not a selection root"));
    let st = pkg_state::open_readonly(&state).unwrap();
    assert!(st.roots().sets().any(|s| s == "demo"));
}

/// F1 (review 2026-10-27): a dropped set the chain no longer defines used
/// to end the sweep, so the other dropped sets' orphans stayed installed.
#[test]
fn remove_of_two_sets_sweeps_the_one_that_still_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    publish_pinned_pair(&repo);
    write_sets(&repo, &[("demo", &["libfoo", "libbar"])]);
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0"), fixture_manifest("libbar", "2.0.0")]);
    record_roots(&state, &["libbar"], &["demo", "gone"]);
    let base = ["--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap()];
    let run_s = |extra: &[&str]| run(&[&base[..], extra].concat());

    let out = run_s(&["--json", "remove", "+gone", "+demo", "--dry-run"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    let removed: Vec<&str> = v["remove"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(removed, ["libfoo"], "{v}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("note: +gone is not resolvable"));

    // Both roots go; with libfoo a root too nothing is orphaned.
    record_roots(&state, &["libbar", "libfoo"], &["demo", "gone"]);
    let out = run_s(&["remove", "+gone", "+demo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("+gone is not resolvable"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("0 orphans"), "{}", String::from_utf8_lossy(&out.stdout));
    let st = pkg_state::open_readonly(&state).unwrap();
    assert_eq!(st.roots().sets().count(), 0);
}

/// `remove +set` mirrors `install +set`: it takes what the set pulled in and
/// nothing outside the set needs, and leaves unrooted packages the set never
/// reached alone -- even with no other root to converge against.
#[test]
fn remove_of_a_set_takes_only_what_the_set_pulled_in() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    let dep = |name: &str, provides: &[&str], requires: &[&str]| {
        let mut m = fixture_manifest(name, "1.0.0");
        for p in provides {
            m.deps.provides.insert(pkg_format::Capability::soname(*p), Default::default());
        }
        for r in requires {
            m.deps.requires.insert(pkg_format::Capability::soname(*r), "*".to_string());
        }
        m
    };
    let installed = [
        dep("app", &[], &["libdep.so.1", "libshared.so.1"]),
        dep("libdep", &["libdep.so.1"], &[]),
        dep("libshared", &["libshared.so.1"], &[]),
        dep("tool", &[], &["libshared.so.1"]),
        dep("stray", &[], &[]),
    ];
    for m in &installed {
        write_manifest_canonical(&repo, m);
    }
    write_sets(&repo, &[("demo", &["app"])]);
    seed_installed(&state, &installed);
    record_roots(&state, &[], &["demo"]);

    let out = run(&[
        "--json", "--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap(),
        "remove", "+demo", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut removed: Vec<&str> =
        v["remove"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    removed.sort();
    assert_eq!(removed, ["app", "libdep"], "{v}");

    // A set the chain no longer defines has no known reach: nothing goes.
    write_sets(&repo, &[("other", &["stray"])]);
    let out = run(&[
        "--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap(),
        "remove", "+demo", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("+demo is not resolvable"));
}

#[test]
fn set_show_json_reports_how_each_member_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    repo_with_set(repo);
    write_sets(repo, &[("demo", &["libfoo", "libfoo/nosuch", "ghost", "+inner"]), ("inner", &["libbar"])]);
    let r = repo.to_str().unwrap();
    let out = run(&["--json", "--repo", r, "set", "show", "+demo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let m = &v["members"];
    assert_eq!(m[0]["resolves_to"]["state"], "pinned");
    assert_eq!(m[0]["resolves_to"]["version"], "1.0.0");
    assert_eq!(m[0]["resolves_to"]["release"], 1);
    assert_eq!(m[1]["resolves_to"]["reason"], "no_such_subpkg");
    assert_eq!(m[1]["resolves_to"]["subpkg"], "nosuch");
    assert_eq!(m[2]["resolves_to"]["state"], "held");
    assert_eq!(m[3]["kind"], "set");
    assert!(v["expanded"].as_array().unwrap().iter().any(|p| p == "libbar"), "{v}");

    let s = String::from_utf8(run(&["--repo", r, "set", "show", "+demo"]).stdout).unwrap();
    assert!(s.contains("(set: libbar)"), "{s}");
    assert!(s.contains("ships no nosuch subpackage"), "{s}");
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

/// A repo + state pair with `demo` published (libfoo pinned, ghost held) and
/// libfoo installed. `roots` names the set roots to record.
fn repo_and_state(tmp: &std::path::Path, roots: &[&str]) -> (std::path::PathBuf, std::path::PathBuf) {
    let (repo, state) = repo_state(tmp);
    publish_pinned_pair(&repo);
    write_sets(&repo, &[("demo", &["libfoo", "ghost"]), ("other", &["libbar"])]);
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    record_roots(&state, &[], roots);
    (repo, state)
}

#[test]
fn list_sets_reports_only_the_installed_sets() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_and_state(tmp.path(), &["demo"]);
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("+demo"), "{s}");
    // libfoo is installed, ghost is not -> 1 of 2 members.
    assert!(s.contains("1/2"), "{s}");
    // `other` is published but not a selection root.
    assert!(!s.contains("+other"), "{s}");
}

#[test]
fn list_sets_reads_a_state_it_cannot_write() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_and_state(tmp.path(), &["demo"]);
    let lock = state.join(".lock");
    if lock.exists() {
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets", "--all",
    ]);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("cannot read installed state"));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.lines().any(|l| l.starts_with("+demo") && l.contains("installed")), "{s}");
}

#[test]
fn list_sets_all_adds_the_uninstalled_chain_sets() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_and_state(tmp.path(), &["demo"]);
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets", "--all",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    let demo = s.lines().find(|l| l.starts_with("+demo")).unwrap_or_else(|| panic!("{s}"));
    let other = s.lines().find(|l| l.starts_with("+other")).unwrap_or_else(|| panic!("{s}"));
    assert!(demo.contains("installed"), "{demo}");
    assert!(other.contains("available"), "{other}");
}

#[test]
fn list_sets_lists_a_root_the_chain_no_longer_defines() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_and_state(tmp.path(), &["ghostset"]);
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets",
    ]);
    // A vanished set is reported, not an error and not silently dropped.
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("+ghostset"), "{s}");
    assert!(s.contains("not defined by any repo"), "{s}");
}

#[test]
fn list_sets_json_shapes() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_and_state(tmp.path(), &["demo"]);
    let out = run(&[
        "--json",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["source"], "installed");
    let sets = v["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0]["name"], "demo");
    assert_eq!(sets[0]["installed"], true);
    assert_eq!(sets[0]["member_count"], 2);
    assert_eq!(sets[0]["members_total"], 2);
    assert_eq!(sets[0]["members_installed"], 1);
    assert!(sets[0]["unresolved"].is_null());

    let out = run(&[
        "--json",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets", "--all",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["source"], "chain");
    let sets = v["sets"].as_array().unwrap();
    assert_eq!(sets.len(), 2);
    let other = sets.iter().find(|s| s["name"] == "other").unwrap();
    assert_eq!(other["installed"], false);
    assert_eq!(other["members_installed"], 0);
}

#[test]
fn list_sets_with_no_roots_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_and_state(tmp.path(), &[]);
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets",
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("(no sets installed)"));

    let out = run(&[
        "--json",
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "list-sets",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["sets"].as_array().unwrap().is_empty());
}

#[test]
fn autoremove_dry_run_orphans_the_unrooted_package() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    // libfoo is a root; libbar is an unrooted dependency -> orphan.
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0"), fixture_manifest("libbar", "2.0.0")]);
    record_roots(&state, &["libfoo"], &[]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("libbar"), "libbar should be planned for removal: {s}");
    assert!(!s.contains("libfoo"), "libfoo is a root, must not be removed: {s}");
}

// A root recorded as `name/subpkg` must anchor that package the way a bare
// name does; it used to anchor nothing, so the sweep planned it for removal.
#[test]
fn autoremove_keeps_a_coordinate_package_root() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    let libfoo = fixture_manifest("libfoo", "1.0.0");
    let root = format!("libfoo/{}", libfoo.package.subpkg);
    seed_installed(&state, &[libfoo, fixture_manifest("libbar", "2.0.0")]);
    record_roots(&state, &[root.as_str()], &[]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove", "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("libbar"), "libbar is unrooted and should be planned for removal: {s}");
    assert!(!s.contains("libfoo"), "{root} is a root, libfoo must not be removed: {s}");
}

// A root nothing installed answers to is dropped, not refused: it is the only
// handle on a dangling root, which a bare upgrade would otherwise reinstall.
#[test]
fn remove_drops_a_named_root_that_nothing_installed_answers_to() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    record_roots(&state, &["libfoo", "ghost/bin"], &[]);
    let base =
        ["--repo", repo.to_str().unwrap(), "--state-root", state.to_str().unwrap(), "remove", "ghost/bin"];

    let out = run(&[&base[..], &["--dry-run"]].concat());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("would drop selection root(s): ghost/bin"), "{stderr}");
    assert!(
        pkg_state::open(&state).unwrap().roots().contains_package("ghost/bin"),
        "a dry run persists nothing"
    );

    let out = run(&base);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("dropped selection root(s): ghost/bin"), "{stderr}");
    let s = pkg_state::open(&state).unwrap();
    assert!(!s.roots().contains_package("ghost/bin"));
    assert!(s.roots().contains_package("libfoo"));
    assert_eq!(s.list().count(), 1, "nothing was removed");
}

#[test]
fn remove_still_refuses_a_name_that_is_neither_installed_nor_a_root() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    record_roots(&state, &["libfoo"], &[]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "remove", "ghost", "--dry-run",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("ghost is not installed"));
}

// Removing every subpkg of a name empties its bare root and a coordinate root
// on it alike; a root on a package the removal leaves alone stays.
#[test]
fn remove_dry_run_previews_every_root_the_removal_empties() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0"), fixture_manifest("libbar", "2.0.0")]);
    record_roots(&state, &["libfoo", "libfoo/bin", "libbar"], &[]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "remove", "libfoo", "--dry-run",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("would drop selection root(s): libfoo, libfoo/bin\n"), "{stderr}");
}

#[test]
fn remove_cascade_drops_the_roots_of_the_dependents_it_takes() {
    use pkg_format::{Capability, Namespace, ProvideAttrs};
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    let cap = Capability::new(Namespace::new("soname").unwrap(), "libfoo.so.1");
    let mut libfoo = fixture_manifest("libfoo", "1.0.0");
    libfoo.deps.provides.insert(cap.clone(), ProvideAttrs::default());
    let mut app = fixture_manifest("app", "2.0.0");
    app.deps.requires.insert(cap, "*".into());
    seed_installed(&state, &[libfoo, app]);
    record_roots(&state, &["app"], &[]);

    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "remove", "libfoo", "--cascade", "--dry-run",
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("would drop selection root(s): app\n"), "{stderr}");
}

#[test]
fn autoremove_holds_on_unresolvable_set_root() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    // A set root the chain cannot resolve (no sets.json defines it) -> hold.
    record_roots(&state, &[], &["ghostset"]);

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
    let (repo, state) = repo_state(tmp.path());
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    // No roots at all -- must NOT orphan everything.
    let out = run(&[
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "autoremove", "--dry-run",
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
        "autoremove", "--dry-run",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], "autoremove");
    assert!(v["removed"].as_array().unwrap().is_empty());
}

#[test]
fn verify_of_a_set_checks_its_installed_members_and_notes_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    publish_pinned_pair(&repo);
    write_sets(&repo, &[("demo", &["libfoo", "libbar", "ghost"]), ("absent", &["libbar"])]);
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    let (r, s) = (repo.to_str().unwrap(), state.to_str().unwrap());

    // The fixture's file is absent under --root, so this fails; what is
    // checked is which subpkgs it selected.
    let out = run(&["--json", "--repo", r, "--state-root", s, "verify", "+demo", "--root", r]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["packages"][0]["package"], "libfoo/bin");
    assert_eq!(v["packages"].as_array().unwrap().len(), 1);
    assert_eq!(
        v["skipped"],
        serde_json::json!(["+demo: libbar is not installed", "+demo: ghost is held (no repo carries it)"])
    );

    let out = run(&["--repo", r, "--state-root", s, "verify", "+absent"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("+absent: none of its members is installed"));
}

#[test]
fn upgrade_of_a_set_converges_its_installed_members_and_notes_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, state) = repo_state(tmp.path());
    publish_pinned_pair(&repo);
    write_sets(&repo, &[("demo", &["libfoo", "libbar", "ghost"]), ("absent", &["libbar"])]);
    seed_installed(&state, &[fixture_manifest("libfoo", "1.0.0")]);
    let (r, s) = (repo.to_str().unwrap(), state.to_str().unwrap());

    let out = run(&["--json", "--repo", r, "--state-root", s, "upgrade", "--dry-run", "+demo"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["skipped"],
        serde_json::json!(["+demo: libbar is not installed", "+demo: ghost is held (no repo carries it)"])
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("libbar\""), "{v}");

    let out = run(&["--repo", r, "--state-root", s, "upgrade", "--dry-run", "+absent"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("+absent: none of its members is installed"));
}
