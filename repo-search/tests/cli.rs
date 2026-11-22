//! CLI surface: drive the built binary as a subprocess. Exercises arg parsing,
//! count reporting, fail-loud-on-empty, and the path-resolution conventions.

mod common;

use std::process::{Command, Output};

use common::{fixture, pkg_meta, write_pkg};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_smech-repo-search"))
        .args(args)
        .output()
        .expect("spawn repo-search")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn version_and_help() {
    let o = run(&["version"]);
    assert!(o.status.success());
    assert!(stdout(&o).starts_with("repo-search "));

    assert!(run(&["help"]).status.success());
    // bare invocation prints usage and succeeds.
    assert!(run(&[]).status.success());
}

#[test]
fn unknown_command_fails() {
    let o = run(&["frobnicate"]);
    assert!(!o.status.success());
}

#[test]
fn reindex_query_stats_roundtrip_via_data_root() {
    let (dir, _repo, _recipes) = fixture();
    let root = dir.path().to_str().unwrap();

    // reindex deriving all paths under <data-root>.
    let o = run(&["reindex", root]);
    assert!(
        o.status.success(),
        "reindex: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(stdout(&o).contains("published: 2 indexed"));
    assert!(stdout(&o).contains("recipes:   1 indexed"));

    // query the file index.
    let o = run(&["query", "/usr/bin/foo", "--kind", "file", root]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("libfoo"));

    // who-requires reverse lookup.
    let o = run(&["query", "libcrypt.so.1", "--kind", "requires", root]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(out.contains("libfoo") && out.contains("bar"));

    // stats reports per-kind counts.
    let o = run(&["stats", root]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(out.contains("file") && out.contains("packages   2"));
    let age = out.lines().find_map(|l| l.strip_prefix("index age  ")).unwrap();
    assert!(age.ends_with('s') && age[..age.len() - 1].parse::<u64>().is_ok(), "{age:?}");

    // --full forces re-indexing past the watermark.
    let o = run(&["reindex", "--full", root]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("published: 2 indexed"));

    // a plain re-reindex is the all-skips path (watermarks now current).
    let o = run(&["reindex", root]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("2 skipped"));

    let o = run(&[
        "query",
        "/usr/bin/foo",
        "--kind",
        "file",
        "--repo",
        "stage0",
        "--limit",
        "5",
        root,
    ]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("libfoo"));

    // a repo that does not exist filters everything out -> fails loud.
    let o = run(&["query", "/usr/bin/foo", "--repo", "nonsuch", root]);
    assert!(!o.status.success());
}

#[test]
fn flag_without_value_fails() {
    assert!(!run(&["stats", "--db"]).status.success());
    assert!(!run(&["query", "foo", "--repo"]).status.success());
    assert!(!run(&["query", "--kind"]).status.success());
}

#[test]
fn query_no_hits_fails_loud() {
    let (dir, _repo, _recipes) = fixture();
    let root = dir.path().to_str().unwrap();
    run(&["reindex", root]);

    let o = run(&["query", "no-such-token-anywhere", root]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("0 hits"));
}

#[test]
fn query_empty_text_fails() {
    let (dir, _repo, _recipes) = fixture();
    let root = dir.path().to_str().unwrap();
    run(&["reindex", root]);
    // a positional that tokenizes to nothing.
    let o = run(&["query", "///", root]);
    assert!(!o.status.success());
}

#[test]
fn stats_on_empty_index_fails_loud() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("empty.sqlite");
    // create an empty but valid index.
    repo_search::open_or_init(&db).unwrap();
    let o = run(&["stats", "--db", db.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("empty index"));
}

#[test]
fn explicit_path_flags_override_data_root() {
    let (dir, repo, recipes) = fixture();
    let db = dir.path().join("custom.sqlite");
    let o = run(&[
        "reindex",
        "--db",
        db.to_str().unwrap(),
        "--repo-root",
        repo.to_str().unwrap(),
        "--recipes-root",
        recipes.to_str().unwrap(),
    ]);
    assert!(o.status.success());
    assert!(db.exists());

    let o = run(&[
        "query",
        "libfoo.so.1",
        "--kind",
        "provides",
        "--db",
        db.to_str().unwrap(),
    ]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("libfoo"));
}

#[test]
fn reindex_empty_roots_fails_loud() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("x.sqlite");
    let o = run(&[
        "reindex",
        "--db",
        db.to_str().unwrap(),
        "--repo-root",
        "/nonexistent/repo",
        "--recipes-root",
        "/nonexistent/recipes",
    ]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no sources"));
}

#[test]
fn missing_path_args_fail() {
    // query with no data-root and no --db.
    assert!(!run(&["query", "foo"]).status.success());
    // bad --kind value.
    let (dir, _r, _rr) = fixture();
    let root = dir.path().to_str().unwrap();
    run(&["reindex", root]);
    assert!(
        !run(&["query", "foo", "--kind", "bogus", root])
            .status
            .success()
    );
    // --limit non-number.
    assert!(
        !run(&["query", "foo", "--limit", "x", root])
            .status
            .success()
    );
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn pkg(repos: &std::path::Path, repo: &str, name: &str) {
    let file = format!("/usr/bin/{name}");
    write_pkg(repos, repo, name, "1", &pkg_meta(name, "1", &[&file], &[], &[]));
}

#[test]
fn streamed_repos_are_named_stream_dash_name_and_scratch_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let repos = dir.path().join("repos");
    pkg(&repos, "Sandcastle/Base", "sandbin");
    pkg(&repos, "Khufu/Base", "khufubin");
    pkg(&repos, "scratch", "scratchbin");
    pkg(&repos, "Sandcastle/scratch", "streamscratchbin");
    pkg(&repos, "stage0", "flatbin");
    std::fs::write(repos.join("stray"), "").unwrap();
    let root = dir.path().to_str().unwrap();

    let o = run(&["reindex", root]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("published: 3 indexed"), "{}", stdout(&o));
    for (repo, hit, miss) in [
        ("Sandcastle-Base", "sandbin", "khufubin"),
        ("Khufu-Base", "khufubin", "sandbin"),
        ("stage0", "flatbin", "sandbin"),
    ] {
        let q = |name: &str| run(&["query", &format!("/usr/bin/{name}"), "--repo", repo, root]);
        assert!(q(hit).status.success(), "{repo} misses {hit}");
        assert!(!q(miss).status.success(), "{repo} has {miss}");
    }
    for name in ["scratchbin", "streamscratchbin"] {
        assert!(!run(&["query", name, root]).status.success(), "{name} indexed");
    }
}

#[test]
fn topology_names_repos_as_the_dispatcher_does() {
    let dir = tempfile::tempdir().unwrap();
    let repos = dir.path().join("repos");
    let base = repos.join("Sandcastle/Base");
    pkg(&repos, "Sandcastle/Base", "sandbin");
    let reg = dir.path().join("recipes/local");
    common::write_recipe(&dir.path().join("recipes"), "r", "[recipe]\nname = \"r\"\n", &[]);
    std::fs::write(
        dir.path().join("topology.toml"),
        format!(
            "[[registries]]\nname = \"local\"\ngit_url = \"x\"\nlocal_path = \"{}\"\n\n\
             [[stage_repos]]\nname = \"SB\"\nroot = \"{}\"\nstream = \"Sandcastle\"\n",
            reg.display(),
            base.display()
        ),
    )
    .unwrap();
    let root = dir.path().to_str().unwrap();

    // The dispatcher indexed it first; a --full CLI run must keep its label.
    std::fs::create_dir(dir.path().join("state")).unwrap();
    let db = repo_search::open_or_init(&dir.path().join("state/search.sqlite")).unwrap();
    repo_search::reconcile(&db, "SB", &base).unwrap();
    drop(db);
    let o = run(&["reindex", "--full", root]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("published: 1 indexed"), "{}", stdout(&o));
    assert!(stdout(&o).contains("recipes:   1 indexed"), "{}", stdout(&o));
    let o = run(&["query", "/usr/bin/sandbin", "--repo", "SB", root]);
    assert!(o.status.success(), "{}", stderr(&o));

    // An explicit root flag bypasses the topology.
    let empty = dir.path().join("empty");
    let o = run(&["reindex", "--recipes-root", empty.to_str().unwrap(), root]);
    assert!(stdout(&o).contains("recipes:   0 indexed, 0 skipped"), "{}", stdout(&o));

    // --topology names one elsewhere.
    let elsewhere = dir.path().join("elsewhere.toml");
    std::fs::rename(dir.path().join("topology.toml"), &elsewhere).unwrap();
    let o = run(&["reindex", "--topology", elsewhere.to_str().unwrap(), root]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("published: 0 indexed, 1 skipped"), "{}", stdout(&o));

    std::fs::write(dir.path().join("topology.toml"), "[[stage_repos]\n").unwrap();
    let o = run(&["reindex", root]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("topology.toml"), "{}", stderr(&o));
}

#[test]
fn reindex_reports_malformed_sources() {
    let dir = tempfile::tempdir().unwrap();
    let repos = dir.path().join("repos");
    write_pkg(&repos, "stage0", "junk", "1", "garbage");
    let root = dir.path().to_str().unwrap();
    let o = run(&["reindex", root]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("published: 0 indexed, 0 skipped, 0 pruned, 1 malformed"));
    assert!(!stderr(&o).contains("no sources"));

    pkg(&repos, "stage0", "good");
    common::write_recipe(&dir.path().join("recipes"), "bad", "[recipe", &[]);
    let o = run(&["reindex", root]);
    assert!(stdout(&o).contains("recipes:   0 indexed, 0 skipped, 0 pruned, 1 malformed"));
}

#[test]
fn unknown_options_and_extra_arguments_fail() {
    let (dir, _r, _rr) = fixture();
    let root = dir.path().to_str().unwrap();
    for args in [
        &["reindex", "--ful", root][..],
        &["reindex", root, "extra"],
        &["query", "--kinds", "file", "x", root],
        &["query", "x", root, "extra"],
        &["stats", "--verbose", root],
        &["stats", root, "extra"],
    ] {
        let o = run(args);
        assert!(!o.status.success(), "{args:?}");
        let e = stderr(&o);
        assert!(e.contains("unknown option") || e.contains("unexpected argument"), "{args:?}: {e}");
    }
}

#[test]
fn double_dash_ends_options() {
    let (dir, _r, _rr) = fixture();
    let root = dir.path().to_str().unwrap();
    run(&["reindex", root]);
    let o = run(&["query", "--kind", "recipe_flag", "--", "-DCMAKE_BUILD_TYPE", root]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("bar"));
}

#[test]
fn an_unreadable_repo_root_fails() {
    let (dir, _r, recipes) = fixture();
    let file = dir.path().join("not-a-dir");
    std::fs::write(&file, "").unwrap();
    let o = run(&[
        "reindex",
        "--repo-root",
        file.to_str().unwrap(),
        "--recipes-root",
        recipes.to_str().unwrap(),
        dir.path().to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("read "), "{}", stderr(&o));
}

#[test]
fn reindex_reports_pruned_sources() {
    let (dir, repo, _recipes) = fixture();
    let root = dir.path().to_str().unwrap();
    run(&["reindex", root]);
    std::fs::remove_dir_all(repo.join("pkgs/bar")).unwrap();
    let o = run(&["reindex", root]);
    assert!(stdout(&o).contains("published: 0 indexed, 1 skipped, 1 pruned"), "{}", stdout(&o));
}

#[test]
fn stats_reports_index_age_in_the_largest_whole_unit() {
    let (dir, _r, _rr) = fixture();
    let root = dir.path().to_str().unwrap();
    run(&["reindex", root]);
    let db = rusqlite::Connection::open(dir.path().join("state/search.sqlite")).unwrap();
    // A clock tick between the UPDATE and the CLI read can add one second, so
    // each case lists both acceptable answers.
    for (ago, want) in [
        (0, ["0s", "1s"]),
        (88, ["88s", "89s"]),
        (90, ["1m", "1m"]),
        (5398, ["89m", "89m"]),
        (5400, ["1h", "1h"]),
        (172_798, ["47h", "47h"]),
        (172_800, ["2d", "2d"]),
        (-600, ["0s", "0s"]),
    ] {
        db.execute(
            "UPDATE indexed_sources SET indexed_at = strftime('%s','now') - ?1",
            [ago],
        )
        .unwrap();
        let out = stdout(&run(&["stats", root]));
        let age = out.lines().find_map(|l| l.strip_prefix("index age  ")).unwrap();
        assert!(want.contains(&age), "{ago}s ago: {age}");
    }
}
