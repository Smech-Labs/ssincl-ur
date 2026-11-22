//! The binary's exit codes: 0 clean, 1 stale drift or a failed watch pass,
//! 2 usage or setup errors.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::{manifest, write_pkg};
use deploy_env::Layout;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_smech-bump-watcher")).args(args).output().unwrap()
}

#[test]
fn watch_once_with_an_unreadable_topology_exits_1() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().to_str().unwrap();
    let out = run(&["watch", "--once", "--dry-run", "--root", root]);
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("topology.toml"));
}

#[test]
fn a_flag_missing_its_value_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = tmp.path().join("pins.toml");
    std::fs::write(&pins, "[pins]\nzlib = \"1.3.1-5\"\n").unwrap();
    let (repo, pins) = (tmp.path().to_str().unwrap(), pins.to_str().unwrap());
    for args in [
        vec!["scan", "--pins", pins, "--repo"],
        vec!["scan", "--repo", repo, "--pins"],
        vec!["scan", "--repo", repo, "--pins", pins, "--floor"],
        vec!["watch", "--once", "--root"],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("needs a value"), "{args:?}");
    }
}

#[test]
fn scan_reports_an_unparseable_pins_file() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = tmp.path().join("pins.toml");
    std::fs::write(&pins, "[pins\nzlib = \"1.3.1-5\"\n").unwrap();
    let out = run(&["scan", "--repo", tmp.path().to_str().unwrap(), "--pins", pins.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("parse ") && !stderr.contains("no [pins] entries"), "{stderr}");
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stale_repo(repo: &Path, pins: &Path) {
    write_pkg(repo, &manifest("nettle", "lib", "4.0", 2, &["libhogweed.so.7"], &[]));
    write_pkg(repo, &manifest("gnutls", "bin", "3.8.13", 9, &[], &["libhogweed.so.6"]));
    write_pkg(repo, &manifest("zlib", "lib", "1.3.1", 5, &["libz.so.1"], &[]));
    write_pkg(repo, &manifest("curl", "bin", "8.0", 1, &[], &["libz.so.1", "libnowhere.so.1"]));
    std::fs::write(
        pins,
        "[pins]\nnettle = \"4.0-2\"\ngnutls = \"3.8.13-9\"\nzlib = \"1.3.1-5\"\ncurl = \"8.0-1\"\n",
    )
    .unwrap();
}

#[test]
fn scan_with_stale_drift_exits_1_and_prints_both_kinds() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = tmp.path().join("pins.toml");
    stale_repo(tmp.path(), &pins);
    let out = run(&["scan", "--repo", tmp.path().to_str().unwrap(), "--pins", pins.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(
            "STALE   gnutls-3.8.13-9 requires libhogweed.so.6 (repo provides bumped capability via nettle)"
        ),
        "{text}"
    );
    assert!(text.contains("MISSING curl-8.0-1 requires libnowhere.so.1\n"), "{text}");
    assert!(stderr(&out).contains("4 recipe(s), 1 stale (rebuild-due), 1 missing"), "{}", stderr(&out));
}

#[test]
fn scan_json_is_parseable_and_carries_the_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let pins = tmp.path().join("pins.toml");
    stale_repo(tmp.path(), &pins);
    let out = run(&[
        "scan",
        "--json",
        "--repo",
        tmp.path().to_str().unwrap(),
        "--pins",
        pins.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let recipes: Vec<&str> = v.as_array().unwrap().iter().map(|d| d["recipe"].as_str().unwrap()).collect();
    assert!(recipes.contains(&"gnutls") && recipes.contains(&"curl"), "{recipes:?}");
}

#[test]
fn scan_of_a_clean_chain_exits_0() {
    let tmp = tempfile::tempdir().unwrap();
    write_pkg(tmp.path(), &manifest("zlib", "lib", "1.3.1", 5, &["libz.so.1"], &[]));
    write_pkg(tmp.path(), &manifest("curl", "bin", "8.0", 1, &[], &["libz.so.1"]));
    let pins = tmp.path().join("pins.toml");
    std::fs::write(&pins, "[pins]\nzlib = \"1.3.1-5\"\ncurl = \"8.0-1\"\n").unwrap();
    let out = run(&["scan", "--repo", tmp.path().to_str().unwrap(), "--pins", pins.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).is_empty());
}

#[test]
fn scan_with_only_missing_drift_exits_0() {
    let tmp = tempfile::tempdir().unwrap();
    write_pkg(tmp.path(), &manifest("curl", "bin", "8.0", 1, &[], &["libnowhere.so.1"]));
    let pins = tmp.path().join("pins.toml");
    std::fs::write(&pins, "[pins]\ncurl = \"8.0-1\"\n").unwrap();
    let out = run(&["scan", "--repo", tmp.path().to_str().unwrap(), "--pins", pins.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("MISSING curl-8.0-1 requires libnowhere.so.1"), "{}", stdout(&out));
    assert!(stderr(&out).contains("1 recipe(s), 0 stale (rebuild-due), 1 missing"), "{}", stderr(&out));
}

#[test]
fn scan_usage_and_setup_errors_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().to_str().unwrap();
    let empty = tmp.path().join("empty.toml");
    std::fs::write(&empty, "[pins]\n").unwrap();
    let unmatched = tmp.path().join("unmatched.toml");
    std::fs::write(&unmatched, "[pins]\nzlib = \"1.3.1-5\"\n").unwrap();
    let missing = tmp.path().join("missing.toml");
    let cases: [(Vec<&str>, &str); 7] = [
        (vec![], "usage: bump-watcher scan"),
        (vec!["scan", "--pins", empty.to_str().unwrap()], "at least one --repo"),
        (vec!["scan", "--repo", repo], "--pins is required"),
        (vec!["scan", "--repo", repo, "--pins", missing.to_str().unwrap()], "cannot read pins file"),
        (vec!["scan", "--repo", repo, "--pins", empty.to_str().unwrap()], "no [pins] entries"),
        (vec!["scan", "--repo", repo, "--pins", unmatched.to_str().unwrap()], "no winners resolved"),
        (vec!["scan", "--bogus"], "unknown argument '--bogus'"),
    ];
    for (args, want) in cases {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains(want), "{args:?}: {}", stderr(&out));
    }
}

#[test]
fn watch_usage_and_config_errors_exit_2() {
    let out = run(&["watch", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unknown argument '--bogus'"), "{}", stderr(&out));

    let root = tempfile::tempdir().unwrap();
    let cfg = Layout::under(root.path()).config_file("bump-watcher.toml");
    std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    std::fs::write(&cfg, "interval_secs = \"soon\"\n").unwrap();
    let out = run(&["watch", "--once", "--root", root.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("bump-watcher.toml"), "{}", stderr(&out));
}

#[test]
fn watch_once_dry_run_reports_would_seed_without_designer_and_exits_0() {
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let reg = layout.recipes().join("base");
    std::fs::create_dir_all(&reg).unwrap();
    std::fs::write(
        reg.join("registry.toml"),
        "[[recipe]]\npath = \"recipes/nettle\"\n[[recipe]]\npath = \"recipes/gnutls\"\n",
    )
    .unwrap();
    for (name, v, r) in [("nettle", "4.0", 2), ("gnutls", "3.8.13", 9)] {
        let dir = reg.join("recipes").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"{v}\"\nrelease = {r}\n"),
        )
        .unwrap();
    }
    let repo = layout.repos().join("Base");
    std::fs::create_dir_all(repo.join("metadata")).unwrap();
    std::fs::write(
        repo.join("metadata/provisional_pins.json"),
        r#"{"pins":{"nettle":{"version":"4.0","release":2},"gnutls":{"version":"3.8.13","release":9}}}"#,
    )
    .unwrap();
    write_pkg(&repo, &manifest("nettle", "lib", "4.0", 2, &["libhogweed.so.7"], &[]));
    write_pkg(&repo, &manifest("gnutls", "bin", "3.8.13", 9, &[], &["libhogweed.so.6"]));
    let cfg = layout.config_file("bump-watcher.toml");
    std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    std::fs::write(
        &cfg,
        "designer_mcp = \"/nonexistent/designer-mcp\"\n[[layer]]\nregistry = \"base\"\nrepo = \"Base\"\n",
    )
    .unwrap();

    let out = run(&["watch", "--once", "--dry-run", "--root", root.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("2 winners, 1 stale, 0 report-only, 1 seeded, 0 skipped, 0 converging, 0 stuck (dry-run)"),
        "{}",
        stderr(&out)
    );
}
