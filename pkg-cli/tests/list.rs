use std::process::Command;

use pkg_format::Manifest;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest_canonical};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).args(args).output().expect("spawn pkg")
}

/// A fixture manifest with an explicit subpkg + version-release.
fn sub(name: &str, subpkg: &str, version: &str, release: u32) -> Manifest {
    let mut m = fixture_manifest(name, version);
    m.package.subpkg = subpkg.into();
    m.package.release = release;
    m
}

/// A canonical --repo carrying openssl (bin/data/lib/dev/man/debug) and
/// zlib/lib, each at a single current N-V-R, plus an installed state holding
/// the same set. Returns (repo_root, state_root, tempdir-guard).
fn openssl_and_zlib() -> (std::path::PathBuf, std::path::PathBuf, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();

    let manifests = [
        sub("openssl", "bin", "3.5.7", 4),
        sub("openssl", "data", "3.5.7", 4),
        sub("openssl", "lib", "3.5.7", 4),
        sub("openssl", "dev", "3.5.7", 4),
        sub("openssl", "man", "3.5.7", 4),
        sub("openssl", "debug", "3.5.7", 4),
        sub("zlib", "lib", "1.3.1", 2),
    ];

    let mut state = pkg_state::open(&state_root).unwrap();
    {
        let mut tx = state.begin_transaction().unwrap();
        for m in &manifests {
            write_manifest_canonical(&repo, m);
            tx.add(m.clone()).unwrap();
        }
        tx.commit().unwrap();
    }
    (repo, state_root, tmp)
}

fn stdout_of(out: &std::process::Output) -> String {
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn list_installed_is_flat_per_subpkg() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    let s = stdout_of(&out);
    // Every installed subpkg on its own row, attributed to the local repo.
    for line in [
        "openssl/bin",
        "openssl/data",
        "openssl/lib",
        "openssl/dev",
        "openssl/man",
        "openssl/debug",
        "zlib/lib",
    ] {
        assert!(s.contains(line), "missing {line} in:\n{s}");
    }
    assert!(s.contains("3.5.7-4"), "{s}");
    assert!(s.contains("1.3.1-2"), "{s}");
    assert!(s.contains("local"), "repo column absent:\n{s}");
    // Flat mode never brackets.
    assert!(!s.contains('['), "flat mode should not collapse:\n{s}");
}

#[test]
fn list_main_collapses_runtime_leaves_the_rest() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--main",
    ]);
    let s = stdout_of(&out);
    // Runtime subpkgs fold into one openssl row with a sorted bracket.
    assert!(
        s.contains("[/bin, /data, /lib]"),
        "runtime subpkgs not collapsed:\n{s}"
    );
    // Non-runtime subpkgs stay on their own rows.
    assert!(s.contains("openssl/dev"), "{s}");
    assert!(s.contains("openssl/man"), "{s}");
    assert!(s.contains("openssl/debug"), "{s}");
    // zlib has only a runtime lib -> collapsed name row, bracket [/lib].
    assert!(s.contains("[/lib]"), "{s}");
    // The dev/man/debug subpkgs are NOT inside the collapsed bracket.
    assert!(!s.contains("/dev,"), "dev leaked into bracket:\n{s}");
    assert!(!s.contains("/debug]"), "debug leaked into bracket:\n{s}");
}

#[test]
fn list_all_lists_every_repo_package() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--all",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("openssl/bin"), "{s}");
    assert!(s.contains("zlib/lib"), "{s}");
    assert!(s.contains("local"), "{s}");
}

#[test]
fn list_json_is_flat_regardless_of_main() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--main",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));
    assert_eq!(v["source"], "installed");
    let pkgs = v["packages"].as_array().unwrap();
    // Seven installed subpkgs, one JSON entry each -- --main does not merge.
    assert_eq!(pkgs.len(), 7, "{v}");
    let openssl_bin = pkgs
        .iter()
        .find(|p| p["name"] == "openssl" && p["subpkg"] == "bin")
        .expect("openssl/bin present");
    assert_eq!(openssl_bin["version"], "3.5.7");
    assert_eq!(openssl_bin["release"], 4);
    assert_eq!(openssl_bin["repo"], "local");
}

#[test]
fn list_all_json_reports_repo_source() {
    let (repo, state, _g) = openssl_and_zlib();
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
        "--all",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["source"], "repo");
    assert!(!v["packages"].as_array().unwrap().is_empty());
}

// Attribution comes from the pin file, not a manifest walk: a repo whose
// metadata/pins.json names openssl+zlib labels the installed rows without the
// full chain index being built.
#[test]
fn list_repo_column_comes_from_pins_file() {
    let (repo, state, _g) = openssl_and_zlib();
    let meta = repo.join("metadata");
    std::fs::create_dir_all(&meta).unwrap();
    std::fs::write(
        meta.join("pins.json"),
        r#"{"pins":{"openssl":{"version":"3.5.7","release":4},
                   "zlib":{"version":"1.3.1","release":2}}}"#,
    )
    .unwrap();
    let out = run(&[
        "--json",
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    for p in v["packages"].as_array().unwrap() {
        assert_eq!(p["repo"], "local", "every row attributed via pins: {p}");
    }
}

// A name no repo pins and no pkgs/ dir carries is labelled `-`, never guessed.
#[test]
fn list_unowned_name_is_dash() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    let mut st = pkg_state::open(&state).unwrap();
    {
        let mut tx = st.begin_transaction().unwrap();
        tx.add(sub("ghost", "bin", "1.0", 1)).unwrap();
        tx.commit().unwrap();
    }
    let out = run(&[
        "--repo",
        repo.to_str().unwrap(),
        "--state-root",
        state.to_str().unwrap(),
        "list",
    ]);
    let s = stdout_of(&out);
    assert!(s.contains("ghost/bin"), "{s}");
    assert!(s.contains(" -"), "unowned name should show `-`:\n{s}");
}

#[test]
fn list_empty_state_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let _ = pkg_state::open(&state).unwrap();
    let out = run(&["--state-root", state.to_str().unwrap(), "list"]);
    let s = stdout_of(&out);
    assert!(s.contains("(no packages)"), "{s}");
}
