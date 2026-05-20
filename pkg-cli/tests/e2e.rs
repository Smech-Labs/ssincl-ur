use std::process::Command;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).args(args).output().expect("spawn pkg")
}

#[test]
fn search_finds_repo_match() {
    let tmp = tempfile::tempdir().unwrap();
    write_manifest(tmp.path(), &fixture_manifest("libfoo", "1.0.0"));
    let out = run(&["--repo", tmp.path().to_str().unwrap(), "search", "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libfoo/main"), "stdout: {}", stdout);
    assert!(stdout.contains("1.0.0"));
}

#[test]
fn search_no_matches_json() {
    let tmp = tempfile::tempdir().unwrap();
    write_manifest(tmp.path(), &fixture_manifest("libbar", "0.1"));
    let out = run(&[
        "--json",
        "--repo",
        tmp.path().to_str().unwrap(),
        "search",
        "nosuch",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], serde_json::Value::Bool(true));
    assert!(v["hits"].as_array().unwrap().is_empty());
}

#[test]
fn info_prints_manifest_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let path = write_manifest(tmp.path(), &fixture_manifest("libfoo", "2.0.0"));
    let out = run(&["info", path.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libfoo/main 2.0.0-1"));
    assert!(stdout.contains("license:"));
}

#[test]
fn info_json_shape() {
    let tmp = tempfile::tempdir().unwrap();
    let path = write_manifest(tmp.path(), &fixture_manifest("libfoo", "2.0.0"));
    let out = run(&["--json", "info", path.to_str().unwrap()]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["name"], "libfoo");
    assert_eq!(v["version"], "2.0.0");
    assert_eq!(v["release"], 1);
    assert_eq!(v["file_count"], 1);
}

#[test]
fn query_lists_installed() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let mut state = pkg_state::open(&state_root).unwrap();
    let m = fixture_manifest("libfoo", "3.1.4");
    {
        let mut tx = state.begin_transaction().unwrap();
        tx.add(m).unwrap();
        tx.commit().unwrap();
    }

    let out = run(&[
        "--state-root",
        state_root.to_str().unwrap(),
        "query",
        "libfoo",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libfoo/main 3.1.4-1"), "stdout: {}", stdout);
}

#[test]
fn query_missing_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let _ = pkg_state::open(&state_root).unwrap();

    let out = run(&[
        "--state-root",
        state_root.to_str().unwrap(),
        "query",
        "ghost",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not installed"));
}

#[test]
fn sign_then_verify_sig_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest_path = write_manifest(tmp.path(), &fixture_manifest("libfoo", "1.2.3"));

    let (_pub, priv_key) = pkg_sign::generate();
    let key_path = tmp.path().join("priv.key");
    std::fs::write(&key_path, priv_key.to_bytes().as_slice()).unwrap();

    let sign_out = run(&[
        "sign",
        manifest_path.to_str().unwrap(),
        "--key",
        key_path.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let verify_out = run(&["verify-sig", manifest_path.to_str().unwrap()]);
    assert!(
        verify_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("signature valid"));
}

#[test]
fn install_dry_run_emits_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    let payload_dir = tmp.path().join("payloads");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&payload_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let _ = pkg_state::open(&state_root).unwrap();

    let out = run(&[
        "--repo",
        repo_dir.to_str().unwrap(),
        "--state-root",
        state_root.to_str().unwrap(),
        "--payload-dir",
        payload_dir.to_str().unwrap(),
        "install",
        "--dry-run",
        "libfoo",
    ]);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Plan:"));
    assert!(stdout.contains("+ libfoo/main 1.0.0"));
}

#[test]
fn verify_subcommand_reports_not_implemented() {
    let out = run(&["verify", "anything"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not implemented"));
}
