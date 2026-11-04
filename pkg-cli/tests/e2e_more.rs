use std::process::Command;

mod support;
use support::{fixture_manifest, pkg_bin, write_manifest};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).arg("--repos-dir").arg(support::empty_repos_dir()).args(args).output().expect("spawn pkg")
}

fn make_state_with(name: &str, version: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let mut state = pkg_state::open(&state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    tx.add(fixture_manifest(name, version)).unwrap();
    tx.commit().unwrap();
    tmp
}

#[test]
fn remove_dry_run_emits_plan() {
    let tmp = make_state_with("libfoo", "1.0.0");
    let state_root = tmp.path().join("state");
    let repo_dir = tmp.path().join("repo");
    let payload_dir = tmp.path().join("payloads");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&payload_dir).unwrap();

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "--state-root", state_root.to_str().unwrap(),
        "--payload-dir", payload_dir.to_str().unwrap(),
        "remove", "--dry-run", "libfoo",
    ]);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("- libfoo  1.0.0-1  [/bin]"), "stdout: {}", stdout);
}

#[test]
fn upgrade_dry_run_plans_newer_version() {
    let tmp = make_state_with("libfoo", "1.0.0");
    let state_root = tmp.path().join("state");
    let repo_dir = tmp.path().join("repo");
    let payload_dir = tmp.path().join("payloads");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&payload_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "2.0.0"));

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "--state-root", state_root.to_str().unwrap(),
        "--payload-dir", payload_dir.to_str().unwrap(),
        "upgrade", "--dry-run", "libfoo",
    ]);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Plan:"));
    assert!(stdout.contains("2.0.0"));
}

#[test]
fn compose_slice_dry_run_resolves_closure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let (pubkey, _priv) = pkg_sign::generate();
    let trust = pkg_sign::encode_pubkey(&pubkey);

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "compose", "slice",
        "--output", tmp.path().join("staging").to_str().unwrap(),
        "--closure", "libfoo",
        "--trust-key", &trust,
        "--dry-run",
    ]);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("+ libfoo  1.0.0-1  [/bin]"));
}

#[test]
fn compose_oci_bad_layout_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let (pubkey, _priv) = pkg_sign::generate();

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "compose", "oci",
        "--output", tmp.path().join("img").to_str().unwrap(),
        "--closure", "libfoo",
        "--trust-key", &pkg_sign::encode_pubkey(&pubkey),
        "--layout", "weird",
    ]);
    assert_eq!(out.status.code(), Some(2), "refused by the argument parser, before any fetch");
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid value 'weird' for '--layout"));
}

#[test]
fn compose_image_dry_run_resolves_closure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let (pubkey, _priv) = pkg_sign::generate();

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "compose", "image",
        "--output", tmp.path().join("disk.img").to_str().unwrap(),
        "--closure", "libfoo",
        "--trust-key", &pkg_sign::encode_pubkey(&pubkey),
        "--dry-run",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn compose_slice_bad_trust_key_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "compose", "slice",
        "--output", tmp.path().join("staging").to_str().unwrap(),
        "--closure", "libfoo",
        "--trust-key", "notvalidhex",
        "--dry-run",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("trust key"));
}

#[test]
fn bundle_install_missing_file_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(&[
        "--repo", tmp.path().to_str().unwrap(),
        "bundle", "install", "/nonexistent/path/x.pkgtar",
    ]);
    assert!(!out.status.success());
}

#[test]
fn bundle_create_without_a_closure_and_no_targets_json_errors() {
    // --tuf-dir is where the roots are read from when --closure is omitted;
    // the bundle's own metadata is signed as it is written, never copied from
    // there. A directory with no targets.json has no roots to offer.
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    // Any 32 bytes are a valid Ed25519 seed; signing must not be what fails.
    let key = tmp.path().join("bundle.key");
    std::fs::write(&key, [7u8; 32]).unwrap();

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "bundle", "create",
        "--output", tmp.path().join("out.pkgtar").to_str().unwrap(),
        "--tuf-dir", tmp.path().join("missing-tuf").to_str().unwrap(),
        "--sign-key", key.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("targets.json") || stderr.contains("No such file"),
        "stderr: {stderr}"
    );
}

#[test]
fn sign_wrong_key_size_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest_path = write_manifest(tmp.path(), &fixture_manifest("libfoo", "1.0.0"));
    let bad_key = tmp.path().join("bad.key");
    std::fs::write(&bad_key, b"too short").unwrap();
    let out = run(&[
        "sign", manifest_path.to_str().unwrap(),
        "--key", bad_key.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("32 raw bytes"));
}

#[test]
fn verify_sig_rejects_bad_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let mut m = fixture_manifest("libfoo", "1.0.0");
    let (pubkey, _priv) = pkg_sign::generate();
    m.signature.public_key = pkg_sign::encode_pubkey(&pubkey);
    m.signature.value = "ff".repeat(64);
    let path = write_manifest(tmp.path(), &m);
    let out = run(&["verify-sig", path.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("signature verification failed"));

    // A real signature over other bytes: the manifest was edited after signing.
    let (pk, sk) = pkg_sign::generate();
    let mut m = fixture_manifest("libfoo", "1.0.0");
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, &m).to_hex();
    m.package.version = "1.0.1".into();
    let path = write_manifest(tmp.path(), &m);
    let out = run(&["verify-sig", path.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("signature verification failed"));
}

#[test]
fn verify_sig_reports_json_and_names_an_off_curve_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (pk, sk) = pkg_sign::generate();
    let mut m = fixture_manifest("libfoo", "1.0.0");
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, &m).to_hex();
    let path = write_manifest(tmp.path(), &m);
    let out = run(&["--json", "verify-sig", path.to_str().unwrap()]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["valid"], true);
    assert_eq!(v["public_key"], m.signature.public_key);

    // Well-formed hex the manifest parser accepts, but no curve point.
    let off_curve = (0u8..=255)
        .map(|b| format!("{b:02x}").repeat(32))
        .find(|k| pkg_sign::decode_pubkey(k).is_err())
        .unwrap();
    let mut bad = m.clone();
    bad.signature.public_key = off_curve;
    let path = write_manifest(tmp.path(), &bad);
    let out = run(&["verify-sig", path.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("decode public_key"), "{err}");
}

#[test]
fn search_subpkg_match() {
    let tmp = tempfile::tempdir().unwrap();
    let mut m = fixture_manifest("libfoo", "1.0.0");
    m.package.subpkg = "dev".into();
    write_manifest(tmp.path(), &m);
    let out = run(&["--repo", tmp.path().to_str().unwrap(), "search", "dev"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("libfoo/dev"));
}

#[test]
fn install_dry_run_json_shape() {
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
        "--json",
        "--repo", repo_dir.to_str().unwrap(),
        "--state-root", state_root.to_str().unwrap(),
        "--payload-dir", payload_dir.to_str().unwrap(),
        "install", "--dry-run", "libfoo",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["kind"], "plan");
    assert_eq!(v["install"][0]["name"], "libfoo");
    assert_eq!(v["install"][0]["version"], "1.0.0");
}

#[test]
fn query_json_shape() {
    let tmp = make_state_with("libfoo", "3.1.4");
    let state_root = tmp.path().join("state");
    let out = run(&[
        "--json",
        "--state-root", state_root.to_str().unwrap(),
        "query", "libfoo",
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["hits"][0]["name"], "libfoo");
    assert_eq!(v["hits"][0]["version"], "3.1.4");
}

/// Every file kind, every capability relation, in both renderings.
#[test]
fn query_renders_file_kinds_and_capabilities() {
    use pkg_format::{Capability, DirectoryEntry, FileEntry, ProvideAttrs, RegularFile, SymlinkEntry};
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let mut m = fixture_manifest("libx", "1.0");
    m.files = vec![
        FileEntry::Regular(RegularFile {
            path: "/usr/bin/x".into(),
            mode: 0o4755,
            sha256: "ab".repeat(32),
            size: 3,
            uid: 0,
            gid: 0,
            build_id: None,
        }),
        FileEntry::Symlink(SymlinkEntry { path: "/usr/lib/a".into(), target: "b".into(), uid: 0, gid: 0 }),
        FileEntry::Directory(DirectoryEntry { path: "/usr/share/x".into(), mode: 0o755, uid: 0, gid: 0 }),
    ];
    m.deps.provides.insert(Capability::soname("libx.so.1"), ProvideAttrs::default());
    m.deps.requires.insert(Capability::soname("libc.so.6"), String::new());
    m.deps.conflicts.insert(Capability::package("oldx/bin"), String::new());
    let mut state = pkg_state::open(&state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    tx.add(m).unwrap();
    tx.commit().unwrap();
    drop(state);
    let sr = state_root.to_str().unwrap();
    let flags = ["--files", "--provides", "--requires", "--conflicts"];

    let mut args = vec!["--state-root", sr, "query", "libx"];
    args.extend(flags);
    let raw = run(&args);
    let out = String::from_utf8(raw.stdout).unwrap();
    assert!(raw.status.success(), "{}", String::from_utf8_lossy(&raw.stderr));
    for line in [
        "  f 4755 /usr/bin/x",
        "  l 0777 /usr/lib/a -> b",
        "  d 0755 /usr/share/x",
        "  provides soname:libx.so.1",
        "  requires soname:libc.so.6",
        "  conflicts package:oldx/bin",
    ] {
        assert!(out.lines().any(|l| l == line), "{line:?} missing:\n{out}");
    }

    let mut args = vec!["--json", "--state-root", sr, "query", "libx"];
    args.extend(flags);
    let v: serde_json::Value = serde_json::from_slice(&run(&args).stdout).unwrap();
    let hit = &v["hits"][0];
    assert_eq!(hit["files"][0], serde_json::json!({
        "type": "file", "path": "/usr/bin/x", "mode": "4755", "size": 3, "sha256": "ab".repeat(32)
    }));
    assert_eq!(hit["files"][1], serde_json::json!({"type": "symlink", "path": "/usr/lib/a", "target": "b"}));
    assert_eq!(hit["files"][2], serde_json::json!({"type": "dir", "path": "/usr/share/x", "mode": "0755"}));
    assert_eq!(hit["provides"], serde_json::json!(["soname:libx.so.1"]));
    assert_eq!(hit["requires"], serde_json::json!(["soname:libc.so.6"]));
    assert_eq!(hit["conflicts"], serde_json::json!(["package:oldx/bin"]));
}

#[test]
fn sign_json_emits_pubkey() {
    let tmp = tempfile::tempdir().unwrap();
    let manifest_path = write_manifest(tmp.path(), &fixture_manifest("libfoo", "1.0.0"));
    let (_pub, priv_key) = pkg_sign::generate();
    let key_path = tmp.path().join("k");
    std::fs::write(&key_path, priv_key.to_bytes().as_slice()).unwrap();
    let out = run(&[
        "--json", "sign",
        manifest_path.to_str().unwrap(),
        "--key", key_path.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["public_key"].as_str().unwrap().len() == 64);
    assert!(v["signature"].as_str().unwrap().len() == 128);
}

#[test]
fn parse_spec_with_version_and_subpkg() {
    // Drive install --dry-run with a "name/subpkg=version" spec to
    // exercise both parse_spec branches.
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    let payload_dir = tmp.path().join("payloads");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&payload_dir).unwrap();
    let mut m = fixture_manifest("libfoo", "1.0.0");
    m.package.subpkg = "dev".into();
    write_manifest(&repo_dir, &m);
    let _ = pkg_state::open(&state_root).unwrap();

    let out = run(&[
        "--repo", repo_dir.to_str().unwrap(),
        "--state-root", state_root.to_str().unwrap(),
        "--payload-dir", payload_dir.to_str().unwrap(),
        "install", "--dry-run", "libfoo/dev=1.0.0",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A dev subpackage is not runtime content, so it keeps its own row.
    assert!(String::from_utf8_lossy(&out.stdout).contains("libfoo/dev  1.0.0-1"));
}
