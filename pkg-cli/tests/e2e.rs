use std::process::Command;

mod support;
use support::{
    build_payload, fixture_manifest, manifest_with_one_file, pkg_bin, write_manifest,
    write_payload_canonical,
};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(pkg_bin()).arg("--repos-dir").arg(support::empty_repos_dir()).args(args).output().expect("spawn pkg")
}

#[test]
fn search_finds_repo_match() {
    let tmp = tempfile::tempdir().unwrap();
    write_manifest(tmp.path(), &fixture_manifest("libfoo", "1.0.0"));
    let out = run(&["--repo", tmp.path().to_str().unwrap(), "search", "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Collapsed by default, as every human listing is.
    assert!(stdout.contains("libfoo  1.0.0  [/bin]"), "stdout: {}", stdout);
}

#[test]
fn search_provides_matches_capability_and_annotates() {
    let tmp = tempfile::tempdir().unwrap();
    let mut m = fixture_manifest("libfoo", "1.0.0");
    m.deps.provides.insert(
        pkg_format::Capability::soname("libfoo.so.1"),
        pkg_format::ProvideAttrs::default(),
    );
    write_manifest(tmp.path(), &m);
    let repo = tmp.path().to_str().unwrap();

    // Bare name search does not look at provides, so the soname is a miss.
    let out = run(&["--repo", repo, "search", "libfoo.so"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("(no matches)"));

    // --provides matches it and names the relation + capability.
    let out = run(&["--repo", repo, "search", "libfoo.so", "--provides"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("libfoo  1.0.0  [/bin]"), "stdout: {stdout}");
    assert!(stdout.contains("provides soname:libfoo.so.1"), "stdout: {stdout}");
}

#[test]
fn query_files_lists_shipped_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    install_one(&state_root, &fixture_manifest("libfoo", "1.0.0"));
    let out = run(&["query", "--state-root", state_root.to_str().unwrap(), "--files", "libfoo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("f 0644 /usr/share/libfoo/marker"), "stdout: {stdout}");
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
    assert!(stdout.contains("libfoo/bin 2.0.0-1"));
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
    assert!(stdout.contains("libfoo/bin 3.1.4-1"), "stdout: {}", stdout);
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
    assert!(stdout.contains("+ libfoo  1.0.0-1  [/bin]"));
}

fn install_dry_run(repo: &std::path::Path, state: &std::path::Path, specs: &[&str]) -> std::process::Output {
    let mut args = vec![
        "--repo", repo.to_str().unwrap(),
        "--state-root", state.to_str().unwrap(),
        "--collapse=none", "install", "--dry-run",
    ];
    args.extend_from_slice(specs);
    run(&args)
}

/// A pinned spec folds in history for its own name only: bar still resolves
/// at its pointer, not at the highest build on disk.
#[test]
fn a_pinned_spec_leaves_its_neighbours_on_the_current_set() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    for (name, version) in [("foo", "1.2.0"), ("foo", "1.3.0"), ("bar", "1.0.0"), ("bar", "2.0.0")] {
        support::write_manifest_canonical(&repo, &fixture_manifest(name, version));
    }
    let current: Vec<String> = ["pkgs/foo/bin/1.3.0/1/x86_64/pkg-meta", "pkgs/bar/bin/1.0.0/1/x86_64/pkg-meta"]
        .iter()
        .map(|k| format!("\"{k}\":{{\"length\":0,\"hashes\":{{}}}}"))
        .collect();
    std::fs::create_dir_all(repo.join("metadata")).unwrap();
    std::fs::write(
        repo.join("metadata/targets.json"),
        format!(
            "{{\"signed\":{{\"_type\":\"targets\",\"spec_version\":\"1.0.0\",\"version\":1,\
             \"expires\":\"2099-01-01T00:00:00Z\",\"targets\":{{{}}}}},\"signatures\":[]}}",
            current.join(",")
        ),
    )
    .unwrap();

    let out = install_dry_run(&repo, &state, &["foo=1.2.0", "bar"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("+ foo/bin 1.2.0-1"), "{stdout}");
    assert!(stdout.contains("+ bar/bin 1.0.0-1"), "{stdout}");
}

/// Without a pointer a bare name at two builds is refused on the pinned path
/// too, never maxed.
#[test]
fn a_pinned_spec_does_not_unlock_an_ambiguous_neighbour() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    for (name, version) in [("foo", "1.2.0"), ("bar", "1.0.0"), ("bar", "2.0.0")] {
        support::write_manifest_canonical(&repo, &fixture_manifest(name, version));
    }
    for specs in [&["foo=1.2.0", "bar"][..], &["bar"][..]] {
        let out = install_dry_run(&repo, &state, specs);
        assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("no current-version pointer for bar/bin"), "{specs:?}: {err}");
    }
}

#[test]
fn info_refuses_a_name_with_several_runtime_subpkgs() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    for subpkg in ["bin", "lib"] {
        let mut m = fixture_manifest("libfoo", "1.0.0");
        m.package.subpkg = subpkg.into();
        support::write_manifest_canonical(&repo, &m);
    }
    let out = run(&["--repo", repo.to_str().unwrap(), "info", "libfoo"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("name one") && err.contains("libfoo/bin") && err.contains("libfoo/lib"), "{err}");
    let out = run(&["--repo", repo.to_str().unwrap(), "info", "libfoo/bin"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn keygen_writes_a_private_key_once() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let keygen = || {
        Command::new(pkg_bin())
            .env("XDG_CONFIG_HOME", tmp.path())
            .args(["--json", "keygen"])
            .output()
            .unwrap()
    };
    let out = keygen();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(pkg_sign::decode_pubkey(v["public_key"].as_str().unwrap()).is_ok());
    let mode = std::fs::metadata(v["path"].as_str().unwrap()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!keygen().status.success(), "a second keygen replaced the key");
}

#[test]
fn completion_prints_a_script() {
    let out = run(&["completion", "bash"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("pkg"));
}

/// sha256 of the empty byte string -- the fixture file is written empty so the
/// manifest can carry a real digest without hashing in the test.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn install_one(state_root: &std::path::Path, m: &pkg_format::Manifest) {
    let mut state = pkg_state::open(state_root).unwrap();
    let mut tx = state.begin_transaction().unwrap();
    tx.add(m.clone()).unwrap();
    tx.commit().unwrap();
}

#[test]
fn verify_passes_clean_then_flags_tampered() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&state_root).unwrap();

    let disk = root.join("usr/share/vpkg/marker");
    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::write(&disk, b"").unwrap();
    std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o644)).unwrap();

    let mut m = fixture_manifest("vpkg", "1.0.0");
    m.files = vec![pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: "/usr/share/vpkg/marker".into(),
        mode: 0o644,
        sha256: EMPTY_SHA256.into(),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    install_one(&state_root, &m);

    let sr = state_root.to_str().unwrap();
    let rt = root.to_str().unwrap();
    let out = run(&["verify", "--state-root", sr, "--root", rt, "vpkg"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok    f /usr/share/vpkg/marker"));

    // Grow the file: size no longer matches the manifest -> nonzero exit.
    std::fs::write(&disk, b"tampered").unwrap();
    let out = run(&["verify", "--state-root", sr, "--root", rt, "vpkg"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAIL  size /usr/share/vpkg/marker"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("1 of 1 files failed"));
}

#[test]
fn verify_missing_file_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let mut m = fixture_manifest("gone", "1.0.0");
    m.files = vec![pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: "/usr/share/gone/marker".into(),
        mode: 0o644,
        sha256: EMPTY_SHA256.into(),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    })];
    install_one(&state_root, &m);
    // --root points at an empty tree, so the file is absent.
    let empty_root = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_root).unwrap();
    let out = run(&[
        "verify",
        "--state-root",
        state_root.to_str().unwrap(),
        "--root",
        empty_root.to_str().unwrap(),
        "gone",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAIL  missing /usr/share/gone/marker"));
}

#[test]
fn repair_restores_a_drifted_file_verify_recommends_it() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let root = tmp.path().join("root");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&repo).unwrap();

    let path = "/usr/share/pkg-licenses/foo/COPYING";
    let content = b"the real license text\n";
    let m = manifest_with_one_file("foo", "1.0.0", path, content);
    let (m, payload) = build_payload(m, path, content);
    write_payload_canonical(&repo, &m.payload.sha256, &payload);
    install_one(&state_root, &m);

    // Lay the correct file on disk (mode from the manifest), then inject drift.
    let disk = root.join(path.strip_prefix('/').unwrap());
    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::write(&disk, content).unwrap();
    std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&disk, b"corrupted").unwrap();

    let sr = state_root.to_str().unwrap();
    let rt = root.to_str().unwrap();
    let rp = repo.to_str().unwrap();

    // verify fails and recommends repair.
    let out = run(&["verify", "--state-root", sr, "--root", rt, "foo"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAIL  size /usr/share/pkg-licenses/foo/COPYING"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("pkg repair foo"));

    // dry-run repair reports but writes nothing.
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "--dry-run", "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("would restore 1"));
    assert_eq!(std::fs::read(&disk).unwrap(), b"corrupted");

    // repair restores it from the payload.
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("restored 1 file"));
    assert_eq!(std::fs::read(&disk).unwrap(), content);

    // verify is clean again; a second repair is a no-op.
    let out = run(&["verify", "--state-root", sr, "--root", rt, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("nothing to repair"));

    // A same-size, one-byte flip only the digest sees is restored too.
    let mut flipped = content.to_vec();
    flipped[0] ^= 1;
    std::fs::write(&disk, &flipped).unwrap();
    let out = run(&["verify", "--state-root", sr, "--root", rt, "foo"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAIL  sha256"));
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(&disk).unwrap(), content);
}

/// S1 (review 2026-10-27): repair laid files through a parent directory the
/// manifest does not declare, so a parent swapped for a symlink sent root's
/// writes, chowns and chmods outside the root.
#[test]
fn repair_never_writes_through_a_symlinked_directory() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let (state_root, root, repo) = (tmp.path().join("state"), tmp.path().join("root"), tmp.path().join("repo"));
    let (outside, outside_dir) = (tmp.path().join("outside"), tmp.path().join("outside-dir"));
    for d in [&state_root, &repo, &outside, &outside_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::set_permissions(&outside_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let path = "/usr/share/pkg-licenses/foo/COPYING";
    let content = b"the real license text\n";
    let mut m = manifest_with_one_file("foo", "1.0.0", path, content);
    m.files.insert(
        0,
        pkg_format::FileEntry::Directory(pkg_format::DirectoryEntry {
            path: "/usr/share/foo-dir".into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        }),
    );
    let staging = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(staging.path().join("usr/share/foo-dir")).unwrap();
    let staged = staging.path().join(path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();
    let mut payload = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut payload).unwrap();
    m.payload.size = payload.len() as u64;
    m.payload.sha256 = support::sha256_hex(&payload);
    write_payload_canonical(&repo, &m.payload.sha256, &payload);
    install_one(&state_root, &m);

    let (sr, rt, rp) = (state_root.to_str().unwrap(), root.to_str().unwrap(), repo.to_str().unwrap());
    let share = root.join("usr/share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir(share.join("foo-dir")).unwrap();
    std::os::unix::fs::symlink(&outside, share.join("pkg-licenses")).unwrap();
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(!out.status.success(), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "written outside the root");

    // The declared directory itself swapped for a symlink: refused, and the
    // directory it points at keeps its mode.
    std::fs::remove_file(share.join("pkg-licenses")).unwrap();
    std::fs::remove_dir(share.join("foo-dir")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, share.join("foo-dir")).unwrap();
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a directory"), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::metadata(&outside_dir).unwrap().permissions().mode() & 0o7777, 0o700);
}

/// T2 (review 2026-10-27): a whole missing subtree -- a directory, the file
/// in it and a symlink -- is laid back with nothing left behind.
#[test]
fn repair_lays_back_a_removed_directory_its_file_and_a_symlink() {
    use std::os::unix::fs::PermissionsExt;
    use pkg_format::{DirectoryEntry, FileEntry, SymlinkEntry};
    let tmp = tempfile::tempdir().unwrap();
    let (state_root, root, repo) = (tmp.path().join("state"), tmp.path().join("root"), tmp.path().join("repo"));
    for d in [&state_root, &repo] {
        std::fs::create_dir_all(d).unwrap();
    }
    let path = "/usr/share/foo/data";
    let content = b"data\n";
    let mut m = manifest_with_one_file("foo", "1.0.0", path, content);
    m.files.insert(0, FileEntry::Symlink(SymlinkEntry { path: "/usr/bin/foo-link".into(), target: "foo".into(), uid: 0, gid: 0 }));
    m.files.insert(1, FileEntry::Directory(DirectoryEntry { path: "/usr/share/foo".into(), mode: 0o750, uid: 0, gid: 0 }));
    let staging = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(staging.path().join("usr/bin")).unwrap();
    std::fs::create_dir_all(staging.path().join("usr/share/foo")).unwrap();
    std::os::unix::fs::symlink("foo", staging.path().join("usr/bin/foo-link")).unwrap();
    std::fs::write(staging.path().join("usr/share/foo/data"), content).unwrap();
    let mut payload = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut payload).unwrap();
    m.payload.size = payload.len() as u64;
    m.payload.sha256 = support::sha256_hex(&payload);
    write_payload_canonical(&repo, &m.payload.sha256, &payload);
    install_one(&state_root, &m);

    let (sr, rt, rp) = (state_root.to_str().unwrap(), root.to_str().unwrap(), repo.to_str().unwrap());
    std::fs::create_dir_all(root.join("usr")).unwrap();
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("restored 3 file"), "{}", String::from_utf8_lossy(&out.stdout));
    let dir = std::fs::symlink_metadata(root.join("usr/share/foo")).unwrap();
    assert!(dir.is_dir());
    assert_eq!(dir.permissions().mode() & 0o7777, 0o750);
    assert_eq!(std::fs::read(root.join("usr/share/foo/data")).unwrap(), content);
    assert_eq!(std::fs::read_link(root.join("usr/bin/foo-link")).unwrap(), std::path::Path::new("foo"));
    let left: Vec<_> = walk(&root).into_iter().filter(|p| p.to_string_lossy().contains(".pkg-repair")).collect();
    assert!(left.is_empty(), "left behind: {left:?}");
    let out = run(&["verify", "--state-root", sr, "--root", rt, "foo"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if std::fs::symlink_metadata(&p).unwrap().is_dir() {
            out.extend(walk(&p));
        }
        out.push(p);
    }
    out
}

#[test]
fn repair_keeps_an_edited_config_and_restores_the_rest() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let (state_root, root, repo) = (tmp.path().join("state"), tmp.path().join("root"), tmp.path().join("repo"));
    for d in [&state_root, &root, &repo] {
        std::fs::create_dir_all(d).unwrap();
    }
    let (conf, bin) = ("/etc/foo.conf", "/usr/bin/foo");
    let (conf_body, bin_body) = (b"default = 1\n".as_slice(), b"the binary\n".as_slice());

    // A two-file payload: the one-file helpers cannot carry an /etc file
    // beside a drifted one.
    let mut m = manifest_with_one_file("foo", "1.0.0", bin, bin_body);
    m.files.push(manifest_with_one_file("foo", "1.0.0", conf, conf_body).files.remove(0));
    let staging = tempfile::tempdir().unwrap();
    for (path, body) in [(bin, bin_body), (conf, conf_body)] {
        let staged = staging.path().join(path.trim_start_matches('/'));
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, body).unwrap();
    }
    let mut payload = Vec::new();
    pkg_payload::write_payload(staging.path(), &m, &mut payload).unwrap();
    m.payload.size = payload.len() as u64;
    m.payload.sha256 = support::sha256_hex(&payload);
    write_payload_canonical(&repo, &m.payload.sha256, &payload);
    install_one(&state_root, &m);

    let at = |p: &str| root.join(p.trim_start_matches('/'));
    for (path, body) in [(bin, b"corrupted".as_slice()), (conf, b"default = 2\n".as_slice())] {
        std::fs::create_dir_all(at(path).parent().unwrap()).unwrap();
        std::fs::write(at(path), body).unwrap();
        std::fs::set_permissions(at(path), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (sr, rt, rp) = (state_root.to_str().unwrap(), root.to_str().unwrap(), repo.to_str().unwrap());

    // verify fails on the binary only, and says the config is kept.
    let out = run(&["verify", "--quiet", "--state-root", sr, "--root", rt, "foo"]);
    assert!(!out.status.success());
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("KEPT  config /etc/foo.conf"), "{stdout}");
    assert!(stderr.contains("/etc/foo.conf is edited and differs from the package; it is kept"), "{stderr}");
    assert!(stderr.contains("1 of 2 files failed"), "{stderr}");

    let out = run(&["--json", "repair", "--state-root", sr, "--root", rt, "--repo", rp, "--dry-run", "foo"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["would_restore"], 1);
    assert_eq!(v["repaired"][0]["files"], serde_json::json!([bin]));
    assert_eq!(v["kept"], serde_json::json!([conf]));

    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("warning: /etc/foo.conf is edited and differs from the package; it is kept"), "{stderr}");
    assert_eq!(std::fs::read(at(bin)).unwrap(), bin_body);
    assert_eq!(std::fs::read(at(conf)).unwrap(), b"default = 2\n");
    assert!(!root.join(".pkg-repair-staging").exists());

    // Only the edit is left: verify passes, loudly; nothing to repair.
    let out = run(&["--json", "verify", "--quiet", "--state-root", sr, "--root", rt, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("/etc/foo.conf is edited"));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((v["ok"].clone(), v["failed"].clone()), (serde_json::json!(true), serde_json::json!(0)));
    assert_eq!(v["kept"], serde_json::json!([conf]));
    assert_eq!(v["packages"][0]["kept"], serde_json::json!([conf]));
    assert_eq!(v["packages"][0]["problems"], serde_json::json!([]));
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("nothing to repair"));
    assert_eq!(std::fs::read(at(conf)).unwrap(), b"default = 2\n");

    // The shipped content with the wrong mode is drift, not an edit.
    std::fs::write(at(conf), conf_body).unwrap();
    std::fs::set_permissions(at(conf), std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::metadata(at(conf)).unwrap().permissions().mode() & 0o7777, 0o755);
}

#[test]
fn repair_reports_json_and_a_payload_it_cannot_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let (state_root, root, repo, empty) =
        (tmp.path().join("state"), tmp.path().join("root"), tmp.path().join("repo"), tmp.path().join("empty"));
    for d in [&state_root, &repo, &empty] {
        std::fs::create_dir_all(d).unwrap();
    }
    let path = "/usr/share/pkg-licenses/foo/COPYING";
    let content = b"the real license text\n";
    let (m, payload) = build_payload(manifest_with_one_file("foo", "1.0.0", path, content), path, content);
    write_payload_canonical(&repo, &m.payload.sha256, &payload);
    install_one(&state_root, &m);
    let disk = root.join(path.strip_prefix('/').unwrap());
    std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
    std::fs::write(&disk, b"drifted").unwrap();
    let (sr, rt) = (state_root.to_str().unwrap(), root.to_str().unwrap());

    let out = run(&["repair", "--state-root", sr, "--root", rt, "--repo", empty.to_str().unwrap(), "foo"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(&format!("foo/bin: fetch payload {}", m.payload.sha256)), "{err}");
    assert_eq!(std::fs::read(&disk).unwrap(), b"drifted");

    let rp = repo.to_str().unwrap();
    let out = run(&["--json", "repair", "--state-root", sr, "--root", rt, "--repo", rp, "--dry-run", "foo"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["would_restore"], 1);
    assert_eq!(v["repaired"][0]["package"], "foo/bin");
    assert_eq!(v["repaired"][0]["files"], serde_json::json!([path]));

    let out = run(&["--json", "repair", "--state-root", sr, "--root", rt, "--repo", rp, "foo"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["restored"], 1);
    assert_eq!(v["repaired"][0]["files"], serde_json::json!([path]));
    assert_eq!(std::fs::read(&disk).unwrap(), content);
}

#[test]
fn verify_all_checks_every_package_and_names_the_ones_to_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&state_root).unwrap();
    for name in ["clean", "drift"] {
        let path = format!("/usr/share/{name}/marker");
        let disk = root.join(&path[1..]);
        std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
        std::fs::write(&disk, if name == "drift" { &b"x"[..] } else { b"" }).unwrap();
        let mut m = fixture_manifest(name, "1.0.0");
        m.files = vec![pkg_format::FileEntry::Regular(pkg_format::RegularFile {
            path,
            mode: 0o644,
            sha256: EMPTY_SHA256.into(),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })];
        install_one(&state_root, &m);
    }
    let (sr, rt) = (state_root.to_str().unwrap(), root.to_str().unwrap());

    let out = run(&["verify", "--state-root", sr, "--root", rt, "--all", "--quiet"]);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, "drift/bin\n  FAIL  size /usr/share/drift/marker\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 of 2 files failed") && stderr.contains("'pkg repair drift'"), "{stderr}");

    let out = run(&["verify", "--state-root", sr, "--root", rt, "clean", "drift"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok    f /usr/share/clean/marker"));
    assert!(!run(&["verify", "--state-root", sr, "--all", "clean"]).status.success());
}

#[test]
fn verify_reports_not_installed_name() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let _ = pkg_state::open(&state_root).unwrap();
    let out = run(&["verify", "--state-root", state_root.to_str().unwrap(), "ghost"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not installed"));
}

// `add` is a hidden alias for `install`: it must reach the install command and
// produce the same plan (dry-run, so nothing is applied to rootfs `/`).
#[test]
fn add_alias_runs_install() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&state_root).unwrap();
    write_manifest(&repo_dir, &fixture_manifest("libfoo", "1.0.0"));
    let _ = pkg_state::open(&state_root).unwrap();

    let out = run(&[
        "--repo",
        repo_dir.to_str().unwrap(),
        "--state-root",
        state_root.to_str().unwrap(),
        "add",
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
    assert!(stdout.contains("+ libfoo  1.0.0-1  [/bin]"));
}

// `delete` and `uninstall` are hidden aliases for `remove`: each must reach the
// remove command and plan the package's removal (dry-run).
#[test]
fn delete_and_uninstall_aliases_run_remove() {
    for alias in ["delete", "uninstall"] {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("repo");
        let state_root = tmp.path().join("state");
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::create_dir_all(&state_root).unwrap();
        install_one(&state_root, &fixture_manifest("libfoo", "1.0.0"));

        let out = run(&[
            "--repo",
            repo_dir.to_str().unwrap(),
            "--state-root",
            state_root.to_str().unwrap(),
            alias,
            "--dry-run",
            "libfoo",
        ]);
        assert!(
            out.status.success(),
            "alias {alias}: stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("remove:"), "alias {alias}: {stdout}");
        assert!(stdout.contains("- libfoo  1.0.0-1  [/bin]"), "alias {alias}: {stdout}");
    }
}
