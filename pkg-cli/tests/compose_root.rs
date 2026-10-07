//! End-to-end `pkg compose root`: a real signed manifest + payload in
//! a canonical local repo, materialized into a fresh target root via
//! the compose-fhs backend. Asserts the file lands at its FHS path and
//! that the pkg-state DB defaults inside the root (self-contained).

mod support;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use support::{
    build_payload, manifest_with_one_file, pkg_bin, sign_in_place as sign,
    write_manifest_canonical, write_payload_canonical,
};

#[test]
fn compose_root_materializes_signed_closure_into_target_root() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let target = tmp.path().join("rootfs");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"#!/bin/sh\necho hello-from-compose-root\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = sign(&mut manifest);

    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo",
            repo_root.to_str().unwrap(),
            "compose",
            "root",
            "--output",
            target.to_str().unwrap(),
            "--closure",
            "hello",
            "--trust-key",
            &trust_key,
        ])
        .output()
        .expect("spawn pkg");
    assert!(
        out.status.success(),
        "compose root failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // File landed at its FHS path under the target root.
    let extracted = target.join("usr/bin/hello");
    assert_eq!(std::fs::read(&extracted).unwrap(), content);
    let mode = std::fs::metadata(&extracted).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);

    // pkg-state DB defaulted inside the root: the tree is self-contained, and
    // at the same path a live system uses. A composed root whose database sits
    // somewhere `pkg` does not look reports an empty system when booted, which
    // is the bug this pins.
    assert!(
        target.join("var/lib/pkg/installed").is_dir(),
        "pkg-state DB must default to <output>/var/lib/pkg, where --state-root looks"
    );
}

#[test]
fn compose_root_dry_run_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let target = tmp.path().join("rootfs");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"placeholder\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = sign(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args([
            "--repo",
            repo_root.to_str().unwrap(),
            "compose",
            "root",
            "--output",
            target.to_str().unwrap(),
            "--closure",
            "hello",
            "--trust-key",
            &trust_key,
            "--dry-run",
        ])
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        !target.join("usr/bin/hello").exists(),
        "dry-run must not materialize files"
    );
}

fn json_documents(stdout: &[u8]) -> Vec<serde_json::Value> {
    serde_json::Deserializer::from_slice(stdout)
        .into_iter::<serde_json::Value>()
        .collect::<Result<_, _>>()
        .expect("stdout is a sequence of JSON documents")
}

/// A real compose under --json reports the closure it installed, so a caller
/// records that instead of resolving the descriptor a second time.
#[test]
fn compose_json_reports_the_installed_closure_after_the_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();

    let content = b"hello\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = sign(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    let run = |target: &std::path::Path, dry_run: bool| {
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .args(["--json", "--repo", repo_root.to_str().unwrap(), "compose", "root", "--output"])
            .arg(target)
            .args(["--closure", "hello", "--trust-key", &trust_key]);
        if dry_run {
            cmd.arg("--dry-run");
        }
        let out = cmd.output().expect("spawn pkg");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        json_documents(&out.stdout)
    };

    let plan_only = run(&tmp.path().join("dry"), true);
    assert_eq!(plan_only.len(), 1, "{plan_only:?}");
    assert_eq!(plan_only[0]["kind"], "compose-plan");

    let target = tmp.path().join("rootfs");
    let docs = run(&target, false);
    assert_eq!(docs.len(), 2, "{docs:?}");
    assert_eq!(docs[0]["kind"], "compose-plan");
    let result = &docs[1];
    assert_eq!(result["ok"], true);
    assert_eq!(result["kind"], "compose-result");
    assert_eq!(result["output"], target.display().to_string());
    assert_eq!(result["install"], docs[0]["install"]);
    let entry = &result["install"][0];
    assert_eq!(entry["name"], "hello");
    assert_eq!(entry["version"], "1.0.0");
    assert_eq!(entry["digest"], manifest.payload.sha256.as_str());
    assert!(entry["subpkg"].is_string() && entry["release"].is_u64(), "{entry}");
}

#[test]
fn a_second_oci_compose_does_not_inherit_the_first_closure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let mut keys = Vec::new();
    for (name, path) in [("hello", "/usr/bin/hello"), ("extra", "/usr/bin/extra")] {
        let content = format!("{name}\n");
        let (mut manifest, payload) = build_payload(
            manifest_with_one_file(name, "1.0.0", path, content.as_bytes()),
            path,
            content.as_bytes(),
        );
        keys.push(sign(&mut manifest));
        write_manifest_canonical(&repo_root, &manifest);
        write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);
    }
    let output = tmp.path().join("img");
    let compose = |closure: &[&str]| {
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir").arg(support::empty_repos_dir());
        cmd.args(["--repo", repo_root.to_str().unwrap(), "compose", "oci"]);
        cmd.args(["--output", output.to_str().unwrap()]);
        for c in closure {
            cmd.args(["--closure", c]);
        }
        for k in &keys {
            cmd.args(["--trust-key", k]);
        }
        let out = cmd.output().expect("spawn pkg");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };

    compose(&["hello", "extra"]);
    let staging = tmp.path().join("img.staging");
    assert!(staging.join("usr/bin/extra").is_file());

    compose(&["hello"]);
    assert!(staging.join("usr/bin/hello").is_file());
    assert!(!staging.join("usr/bin/extra").exists(), "the dropped package's file survived");
    let installed = std::fs::read_dir(staging.join("var/lib/pkg/installed"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(
        installed.iter().all(|n| !n.contains("extra")),
        "the dropped package is still recorded: {installed:?}"
    );
}

/// A repo with no pointer holding two builds of one name has no current one,
/// and compose says so rather than composing an image without it.
#[test]
fn compose_refuses_a_pointerless_repo_with_two_builds_of_a_name() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    for version in ["1.0.0", "1.1.0"] {
        let m = manifest_with_one_file("foo", version, "/usr/bin/foo", version.as_bytes());
        write_manifest_canonical(&repo_root, &m);
    }
    let (pk, _) = pkg_sign::generate();
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .args(["--repo", repo_root.to_str().unwrap(), "compose", "root"])
        .args(["--output", tmp.path().join("rootfs").to_str().unwrap()])
        .args(["--closure", "foo", "--trust-key", &pkg_sign::encode_pubkey(&pk), "--dry-run"])
        .output()
        .expect("spawn pkg");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("publishes no current pointer and holds several builds of: foo/"), "{err}");
}

/// A compose's bytes must not depend on the caller's umask: the directories
/// no package declares come out 0755 under a restrictive and a permissive mask.
#[test]
fn compose_root_pins_the_umask_for_undeclared_directories() {
    use std::os::unix::process::CommandExt;

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let content = b"#!/bin/sh\n";
    let (mut manifest, payload) = build_payload(
        manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let trust_key = sign(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);

    for mask in [0o077, 0o002] {
        let target = tmp.path().join(format!("rootfs-{mask:o}"));
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .args(["--repo", repo_root.to_str().unwrap(), "compose", "root", "--output"])
            .arg(&target)
            .args(["--closure", "hello", "--trust-key", &trust_key]);
        // SAFETY: umask is async-signal-safe and touches only the child.
        unsafe {
            cmd.pre_exec(move || {
                libc::umask(mask);
                Ok(())
            });
        }
        let out = cmd.output().expect("spawn pkg");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        for dir in ["usr", "usr/bin", "var/lib/pkg"] {
            let mode = std::fs::metadata(target.join(dir)).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o755, "{dir} under umask {mask:o}");
        }
    }
}

/// A compose keeps the closure's payloads in its state root's blob cache, so
/// a retried install onto a device does not download them again. The second
/// run has no payloads in the repo at all, and logs exactly one `blob` line
/// per package: live-install counts those lines to name the package being
/// installed.
#[test]
fn compose_keeps_the_closure_blobs_for_a_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let state = tmp.path().join("host-state");
    std::fs::create_dir_all(&repo_root).unwrap();

    let mut keys = Vec::new();
    let mut payload_paths = Vec::new();
    let mut digests = Vec::new();
    for name in ["alpha", "beta"] {
        let path = format!("/usr/bin/{name}");
        let content = format!("#!/bin/sh\necho {name}\n");
        let (mut manifest, payload) = build_payload(
            manifest_with_one_file(name, "1.0.0", &path, content.as_bytes()),
            &path,
            content.as_bytes(),
        );
        keys.push(sign(&mut manifest));
        write_manifest_canonical(&repo_root, &manifest);
        payload_paths.push(write_payload_canonical(
            &repo_root,
            &manifest.payload.sha256,
            &payload,
        ));
        digests.push(manifest.payload.sha256.clone());
    }

    let compose = |target: &std::path::Path, extra: &[&str]| {
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .arg("--state-root")
            .arg(&state)
            .args(["--repo", repo_root.to_str().unwrap()])
            .args(extra)
            .args(["compose", "root", "--output", target.to_str().unwrap()])
            .args(["--closure", "alpha", "--closure", "beta"]);
        for k in &keys {
            cmd.args(["--trust-key", k]);
        }
        cmd.output().expect("spawn pkg")
    };

    let dry = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--state-root")
        .arg(&state)
        .args(["--repo", repo_root.to_str().unwrap()])
        .args(["compose", "root", "--output"])
        .arg(tmp.path().join("dry"))
        .args(["--closure", "alpha", "--closure", "beta", "--dry-run"])
        .args(keys.iter().flat_map(|k| ["--trust-key", k.as_str()]))
        .output()
        .expect("spawn pkg");
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    assert!(!state.join("cache/blobs").exists(), "a dry run fetched payloads");

    let out = compose(&tmp.path().join("first"), &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let blobs = state.join("cache/blobs/data");
    for sha in &digests {
        assert!(
            blobs.join(&sha[..2]).join(&sha[2..4]).join(sha).is_file(),
            "payload {sha} was not kept"
        );
    }

    for p in &payload_paths {
        std::fs::remove_file(p).unwrap();
    }
    let out = compose(&tmp.path().join("second"), &["-vvv"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(tmp.path().join("second/usr/bin/beta").is_file());
    let opened: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("] blob ") || l.starts_with("blob "))
        .collect();
    assert_eq!(opened.len(), 2, "one blob line per package: {opened:?}");
    assert!(opened.iter().all(|l| l.ends_with("<- staged")), "{opened:?}");
    assert!(!stderr.contains("-> prefetch"), "everything was already staged: {stderr}");
}
