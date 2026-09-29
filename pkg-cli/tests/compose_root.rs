//! End-to-end `pkg compose root`: a real signed manifest + payload in
//! a canonical local repo, materialized into a fresh target root via
//! the compose-fhs backend. Asserts the file lands at its FHS path and
//! that the pkg-state DB defaults inside the root (self-contained).

mod support;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use pkg_format::{
    Deps, Drops, FileEntry, License, Manifest, MultiInstallable, PackageHeader, PayloadRef,
    RegularFile, Signature,
};
use sha2::{Digest, Sha256};
use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest_with_one_file(name: &str, version: &str, abs_path: &str, content: &[u8]) -> Manifest {
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.into(),
            subpkg: "bin".into(),
            version: version.into(),
            release: 1,
            arch: "x86_64".into(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".into(),
            sha256: "00".repeat(32),
            size: 0,
        },
        deps: Deps::default(),
        multi_installable: MultiInstallable { enabled: false },
        drops: Drops::default(),
        license: License {
            spdx: "MIT".into(),
            files: vec![],
        },
        files: vec![FileEntry::Regular(RegularFile {
            path: abs_path.into(),
            mode: 0o755,
            sha256: sha256_hex(content),
            size: content.len() as u64,
            uid: 0,
            gid: 0,
            build_id: None,
        })],
        signature: Signature {
            algorithm: "ed25519".into(),
            public_key: "00".repeat(32),
            value: "00".repeat(64),
        },
    }
}

fn build_payload(mut manifest: Manifest, abs_path: &str, content: &[u8]) -> (Manifest, Vec<u8>) {
    let staging = tempfile::tempdir().unwrap();
    let staged = staging.path().join(abs_path.trim_start_matches('/'));
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::write(&staged, content).unwrap();

    let mut buf: Vec<u8> = Vec::new();
    pkg_payload::write_payload(staging.path(), &manifest, &mut buf).unwrap();
    manifest.payload.size = buf.len() as u64;
    manifest.payload.sha256 = sha256_hex(&buf);
    (manifest, buf)
}

/// Sign `m` in place so compose-core's verify step accepts it; return
/// the trust-anchor pubkey hex to pass via --trust-key.
fn sign(m: &mut Manifest) -> String {
    let (pk, sk) = pkg_sign::generate();
    m.signature.public_key = pkg_sign::encode_pubkey(&pk);
    m.signature.value = pkg_sign::sign(&sk, m).to_hex();
    pkg_sign::encode_pubkey(&pk)
}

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
