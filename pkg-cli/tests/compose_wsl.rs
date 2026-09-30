//! `pkg compose --composition` for `type = "wsl"`: the OCI merged layer as
//! one gzip tar (docs/design/images.md, "`wsl`").

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

const DESCRIPTOR: &str = "[composition]\n\
                          name = \"ur-wsl\"\n\
                          type = \"wsl\"\n\
                          \n\
                          [packages]\n\
                          needed = [\"hello\"]\n";

fn fixture(dir: &Path) -> (PathBuf, String) {
    let repo_root = dir.join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let content = b"#!/bin/sh\necho hello\n";
    let (mut manifest, payload) = support::build_payload(
        support::manifest_with_one_file("hello", "1.0.0", "/usr/bin/hello", content),
        "/usr/bin/hello",
        content,
    );
    let key = support::sign_in_place(&mut manifest);
    write_manifest_canonical(&repo_root, &manifest);
    write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);
    let desc = dir.join("composition.toml");
    std::fs::write(&desc, DESCRIPTOR).unwrap();
    (desc, key)
}

fn compose(dir: &Path, desc: &Path, key: &str) -> Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", dir.join("repo").to_str().unwrap(), "compose"])
        .arg(format!("--composition={}", desc.display()))
        .args(["--trust-key", key])
        .output()
        .expect("spawn pkg")
}

fn entries(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let gz = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
    let mut archive = tar::Archive::new(gz);
    let mut out = BTreeMap::new();
    for e in archive.entries().unwrap() {
        let mut e = e.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut bytes).unwrap();
        out.insert(name, bytes);
    }
    out
}

#[test]
fn a_wsl_composition_writes_a_gzip_rootfs_beside_the_descriptor() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());
    let out = compose(tmp.path(), &desc, &key);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("composed wsl rootfs"));

    let rootfs = tmp.path().join("ur-wsl.wsl");
    assert!(rootfs.is_file(), "the artifact is one file, not a layout directory");
    let got = entries(&rootfs);
    assert_eq!(got.get("usr/bin/hello").map(Vec::as_slice), Some(&b"#!/bin/sh\necho hello\n"[..]));
    assert!(
        got.keys().any(|k| k.starts_with("var/lib/pkg/installed/")),
        "the guest's pkg needs its database inside the tarball"
    );
    assert!(!got.keys().any(|k| k.starts_with("oci-layout") || k.starts_with("blobs/")));
}

#[test]
fn a_wsl_composition_is_byte_reproducible() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = fixture(tmp.path());
    assert!(compose(tmp.path(), &desc, &key).status.success());
    let first = std::fs::read(tmp.path().join("ur-wsl.wsl")).unwrap();
    assert!(compose(tmp.path(), &desc, &key).status.success());
    assert_eq!(first, std::fs::read(tmp.path().join("ur-wsl.wsl")).unwrap());
}

/// A relative descriptor path used to stage relatively too, and the prebake
/// sandbox refuses a relative sysroot trigger by trigger -- silently, so the
/// image shipped without /etc/passwd.
#[test]
fn a_relative_descriptor_path_composes_to_an_absolute_output() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, key) = fixture(tmp.path());
    let out = Command::new(pkg_bin())
        .current_dir(tmp.path())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", "repo", "compose", "--composition=composition.toml"])
        .args(["--trust-key", &key])
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let want = format!("composed wsl rootfs: {}", tmp.path().join("ur-wsl.wsl").display());
    assert!(String::from_utf8_lossy(&out.stdout).contains(&want), "{}", String::from_utf8_lossy(&out.stdout));
}
