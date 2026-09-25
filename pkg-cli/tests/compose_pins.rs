//! `pkg compose --composition` for `type = "pins"`: the closure written as a
//! pins file, nothing materialized (docs/design/images.md, "`pins`").

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pkg_format::Manifest;
use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

const DESCRIPTOR: &str = "[composition]\n\
                          name = \"baremetal\"\n\
                          type = \"pins\"\n\
                          \n\
                          [packages]\n\
                          needed = [\"hello\"]\n";

/// A one-package repo and a pins descriptor naming it. `with_payload = false`
/// leaves the blob out of the repo, so a compose that tried to extract
/// anything would fail.
fn fixture(dir: &Path, with_payload: bool) -> (PathBuf, Manifest, String) {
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
    if with_payload {
        write_payload_canonical(&repo_root, &manifest.payload.sha256, &payload);
    }
    let desc = dir.join("composition.toml");
    std::fs::write(&desc, DESCRIPTOR).unwrap();
    (desc, manifest, key)
}

fn compose(dir: &Path, desc: &Path, key: &str, extra: &[&str]) -> Output {
    Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", dir.join("repo").to_str().unwrap(), "compose"])
        .arg(format!("--composition={}", desc.display()))
        .args(["--trust-key", key])
        .args(extra)
        .output()
        .expect("spawn pkg")
}

#[test]
fn a_pins_composition_writes_the_closure_as_a_pins_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, manifest, key) = fixture(tmp.path(), false);
    let out = compose(tmp.path(), &desc, &key, &["--sbom=spdx", "--licenses"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let path = tmp.path().join("baremetal.pins.toml");
    let pins: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(pins["schema"].as_integer(), Some(1));
    assert_eq!(pins["hostname"].as_str(), Some("baremetal"));
    assert_eq!(pins["trust_keys"].as_array().unwrap()[0].as_str(), Some(key.as_str()));
    let installed = pins["installed"].as_array().unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0]["name"].as_str(), Some("hello"));
    // The digest is what a host compares, so it must be the payload's.
    assert_eq!(installed[0]["sha256"].as_str(), Some(manifest.payload.sha256.as_str()));

    assert!(tmp.path().join("baremetal.pins.toml.spdx.json").is_file());
    assert!(tmp.path().join("baremetal.pins.toml.licenses.json").is_file());
}

#[test]
fn a_manifest_no_trusted_key_signed_is_refused_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, _, _) = fixture(tmp.path(), false);
    let (other, _) = pkg_sign::generate();
    let out = compose(tmp.path(), &desc, &pkg_sign::encode_pubkey(&other), &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not signed by any trusted key"), "{stderr}");
    assert!(!tmp.path().join("baremetal.pins.toml").exists());
}

#[test]
fn a_dry_run_prints_the_plan_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, manifest, key) = fixture(tmp.path(), true);
    let out = Command::new(pkg_bin())
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args(["--repo", tmp.path().join("repo").to_str().unwrap(), "--json", "compose"])
        .arg(format!("--composition={}", desc.display()))
        .args(["--trust-key", &key, "--dry-run"])
        .output()
        .expect("spawn pkg");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["install"][0]["digest"].as_str(), Some(manifest.payload.sha256.as_str()));
    assert!(!tmp.path().join("baremetal.pins.toml").exists());
}

#[test]
fn an_output_in_a_directory_that_does_not_exist_yet_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, _, key) = fixture(tmp.path(), false);
    let out_path = tmp.path().join("out/sub/baremetal.pins.toml");
    let out = compose(tmp.path(), &desc, &key, &[&format!("--output={}", out_path.display())]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out_path.is_file());
}
