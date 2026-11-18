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

/// A pins build is a published artifact: the same closure composed twice is
/// the same bytes. Unset, `SOURCE_DATE_EPOCH` means the epoch, never the clock.
#[test]
fn the_same_closure_composes_to_the_same_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, _, key) = fixture(tmp.path(), false);
    let path = tmp.path().join("baremetal.pins.toml");
    let compose_with = |epoch: Option<&str>| {
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .arg("--config")
            .arg(support::empty_config())
            .args(["--repo", tmp.path().join("repo").to_str().unwrap(), "compose"])
            .arg(format!("--composition={}", desc.display()))
            .args(["--trust-key", key.as_str()]);
        match epoch {
            Some(e) => cmd.env("SOURCE_DATE_EPOCH", e),
            None => cmd.env_remove("SOURCE_DATE_EPOCH"),
        };
        let out = cmd.output().expect("spawn pkg");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        std::fs::read_to_string(&path).unwrap()
    };

    let first = compose_with(None);
    assert_eq!(first, compose_with(None));
    assert!(first.contains("generated = \"1970-01-01T00:00:00Z\""), "{first}");

    let pinned = compose_with(Some("1790000000"));
    assert!(pinned.contains("generated = \"2026-09-21T14:13:20Z\""), "{pinned}");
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

/// A descriptor's product, supplier and version name the SBOM's subject and
/// author; `--sbom-date` dates the documents, and only them.
#[test]
fn the_descriptor_names_what_its_sboms_describe() {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, _, key) = fixture(tmp.path(), false);
    std::fs::write(
        &desc,
        DESCRIPTOR.replace(
            "type = \"pins\"\n",
            "type = \"pins\"\nversion = \"2026.11.3\"\nproduct = \"Example\"\nsupplier = \"The Example Project\"\n",
        ),
    )
    .unwrap();
    let out = compose(tmp.path(), &desc, &key, &["--sbom=spdx,cyclonedx", "--sbom-date=1762992000"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let read = |ext: &str| -> serde_json::Value {
        let p = tmp.path().join(format!("baremetal.pins.toml.{ext}"));
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let spdx = read("spdx.json");
    assert_eq!(spdx["creationInfo"]["created"], "2025-11-13T00:00:00Z");
    assert!(spdx["creationInfo"]["creators"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("Organization: The Example Project")));
    let subject = &spdx["packages"][0];
    assert_eq!(subject["name"], "Example baremetal");
    assert_eq!(subject["packageFileName"], "baremetal.pins.toml");
    assert_eq!(subject["versionInfo"], "2026.11.3");
    assert_eq!(subject["supplier"], "Organization: The Example Project");
    let cdx = read("cdx.json");
    assert_eq!(cdx["metadata"]["timestamp"], "2025-11-13T00:00:00Z");
    assert_eq!(cdx["metadata"]["component"]["name"], "Example baremetal");
    assert_eq!(cdx["metadata"]["component"]["version"], "2026.11.3");
    assert_eq!(cdx["metadata"]["supplier"]["name"], "The Example Project");
    assert_eq!(cdx["metadata"]["authors"][0]["name"], "The Example Project");

    std::fs::write(&desc, DESCRIPTOR.replace("type = \"pins\"\n", "type = \"pins\"\nproduct = \" \"\n")).unwrap();
    let out = compose(tmp.path(), &desc, &key, &["--sbom=spdx"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[composition].product is empty"));
}

/// `hello` as a package with translations and a man page, every subpkg signed
/// by one key, and a pins descriptor naming bare `hello` with `packages_tail`
/// appended to its `[packages]`.
fn translated(dir: &Path, packages_tail: &str) -> (PathBuf, String) {
    let repo_root = dir.join("repo");
    std::fs::create_dir_all(&repo_root).unwrap();
    let (pk, sk) = pkg_sign::generate();
    for (sub, path) in [
        ("bin", "/usr/bin/hello"),
        ("lang/de", "/usr/share/locale/de/hello.mo"),
        ("lang/nl", "/usr/share/locale/nl/hello.mo"),
        ("man", "/usr/share/man/man1/hello.1"),
    ] {
        let mut m = support::manifest_with_one_file("hello", "1.0.0", path, sub.as_bytes());
        m.package.subpkg = sub.into();
        m.signature.public_key = pkg_sign::encode_pubkey(&pk);
        m.signature.value = pkg_sign::sign(&sk, &m).to_hex();
        write_manifest_canonical(&repo_root, &m);
    }
    let desc = dir.join("composition.toml");
    std::fs::write(&desc, format!("{DESCRIPTOR}{packages_tail}")).unwrap();
    (desc, pkg_sign::encode_pubkey(&pk))
}

fn composed_subpkgs(packages_tail: &str) -> Vec<String> {
    let tmp = tempfile::tempdir().unwrap();
    let (desc, key) = translated(tmp.path(), packages_tail);
    let out = compose(tmp.path(), &desc, &key, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(tmp.path().join("baremetal.pins.toml")).unwrap();
    let pins: toml::Value = toml::from_str(&text).unwrap();
    let mut got: Vec<String> = pins["installed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["subpkg"].as_str().unwrap().to_string())
        .collect();
    got.sort();
    got
}

/// A bare name takes no translations, so an image that wants them says so
/// once in `[packages]` rather than naming every `name/lang/xx`.
#[test]
fn include_subpkgs_widens_every_bare_name_in_a_composition() {
    assert_eq!(composed_subpkgs(""), ["bin"]);
    assert_eq!(
        composed_subpkgs("include_subpkgs = [\"lang\"]\n"),
        ["bin", "lang/de", "lang/nl"]
    );
    assert_eq!(composed_subpkgs("include_subpkgs = [\"lang/nl\"]\n"), ["bin", "lang/nl"]);
}
