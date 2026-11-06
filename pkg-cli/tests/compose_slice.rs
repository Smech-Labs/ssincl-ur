//! `pkg compose slice` and `type = "slice"`: `--output` is the erofs image,
//! and the tree is staged beside it (docs/components/compose-slice.md).
//!
//! Skips when erofs-utils is absent, unless REQUIRE_MKFS_EROFS=1.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

fn erofs_available() -> bool {
    let found = Command::new("mkfs.erofs").arg("--version").output().is_ok()
        && Command::new("fsck.erofs").arg("--help").output().is_ok();
    if !found && std::env::var_os("REQUIRE_MKFS_EROFS").is_some_and(|v| v == "1") {
        panic!("REQUIRE_MKFS_EROFS=1 but mkfs.erofs/fsck.erofs are not on PATH");
    }
    found
}

fn publish(repo: &Path, name: &str, path: &str, content: &[u8]) -> String {
    let m = support::manifest_with_one_file(name, "1.0.0", path, content);
    let (mut m, payload) = support::build_payload(m, path, content);
    let key = support::sign_in_place(&mut m);
    write_manifest_canonical(repo, &m);
    write_payload_canonical(repo, &m.payload.sha256, &payload);
    key
}

struct Fixture {
    dir: tempfile::TempDir,
    keys: Vec<String>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let keys = vec![
            publish(&repo, "hello", "/usr/bin/hello", b"#!/bin/sh\necho hello\n"),
            publish(&repo, "extra", "/usr/share/extra/big", &[b'x'; 4096]),
        ];
        Fixture { dir, keys }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn pkg(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(pkg_bin());
        cmd.arg("--repos-dir")
            .arg(support::empty_repos_dir())
            .arg("--config")
            .arg(support::empty_config())
            .args(["--repo", self.path("repo").to_str().unwrap(), "compose"])
            .args(args);
        for k in &self.keys {
            cmd.args(["--trust-key", k]);
        }
        cmd.output().expect("spawn pkg")
    }
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The image's tree, extracted unprivileged by fsck.erofs.
fn extract(image: &Path, into: &Path) -> PathBuf {
    let dir = into.join("x");
    let out = Command::new("fsck.erofs")
        .arg(format!("--extract={}", dir.display()))
        .arg(image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir
}

#[test]
fn a_slice_composition_writes_name_dot_erofs_beside_the_descriptor() {
    if !erofs_available() {
        eprintln!("skip: erofs-utils not present");
        return;
    }
    let f = Fixture::new();
    let desc = f.path("composition.toml");
    std::fs::write(
        &desc,
        "[composition]\nname = \"base\"\ntype = \"slice\"\n\
         [packages]\nneeded = [\"hello\"]\n",
    )
    .unwrap();
    let out = f.pkg(&[
        &format!("--composition={}", desc.display()),
        "--sbom",
        "spdx",
    ]);
    ok(&out);
    let image = f.path("base.erofs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("composed slice: {}", image.display())),
        "{stdout}"
    );
    assert!(image.is_file(), "the artifact is one file at <name>.erofs");
    assert!(!f.path("base.erofs.erofs").exists());
    assert!(f.path("base.erofs.spdx.json").is_file(), "no spdx sidecar");
    assert!(
        f.path("base.staging/usr/bin/hello").is_file(),
        "staging is left in place"
    );
    let x = extract(&image, f.dir.path());
    assert_eq!(
        std::fs::read(x.join("usr/bin/hello")).unwrap(),
        b"#!/bin/sh\necho hello\n"
    );
}

#[test]
fn the_subcommand_writes_its_output_and_a_smaller_closure_inherits_nothing() {
    if !erofs_available() {
        eprintln!("skip: erofs-utils not present");
        return;
    }
    let f = Fixture::new();
    let image = f.path("out/img.erofs");
    let img = image.to_str().unwrap();
    ok(&f.pkg(&[
        "slice",
        "--output",
        img,
        "--closure",
        "hello",
        "--closure",
        "extra",
    ]));
    assert!(image.is_file());
    assert!(f.path("out/img.staging/usr/share/extra/big").is_file());

    ok(&f.pkg(&["slice", "--output", img, "--closure", "hello"]));
    assert!(!f.path("out/img.staging/usr/share/extra").exists());
    let x = extract(&image, f.dir.path());
    assert!(x.join("usr/bin/hello").is_file());
    assert!(
        !x.join("usr/share/extra").exists(),
        "stale files from the larger closure"
    );
}

#[test]
fn an_output_that_is_its_own_staging_tree_is_refused() {
    let f = Fixture::new();
    let out = f.pkg(&[
        "slice",
        "--output",
        f.path("img.staging").to_str().unwrap(),
        "--closure",
        "hello",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("inside the staging tree"), "{err}");
}
