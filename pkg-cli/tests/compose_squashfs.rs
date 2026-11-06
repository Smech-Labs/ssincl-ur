//! `pkg compose squashfs` and `type = "squashfs"`: one read-only squashfs
//! root image (docs/components/compose-squashfs.md).
//!
//! Skips when mksquashfs is absent, unless REQUIRE_MKSQUASHFS=1.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use support::{pkg_bin, write_manifest_canonical, write_payload_canonical};

fn mksquashfs_available() -> bool {
    let found = Command::new("mksquashfs").arg("-version").output().is_ok()
        && Command::new("unsquashfs").arg("-help").output().is_ok();
    if !found && std::env::var_os("REQUIRE_MKSQUASHFS").is_some_and(|v| v == "1") {
        panic!("REQUIRE_MKSQUASHFS=1 but mksquashfs/unsquashfs are not on PATH");
    }
    found
}

/// Publish a one-file package into `repo`; returns the key that signed it.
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

    fn descriptor(&self, table: &str) -> PathBuf {
        let desc = self.path("composition.toml");
        std::fs::write(
            &desc,
            format!(
                "[composition]\nname = \"appliance-root\"\ntype = \"squashfs\"\n\
                 [packages]\nneeded = [\"hello\"]\n{table}"
            ),
        )
        .unwrap();
        desc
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

/// `path -> "perms uid/gid"` for every entry in the image.
fn listing(image: &Path) -> std::collections::BTreeMap<String, String> {
    let out = Command::new("unsquashfs")
        .arg("-lln")
        .arg(image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let p = w.get(5)?.strip_prefix("squashfs-root")?;
            Some((p.to_string(), format!("{} {}", w[0], w[1])))
        })
        .collect()
}

fn superblock(image: &Path) -> String {
    let out = Command::new("unsquashfs")
        .arg("-s")
        .arg(image)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn a_squashfs_composition_writes_one_image_beside_the_descriptor_with_sidecars() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let f = Fixture::new();
    let desc = f.descriptor("");
    let out = f.pkg(&[
        &format!("--composition={}", desc.display()),
        "--sbom",
        "spdx,cyclonedx",
    ]);
    ok(&out);
    let image = f.path("appliance-root.squashfs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("composed squashfs: {}", image.display())),
        "{stdout}"
    );

    assert!(image.is_file(), "the artifact is one file");
    assert!(
        f.path("appliance-root.squashfs.spdx.json").is_file(),
        "no spdx sidecar"
    );
    assert!(
        f.path("appliance-root.squashfs.cdx.json").is_file(),
        "no cyclonedx sidecar"
    );
    assert!(
        f.path("appliance-root.staging/usr/bin/hello").is_file(),
        "staging is left in place"
    );

    let l = listing(&image);
    assert_eq!(
        l.get("/usr/bin/hello").map(String::as_str),
        Some("-rwxr-xr-x 0/0"),
        "{l:#?}"
    );
    assert!(
        l.keys()
            .any(|k| k.starts_with("/var/lib/pkg/installed/hello/")),
        "{l:#?}"
    );
    assert!(!l.contains_key("/usr/share/extra/big"));
    let sb = superblock(&image);
    assert!(
        sb.contains("Compression gzip") && sb.contains("Block size 131072"),
        "{sb}"
    );
}

#[test]
fn the_squashfs_table_reaches_mksquashfs() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let f = Fixture::new();
    let desc = f.descriptor("[squashfs]\ncompression = \"zstd\"\nlevel = 3\nblock_size_kib = 64\n");
    let out_path = f.path("out/custom.squashfs");
    ok(&f.pkg(&[
        &format!("--composition={}", desc.display()),
        &format!("--output={}", out_path.display()),
    ]));
    let sb = superblock(&out_path);
    assert!(
        sb.contains("Compression zstd") && sb.contains("Block size 65536"),
        "{sb}"
    );
    assert!(f.path("out/custom.staging").is_dir());
}

#[test]
fn the_subcommand_takes_its_options_and_a_smaller_closure_inherits_nothing() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let f = Fixture::new();
    let image = f.path("img.squashfs");
    let img = image.to_str().unwrap();
    ok(&f.pkg(&[
        "squashfs",
        "--output",
        img,
        "--closure",
        "hello",
        "--closure",
        "extra",
        "--compression",
        "xz",
    ]));
    assert!(listing(&image).contains_key("/usr/share/extra/big"));
    assert!(superblock(&image).contains("Compression xz"));

    ok(&f.pkg(&["squashfs", "--output", img, "--closure", "hello"]));
    let l = listing(&image);
    assert!(l.contains_key("/usr/bin/hello"));
    assert!(
        !l.keys().any(|k| k.starts_with("/usr/share/extra")),
        "stale files from the larger closure: {l:#?}"
    );
    assert!(!f.path("img.staging/usr/share/extra").exists());
    assert!(superblock(&image).contains("Compression gzip"));
}

#[test]
fn bad_option_flags_are_refused_by_name_before_anything_is_written() {
    let f = Fixture::new();
    let image = f.path("img.squashfs");
    for (flags, named) in [
        (&["--compression", "lz4", "--level", "3"][..], "--level"),
        (&["--compression", "brotli"][..], "--compression"),
        (&["--block-size-kib", "96"][..], "--block-size-kib"),
        (&["--level", "-2"][..], "--level"),
    ] {
        let mut args = vec![
            "squashfs",
            "--output",
            image.to_str().unwrap(),
            "--closure",
            "hello",
        ];
        args.extend(flags);
        let out = f.pkg(&args);
        assert!(!out.status.success(), "{flags:?} accepted");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(named), "{flags:?}: {err}");
        assert!(
            !image.exists() && !f.path("img.staging").exists(),
            "{flags:?} wrote something"
        );
    }
}

#[test]
fn a_squashfs_composition_refuses_a_device_target() {
    let f = Fixture::new();
    let desc = f.descriptor("");
    let out = f.pkg(&[
        &format!("--composition={}", desc.display()),
        "--target",
        "/dev/null",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--target") && err.contains("squashfs"),
        "{err}"
    );
}

#[test]
fn a_dry_run_writes_nothing() {
    let f = Fixture::new();
    let desc = f.descriptor("");
    ok(&f.pkg(&[&format!("--composition={}", desc.display()), "--dry-run"]));
    assert!(!f.path("appliance-root.squashfs").exists());
    assert!(!f.path("appliance-root.staging").exists());
}

/// Exactly the invocation the dispatcher's compose worker makes: stdout is
/// nothing but JSON documents, the plan then the result, and the result
/// names the artifact and the closure it was composed from.
#[test]
fn the_dispatcher_invocation_gets_a_plan_and_a_result_and_nothing_else() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let f = Fixture::new();
    let desc = f.descriptor("");
    let image = f.path("staging/appliance-root.squashfs");
    let out = f.pkg(&[
        &format!("--composition={}", desc.display()),
        &format!("--output={}", image.display()),
        "--json",
        "--sbom=spdx,cyclonedx",
        "--licenses",
    ]);
    ok(&out);
    let docs: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| {
            panic!(
                "stdout is not only JSON ({e}):\n{}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
    assert_eq!(docs.len(), 2, "{docs:#?}");
    assert_eq!(docs[0]["kind"], "compose-plan");
    assert_eq!(docs[1]["kind"], "compose-result");
    assert_eq!(docs[1]["ok"], true);
    assert_eq!(docs[1]["output"], image.display().to_string());
    assert_eq!(docs[1]["install"], docs[0]["install"]);
    assert_eq!(docs[1]["install"][0]["name"], "hello");
    for side in ["spdx.json", "cdx.json", "licenses.json"] {
        assert!(
            f.path(&format!("staging/appliance-root.squashfs.{side}"))
                .is_file(),
            "{side}"
        );
    }
    assert!(f.path("staging/appliance-root.staging").is_dir());
}

/// The image and every sidecar, composed twice from the same descriptor, are
/// the same bytes: the backend's own determinism carried through pkg's
/// resolve, staging, user namespace and reports.
#[test]
fn a_squashfs_composition_and_its_sidecars_are_byte_reproducible() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let f = Fixture::new();
    let desc = f.descriptor("[squashfs]\ncompression = \"xz\"\n");
    let names = [
        "appliance-root.squashfs",
        "appliance-root.squashfs.spdx.json",
        "appliance-root.squashfs.cdx.json",
        "appliance-root.squashfs.licenses.json",
    ];
    let compose = || {
        ok(&f.pkg(&[
            &format!("--composition={}", desc.display()),
            "--sbom=spdx,cyclonedx",
            "--licenses",
        ]));
        names.map(|n| std::fs::read(f.path(n)).unwrap())
    };
    let first = compose();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let second = compose();
    for (i, n) in names.iter().enumerate() {
        assert!(first[i] == second[i], "{n} differs between two composes");
    }
}

/// A relative descriptor path used to stage relatively too, and the prebake
/// sandbox refuses a relative sysroot per trigger, silently: an image with no
/// /etc/passwd. The output must come out absolute.
#[test]
fn a_relative_descriptor_path_composes_to_an_absolute_output() {
    if !mksquashfs_available() {
        eprintln!("skip: mksquashfs not present");
        return;
    }
    let f = Fixture::new();
    f.descriptor("");
    let mut cmd = Command::new(pkg_bin());
    cmd.current_dir(f.path(""))
        .arg("--repos-dir")
        .arg(support::empty_repos_dir())
        .arg("--config")
        .arg(support::empty_config())
        .args([
            "--repo",
            "repo",
            "compose",
            "--composition=composition.toml",
        ]);
    for k in &f.keys {
        cmd.args(["--trust-key", k]);
    }
    let out = cmd.output().unwrap();
    ok(&out);
    let want = format!(
        "composed squashfs: {}",
        f.path("appliance-root.squashfs").display()
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&want),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
