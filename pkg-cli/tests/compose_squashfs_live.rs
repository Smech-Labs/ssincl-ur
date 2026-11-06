//! A real closure composed into a squashfs, checked for what flattening every
//! mtime to the image epoch could break: sysusers realized by prebake, Python
//! importing its packaged `.pyc` files rather than recompiling, and
//! fontconfig accepting the caches prebake wrote.
//!
//! Gated: set COMPOSE_SQUASHFS_LIVE=1. Repos default to the LAN cache,
//! `http://ur-build.lan/Sandcastle/{Base,Common}` with the TUF roots under
//! `/etc/pkg`; COMPOSE_SQUASHFS_REPO_BASE overrides the URL prefix. The
//! image and its tree land under COMPOSE_SQUASHFS_SCRATCH (default
//! `/var/tmp`), not a tmpfs `/tmp`.

mod support;

use std::path::Path;
use std::process::{Command, Output};

fn ok(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run `argv` with the extracted image as `/`, as uid 0 in a user namespace.
fn in_image(root: &Path, env: &[(&str, &str)], argv: &[&str]) -> Output {
    let mut cmd = Command::new("unshare");
    cmd.arg("--map-root-user")
        .arg(format!("--root={}", root.display()))
        .args(argv);
    cmd.env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/nonexistent");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn unshare")
}

#[test]
fn a_real_closure_survives_the_flattened_mtimes() {
    let Some(tmp) = live_scratch() else {
        return;
    };
    let desc = descriptor(
        tmp.path(),
        "squashfs",
        &[
            "filesystem",
            "pkg",
            "systemd",
            "python",
            "fontconfig",
            "dejavu-fonts",
        ],
    );
    let compose = || {
        let out = Command::new(support::pkg_bin())
            .arg("--config")
            .arg(support::empty_config())
            .arg("--json")
            .arg("compose")
            .arg(format!("--composition={}", desc.display()))
            .output()
            .expect("spawn pkg");
        ok("pkg compose", &out);
        let docs: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&out.stdout)
            .into_iter()
            .collect::<Result<_, _>>()
            .expect("compose --json");
        docs.last().expect("a compose-result")["install"]
            .as_array()
            .unwrap()
            .len()
    };
    let image = tmp.path().join("live.squashfs");
    let composed = compose();
    let first = std::fs::read(&image).unwrap();
    // Prebake runs real tools here (ldconfig, sysusers, fc-cache, hwdb,
    // mandb): any of them leaking a clock, a pid or a hash seed shows up
    // as a second compose that differs.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    compose();
    assert!(
        first == std::fs::read(&image).unwrap(),
        "two composes of a real closure differ"
    );
    drop(first);

    // As this user: unsquashfs restores every mtime and leaves owners alone,
    // and the namespace below makes this user root for the checks.
    let root = tmp.path().join("root");
    let out = Command::new("unsquashfs")
        .args(["-q", "-no-xattrs", "-d"])
        .arg(&root)
        .arg(&image)
        .output()
        .unwrap();
    ok("unsquashfs", &out);

    let group = std::fs::read_to_string(root.join("etc/group")).expect("prebake wrote /etc/group");
    assert!(
        group.lines().any(|l| l.starts_with("systemd-journal:")),
        "sysusers not realized:\n{group}"
    );
    assert!(root.join("etc/passwd").is_file());

    // -v names each pyc it accepts; a stale or rejected one would show as
    // "bytecode is stale" and a code object read from the .py source.
    let out = in_image(
        &root,
        &[("PYTHONDONTWRITEBYTECODE", "1")],
        &[
            "/usr/bin/python3",
            "-v",
            "-X",
            "importtime",
            "-c",
            "import json, email.parser, sqlite3, decimal",
        ],
    );
    ok("python3", &out);
    let log = String::from_utf8_lossy(&out.stderr);
    let from_pyc = log
        .lines()
        .filter(|l| l.starts_with("# code object from") && l.ends_with(".pyc'"))
        .count();
    assert!(
        from_pyc > 10,
        "too few modules came from .pyc files:\n{log}"
    );
    let recompiled: Vec<&str> = log
        .lines()
        .filter(|l| {
            l.contains("bytecode is stale")
                || (l.starts_with("# code object from") && l.ends_with(".py'"))
        })
        .collect();
    assert!(
        recompiled.is_empty(),
        "recompiled under a flattened mtime: {recompiled:#?}"
    );

    assert_font_caches_valid(&root);

    // The guest's own pkg reads the database the composer recorded, and every
    // packaged file in the image is the one its manifest names.
    let out = in_image(&root, &[], &["/usr/bin/pkg", "list"]);
    ok("pkg list", &out);
    let names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect();
    assert!(
        names.iter().any(|n| n == "pkg") && names.iter().any(|n| n == "systemd"),
        "{names:?}"
    );
    let mut argv = vec!["/usr/bin/pkg", "verify"];
    argv.extend(names.iter().map(String::as_str));
    let out = in_image(&root, &[], &argv);
    ok("pkg verify", &out);
    let report = String::from_utf8_lossy(&out.stdout);
    let checked = report
        .lines()
        .filter(|l| l.trim_start().starts_with("ok "))
        .count();
    let bad: Vec<&str> = report
        .lines()
        .filter(|l| l.starts_with(' ') && !l.trim_start().starts_with("ok "))
        .collect();
    assert!(bad.is_empty(), "pkg verify in the image: {bad:#?}");
    assert!(
        checked > 1000,
        "pkg verify checked only {checked} files of {composed} subpackages"
    );

    // Prebake leaves files owned by mapped ids; clear them as their owner.
    let _ = Command::new("unshare")
        .arg("--map-root-user")
        .arg("rm")
        .arg("-rf")
        .arg(tmp.path())
        .status();
}

/// `None` unless COMPOSE_SQUASHFS_LIVE=1: a scratch dir off tmpfs.
fn live_scratch() -> Option<tempfile::TempDir> {
    if std::env::var_os("COMPOSE_SQUASHFS_LIVE").is_none_or(|v| v != "1") {
        eprintln!("skip: set COMPOSE_SQUASHFS_LIVE=1 to compose a real closure");
        return None;
    }
    let scratch = std::env::var_os("COMPOSE_SQUASHFS_SCRATCH").unwrap_or_else(|| "/var/tmp".into());
    Some(
        tempfile::Builder::new()
            .prefix("compose-live-")
            .tempdir_in(scratch)
            .unwrap(),
    )
}

/// A `live` descriptor of `kind` over the Sandcastle chain.
fn descriptor(dir: &Path, kind: &str, needed: &[&str]) -> std::path::PathBuf {
    let base = std::env::var("COMPOSE_SQUASHFS_REPO_BASE")
        .unwrap_or_else(|_| "http://ur-build.lan/Sandcastle".into());
    let needed: Vec<String> = needed.iter().map(|n| format!("\"{n}\"")).collect();
    let desc = dir.join("composition.toml");
    std::fs::write(
        &desc,
        format!(
            "[composition]\nname = \"live\"\ntype = \"{kind}\"\n\n\
             [[repos]]\nname = \"Sandcastle-Base\"\nurl = \"{base}/Base\"\n\
             tuf_root = \"/etc/pkg/sandcastle-base.root.json\"\n\n\
             [[repos]]\nname = \"Sandcastle-Common\"\nurl = \"{base}/Common\"\n\
             tuf_root = \"/etc/pkg/sandcastle-common.root.json\"\nconsumes = [\"Sandcastle-Base\"]\n\n\
             [packages]\nneeded = [{}]\n",
            needed.join(", ")
        ),
    )
    .unwrap();
    desc
}

/// fontconfig, run in the image, finds every cache prebake wrote valid:
/// the directory mtime it recorded is the one the image carries.
fn assert_font_caches_valid(root: &Path) {
    let out = in_image(root, &[("FC_DEBUG", "16")], &["/usr/bin/fc-list"]);
    ok("fc-list", &out);
    let log = String::from_utf8_lossy(&out.stdout);
    let checks: Vec<&str> = log
        .lines()
        .filter(|l| l.starts_with("FcCacheTimeValid"))
        .collect();
    assert!(
        !checks.is_empty(),
        "fontconfig read no cache at all:\n{log}"
    );
    for c in &checks {
        let nums: Vec<&str> = c
            .split_whitespace()
            .filter(|w| w.parse::<i64>().is_ok())
            .collect();
        assert!(
            nums.len() == 2 && nums[0] == nums[1],
            "stale fontconfig cache: {c}"
        );
    }
    assert!(log.contains("DejaVu"), "no fonts listed:\n{log}");
}

/// The OCI layer, as WSL takes it, keeps prebake's font caches valid: the
/// layer once dated every entry 0 while fc-cache had recorded 1.
#[test]
fn a_real_closure_as_wsl_keeps_its_font_caches_valid() {
    let Some(tmp) = live_scratch() else {
        return;
    };
    let desc = descriptor(
        tmp.path(),
        "wsl",
        &["filesystem", "fontconfig", "dejavu-fonts"],
    );
    let out = Command::new(support::pkg_bin())
        .arg("--config")
        .arg(support::empty_config())
        .arg("compose")
        .arg(format!("--composition={}", desc.display()))
        .output()
        .expect("spawn pkg");
    ok("pkg compose", &out);
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let out = Command::new("tar")
        .arg("-xzf")
        .arg(tmp.path().join("live.wsl"))
        .arg("-C")
        .arg(&root)
        .output()
        .unwrap();
    ok("tar", &out);
    assert_font_caches_valid(&root);
    let _ = Command::new("unshare")
        .arg("--map-root-user")
        .arg("rm")
        .arg("-rf")
        .arg(tmp.path())
        .status();
}
