use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn package(root: &Path) -> std::path::PathBuf {
    let dir = root.join("kio");
    let doc: toml::Table = "[recipe]\nname = \"kio\"\nversion = \"rolling\"\nrelease = 1\nlicense_hint = \"LGPL-2.1-only\"\n".parse().unwrap();
    let opts = spk_dir::WriteOptions { maintainer: "Smech <smech@smech.xyz>".into(), timestamp: 0, distribution: "rolling".into(), changelog_message: "Initial.".into() };
    spk_dir::write(&doc, &dir, &dir.join("spk"), &opts).unwrap();
    dir
}

fn fake(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn run(args: &[&str], envs: &[(&str, &Path)]) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_spk-sbuild"));
    c.args(args).env_remove("SPK_MAINTAINER");
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

#[test]
fn builds_a_scratch_copy_and_leaves_the_package_untouched() {
    let t = tempfile::tempdir().unwrap();
    let pkg = package(t.path());
    let before = fs::read_to_string(pkg.join("spk/changelog")).unwrap();
    let log = t.path().join("log");
    let bp = fake(t.path(), "bp", &format!("echo \"$@\" >> {}; echo \"$1\" | grep -q kio-.*/registry && touch \"$1/built\"", log.display()));
    let scratch = t.path().join("scratch");
    let o = run(&["--keep", pkg.to_str().unwrap(), "--out", "/repo"], &[("SPKG_BUILDPACKAGE", &bp), ("SPK_SBUILD_DIR", &scratch)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains("--out /repo") && !logged.contains("--stable"), "{logged}");
    assert!(!logged.contains(pkg.to_str().unwrap()), "built the scratch copy, not the original: {logged}");
    assert_eq!(fs::read_to_string(pkg.join("spk/changelog")).unwrap(), before);
    assert!(!pkg.join("built").exists());
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 1, "--keep keeps the copy");
}

#[test]
fn frozen_freezes_the_copy_first_and_builds_stable() {
    let t = tempfile::tempdir().unwrap();
    let pkg = package(t.path());
    let log = t.path().join("log");
    let fz = fake(t.path(), "fz", &format!("echo \"freeze $@\" >> {}", log.display()));
    let bp = fake(t.path(), "bp", &format!("echo \"build $@\" >> {}", log.display()));
    let scratch = t.path().join("scratch");
    let o = run(&["--frozen", "--maintainer", "Smech <smech@smech.xyz>", pkg.to_str().unwrap(), "--out", "/repo"], &[("SMECH_FREEZE", &fz), ("SPKG_BUILDPACKAGE", &bp), ("SPK_SBUILD_DIR", &scratch)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let logged = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = logged.lines().collect();
    assert!(lines[0].starts_with("freeze --registry ") && lines[0].contains("--maintainer Smech <smech@smech.xyz>"), "{logged}");
    assert!(lines[1].starts_with("build --stable ") && lines[1].ends_with("--out /repo"), "{logged}");
    assert!(!scratch.exists() || fs::read_dir(&scratch).unwrap().count() == 0, "scratch removed after success");
}

#[test]
fn failures_keep_the_scratch_tree_and_usage_is_checked() {
    let t = tempfile::tempdir().unwrap();
    let pkg = package(t.path());
    let bp = fake(t.path(), "bp", "exit 3");
    let scratch = t.path().join("scratch");
    let o = run(&[pkg.to_str().unwrap(), "--out", "/repo"], &[("SPKG_BUILDPACKAGE", &bp), ("SPK_SBUILD_DIR", &scratch)]);
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 1);
    assert_eq!(run(&["--frozen", pkg.to_str().unwrap(), "--out", "/r"], &[]).status.code(), Some(64), "frozen needs a maintainer");
    assert_eq!(run(&[t.path().to_str().unwrap(), "--out", "/r"], &[]).status.code(), Some(64), "no spk/");
}
