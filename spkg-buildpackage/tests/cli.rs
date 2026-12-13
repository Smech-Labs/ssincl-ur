use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use spk_dir::{WriteOptions, write};

fn package(who: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let doc: toml::Table = "[recipe]\nname = \"zlib\"\nversion = \"1.3.1\"\nrelease = 1\nlicense_hint = \"Zlib\"\n".parse().unwrap();
    let opts = WriteOptions { maintainer: who.into(), timestamp: 0, distribution: "rolling".into(), changelog_message: "Initial.".into() };
    write(&doc, d.path(), &d.path().join("spk"), &opts).unwrap();
    d
}

/// A fake `smech-pkg` that records its arguments and exits with `code`.
fn fake_pkg(dir: &Path, code: i32) -> std::path::PathBuf {
    let p = dir.join("fake-pkg");
    fs::write(&p, format!("#!/bin/sh\necho \"$@\" > \"{}/args\"\nexit {code}\n", dir.display())).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn run(pkg: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_spkg-buildpackage")).args(args).env("SMECH_PKG", pkg).output().unwrap()
}

#[test]
fn a_clean_package_is_handed_to_smech_pkg_build_with_the_rest_of_the_arguments() {
    let d = package("Smech <smech@smech.xyz>");
    let bin = tempfile::tempdir().unwrap();
    let pkg = fake_pkg(bin.path(), 0);
    let o = run(&pkg, &[d.path().to_str().unwrap(), "--out", "/repo", "--keep"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let args = fs::read_to_string(bin.path().join("args")).unwrap();
    assert_eq!(args.trim(), format!("build {} --out /repo --keep", d.path().display()));
}

#[test]
fn a_lint_error_stops_the_build_before_smech_pkg_runs() {
    let d = package("Claude <noreply@anthropic.com>");
    let bin = tempfile::tempdir().unwrap();
    let pkg = fake_pkg(bin.path(), 0);
    let o = run(&pkg, &[d.path().to_str().unwrap(), "--out", "/repo"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("E002"));
    assert!(!bin.path().join("args").exists(), "smech-pkg must not have run");
    // --no-lint is the explicit way past it
    let o = run(&pkg, &["--no-lint", d.path().to_str().unwrap(), "--out", "/repo"]);
    assert!(o.status.success());
}

#[test]
fn the_builds_exit_code_is_passed_on_and_usage_errors_are_64() {
    let d = package("Smech <smech@smech.xyz>");
    let bin = tempfile::tempdir().unwrap();
    let pkg = fake_pkg(bin.path(), 7);
    assert_eq!(run(&pkg, &[d.path().to_str().unwrap(), "--out", "/r"]).status.code(), Some(7));
    assert_eq!(run(&pkg, &[d.path().to_str().unwrap()]).status.code(), Some(64), "no --out");
    assert_eq!(run(&pkg, &[]).status.code(), Some(64), "no dir");
}

#[test]
fn stable_refuses_an_unpinned_rolling_source() {
    let d = tempfile::tempdir().unwrap();
    let doc: toml::Table = "[recipe]\nname = \"kio\"\nversion = \"rolling\"\nrelease = 1\nlicense_hint = \"LGPL-2.1-only\"\n\n[[source]]\nname = \"kio\"\nunpack_to = \".\"\n\n[source.rolling]\nsteps = [{ index = \"https://download.kde.org/stable/frameworks/\", suffix = \"/\" }]\nurl = \"https://download.kde.org/stable/frameworks/{1}/kio-{1}.tar.xz\"\n".parse().unwrap();
    let opts = WriteOptions { maintainer: "Smech <smech@smech.xyz>".into(), timestamp: 0, distribution: "rolling".into(), changelog_message: "Initial.".into() };
    write(&doc, d.path(), &d.path().join("spk"), &opts).unwrap();
    let bin = tempfile::tempdir().unwrap();
    let pkg = fake_pkg(bin.path(), 0);
    assert!(run(&pkg, &[d.path().to_str().unwrap(), "--out", "/r"]).status.success(), "rolling builds by default");
    let o = run(&pkg, &["--stable", d.path().to_str().unwrap(), "--out", "/r"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("E013"));
}
