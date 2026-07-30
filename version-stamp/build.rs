//! Bake the real version in. The workspace version is a placeholder
//! (`0.0.0`); the version that means something is the git tag.

use std::path::Path;
use std::process::Command;

include!("src/pick.rs");

fn main() {
    println!("cargo:rerun-if-changed=src/version.txt");
    println!("cargo:rerun-if-changed=src/pick.rs");
    // Without these a checkout build would keep reporting the version it was
    // first compiled at, which is worse than reporting nothing. `HEAD` alone
    // is not enough: committing on a branch leaves it at `ref: refs/heads/x`
    // byte for byte. The reflog is appended on every commit, checkout, reset
    // and merge, so it is the trigger that actually fires; the other two
    // cover a repo with no reflog.
    for p in ["../.git/logs/HEAD", "../.git/HEAD", "../.git/packed-refs"] {
        if Path::new(p).exists() {
            println!("cargo:rerun-if-changed={p}");
        }
    }

    let substituted = std::fs::read_to_string("src/version.txt").ok();
    let described = git_describe();
    let cargo = std::env::var("CARGO_PKG_VERSION").ok();
    let version = pick(substituted.as_deref(), described.as_deref(), cargo.as_deref());
    println!("cargo:rustc-env=URLINUX_VERSION={version}");
}

fn git_describe() -> Option<String> {
    let out = Command::new("git")
        .args(["describe", "--tags", "--always", "--dirty"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}
