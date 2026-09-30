//! Bake the real version in. The workspace version is a placeholder
//! (`0.0.0`); the version that means something is the git tag.

use std::path::PathBuf;
use std::process::Command;

include!("src/pick.rs");

fn main() {
    println!("cargo:rerun-if-changed=src/version.txt");
    println!("cargo:rerun-if-changed=src/pick.rs");
    // HEAD is unchanged by a commit on a branch, so the reflog is the trigger;
    // `git tag` moves no HEAD, so only the refs/tags directory mtime catches it.
    if let Some((git_dir, common_dir)) = git_dirs() {
        for p in [
            git_dir.join("logs/HEAD"),
            git_dir.join("HEAD"),
            common_dir.join("packed-refs"),
            common_dir.join("refs/tags"),
        ] {
            if p.exists() {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }

    let substituted = std::fs::read_to_string("src/version.txt").ok();
    let described = git_describe();
    let cargo = std::env::var("CARGO_PKG_VERSION").ok();
    let version = pick(substituted.as_deref(), described.as_deref(), cargo.as_deref());
    println!("cargo:rustc-env=UR_VERSION={version}");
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

// In a worktree or submodule `.git` is a file, so the paths come from git.
fn git_dirs() -> Option<(PathBuf, PathBuf)> {
    let out = Command::new("git")
        .args(["rev-parse", "--git-dir", "--git-common-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let mut lines = text.lines();
    let git_dir = PathBuf::from(lines.next()?);
    let common_dir = PathBuf::from(lines.next()?);
    Some((git_dir, common_dir))
}
