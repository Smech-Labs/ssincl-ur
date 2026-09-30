//! Bake the real version in. The workspace version is a placeholder
//! (`0.0.0`); the version that means something is the git tag.

use std::path::PathBuf;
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
    //
    // `refs/tags` is the case the reflog misses, and the one that matters
    // most here: `git tag` does not move HEAD, so it appends nothing. Tagging
    // 0.0.47 on an already-built tree left every binary stamped
    // `0.0.46-1-g90f8ab01` because cargo saw no watched input change and
    // skipped this script. Cargo watches the directory's mtime, which git
    // bumps when it renames a new loose ref into place.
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
