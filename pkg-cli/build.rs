//! Bake the real version into `pkg --version`.
//!
//! The workspace version is a placeholder (`0.0.0`); the version that means
//! something is the git tag. Three sources, in order:
//!
//! 1. `src/version.txt`, which `git archive` substitutes via `export-subst`.
//!    A release tarball therefore carries its version as *source content* --
//!    no `.git` needed at build time, and byte-identical across rebuilds,
//!    which is what the reproducibility gate requires.
//! 2. `git describe` in a working checkout, so a dev build says which commit
//!    it is.
//! 3. The Cargo version, if this is neither.

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/version.txt");
    // Without these a checkout build would keep reporting the version it was
    // first compiled at, which is worse than reporting nothing.
    for p in ["../.git/HEAD", "../.git/packed-refs"] {
        if Path::new(p).exists() {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    println!("cargo:rustc-env=PKG_VERSION={}", version());
}

fn version() -> String {
    if let Some(v) = substituted() {
        return v;
    }
    if let Some(v) = git_describe() {
        return v;
    }
    std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "unknown".into())
}

/// The tarball case. In a checkout the file still holds the literal
/// `$Format:...$` placeholder, which means "not substituted, ask git".
fn substituted() -> Option<String> {
    let s = std::fs::read_to_string("src/version.txt").ok()?;
    let s = s.trim();
    if s.is_empty() || s.starts_with("$Format") {
        return None;
    }
    Some(s.to_string())
}

fn git_describe() -> Option<String> {
    let out = Command::new("git")
        .args(["describe", "--tags", "--always", "--dirty"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}
