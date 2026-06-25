use std::path::PathBuf;

use pkg_format::FileEntry;

/// SHA-256 digest of the build environment that produced a `BuildOutput`.
///
/// The exact hash composition (which env vars, in what order, with what
/// canonicalization) is defined by the runner; this newtype keeps the
/// shape stable in the public API while that composition is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvHash(pub [u8; 32]);

#[derive(Debug)]
pub struct BuildOutput {
    pub staging: PathBuf,
    pub files: Vec<FileEntry>,
    /// Combined stdout+stderr across all phases, separated by phase banners.
    pub log: Vec<u8>,
    pub env_hash: EnvHash,
}

/// Captured result of a non-fatal check run (see
/// [`run_check`](crate::run_check)). A non-zero `success` is recorded,
/// never an error: interpreting the counts is the caller's job (the
/// per-probe parser in autobuilder-core). `stdout`/`stderr` are kept
/// separate so a parser can read whichever stream its build system
/// writes the test summary to.
#[derive(Debug, Clone)]
pub struct CheckRun {
    pub success: bool,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    /// The suite hit the per-phase wall-clock cap and was killed -- a
    /// hung suite, distinct from a clean non-zero exit.
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl BuildOutput {
    /// SHA-256 over a fixed, platform-stable canonical encoding of
    /// `self.files`. Suitable as a cross-host reproducibility canary:
    /// two byte-identical staging trees produce the same value on any
    /// host, regardless of FS walk order, hash-randomization, or
    /// inode ordering. The encoding is:
    ///
    /// for each `FileEntry` (sorted by `path()`):
    ///   1 byte tag (0=Regular, 1=Symlink, 2=Directory)
    ///   4 LE bytes path length, path bytes
    ///   Regular:   4 LE bytes mode, 8 LE bytes size, 64 ASCII sha256 hex
    ///   Symlink:   4 LE bytes target length, target bytes
    ///   Directory: 4 LE bytes mode
    ///
    /// Changing this encoding is a breaking change; pinned KATs
    /// downstream will fail until they recompute.
    pub fn files_hash(&self) -> [u8; 32] {
        crate::staging::files_hash(&self.files)
    }
}
