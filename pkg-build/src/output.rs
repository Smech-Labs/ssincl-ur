use std::path::PathBuf;

use pkg_format::FileEntry;

/// SHA-256 digest of the build environment that produced a `BuildOutput`.
///
/// The exact hash composition (which env vars, in what order, with what
/// canonicalization) is defined by the runner; this newtype keeps the
/// shape stable in the public API while that composition is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvHash(pub [u8; 32]);

/// Result of a successful build.
#[derive(Debug)]
pub struct BuildOutput {
    pub staging: PathBuf,
    pub files: Vec<FileEntry>,
    pub log: Vec<u8>,
    pub env_hash: EnvHash,
}
