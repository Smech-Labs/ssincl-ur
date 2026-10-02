use std::path::PathBuf;

/// Result of an N-rebuild reproducibility check.
#[derive(Debug, Clone)]
pub struct ReproReport {
    /// True if every rebuild produced byte-identical output for every file.
    pub deterministic: bool,
    /// Per-file disagreements observed across the N rebuilds. Empty when
    /// `deterministic` is true. Sorted by `path`.
    pub mismatches: Vec<Mismatch>,
    /// Scratch dirs of every rebuild, left on disk for diffing when
    /// `deterministic` is false. Empty when `deterministic` is true.
    pub kept_trees: Vec<PathBuf>,
}

/// A single per-file disagreement between two rebuilds.
///
/// `hash_a` and `hash_b` are SHA-256 digests of the file's content in two
/// rebuilds that disagreed. A non-deterministic build typically yields
/// multiple `Mismatch` entries -- one per drifting path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub path: PathBuf,
    pub hash_a: [u8; 32],
    pub hash_b: [u8; 32],
}
