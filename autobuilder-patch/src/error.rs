use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("parse {}: {source}", path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("spawn patch tool: {0}")]
    Spawn(#[source] std::io::Error),

    #[error("patch {} failed (exit {code:?}):\n{stderr}", file.display())]
    PatchFailed {
        file: PathBuf,
        code: Option<i32>,
        stderr: String,
    },

    // Reverse-apply during rollback failed for at least one already-applied
    // patch. The source tree is in an inconsistent state -- partway between
    // "fully applied N-1 patches" and "fully restored" -- and the caller
    // cannot rely on the documented "fully succeeds or leaves the tree as
    // it was on entry" invariant. Operator intervention (or the snapshot
    // fallback noted in this crate's CLAUDE.md) is required.
    #[error(
        "patch apply failed and rollback was incomplete ({} reverse-apply failure(s)); source tree is in an inconsistent state. original failure: {original}",
        rollback_failures.len()
    )]
    RollbackIncomplete {
        #[source]
        original: Box<Error>,
        rollback_failures: Vec<Error>,
    },
}
