use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("apply {}: cannot run `patch` from PATH: {source}", file.display())]
    Spawn {
        file: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("patch {} failed (exit {code:?}):\n{stderr}", file.display())]
    PatchFailed {
        file: PathBuf,
        code: Option<i32>,
        stderr: String,
    },

    // The tree is left partway between applied and restored; the caller must intervene.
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
