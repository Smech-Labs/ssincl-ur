use std::path::PathBuf;
use thiserror::Error;

/// Errors raised by `pkg-build`.
///
/// Currently covers `BuildPlan::validate` only; runtime variants will be
/// added when `run` is implemented.
#[derive(Debug, Error)]
pub enum Error {
    #[error("build plan has zero phases")]
    EmptyPhases,
    #[error("phase {phase_index} ({phase_name}) has an empty program path")]
    EmptyProgram {
        phase_index: usize,
        phase_name: &'static str,
    },
    #[error("source_tree must be an absolute path, got {0:?}")]
    SourceTreeNotAbsolute(PathBuf),
    #[error("env entry at index {index} has an empty key")]
    EnvKeyEmpty { index: usize },
    #[error("env key {key:?} contains '=' or NUL")]
    EnvKeyInvalid { key: String },
    #[error("env value for key {key:?} contains NUL")]
    EnvValueInvalid { key: String },
    #[error("env key {key:?} appears more than once")]
    EnvDuplicate { key: String },
}
