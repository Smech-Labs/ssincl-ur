use std::path::PathBuf;
use thiserror::Error;

use pkg_sandbox::ExitStatus;

/// Errors raised by `pkg-build`.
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
    #[error("staging must be an absolute path, got {0:?}")]
    StagingNotAbsolute(PathBuf),
    #[error("env entry at index {index} has an empty key")]
    EnvKeyEmpty { index: usize },
    #[error("env key {key:?} contains '=' or NUL")]
    EnvKeyInvalid { key: String },
    #[error("env value for key {key:?} contains NUL")]
    EnvValueInvalid { key: String },
    #[error("env key {key:?} appears more than once")]
    EnvDuplicate { key: String },
    #[error("plan.env must define SOURCE_DATE_EPOCH (reproducibility invariant)")]
    MissingSourceDateEpoch,
    #[error("Phase::Lua is not implemented yet (pkg-lua is not ready)")]
    LuaUnimplemented,
    #[error("sandbox launch failed: {0}")]
    SandboxLaunch(#[source] pkg_sandbox::Error),
    #[error("phase {phase} exited unsuccessfully: {status:?}")]
    PhaseFailed {
        phase: &'static str,
        status: ExitStatus,
    },
}
