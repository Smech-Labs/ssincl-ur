use std::path::PathBuf;
use thiserror::Error;

use pkg_sandbox::ExitStatus;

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
    #[error("staging directory {0:?} must be empty before the first phase runs")]
    StagingNotEmpty(PathBuf),
    #[error("env entry at index {index} has an empty key")]
    EnvKeyEmpty { index: usize },
    #[error("env key {key:?} contains '=' or NUL")]
    EnvKeyInvalid { key: String },
    #[error("env value for key {key:?} contains NUL")]
    EnvValueInvalid { key: String },
    #[error("env key {key:?} appears more than once")]
    EnvDuplicate { key: String },
    #[error("env key {key:?} is owned by the runner; plan.env may not set it")]
    EnvOverridesReserved { key: String },
    #[error("plan.env must define SOURCE_DATE_EPOCH (reproducibility invariant)")]
    MissingSourceDateEpoch,
    #[error("Phase::Lua {script:?} failed: {source}")]
    LuaFailed {
        script: String,
        #[source]
        source: pkg_lua::Error,
    },
    #[error("sandbox launch failed: {0}")]
    SandboxLaunch(#[source] pkg_sandbox::Error),
    #[error("phase {phase} exited unsuccessfully: {status:?}")]
    PhaseFailed {
        phase: &'static str,
        status: ExitStatus,
        log: Vec<u8>,
    },
    #[error("staging walk failed at {path:?}: {source}")]
    StagingWalk {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("staging entry {entry:?} is not under staging root {root:?}")]
    StagingEscapedRoot { root: PathBuf, entry: PathBuf },
    #[error("path is not valid UTF-8: {0:?}")]
    NonUtf8Path(PathBuf),
    #[error("symlink {0:?} has an empty target")]
    EmptySymlinkTarget(PathBuf),
    #[error("unsupported file type at {path:?} (st_mode = {mode:#o})")]
    UnsupportedFileType { path: PathBuf, mode: u32 },
    #[error(
        "could not read /etc/subuid for current user ({reason}); install phase needs a subuid range for multi-range userns -- {fix}"
    )]
    SubuidMissing { reason: String, fix: String },
    #[error(
        "could not read /etc/subgid for current user ({reason}); install phase needs a subgid range -- {fix}"
    )]
    SubgidMissing { reason: String, fix: String },
    #[error("build account tables: {0}")]
    BuildUsers(String),
    #[error("strip pass failed: {0}")]
    Strip(#[source] pkg_strip::Error),
    #[error(
        "strip required but eu-strip is unavailable in the build environment; refusing to ship {count} ELF file(s) without debuginfo"
    )]
    StripToolUnavailable { count: usize },
    #[error(
        "debugsrc required but debugedit is unavailable in the build environment; refusing to ship debug sources for {count} binary(ies)"
    )]
    DebugsrcToolUnavailable { count: usize },
    #[error(
        "objcopy is unavailable in the build environment; refusing to ship GCC LTO bytecode in {count} static archive(s)"
    )]
    LtoStripToolUnavailable { count: usize },
    #[error(
        "separate debuginfo is broken for {count} binary(ies) -- gdb would silently discard the shipped .debug file(s): {first}"
    )]
    DebugLinkBroken { count: usize, first: String },
}
