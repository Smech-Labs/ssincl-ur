use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("toml parse error in {path}: {source}")]
    TomlParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("config field {field:?} is missing or invalid: {reason}")]
    ConfigInvalid {
        field: &'static str,
        reason: String,
    },

    #[error("data dir {path:?} already initialized (schema version {version}); use --force to reset")]
    AlreadyInitialized { path: PathBuf, version: i64 },

    #[error("data dir {path:?} is missing required subdirectory {missing:?}")]
    LayoutMissing { path: PathBuf, missing: &'static str },

    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),

    #[error("rust-lock planner: {0}")]
    RustLock(String),

    #[error("dispatcher returned HTTP {status}: {message}")]
    DispatcherHttp { status: u16, message: String },

    #[error("dispatcher protocol: {0}")]
    DispatcherProtocol(String),

    #[error("dispatcher response JSON parse failed: {0}")]
    DispatcherJson(#[from] serde_json::Error),

    #[error("dispatcher token not configured or unreadable: {reason}")]
    DispatcherToken { reason: String },

    #[error("waited too long for job {job_id} to finish (last state: {state:?})")]
    DispatcherWaitTimeout { job_id: String, state: String },

    #[error("license scan: {0}")]
    LicenseScan(String),

    #[error("malware scan: {0}")]
    MalwareScan(String),

    #[error("closure {name:?} does not exist; create it first with closure_create (paused by default), then file targets into it -- redo/candidate_submit no longer auto-create closures")]
    ClosureNotFound { name: String },
}
