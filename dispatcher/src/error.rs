use thiserror::Error;

/// Errors surfaced by the orchestrator's lib API.
///
/// The wire-format error shape is [`autobuilder_api::ApiError`]; this
/// enum is the in-process Rust representation. Conversion at the API
/// boundary maps each variant to a (status code, machine-readable
/// code) pair.
#[derive(Debug, Error)]
pub enum Error {
    #[error("not implemented")]
    NotImplemented,

    #[error("config {path}: {source}")]
    ConfigRead {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("config parse {path}: {source}")]
    ConfigParse {
        path: String,
        #[source]
        source: Box<toml::de::Error>,
    },

    #[error("config invalid: {message}")]
    ConfigInvalid { message: String },

    #[error("state store: {message}")]
    State { message: String },

    #[error("job {0} not found")]
    JobNotFound(String),

    #[error("run {0} not found")]
    RunNotFound(String),

    #[error("registry {0} not configured")]
    RegistryUnknown(String),

    #[error("composition {0} not found under the compositions root")]
    CompositionUnknown(String),

    #[error("composition {name}: {message}")]
    CompositionInvalid { name: String, message: String },

    #[error("stage repo {0} not configured")]
    StageRepoUnknown(String),

    #[error("source {sha} not in cache; re-fetch via rebuild")]
    SourceNotCached { sha: String },

    #[error("source-diff path {path} absent from both trees")]
    SourceDiffPathMissing { path: String },

    #[error("source-diff path {path} is not a valid relative path")]
    SourceDiffPathInvalid { path: String },

    #[error("unauthorized: {message}")]
    Unauthorized { message: String },

    #[error("conflict: {message}")]
    Conflict { message: String },

    #[error("worker spawn: {message}")]
    WorkerSpawn { message: String },

    #[error("publish: {message}")]
    Publish { message: String },

    #[error("pin unbacked: {message}")]
    PinUnbacked { message: String },

    #[error("published, then failed: {message}; the packages are live, retry the job (no release bump needed)")]
    PostPublish { message: String },

    #[error("reproducibility gate: {message}")]
    ReproGate { message: String },

    #[error("signing: {message}")]
    Signing { message: String },

    #[error("closed-set check: {message}")]
    ClosedCheck { message: String },

    #[error("base-sync: {message}")]
    BaseSync { message: String },

    #[error("attestation: {message}")]
    Attestation { message: String },

    #[error("deps: {0}")]
    Deps(Box<autobuilder_deps::Error>),

    #[error("autobuilder-core: {0}")]
    Core(Box<autobuilder_core::Error>),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("provisional pins drift: {repos} repo(s), {changes} name change(s) -- run `dispatch reconcile-pins` to re-issue")]
    PinsDrift { repos: usize, changes: usize },
}

impl From<autobuilder_deps::Error> for Error {
    fn from(e: autobuilder_deps::Error) -> Self {
        Error::Deps(Box::new(e))
    }
}

impl From<autobuilder_core::Error> for Error {
    fn from(e: autobuilder_core::Error) -> Self {
        Error::Core(Box::new(e))
    }
}

/// Sysroot expansion and enumeration read the stage repos; a failure there is
/// the same publish-side read error the dispatcher's own walks reported.
impl From<pkg_sysroot::Error> for Error {
    fn from(e: pkg_sysroot::Error) -> Self {
        Error::Publish { message: e.to_string() }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn error_stays_small_enough_to_return_by_value() {
        assert!(std::mem::size_of::<super::Error>() <= 64, "{}", std::mem::size_of::<super::Error>());
    }
}
