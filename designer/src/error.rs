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

    /// A promotion gate declined the candidate, never a server fault. Renders
    /// as ConfigInvalid did: the SPA's parseActionError reads the gate from it.
    #[error("config field {gate:?} is missing or invalid: {reason}")]
    Refused { gate: &'static str, reason: String },

    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),

    #[error("journal inconsistent: {0}")]
    JournalInconsistent(&'static str),

    /// Migrated by a newer binary. Running on regardless would write
    /// against tables this build does not know, so a rollback fails here.
    #[error("{what} schema version {found} is newer than this binary supports ({supported}); refusing to open")]
    SchemaTooNew { what: &'static str, found: i64, supported: i64 },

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

    #[error("closure {name:?} still holds {count} staged member(s) awaiting a flush ({names}); abandoning would discard reviewed, built work that never reached canonical. Flush the closure to land them, take the acceptances back with target_revert_accept, or abandon them individually with target_abandon -- or re-run with force to discard them deliberately")]
    ClosureHasStagedMembers {
        name: String,
        count: usize,
        names: String,
    },
}

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn journal_inconsistent_does_not_render_as_not_implemented() {
        let s = Error::JournalInconsistent("promote: proposal not found").to_string();
        assert_eq!(s, "journal inconsistent: promote: proposal not found");
    }

    #[test]
    fn refused_renders_its_gate_and_reason() {
        let e = Error::Refused { gate: "soname-abi", reason: "accept refused: x".into() };
        assert_eq!(
            e.to_string(),
            "config field \"soname-abi\" is missing or invalid: accept refused: x"
        );
    }
}
