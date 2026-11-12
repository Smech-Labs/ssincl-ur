use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// Anything sqlite-shaped: open, prepare, execute, migration failure.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// A JSON array column (cve_ids / osv_ids / references) failed to
    /// (de)serialize. A corrupt or hand-edited journal lands here.
    #[error("json {context}: {source}")]
    Json {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    #[error("cve group {id} not found")]
    GroupNotFound { id: String },

    #[error("exposure {id} not found")]
    ExposureNotFound { id: String },

    #[error("vulnerability {id} not found")]
    VulnNotFound { id: String },

    /// `decide` requires a non-empty rationale. A block or an
    /// accepted risk with no recorded justification is never useful.
    #[error("decide requires a non-empty rationale for group {id}")]
    RationaleRequired { id: String },

    /// A status the reviewer is not allowed to set directly. `Clean` is
    /// the scanner's verdict, never a reviewer's; `NeedsReview` is the
    /// scanner's pending state.
    #[error("status {status:?} is not a valid reviewer decision for group {id}")]
    InvalidDecision { id: String, status: String },

    /// A verdict names a vulnerability the group does not block on.
    #[error("cve group {id} does not block on {vuln_id}")]
    NotInGroup { id: String, vuln_id: String },

    /// A revoke on a vulnerability with no current verdict.
    #[error("cve group {id} has no verdict on {vuln_id}")]
    NoVerdict { id: String, vuln_id: String },

    /// `decide` was called on the `Clean` sentinel row -- there is no
    /// open finding to rule on.
    #[error("cve group {id} is Clean; nothing to decide")]
    NothingToDecide { id: String },

    #[error("invalid line projection for {source_name}: {message}")]
    InvalidLineSpec { source_name: String, message: String },

    #[error("invalid alias for {source_name}: {message}")]
    InvalidAlias { source_name: String, message: String },

    #[error("invalid identity for {source_name}: {message}")]
    InvalidIdentity { source_name: String, message: String },

    #[error("{version:?} is not a version")]
    InvalidVersion { version: String },

    /// An identity write or untrack without the text that explains it.
    #[error("a non-empty {what} is required")]
    BasisRequired { what: &'static str },

    /// Migrated by a newer binary. Running on regardless would write
    /// against tables this build does not know, so a rollback fails here.
    #[error("{what} schema version {found} is newer than this binary supports ({supported}); refusing to open")]
    SchemaTooNew { what: &'static str, found: i64, supported: i64 },
}
