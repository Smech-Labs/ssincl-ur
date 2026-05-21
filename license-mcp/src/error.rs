use thiserror::Error;

/// Errors surfaced by license-mcp.
#[derive(Debug, Error)]
pub enum Error {
    /// Catch-all for scaffold-phase stubs; real variants replace
    /// these as the implementation slices land.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("io {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Anything sqlite-shaped: open, prepare, execute, migration
    /// failure. The inner error carries the offending statement
    /// context.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// An attempt to insert a pattern whose `spdx` field does
    /// not parse as a valid SPDX expression. Caller should
    /// either fix the expression (typo) or call the (eventual)
    /// translations table to canonicalize loose strings before
    /// retry.
    #[error("invalid SPDX expression {expression:?}: {reason}")]
    InvalidSpdx { expression: String, reason: String },

    /// A pattern lookup hit no row. Carries the id so the caller
    /// can surface it to the user / journal an audit entry.
    #[error("pattern {id} not found")]
    PatternNotFound { id: String },

    /// A lifecycle transition was requested that the state
    /// machine forbids -- e.g. promoting an already-retired
    /// pattern, or promoting a curated pattern again.
    #[error(
        "illegal pattern transition for {id}: cannot move from {from} via {action}"
    )]
    IllegalPatternTransition {
        id: String,
        from: &'static str,
        action: &'static str,
    },

    /// Caller asked to retire a pattern without supplying the
    /// mandatory reason. The reason is what makes the audit log
    /// useful; no silent retirements.
    #[error("retire requires a non-empty reason for pattern {id}")]
    RetireReasonRequired { id: String },
}
