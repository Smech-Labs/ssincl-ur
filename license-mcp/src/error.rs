use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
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

    /// A lookup against the `unknowns` table missed. Typically
    /// the caller passed a stale id (the journal was deleted /
    /// recreated, or the agent kept an id around longer than
    /// the row's lifetime).
    #[error("unknown {id} not found")]
    UnknownNotFound { id: String },

    /// resolve_unknown was called on a row that was already
    /// resolved. Re-resolving would orphan the previous
    /// Candidate pattern; refuse.
    #[error("unknown {id} is already resolved")]
    UnknownAlreadyResolved { id: String },

    #[error("blacklist token must be non-empty")]
    BlacklistTokenEmpty,

    #[error("blacklist token {token:?} is already active")]
    BlacklistTokenAlreadyActive { token: String },

    #[error("blacklist token {token:?} not found")]
    BlacklistTokenNotFound { token: String },

    /// Submitted SPDX expression collapses (post-translation,
    /// post-trim) to a token that the blacklist forbids. The
    /// blacklist exists to force the agent off vague entries
    /// (`BSD`, `GPL`, `License`, etc.) onto versioned SPDX.
    #[error(
        "SPDX value {value:?} is blacklisted (post-translation = {canonical:?}); supply a specific versioned SPDX expression -- the blacklist exists to force the agent off vague entries (BSD, GPL, License) onto a real value."
    )]
    SpdxBlacklisted { value: String, canonical: String },

    /// A bare exception id booked as if it were a license.
    #[error(
        "{spdx:?} is a license EXCEPTION, not a license; book the granting license WITH it -- e.g. \"GPL-2.0-or-later WITH {spdx}\""
    )]
    SpdxIsException { spdx: String },

    #[error("snippet is empty after defaulting; cannot create a pattern with no text")]
    SnippetEmpty,

    /// A request the caller can fix: a missing or malformed argument.
    #[error("{0}")]
    BadRequest(String),

    #[error("cannot exclude an empty snippet")]
    ExcludedSnippetEmpty,

    #[error("excluded snippet {id} not found")]
    ExcludedSnippetNotFound { id: String },

    #[error("translation from_string and to_string must both be non-empty")]
    TranslationEmpty,

    #[error("translation for {from_string:?} is already active")]
    TranslationAlreadyActive { from_string: String },

    #[error("translation from_string {from_string:?} not found")]
    TranslationNotFound { from_string: String },

    #[error("journal schema {found} is newer than this binary ({supported}); upgrade license-api")]
    JournalTooNew { found: i64, supported: i64 },

    #[error("fetch {url}: {reason}")]
    Fetch { url: String, reason: String },

    #[error("{url}: no */text/*.txt license texts in the tarball")]
    ReferenceTarballEmpty { url: String },

    #[error("{url}: sha256 {found} does not match the pinned {expected}")]
    ReferenceDigest { url: String, expected: String, found: String },

    #[error("{url}: {what} exceeds the {limit}-byte cap")]
    ReferenceTooLarge { url: String, what: String, limit: u64 },
}
