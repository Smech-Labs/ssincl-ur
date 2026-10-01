use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// The polling backend has not been written yet. Returned by
    /// [`poll_once`] for the parked source kinds (GitlabReleases,
    /// FtpIndex, Rss).
    ///
    /// [`poll_once`]: crate::poll_once
    #[error("not implemented")]
    NotImplemented,

    #[error("read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("parse {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("serialize state: {source}")]
    Serialize {
        #[source]
        source: toml::ser::Error,
    },

    #[error("tree state {path}: last_seen must be non-empty")]
    StateLastSeenEmpty { path: PathBuf },

    #[error("http {url}: {source}")]
    Http {
        url: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("json {url}: {source}")]
    Json {
        url: String,
        #[source]
        source: serde_json::Error,
    },

    /// Upstream returned a 2xx response that we could not interpret
    /// as a release record (missing tag, unexpected shape, etc).
    #[error("bad response from {url}: {message}")]
    BadResponse { url: String, message: String },

    /// Upstream returned a non-2xx status that the backend treats as
    /// a hard error (rather than e.g. 404-as-empty).
    #[error("http {status} from {url}")]
    HttpStatus { url: String, status: u16 },

    /// The configured recipe dir has no terminal directory name
    /// (e.g. `/` or a path ending in `..`), so there is nothing to
    /// key the per-upstream state file by.
    #[error("recipe dir {path}: no terminal name to key watcher state by")]
    RecipeDirName { path: PathBuf },

    /// The designer handoff failed: the designer-mcp server could
    /// not be spawned or spoken to, the tool refused the candidate,
    /// or the receipt was malformed.
    #[error("designer handoff: {message}")]
    Handoff { message: String },

    /// A fetched root release archive could not be unpacked (the `tar`
    /// process failed, or the unpacked tree held no `Cargo.toml`).
    #[error("unpack {path}: {message}")]
    Unpack { path: PathBuf, message: String },

    /// The recipe.toml bump rewriter could not plan or perform a
    /// clean four-line rewrite (no url-bearing source, version
    /// absent from the url, a field line it could not locate, a
    /// rewrite that failed post-verification, ...).
    #[error("bump {path}: {message}")]
    Bump { path: PathBuf, message: String },

    /// A semantically invalid watch-config file (TOML syntax errors
    /// surface as [`Error::Parse`]).
    #[error("watch config {path}: {message}")]
    WatchFile { path: PathBuf, message: String },

    /// A per-recipe Lua snippet (version-track predicate or version
    /// pack/unpack transform) raised, looped past the instruction cap,
    /// or returned no value. Surfaced as a poll error, never a silent
    /// skip.
    #[error("track predicate: {message}")]
    Track { message: String },

    /// The watch scheduler was handed an empty upstream list --
    /// there is nothing to poll, which is loud-failure territory
    /// rather than a forever-idle loop.
    #[error("no upstreams to watch")]
    NoWatches,

    /// The watch DB was migrated by a newer binary than this one.
    #[error("watch db schema version {found} is newer than this binary supports ({supported})")]
    SchemaTooNew { found: i64, supported: i64 },

    /// The watch registry SQLite DB could not be opened, migrated, or
    /// queried.
    #[error("watch db: {source}")]
    Db {
        #[source]
        source: rusqlite::Error,
    },
}

impl From<rusqlite::Error> for Error {
    fn from(source: rusqlite::Error) -> Self {
        Error::Db { source }
    }
}
