use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("pkg-meta {path}: {source}")]
    PkgMeta {
        path: String,
        #[source]
        source: pkg_format::Error,
    },

    #[error("recipe {path}: {source}")]
    Recipe {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    #[error("{path}: not a regular file of at most {cap} bytes")]
    Unindexable { path: String, cap: u64 },

    #[error("empty query")]
    EmptyQuery,

    #[error("unknown kind {0:?}")]
    UnknownKind(String),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Migrated by a newer binary. Running on regardless would write
    /// against tables this build does not know, so a rollback fails here.
    #[error("{what} schema version {found} is newer than this binary supports ({supported}); refusing to open")]
    SchemaTooNew { what: &'static str, found: i64, supported: i64 },
}

impl Error {
    pub(crate) fn io(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
        move |source| Error::Io {
            path: path.display().to_string(),
            source,
        }
    }
}
