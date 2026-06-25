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

    #[error("empty query")]
    EmptyQuery,

    #[error("unknown kind {0:?}")]
    UnknownKind(String),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}
