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
}

impl Error {
    pub(crate) fn io(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
        move |source| Error::Io {
            path: path.display().to_string(),
            source,
        }
    }
}
