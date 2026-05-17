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
}
