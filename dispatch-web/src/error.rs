//! Error type for the dispatch-web library and binary.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("read config {path}: {source}")]
    ConfigRead { path: PathBuf, source: io::Error },

    #[error("parse config {path}: {source}")]
    ConfigParse {
        path: PathBuf,
        source: toml::de::Error,
    },

    #[error("invalid config: {0}")]
    ConfigInvalid(String),

    #[error("server: {0}")]
    Server(String),
}
