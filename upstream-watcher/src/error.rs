use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// The polling backend, PR-opening backend, or watch loop has
    /// not been written yet. Returned by [`watch`] and [`poll_once`]
    /// while their backends are being filled in.
    ///
    /// [`watch`]: crate::watch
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
}
