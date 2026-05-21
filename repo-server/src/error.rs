use std::path::PathBuf;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("io at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("malformed pkg-meta at {path}: {source}")]
    Manifest {
        path: PathBuf,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("repo root does not exist: {path}")]
    RootMissing { path: PathBuf },

    #[error(
        "data blob {sha256} referenced by {referenced_by} is missing from data/ at {expected_path}"
    )]
    MissingDataBlob {
        sha256: String,
        referenced_by: PathBuf,
        expected_path: PathBuf,
    },

    #[error(
        "data blob at {path} hashes to {actual} but the canonical layout puts it at sha {expected}"
    )]
    DataBlobShaMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
}
