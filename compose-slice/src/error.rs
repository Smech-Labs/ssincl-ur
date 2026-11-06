use std::path::PathBuf;

use thiserror::Error;

/// Reaches the compose-core pipeline boxed as
/// `compose_core::Error::Backend` via [`Error::into_compose_core`].
#[derive(Debug, Error)]
pub enum Error {
    #[error("compose-slice: additive slice conflicts with base on {0}")]
    AdditiveConflict(PathBuf),

    #[error("compose-slice: mkfs.erofs not found on PATH (install erofs-utils)")]
    MkfsMissing,

    #[error("compose-slice: mkfs.erofs exited {code}: {stderr}")]
    Mkfs { code: i32, stderr: String },

    #[error("compose-slice: cannot start {tool}: {source}")]
    Spawn {
        tool: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("compose-slice: output {output} lies inside the staging tree {staging}")]
    OutputInsideStaging { output: PathBuf, staging: PathBuf },

    #[error("compose-slice: io on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }
}
