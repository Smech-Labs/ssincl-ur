use std::path::PathBuf;

use thiserror::Error;

/// Disk-image-composer-local errors.
///
/// Boxed into `compose_core::Error::Backend` via
/// [`Error::into_compose_core`] when surfacing through the pipeline.
#[derive(Debug, Error)]
pub enum Error {
    /// Scaffold marker: the method exists in the trait surface but the
    /// real implementation has not landed yet. The spec disk layout
    /// (`DiskImageComposer`: GPT + ESP + erofs /usr) still returns this;
    /// the Milestone A `WritableRootComposer` path is implemented.
    #[error("compose-disk: {0} not implemented yet (scaffold)")]
    Unimplemented(&'static str),

    /// `write_files` needed a manifest for a `Selected` the supplied
    /// `RepoIndex` does not hold. compose-core verifies signatures
    /// against the same index first, so in the normal pipeline this
    /// cannot fire; it guards direct trait use. Mirrors compose-slice.
    #[error("compose-disk: no manifest in repo for {0}")]
    RepoMiss(String),

    /// Reading payload bytes from the store, or extracting them into the
    /// staging tree, failed. Wraps the `pkg-payload` error chain (which
    /// includes per-file hash mismatches -- the step-2 verification
    /// signal).
    #[error("compose-disk: payload extract: {0}")]
    Payload(#[source] pkg_payload::Error),

    /// The store could not produce a reader for a payload hash.
    #[error("compose-disk: payload store open for sha256={sha256}: {source}")]
    Store {
        sha256: String,
        #[source]
        source: std::io::Error,
    },

    /// `mke2fs` was not found on `PATH`. e2fsprogs provides it; surfaced
    /// distinctly so callers can tell "tool missing" from "image build
    /// failed".
    #[error("compose-disk: mke2fs not found on PATH (install e2fsprogs)")]
    Mke2fsMissing,

    /// `mke2fs` ran but exited non-zero. `stderr` is captured for
    /// diagnostics.
    #[error("compose-disk: mke2fs exited {code}: {stderr}")]
    Mke2fs { code: i32, stderr: String },

    /// A filesystem operation on the partition staging tree or the image
    /// file failed.
    #[error("compose-disk: io on {path}: {source}")]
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
