use std::path::PathBuf;

use thiserror::Error;

/// Slice-composer-local errors.
///
/// Pipeline-protocol and constructor errors surface as this type
/// directly; the `compose-core` pipeline only ever sees them boxed
/// into `compose_core::Error::Backend` via [`Error::into_compose_core`].
#[derive(Debug, Error)]
pub enum Error {
    /// `write_files` needed a manifest for a `Selected` the supplied
    /// `RepoIndex` does not hold. compose-core verifies signatures
    /// against the same index first, so in the normal pipeline this
    /// cannot fire; it guards direct trait use.
    #[error("compose-slice: no manifest in repo for {0}")]
    RepoMiss(String),

    /// Reading payload bytes from the store, or extracting them into
    /// the staging tree, failed. Wraps the `pkg-payload` error chain
    /// (which includes per-file hash mismatches -- the step-2
    /// verification signal).
    #[error("compose-slice: payload extract: {0}")]
    Payload(#[source] pkg_payload::Error),

    /// The store could not produce a reader for a payload hash.
    #[error("compose-slice: payload store open for sha256={sha256}: {source}")]
    Store {
        sha256: String,
        #[source]
        source: std::io::Error,
    },

    /// An additive slice owns a path the base slice already owns.
    /// Per the spec invariant "each path owned by exactly one slice";
    /// the overlap is rejected at compose time, before the erofs is
    /// built.
    #[error("compose-slice: additive slice conflicts with base on {0}")]
    AdditiveConflict(PathBuf),

    /// `mkfs.erofs` was not found on `PATH`. erofs-utils is a build
    /// dependency of this backend (the spec names it under
    /// References); the failure is surfaced distinctly so callers can
    /// tell "tool missing" from "image build failed".
    #[error("compose-slice: mkfs.erofs not found on PATH (install erofs-utils)")]
    MkfsMissing,

    /// `mkfs.erofs` ran but exited non-zero. `stderr` is captured for
    /// diagnostics.
    #[error("compose-slice: mkfs.erofs exited {code}: {stderr}")]
    Mkfs { code: i32, stderr: String },

    /// A filesystem operation (walking the staged tree, reading the
    /// built image to sign or hash it, creating the output path)
    /// failed.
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
