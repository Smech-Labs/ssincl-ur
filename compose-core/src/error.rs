use pkg_resolve::Selected;
use thiserror::Error;

/// Composition-pipeline errors.
///
/// Two layers: pipeline-level verification failures
/// (`ManifestMissing`, `SignatureUntrusted`, `SignatureInvalid`) and
/// backend failures (`Backend`). Verification failures abort before
/// any composer method runs, preserving the "no partial composition
/// leaks" invariant.
#[derive(Debug, Error)]
pub enum Error {
    /// The closure names a `Selected` that the `RepoIndex` does not
    /// hold a manifest for. Either the closure was produced against a
    /// different index, or the index has been pruned since
    /// resolution.
    #[error("manifest missing for {0}")]
    ManifestMissing(Selected),

    /// The manifest's signing key is not in the trust anchor passed
    /// to `compose`. The signature might check out cryptographically,
    /// but we refuse to trust the key.
    #[error("signature on {0} is from an untrusted key")]
    SignatureUntrusted(Selected),

    /// The manifest's signature failed to verify (bad hex, wrong
    /// length, key doesn't match the signed bytes, ...). Wraps the
    /// underlying `pkg-sign` error.
    #[error("signature verification failed for {selected}: {source}")]
    SignatureInvalid {
        selected: Selected,
        #[source]
        source: pkg_sign::Error,
    },

    /// The backend's own error path. Boxed because each backend
    /// carries a different concrete type (compose-fhs touches the
    /// rootfs, compose-slice talks to erofs tools, compose-disk
    /// owns partitioning) and the pipeline does not classify them.
    #[error("backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// A payload store could not produce a reader for a manifest's
    /// payload hash during the shared closure-extract step
    /// ([`crate::extract_closure`]).
    #[error("payload store open for sha256={sha256}: {source}")]
    PayloadStore {
        sha256: String,
        #[source]
        source: std::io::Error,
    },

    /// Extracting payload bytes into the staging tree failed during
    /// [`crate::extract_closure`]. Wraps the `pkg-payload` error chain,
    /// which includes per-file hash mismatches -- the step-2 payload
    /// verification signal.
    #[error("payload extract: {0}")]
    PayloadExtract(#[source] pkg_payload::Error),

    /// Writing the composed tree's package database failed during
    /// [`crate::record_installed`] or [`crate::record_roots`].
    #[error("package state at {path}: {source}")]
    State {
        path: std::path::PathBuf,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// [`crate::staged_paths`] could not list the staged tree, or met an
    /// entry that is not a file, directory or symlink.
    #[error("staged tree at {path}: {source}")]
    Staged {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
}
