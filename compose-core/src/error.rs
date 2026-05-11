use thiserror::Error;

/// Composition-pipeline errors.
///
/// `compose-core` reports verification failures (pipeline-level) and
/// surfaces backend errors verbatim via `Backend`. Each backend keeps
/// its own typed error and adapts it through `Backend(Box<dyn Error>)`
/// so the pipeline never has to know about backend-specific failure
/// modes.
///
/// `Verify` is the catch-all for the verification phase (manifest
/// signature, per-file hash) until the dedicated verifier lands; once
/// fetch / sig-verify / payload-verify are wired the variant set
/// expands.
#[derive(Debug, Error)]
pub enum Error {
    /// Verification failed before any state mutation. The pipeline
    /// guarantees this aborts before `write_files` is called.
    #[error("verification failed: {0}")]
    Verify(String),

    /// The backend's own error path. Boxed because each backend
    /// carries a different concrete type (compose-fhs touches the
    /// rootfs, compose-slice talks to erofs tools, compose-disk
    /// owns partitioning) and the pipeline does not classify them.
    #[error("backend error: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Returned by parts of the pipeline that the scaffold has not
    /// yet wired up. Replaced as fetch / sig-verify / payload-verify
    /// land. Never returned from a backend.
    #[error("compose-core: {0} not yet implemented")]
    NotImplemented(&'static str),
}
