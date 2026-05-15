use std::path::PathBuf;

use thiserror::Error;

/// OCI-composer-local errors. Boxed into `compose_core::Error::Backend`
/// via [`Error::into_compose_core`] when surfacing through the pipeline.
#[derive(Debug, Error)]
pub enum Error {
    /// Scaffold marker: the method exists in the trait surface but the
    /// real implementation has not landed yet.
    #[error("compose-oci: {0} not implemented yet (scaffold)")]
    Unimplemented(&'static str),

    /// A filesystem operation on the staged layer tree or the output
    /// image archive failed.
    #[error("compose-oci: io on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl Error {
    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }
}
