use std::path::PathBuf;

use thiserror::Error;

/// Disk-image-composer-local errors.
///
/// Boxed into `compose_core::Error::Backend` via
/// [`Error::into_compose_core`] when surfacing through the pipeline.
#[derive(Debug, Error)]
pub enum Error {
    /// Scaffold marker: the method exists in the trait surface but the
    /// real implementation has not landed yet. Every Composer method
    /// returns this until the phase advances past `scaffolded`.
    #[error("compose-disk: {0} not implemented yet (scaffold)")]
    Unimplemented(&'static str),

    /// A filesystem operation on the partition staging tree or the
    /// image file failed.
    #[error("compose-disk: io on {path}: {source}")]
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
