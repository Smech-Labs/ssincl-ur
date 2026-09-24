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

    /// The composer was built by [`crate::open`], which carries no
    /// payload seam. A closure holds manifest references, not payload
    /// bytes, so extraction needs a repo index and a payload store.
    #[error(
        "compose-oci: composer has no payload seam; construct it with open_at(staging_dir, output, layout, repo, store)"
    )]
    NoSeam,

    /// `PerSlice` needs a stack of already-built slices as its input,
    /// which the flat-closure pipeline does not carry.
    #[error("compose-oci: the {0:?} layout is not implemented; use OciLayout::Merged")]
    UnsupportedLayout(crate::OciLayout),

    /// A filesystem operation on the staged layer tree or the output
    /// image archive failed.
    #[error("compose-oci: io on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Serializing one of the image-layout JSON documents failed.
    #[error("compose-oci: encoding {what}: {source}")]
    Json {
        what: &'static str,
        #[source]
        source: serde_json::Error,
    },

    /// The image layout would live inside the tree it images.
    #[error("compose-oci: output {output} is inside the staging tree {staging}")]
    OutputInsideStaging { output: PathBuf, staging: PathBuf },

    /// A staged path could not be represented as a tar entry name.
    /// Tar entry names are bytes, but the OCI layer has to round-trip
    /// through the runtime's own extractor, so a non-UTF-8 name is
    /// refused here rather than written and hoped for.
    #[error("compose-oci: staged path is not valid UTF-8: {path}")]
    NonUtf8Path { path: PathBuf },
}

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Error {
        Error::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn json(what: &'static str, source: serde_json::Error) -> Error {
        Error::Json { what, source }
    }

    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }
}
