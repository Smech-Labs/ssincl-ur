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

    /// A descriptor digest is not `sha256:` and 64 lowercase hex digits,
    /// so it cannot name a blob file.
    #[error("compose-oci: malformed blob digest {digest:?}")]
    BadDigest { digest: String },

    /// A blob's bytes do not hash to the digest that names it.
    #[error("compose-oci: blob {path} hashes to {actual}, expected {expected}")]
    DigestMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_names_what_failed() {
        let json = serde_json::from_slice::<u8>(b"x").unwrap_err();
        let cases = [
            (Error::Unimplemented("push"), "push"),
            (Error::UnsupportedLayout(crate::OciLayout::PerSlice), "PerSlice"),
            (Error::io("/stage/x", std::io::Error::other("boom")), "/stage/x: boom"),
            (Error::json("image index", json), "encoding image index"),
            (
                Error::OutputInsideStaging {
                    output: "/s/o".into(),
                    staging: "/s".into(),
                },
                "output /s/o is inside the staging tree /s",
            ),
            (Error::BadDigest { digest: "sha256:..".into() }, "\"sha256:..\""),
            (
                Error::DigestMismatch {
                    path: "/b".into(),
                    expected: "sha256:e".into(),
                    actual: "sha256:a".into(),
                },
                "/b hashes to sha256:a, expected sha256:e",
            ),
            (Error::NonUtf8Path { path: "/p".into() }, "not valid UTF-8: /p"),
        ];
        for (err, needle) in cases {
            let msg = err.to_string();
            assert!(msg.starts_with("compose-oci: "), "{msg}");
            assert!(msg.contains(needle), "{msg:?} lacks {needle:?}");
        }
    }

    #[test]
    fn into_compose_core_boxes_the_error_as_a_backend_error() {
        let err = Error::NonUtf8Path { path: "/p".into() }.into_compose_core();
        assert!(matches!(err, compose_core::Error::Backend(_)));
        assert!(err.to_string().contains("not valid UTF-8: /p"), "{err}");
    }
}
