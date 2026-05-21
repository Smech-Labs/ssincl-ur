use thiserror::Error;

/// Errors surfaced by [`crate::HttpStore`].
#[derive(Error, Debug)]
pub enum Error {
    #[error("invalid base URL `{0}`: {1}")]
    InvalidBaseUrl(String, &'static str),

    #[error("invalid sha256 `{0}`: {1}")]
    InvalidSha256(String, &'static str),

    #[error("http request to {url}: {message}")]
    Http { url: String, message: String },

    #[error("blob {sha256} not found at {url}")]
    NotFound { sha256: String, url: String },

    #[error(
        "sha256 mismatch for {url}: expected {expected}, actual {actual}"
    )]
    Sha256Mismatch {
        url: String,
        expected: String,
        actual: String,
    },

    #[error("response exceeded max_bytes={limit} reading {url}")]
    BodyTooLarge { url: String, limit: u64 },

    #[error("io reading {url}: {source}")]
    Io {
        url: String,
        #[source]
        source: std::io::Error,
    },

    #[error("tuf root invalid: {0}")]
    InvalidRoot(String),

    #[error("tuf chain verify: {0}")]
    TufChain(String),

    #[error("tuf target {key} missing from targets.json")]
    TargetMissing { key: String },

    #[error("tuf target {key} has no sha256 hash entry")]
    TargetNoSha256 { key: String },

    #[error("tuf target {key} length mismatch: expected {expected}, got {actual}")]
    TargetLengthMismatch {
        key: String,
        expected: u64,
        actual: u64,
    },
}

impl Error {
    /// Map a transport / verification error into the
    /// [`std::io::Error`] shape the [`pkg_install::PayloadStore`]
    /// trait requires.
    pub fn into_io(self) -> std::io::Error {
        use std::io::ErrorKind;
        let kind = match &self {
            Error::NotFound { .. } => ErrorKind::NotFound,
            Error::Sha256Mismatch { .. } => ErrorKind::InvalidData,
            Error::BodyTooLarge { .. } => ErrorKind::InvalidData,
            Error::Io { source, .. } => source.kind(),
            _ => ErrorKind::Other,
        };
        std::io::Error::new(kind, self.to_string())
    }
}
