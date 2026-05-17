use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("http error: {0}")]
    Http(String),

    #[error("unsupported URL scheme {0:?}; expected http, https, or file")]
    UnsupportedScheme(String),

    #[error("invalid URL {0:?}: {reason}", reason = .1)]
    InvalidUrl(String, &'static str),

    #[error("sha256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error("verification failed: {reason}")]
    VerificationFailed { reason: String },

    #[error("URL host {host:?} is not on the allowed-hosts list")]
    HostNotAllowed { host: String },

    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("manifest sha256 hex {0:?} could not be parsed")]
    BadSha256Hex(String),
}
