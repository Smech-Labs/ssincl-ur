use std::io;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("{what} {path:?}: {source}")]
    PathIo {
        what: &'static str,
        path: std::path::PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("http error: {0}")]
    Http(String),

    #[error("http status {status} from {url}")]
    HttpStatus { url: String, status: u16 },

    #[error("response exceeded max_bytes={max_bytes}")]
    TooLarge { max_bytes: u64 },

    #[error("sidecar {url} exceeded {max_bytes} bytes")]
    SidecarTooLarge { url: String, max_bytes: u64 },

    #[error("unsupported URL scheme {0:?}; expected http, https, or file")]
    UnsupportedScheme(String),

    #[error("invalid URL {0:?}: {reason}", reason = .1)]
    InvalidUrl(String, &'static str),

    #[error("sha256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error("verification failed: {reason}")]
    VerificationFailed { reason: String },

    #[error("gpg signature invalid: {reason}")]
    GpgSignatureInvalid { reason: String },

    #[error("gpg keyring at {path:?} is empty or contains no usable public keys")]
    GpgKeyringEmpty { path: String },

    #[error("gpg signature could not be verified by any key in the keyring")]
    GpgKeyMissing,

    #[error("gpg signing key {fingerprint} is revoked")]
    GpgKeyRevoked { fingerprint: String },

    #[error("gpg key {fingerprint} is not bound for signing")]
    GpgKeyNotSigning { fingerprint: String },

    #[error("gpg signing key {fingerprint} expired at {expired_at} (unix)")]
    GpgKeyExpired {
        fingerprint: String,
        expired_at: i64,
    },

    #[error("URL host {host:?} is not on the allowed-hosts list")]
    HostNotAllowed { host: String },

    #[error("redirect from https to {url:?} is not allowed")]
    InsecureRedirect { url: String },

    #[error("file:// source {url:?} is not allowed under an allowed-hosts policy")]
    FileUrlNotAllowed { url: String },

    #[error("manifest sha256 hex {0:?} could not be parsed")]
    BadSha256Hex(String),
    #[error(transparent)]
    Proxy(#[from] net_proxy::Error),
}
