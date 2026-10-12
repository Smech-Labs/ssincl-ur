use thiserror::Error;

/// Errors surfaced by [`crate::HttpStore`].
#[derive(Error, Debug)]
pub enum Error {
    #[error("invalid base URL `{0}`: must use http:// or https://")]
    InvalidBaseUrl(String),
    #[error("invalid proxy `{value}` in {origin}: {reason}")]
    InvalidProxy {
        origin: String,
        value: String,
        reason: &'static str,
    },
    #[error(
        "{url} would go through proxy {proxy} ({origin}) with credentials, which are only \
         sent for https:// repositories: list its host in no_proxy, or use its https:// URL"
    )]
    ProxyAuthNeedsHttps {
        url: String,
        proxy: String,
        origin: String,
    },

    #[error("invalid sha256 `{0}`: must be 64 lowercase hex chars")]
    InvalidSha256(String),

    #[error("http request to {url}: {message}")]
    Http { url: String, message: String },

    #[error("{url}: 404 not found")]
    NotFound { sha256: String, url: String },

    #[error("sha256 mismatch for {url}: expected {expected}, actual {actual}")]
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

    #[error("tuf target {key} missing from {file}")]
    MappedTargetMissing { key: String, file: &'static str },

    #[error("{file} malformed: {message}")]
    TargetMapMalformed { file: &'static str, message: String },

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
        std::io::Error::new(kind, self)
    }

    /// Undo [`Self::into_io`] for a failed read: the typed error it carried,
    /// else [`Error::Io`]. Without this a tampered body reads to a caller as
    /// an I/O failure, which is what "the repo is unreachable" looks like.
    pub(crate) fn from_read(url: String, source: std::io::Error) -> Error {
        if source.get_ref().is_some_and(|e| e.is::<Error>()) {
            if let Some(Ok(e)) = source.into_inner().map(|e| e.downcast::<Error>()) {
                return *e;
            }
            unreachable!("checked to carry an Error");
        }
        Error::Io { url, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn into_io_preserves_the_inner_io_kind() {
        // The Error::Io arm must forward the wrapped source's kind, not
        // collapse to ErrorKind::Other like the catch-all does.
        let inner = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short read");
        let io = Error::Io {
            url: "http://x/blob".into(),
            source: inner,
        }
        .into_io();
        assert_eq!(io.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn into_io_maps_notfound_and_falls_through_to_other() {
        assert_eq!(
            Error::NotFound { sha256: "ab".into(), url: "u".into() }.into_io().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            Error::TufChain("bad".into()).into_io().kind(),
            std::io::ErrorKind::Other
        );
    }

    #[test]
    fn from_read_recovers_the_typed_error_into_io_carried() {
        let io = Error::Sha256Mismatch {
            url: "u".into(),
            expected: "a".into(),
            actual: "b".into(),
        }
        .into_io();
        assert_eq!(io.kind(), std::io::ErrorKind::InvalidData);
        assert!(matches!(
            Error::from_read("u".into(), io),
            Error::Sha256Mismatch { .. }
        ));
    }

    #[test]
    fn from_read_keeps_a_plain_io_error_as_io() {
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(matches!(
            Error::from_read("u".into(), io),
            Error::Io { source, .. } if source.kind() == std::io::ErrorKind::ConnectionReset
        ));
    }
}
