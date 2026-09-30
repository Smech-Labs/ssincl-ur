use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("usage: {0}")]
    Usage(String),

    #[error("no token: pass --token-file PATH, set $DISPATCH_TOKEN, or pass --token TOKEN")]
    NoToken,

    #[error("read token file {path}: {source}")]
    TokenFile { path: PathBuf, source: io::Error },

    #[error("connect {path}: {source}")]
    Connect { path: PathBuf, source: io::Error },

    #[error("io: {0}")]
    Io(#[from] io::Error),

    #[error("http transport: {0}")]
    Http(String),

    #[error("decode response: {0}")]
    Decode(#[from] serde_json::Error),

    /// A non-2xx response with a parsed `ApiError` body. The CLI
    /// surfaces both the HTTP status and the daemon's structured
    /// `code` / `message`.
    #[error("daemon: {status} {code} -- {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
}

impl From<uds_http::Error> for Error {
    fn from(e: uds_http::Error) -> Error {
        match e {
            uds_http::Error::Connect { path, source } => Error::Connect { path, source },
            uds_http::Error::Io(source) => Error::Io(source),
            uds_http::Error::Status(status) => Error::Api {
                status,
                code: String::new(),
                message: String::new(),
            },
            other => Error::Http(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uds_http_errors_map_to_their_cli_variants() {
        let e: Error = uds_http::Error::Connect {
            path: PathBuf::from("/s"),
            source: io::Error::from(io::ErrorKind::NotFound),
        }
        .into();
        assert!(matches!(e, Error::Connect { ref path, .. } if path == &PathBuf::from("/s")), "{e:?}");
        assert!(e.to_string().starts_with("connect /s: "), "{e}");

        let e: Error = uds_http::Error::Io(io::Error::from(io::ErrorKind::TimedOut)).into();
        assert!(matches!(e, Error::Io(ref s) if s.kind() == io::ErrorKind::TimedOut), "{e:?}");

        let e: Error = uds_http::Error::Status(503).into();
        assert!(
            matches!(e, Error::Api { status: 503, ref code, ref message } if code.is_empty() && message.is_empty()),
            "{e:?}"
        );

        let e: Error = uds_http::Error::Protocol("bad chunk".into()).into();
        assert!(matches!(e, Error::Http(ref m) if m.contains("bad chunk")), "{e:?}");
        let e: Error = uds_http::Error::BodyTooLarge { limit: 7 }.into();
        assert!(matches!(e, Error::Http(ref m) if m.contains('7')), "{e:?}");
    }

    #[test]
    fn api_error_display_carries_status_code_and_message() {
        let e = Error::Api { status: 403, code: "forbidden".into(), message: "nope".into() };
        assert_eq!(e.to_string(), "daemon: 403 forbidden -- nope");
    }
}
