use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("usage: {0}")]
    Usage(String),

    #[error("no socket path: set $DISPATCH_SOCKET or pass --socket PATH")]
    NoSocket,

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
