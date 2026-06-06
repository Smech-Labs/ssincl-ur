use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("connect {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("bind {path}: {msg}")]
    Bind { path: PathBuf, msg: String },
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("response body exceeds max_body cap of {limit} bytes")]
    BodyTooLarge { limit: usize },
    #[error("HTTP status {0}")]
    Status(u16),
}
