use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("dispatcher unreachable at {socket}: {source}")]
    Unreachable {
        socket: PathBuf,
        source: uds_http::Error,
    },

    #[error("{method} {path} -> HTTP {status}: {body}")]
    Api {
        method: String,
        path: String,
        status: u16,
        body: String,
    },

    #[error("cannot mint an API token: {0}")]
    Mint(String),

    #[error("malformed layout response: {0}")]
    Wire(String),

    #[error("repo-server: {0}")]
    Repo(#[from] repo_server::Error),

    #[error("registry: {0}")]
    Registry(#[from] registry_git::Error),

    /// A preflight check said no. Carries the operator-facing reason and,
    /// where one exists, the thing to do instead.
    #[error("{reason}")]
    Refused { reason: String },
}

impl Error {
    pub fn refused(reason: impl Into<String>) -> Error {
        Error::Refused {
            reason: reason.into(),
        }
    }

    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Error {
        Error::Io {
            path: path.into(),
            source,
        }
    }
}
