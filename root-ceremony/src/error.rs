use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Usage(String),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("terminal: {0}")]
    Term(std::io::Error),
    #[error("key file: {0}")]
    KeyFile(String),
    #[error("wrong passphrase, or the key file was altered")]
    Decrypt,
    #[error("{0}")]
    Share(String),
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Tuf(#[from] pkg_tuf::Error),
    #[error(transparent)]
    Sign(#[from] pkg_sign::Error),
}

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Error {
        let path = path.into();
        move |source| Error::Io { path, source }
    }
}
