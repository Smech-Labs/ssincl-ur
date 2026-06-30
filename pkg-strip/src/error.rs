use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error at {path:?}: {source}")]
    Io { path: PathBuf, source: io::Error },

    #[error("non-utf8 path under staging tree: {0:?}")]
    NonUtf8Path(PathBuf),

    #[error("malformed ELF: {0}")]
    Elf(String),

    #[error("debug separation failed for {input:?}: {message}")]
    Separator { input: PathBuf, message: String },

    #[error("debugedit failed for {input:?}: {message}")]
    DebugEdit { input: PathBuf, message: String },

    #[error("not yet implemented: {0}")]
    NotImplemented(&'static str),
}
