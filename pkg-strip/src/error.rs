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

    #[error("malformed archive {path:?}: {message}")]
    Archive { path: PathBuf, message: String },

    #[error("LTO strip failed for {input:?}: {message}")]
    LtoStrip { input: PathBuf, message: String },

    #[error("{path}: member {member} is slim LTO (bytecode, no code); build it with -ffat-lto-objects")]
    SlimLto { path: String, member: String },

    #[error("{path}: LTO sections remain after the strip")]
    LtoLeft { path: String },
}
