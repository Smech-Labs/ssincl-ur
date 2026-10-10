use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error at {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("manifest parse error at {path:?}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: pkg_format::Error,
    },

    #[error("roots file parse error at {path:?}: {source}")]
    RootsParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("roots file serialize error: {0}")]
    RootsSerialize(#[source] toml::ser::Error),

    #[error("cannot take the store lock at {path:?}: {source}")]
    Lock {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("staging and target are on different filesystems: {staging:?} vs {target:?}")]
    CrossFilesystem { staging: PathBuf, target: PathBuf },

    #[error("package {0} not installed")]
    NotInstalled(crate::PackageId),

    #[error("package {0} already staged in this transaction")]
    AlreadyStaged(crate::PackageId),

    #[error(
        "package {name}/{subpkg} cannot mix single-instance and multi-installable modes (existing variant: {existing}, attempted: {attempted})"
    )]
    ModeConflict {
        name: String,
        subpkg: String,
        existing: String,
        attempted: String,
    },

    #[error("cannot reconstruct the state after #{seq}: {reason}")]
    HistoryUnreachable { seq: u64, reason: String },

    // Refused at the boundary rather than at commit: a plan naming an id
    // that recovery's validator rejects would brick State::open forever.
    #[error("package {id} cannot be tracked in the state store: {reason}")]
    UntrackableId {
        id: crate::PackageId,
        reason: &'static str,
    },
}

impl Error {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Error::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    pub(crate) fn invalid_data(path: &Path, msg: impl Into<String>) -> Self {
        Self::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into()),
        )
    }

    pub(crate) fn parse(path: &Path, source: pkg_format::Error) -> Self {
        Error::Parse {
            path: path.to_path_buf(),
            source,
        }
    }
}
