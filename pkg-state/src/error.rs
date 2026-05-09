use std::path::PathBuf;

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

    #[error("staging and target are on different filesystems: {staging:?} vs {target:?}")]
    CrossFilesystem { staging: PathBuf, target: PathBuf },

    #[error("package {0} not installed")]
    NotInstalled(crate::PackageId),

    #[error("package {0} already staged in this transaction")]
    AlreadyStaged(crate::PackageId),

    #[error("transaction already finished")]
    TransactionFinished,
}
