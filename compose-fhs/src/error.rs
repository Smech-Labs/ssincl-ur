use thiserror::Error;

/// Reaches callers boxed inside `compose_core::Error::Backend`.
#[derive(Debug, Error)]
pub enum Error {
    /// Only reachable by calling `finalize` directly; the pipeline always calls write_files.
    #[error("compose-fhs: finalize called before write_files (no closure buffered)")]
    WriteFilesSkipped,

    #[error("compose-fhs: pkg-install: {0}")]
    PkgInstall(#[source] Box<pkg_install::Error>),
}

impl Error {
    pub(crate) fn from_pkg_install(e: pkg_install::Error) -> compose_core::Error {
        Self::PkgInstall(Box::new(e)).into_compose_core()
    }

    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }
}
