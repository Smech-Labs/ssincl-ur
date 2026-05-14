use thiserror::Error;

/// FHS-composer-local errors.
///
/// Constructor-time errors (`open` / `open_at`) and pipeline-protocol
/// errors (e.g., finalize called before write_files) surface as this
/// type directly. Errors arising during delegation to `pkg-install`
/// are wrapped in `PkgInstall` and then boxed into
/// `compose_core::Error::Backend` for the pipeline.
#[derive(Debug, Error)]
pub enum Error {
    /// `Composer::finalize` was reached without `write_files` ever
    /// having been called -- the closure buffer is empty. The
    /// `compose-core` pipeline calls write_files itself, so this only
    /// fires when a caller invokes `finalize` directly (e.g., in tests
    /// that exercise the trait bodies one at a time).
    #[error("compose-fhs: finalize called before write_files (no closure buffered)")]
    WriteFilesSkipped,

    /// Wraps a failure from the underlying `pkg_install::Engine`.
    /// `Engine::open_with` and `Engine::apply` are the two call sites
    /// that produce these; the inner error preserves the full
    /// pkg-install variant chain (state / resolve / store / payload /
    /// manifest-missing / blocked).
    #[error("compose-fhs: pkg-install: {0}")]
    PkgInstall(#[source] pkg_install::Error),
}

impl Error {
    pub(crate) fn from_pkg_install(e: pkg_install::Error) -> compose_core::Error {
        Self::PkgInstall(e).into_compose_core()
    }

    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }

    pub(crate) fn into_compose_core_owned(self) -> compose_core::Error {
        self.into_compose_core()
    }
}
