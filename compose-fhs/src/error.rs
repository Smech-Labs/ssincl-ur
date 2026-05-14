use thiserror::Error;

/// FHS-composer-local errors.
///
/// Constructor-time errors (`open` / `open_at`) surface as this type
/// directly. Errors that arise during the `Composer` trait flow are
/// boxed into `compose_core::Error::Backend` so the pipeline can carry
/// them through the shared error path -- see `into_compose_core` /
/// `into_compose_core_owned`.
#[derive(Debug, Error)]
pub enum Error {
    /// Scaffold placeholder. Returned by `Composer` methods whose
    /// bodies are not yet wired to the underlying `pkg-install` engine.
    /// Removed before the crate exits scaffolded phase.
    #[error("compose-fhs: {0} not yet implemented")]
    NotImplemented(&'static str),
}

impl Error {
    /// Box this error into a `compose_core::Error::Backend` for use
    /// from `&mut self` Composer methods.
    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }

    /// Same as `into_compose_core`; named distinctly so the `finalize`
    /// (self-consuming) call site reads cleanly. Kept as a separate
    /// method now in case the two paths grow different conversion
    /// logic (e.g., finalize wants to attach trigger context).
    pub(crate) fn into_compose_core_owned(self) -> compose_core::Error {
        self.into_compose_core()
    }
}
