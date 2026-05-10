use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("state at {path}: {source}")]
    State {
        path: PathBuf,
        #[source]
        source: pkg_state::Error,
    },

    #[error("resolution failed: {0}")]
    Resolve(#[from] pkg_resolve::ResolutionError),

    #[error("apply is not yet implemented in this scaffold; the plan was {0} packages")]
    NotImplemented(usize),
}

impl Error {
    pub(crate) fn state(path: impl Into<PathBuf>, source: pkg_state::Error) -> Self {
        Self::State {
            path: path.into(),
            source,
        }
    }
}
