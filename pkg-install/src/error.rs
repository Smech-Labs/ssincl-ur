use std::path::PathBuf;

use pkg_resolve::Selected;

use crate::plan::RemoveBlocker;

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

    #[error("payload store could not open sha256={sha256}: {source}")]
    Store {
        sha256: String,
        #[source]
        source: std::io::Error,
    },

    #[error("payload extraction failed for {selected}: {source}")]
    Payload {
        selected: Selected,
        #[source]
        source: pkg_payload::Error,
    },

    #[error(
        "manifest for {0} not found in the repo index (resolver chose a version that disappeared)"
    )]
    ManifestMissing(Selected),

    #[error("{} removal(s) are blocked; use --force to override", _0.len())]
    Blocked(Vec<RemoveBlocker>),

    #[error("removing packages is not yet implemented in this scaffold ({0} in plan)")]
    RemoveNotYetImplemented(usize),

    #[error("upgrading packages is not yet implemented in this scaffold ({0} in plan)")]
    UpgradeNotYetImplemented(usize),
}

impl Error {
    pub(crate) fn state(path: impl Into<PathBuf>, source: pkg_state::Error) -> Self {
        Self::State {
            path: path.into(),
            source,
        }
    }
}
