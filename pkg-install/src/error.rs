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

    #[error("locking {path} for install: {source}")]
    Lock {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("staging tree at {path}: {source}")]
    Staging {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("promoting {path} into the rootfs: {source}")]
    Promote {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("promoting {path} replaces {obstruction}, which {reason}")]
    Obstructed {
        path: PathBuf,
        obstruction: PathBuf,
        reason: String,
    },

    #[error("before commit: {0}")]
    BeforeCommit(String),

    #[error("syncing the filesystem under {path}: {source}")]
    Sync {
        path: PathBuf,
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

    #[error(
        "manifest source returned payload {got} for {selected}, which names a different payload"
    )]
    ManifestDigestMismatch { selected: Selected, got: String },

    #[error("manifest source returned a manifest for {got} as {selected}")]
    ManifestIdentityMismatch { selected: Selected, got: String },

    #[error(
        "{0} is not in the installed state (was it removed or rebuilt since the closure was computed?)"
    )]
    NotInstalled(Selected),

    #[error(
        "{} removal(s) are blocked; use --force to override:{}",
        _0.len(),
        crate::plan::describe_blockers(_0)
    )]
    Blocked(Vec<RemoveBlocker>),

    #[error(
        "{} file(s) another package ships; use --force to replace:{}",
        _0.len(),
        crate::result::describe_conflicts(_0)
    )]
    FileConflicts(Vec<crate::FileConflict>),
}

impl Error {
    pub(crate) fn state(path: impl Into<PathBuf>, source: pkg_state::Error) -> Self {
        Self::State {
            path: path.into(),
            source,
        }
    }
}
