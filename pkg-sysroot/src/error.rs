use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not a directory: {0}")]
    NotADirectory(PathBuf),

    #[error("no stage repos given")]
    NoStageRepos,

    #[error("stage repo {root} has no pkgs/ subdirectory")]
    StageRepoEmpty { root: PathBuf },

    #[error("invalid install spec {0:?}: name and subpkg segments must be non-empty path components")]
    InvalidSpec(String),

    #[error("manifest at {path} declares {found} but was resolved for {expected}")]
    ManifestMismatch {
        path: PathBuf,
        expected: String,
        found: String,
    },

    #[error("package {name} (subpkg {subpkg}) not found in stage repo {root}")]
    PackageNotFound {
        name: String,
        subpkg: String,
        root: PathBuf,
    },

    #[error("package {name} (subpkg {subpkg}) has no <version>/<release>/<arch>/pkg-meta under {dir}")]
    PackageDirEmpty {
        name: String,
        subpkg: String,
        dir: PathBuf,
    },

    #[error("payload missing at {path}")]
    PayloadMissing { path: PathBuf },

    #[error("read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("parse manifest at {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: pkg_format::Error,
    },

    #[error(transparent)]
    Extract(Box<ExtractFailure>),

    #[error("deferred directory chmod pass over {sysroot}: {source}")]
    ChmodPass {
        sysroot: PathBuf,
        #[source]
        source: pkg_payload::Error,
    },

    /// Two packages in one install set ship `path` with different content,
    /// or `second` ships entries beneath a `path` that `first` ships as a
    /// file or symlink.
    /// Extraction order would decide the winner, so the sysroot would vary
    /// run to run while the recorded manifests stay identical.
    #[error("{path} is shipped by both {first} and {second} with different content")]
    PathConflict { path: String, first: String, second: String },

    #[error("io: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Error)]
#[error("extract {name}/{subpkg} {version}-{release}.{arch} into {sysroot}: {source}")]
pub struct ExtractFailure {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub sysroot: PathBuf,
    #[source]
    pub source: pkg_payload::Error,
}
