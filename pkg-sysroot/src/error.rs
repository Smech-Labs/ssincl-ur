use std::io;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not a directory: {0}")]
    NotADirectory(PathBuf),

    #[error("stage repo {root} has no pkgs/ subdirectory")]
    StageRepoEmpty { root: PathBuf },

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

    #[error("extract {name}/{subpkg} {version}-{release}.{arch} into {sysroot}: {source}")]
    Extract {
        name: String,
        subpkg: String,
        version: String,
        release: u32,
        arch: String,
        sysroot: PathBuf,
        #[source]
        source: pkg_payload::Error,
    },

    #[error("io: {0}")]
    Io(#[from] io::Error),
}
