use std::path::PathBuf;

use thiserror::Error;

/// Disk-image-composer-local errors.
///
/// Boxed into `compose_core::Error::Backend` via
/// [`Error::into_compose_core`] when surfacing through the pipeline.
#[derive(Debug, Error)]
pub enum Error {
    /// Scaffold marker: the method exists in the trait surface but the
    /// real implementation has not landed yet. The spec disk layout
    /// (`DiskImageComposer`: GPT + ESP + erofs /usr) still returns this;
    /// the Milestone A `WritableRootComposer` path is implemented.
    #[error("compose-disk: {0} not implemented yet (scaffold)")]
    Unimplemented(&'static str),

    /// `mke2fs` was not found on `PATH`. e2fsprogs provides it; surfaced
    /// distinctly so callers can tell "tool missing" from "image build
    /// failed".
    #[error("compose-disk: mke2fs not found on PATH (install e2fsprogs)")]
    Mke2fsMissing,

    /// `mke2fs` ran but exited non-zero. `stderr` is captured for
    /// diagnostics.
    #[error("compose-disk: mke2fs exited {code}: {stderr}")]
    Mke2fs { code: i32, stderr: String },

    /// The requested partition geometry does not describe a usable disk.
    #[error("compose-disk: {0}")]
    Layout(String),

    /// An external image tool (`sgdisk`, `mkfs.fat`, mtools, `qemu-img`) was
    /// not found on `PATH`.
    #[error("compose-disk: {0} not found on PATH")]
    ToolMissing(String),

    /// An external image tool ran but exited non-zero.
    #[error("compose-disk: {tool} exited {code}: {stderr}")]
    Tool {
        tool: String,
        code: i32,
        stderr: String,
    },

    /// A selection entry names something the repo chain cannot satisfy.
    #[error("compose-disk: selection {spec:?}: {detail}")]
    Selection { spec: String, detail: String },

    /// The package database could not be written into the staged tree. Fatal
    /// rather than skipped: an image whose files are present and whose record
    /// of them is missing looks empty to its own `pkg`, and the failure would
    /// only show up on the guest.
    #[error("compose-disk: package database at {path}: {detail}")]
    State { path: PathBuf, detail: String },

    /// The closure names a package the repo index has no manifest for. The
    /// same condition `extract_closure` refuses on; repeated here because
    /// recording walks the closure a second time.
    #[error("compose-disk: no manifest in the repo for {0}")]
    ManifestMissing(String),

    /// A repo file exists but does not parse as what it claims to be.
    #[error("compose-disk: parse {path}: {detail}")]
    RepoParse { path: PathBuf, detail: String },

    /// The signed pointer names a target that is not on disk. A repo
    /// inconsistency, and loud on purpose: silently skipping it would shrink
    /// the closure without saying so.
    #[error("{pointer} names {target}, which is not on disk")]
    RepoInconsistent { pointer: PathBuf, target: String },

    /// The repo's pin file and its pointer name different builds, so the image
    /// and the guest would not resolve the same current set.
    #[error("compose-disk: {repo}: {file} disagrees with metadata/targets.json:\n  {detail}")]
    PinsDisagree {
        repo: String,
        file: String,
        detail: String,
    },

    /// A filesystem operation on the partition staging tree or the image
    /// file failed.
    #[error("compose-disk: io on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }
}
