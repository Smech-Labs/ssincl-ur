use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    #[error("{op} {path:?}: {source}")]
    IoAt { op: &'static str, path: PathBuf, #[source] source: io::Error },

    #[error(
        "manifest path {0:?} is not canonical: absolute, UTF-8, no empty or '.' segments, \
         no trailing '/', and '/' only for a directory"
    )]
    InvalidManifestPath(String),

    #[error("path traversal attempt in manifest path {0:?}")]
    PathTraversal(String),

    #[error("tar entry path {0:?} is invalid: must be relative with no parent components")]
    InvalidTarPath(String),

    #[error("tar entry {0:?} has no corresponding manifest entry")]
    ExtraTarEntry(String),

    #[error("manifest entry {0:?} has no corresponding tar entry")]
    MissingTarEntry(String),

    #[error("duplicate tar entry {0:?}")]
    DuplicateTarEntry(String),

    #[error("entry {path:?} type mismatch: manifest says {expected}, tar says {actual}")]
    TypeMismatch { path: String, expected: &'static str, actual: &'static str },

    #[error("entry {path:?} size mismatch: manifest declares {expected}, tar header reports {actual}")]
    SizeMismatch { path: String, expected: u64, actual: u64 },

    #[error("entry {path:?} declared size {declared}, payload contained more bytes")]
    OversizedFile { path: String, declared: u64 },

    #[error("entry {path:?} declared size {declared}, payload contained {actual}")]
    ShortFile { path: String, declared: u64, actual: u64 },

    #[error("entry {path:?} sha256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { path: String, expected: String, actual: String },

    #[error("entry {path:?} symlink target mismatch: expected {expected:?}, tar has {actual:?}")]
    SymlinkTargetMismatch { path: String, expected: String, actual: String },

    #[error("symlink entry {0:?} missing target in tar header")]
    MissingSymlinkTarget(String),

    #[error("outer payload size mismatch: manifest declares {expected}, payload was {actual}")]
    OuterSizeMismatch { expected: u64, actual: u64 },

    #[error("outer payload exceeds declared size: manifest declares {declared}, observed at least {observed} before refusing to read further")]
    OuterSizeExceeded { declared: u64, observed: u64 },

    #[error("outer payload sha256 mismatch: expected {expected}, got {actual}")]
    OuterSha256Mismatch { expected: String, actual: String },

    #[error("staging file {path:?} size {actual} does not match manifest declared size {expected}")]
    StagingSizeMismatch { path: String, expected: u64, actual: u64 },

    #[error("manifest sha256 hex {0:?} could not be parsed")]
    BadSha256Hex(String),

    #[error("hardlink entry {0:?} missing tar linkname")]
    MissingHardlinkTarget(String),

    #[error("hardlink entry {path:?} -> {target:?}: target has no manifest entry")]
    HardlinkTargetUnknown { path: String, target: String },

    #[error("hardlink entry {path:?} -> {target:?}: target is not a regular file")]
    HardlinkTargetNotRegular { path: String, target: String },

    #[error("hardlink entry {path:?} -> {target:?}: manifest sha256/size/mode differ from target's")]
    HardlinkInconsistent { path: String, target: String },

    #[error("hardlink entry {path:?} -> {target:?}: target appeared after the hardlink in the tar (out-of-order)")]
    HardlinkOutOfOrder { path: String, target: String },

    /// A crashed extraction's `*.pkg-payload-tmp.<tag>.<n>` is in the way;
    /// it is never overwritten, the operator decides what to keep.
    #[error("stale payload tmp file at {path:?} from a crashed prior extract; unlink and retry")]
    StalePayloadTmp { path: PathBuf },

    /// A commit rename failed and everything was wound back; `dest` is unchanged.
    #[error("commit failed at {path:?}: {source}; extraction rolled back, {dest:?} is unchanged")]
    CommitRolledBack { path: PathBuf, dest: PathBuf, source: io::Error },

    /// The unwind could not finish either; the originals of `unrestored`
    /// destinations are parked at `*.pkg-payload-tmp.<tag>.<n>.bak`.
    #[error(
        "commit failed at {path:?}: {source}; rollback incomplete -- {unrestored} destination(s) \
         under {dest:?} could not be restored and need manual repair (look for sibling \
         *.pkg-payload-tmp.*.bak files)"
    )]
    CommitRollbackIncomplete { path: PathBuf, dest: PathBuf, source: io::Error, unrestored: usize },

    /// A symlink or non-directory where extraction needs a directory;
    /// following it could stage outside `dest`.
    #[error("refusing to extract through non-directory/symlink path component {path:?}")]
    UnsafePathComponent { path: PathBuf },

    #[error("tar {kind} member declares {size} bytes, over the {max}-byte cap")]
    OversizedTarMetadata { kind: &'static str, size: u64, max: u64 },

    #[error("decoded payload exceeds the {max} bytes its manifest accounts for")]
    DecompressedSizeExceeded { max: u64 },

    #[error("malformed tar extension header: {0}")]
    MalformedTarMetadata(&'static str),
}

pub(crate) fn io_at<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> Error + 'a {
    move |source| Error::IoAt { op, path: path.to_path_buf(), source }
}
