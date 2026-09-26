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

    #[error("hardlink entry {path:?} -> {target:?}: manifest sha256/size differ from target's")]
    HardlinkInconsistent { path: String, target: String },

    #[error("hardlink entry {path:?} -> {target:?}: target appeared after the hardlink in the tar (out-of-order)")]
    HardlinkOutOfOrder { path: String, target: String },

    /// A leftover `*.pkg-payload-tmp.<tag>.<n>` from a prior crashed
    /// extract_to call blocked the current call's staging step.
    /// All three extract paths (regular file, symlink, hardlink)
    /// stage to a sibling tmp and rename onto the final path; if
    /// the tmp already exists they refuse rather than silently
    /// overwrite, because that overwrite would silently destroy
    /// whatever the previous call had partially staged. Recovery
    /// is operator-driven: list `dest` for `*.pkg-payload-tmp.*`
    /// names, decide whether to keep or unlink them, and retry.
    #[error("stale payload tmp file at {path:?} from a crashed prior extract; unlink and retry")]
    StalePayloadTmp { path: PathBuf },

    /// A rename in the final commit phase failed and the extraction was
    /// wound back: every file this call had already committed was
    /// removed, every moved-aside original restored, and every staged
    /// tmp unlinked. `dest` is as it was before the call.
    #[error("commit failed at {path:?}: {source}; extraction rolled back, {dest:?} is unchanged")]
    CommitRolledBack { path: PathBuf, dest: PathBuf, source: io::Error },

    /// As [`Error::CommitRolledBack`], except the unwind could not
    /// finish. Whatever broke the commit -- a filesystem gone
    /// read-only, a failing disk -- usually breaks the undo too.
    /// `unrestored` destinations are left needing operator repair;
    /// their previous contents are parked at sibling
    /// `*.pkg-payload-tmp.<tag>.<n>.bak` names.
    #[error(
        "commit failed at {path:?}: {source}; rollback incomplete -- {unrestored} destination(s) \
         under {dest:?} could not be restored and need manual repair (look for sibling \
         *.pkg-payload-tmp.*.bak files)"
    )]
    CommitRollbackIncomplete { path: PathBuf, dest: PathBuf, source: io::Error, unrestored: usize },

    /// A path component beneath `dest` already exists as a symlink (or a
    /// non-directory) when extraction needs it to be a real directory.
    /// In shared-dest extraction a symlink committed by an earlier
    /// package must never be traversed while a later package creates
    /// directories, or the staged tree escapes `dest`. Refuse rather
    /// than follow it.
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
