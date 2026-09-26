use thiserror::Error;

/// Failures that surface from `.pkgtar` read/write.
///
/// Variants are ordered by the layer that detected them: I/O at the
/// outside, tar/zstd framing one step in, then bundle-shape / manifest /
/// TUF / payload-hash checks at the verification layers. A tampered
/// bundle surfaces at the *first* layer that catches it; tests pin the
/// exact variant per tamper class.
#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// A filesystem operation on a known path failed during extract.
    #[error("{op} {path:?}: {source}")]
    IoAt {
        op: &'static str,
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// A manifest's `[payload].sha256` is not 64 lowercase hex chars.
    /// Caught at write time before any tar bytes are emitted.
    #[error("manifest payload.sha256 not valid hex: {value:?}")]
    InvalidPayloadSha256Hex { value: String },

    /// A manifest in the closure references a payload blob that
    /// `closure.data_blobs` does not contain. The bundle would be
    /// non-self-contained, so the writer refuses to emit it.
    #[error("closure references payload blob {sha256_hex} but no matching data_blobs entry")]
    MissingBlob { sha256_hex: String },

    /// A blob no manifest references, in a closure being written or a
    /// bundle being read. Refused so a bundle cannot carry bytes that no
    /// signed manifest vouches for into a mirror's data/ tree.
    #[error("orphan blob {sha256_hex}: no manifest references it")]
    OrphanBlob { sha256_hex: String },

    /// A `data_blobs` entry's bytes do not hash to its key. The writer
    /// always rechecks because the caller controls both sides of the
    /// (key, bytes) map and a mismatch is silent corruption otherwise.
    #[error("data_blobs entry keyed {key_hex} hashes to {actual_hex}")]
    BlobHashMismatch { key_hex: String, actual_hex: String },

    /// A manifest's `[payload].size` does not match the length of its
    /// referenced blob bytes. Caught at write time so size-drift cannot
    /// be smuggled into a bundle.
    #[error("manifest payload.size {expected} != blob length {actual} for {sha256_hex}")]
    BlobSizeMismatch {
        sha256_hex: String,
        expected: u64,
        actual: u64,
    },

    /// One of the three role envelopes in [`crate::TufSnapshot`] did
    /// not parse as a pkg-tuf `Signed<T>`. The `role` field names which
    /// one (`targets` / `snapshot` / `timestamp`).
    #[error("tuf snapshot {role} envelope did not parse: {source}")]
    InvalidTufEnvelope {
        role: &'static str,
        #[source]
        source: pkg_tuf::Error,
    },

    /// Bundle is missing one of the three required `metadata/*.json`
    /// entries.
    #[error("bundle missing required metadata entry: metadata/{name}")]
    MissingMetadataFile { name: &'static str },

    /// A tar entry's path is neither a `pkgs/.../pkg-meta`, a
    /// `data/<sha>/.../<sha>`, nor a known `metadata/*.json`. Surfaced
    /// rather than silently accepted so a tampered bundle cannot
    /// smuggle in side-channel files.
    #[error("unknown tar entry path: {path}")]
    UnknownTarEntry { path: String },

    /// Two tar entries claimed the same path. Bundles produced by
    /// [`crate::write_bundle`] cannot collide; collisions imply
    /// deliberate tampering or a third-party writer with a bug.
    #[error("duplicate tar entry: {path}")]
    DuplicateTarEntry { path: String },

    /// A `pkg-meta` entry's bytes did not parse as a pkg-format
    /// manifest.
    #[error("manifest parse failed for {path}: {source}")]
    ManifestParse {
        path: String,
        #[source]
        source: pkg_format::Error,
    },

    /// A `pkg-meta` entry's tar path is not the canonical key derived
    /// from the manifest it carries. Without this, two tar paths with
    /// the same NVRA would both verify and collide on extract.
    #[error("pkg-meta at {path} declares a manifest whose key is {expected}")]
    ManifestPathMismatch { path: String, expected: String },

    /// A `data/...` entry's path does not match the canonical
    /// `data/<sha[:2]>/<sha[2:4]>/<sha>` shard layout. The reader
    /// rejects rather than guessing the intended hash.
    #[error("invalid data blob path layout: {path}")]
    BadBlobPath { path: String },

    /// A `data/...` entry's bytes hash to a value different from the
    /// hash claimed by its path. This is the tampering signal for
    /// payload-blob bit-flips inside an otherwise well-shaped bundle.
    #[error("blob at {path} hashes to {actual_hex}")]
    BlobPathHashMismatch { path: String, actual_hex: String },

    /// A tar entry's declared size exceeds the per-entry cap in the
    /// active [`crate::ReadOptions`]. Refused before any bytes are
    /// allocated so a hostile bundle declaring "this entry is 1 TiB"
    /// cannot OOM the receiver. Tuning the cap is the caller's job;
    /// the default is large enough for any realistic bundle (see
    /// [`crate::MAX_ENTRY_BYTES`]).
    #[error(
        "tar entry {path:?} declares {declared} bytes, exceeds the per-entry cap of {max} bytes"
    )]
    EntryTooLarge {
        path: String,
        declared: u64,
        max: u64,
    },

    /// The cumulative declared size across all tar entries in the
    /// bundle exceeded the total-bytes cap. Refused before the
    /// overshooting entry is read, so a bundle that splits a DoS
    /// payload across many "individually OK" entries still fails
    /// fast. See [`crate::MAX_TOTAL_BYTES`] for the default.
    #[error(
        "bundle entries total exceeds the cap of {max} bytes (next entry {path:?} would push past it)"
    )]
    TotalBytesExceeded { path: String, max: u64 },

    /// The bundle declared more tar entries than the active
    /// [`crate::ReadOptions::max_entries`]. Refused at the moment we
    /// would have processed the over-quota entry, so a million-entry
    /// archive cannot DoS the receiver via per-entry overhead. See
    /// [`crate::MAX_ENTRIES`] for the default.
    #[error("bundle has more than {max} tar entries")]
    TooManyEntries { max: u64 },

    /// A tar entry path is longer than any bundle key can be.
    #[error("tar entry path is {len} bytes, over the {max}-byte limit")]
    PathTooLong { len: usize, max: usize },

    /// The decoded tar stream ran past what the active
    /// [`crate::ReadOptions`] allow: `max_total_bytes` of bodies plus
    /// per-entry header framing. Catches extension-header bodies the
    /// per-entry caps never see.
    #[error("decoded bundle stream exceeds {max} bytes")]
    StreamTooLarge { max: u64 },

    /// A manifest- or blob-derived destination path carried a
    /// component that is not a plain name -- `..`, `.`, an absolute
    /// root, or an embedded NUL. `extract_to_repo` rebuilds each
    /// on-disk path from parsed manifest fields
    /// (name/subpkg/version/arch), and `pkg-format` does not
    /// constrain those to traversal-safe values (`check_name` allows
    /// `.`), so a hostile bundle whose innocuous tar entry path hides
    /// a manifest declaring `name=".."` would otherwise escape `dest`
    /// via `dest.join(rel)`. Rejected before any directory is created
    /// or byte written.
    #[error("refusing to extract path that would escape dest: {rel}")]
    UnsafeExtractPath { rel: String },

    /// `BundleReader::extract_to_repo` failed midway through the
    /// commit (rename) phase. `committed_count` files reached their
    /// final paths in `dest` before rename of `target` failed; those
    /// files remain visible. The remaining staged tmps were cleaned
    /// up by the guard, but the committed ones cannot be rolled
    /// back -- `rename(2)` is one-way and we don't snapshot
    /// pre-existing files. Callers should treat any
    /// `ExtractCommitFailed` as "the destination is in an undefined
    /// state and a fresh extraction into a clean directory is the
    /// recovery path."
    #[error(
        "extract_to_repo: rename of {target:?} failed after {committed_count} files committed: {source}"
    )]
    ExtractCommitFailed {
        target: std::path::PathBuf,
        committed_count: usize,
        #[source]
        source: std::io::Error,
    },
}
