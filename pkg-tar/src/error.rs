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

    /// A manifest's `[payload].sha256` is not 64 lowercase hex chars.
    /// Caught at write time before any tar bytes are emitted.
    #[error("manifest payload.sha256 not valid hex: {value:?}")]
    InvalidPayloadSha256Hex { value: String },

    /// A manifest in the closure references a payload blob that
    /// `closure.data_blobs` does not contain. The bundle would be
    /// non-self-contained, so the writer refuses to emit it.
    #[error("closure references payload blob {sha256_hex} but no matching data_blobs entry")]
    MissingBlob { sha256_hex: String },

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
}
