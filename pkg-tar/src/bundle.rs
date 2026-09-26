use std::collections::HashMap;

use pkg_format::Manifest;

/// Raw 32-byte SHA-256 digest. Used as the in-memory key for [`Closure`]
/// payload blobs.
///
/// On the wire (inside the `.pkgtar`) blobs live at
/// `data/<sha[:2]>/<sha[2:4]>/<sha>` where `<sha>` is the lowercase-hex
/// encoding of these bytes, and manifests reference them through the same
/// hex form via `pkg_format::PayloadRef::sha256` and the per-file
/// `sha256` fields on `FileEntry::Regular`.
pub type Sha256 = [u8; 32];

/// A target package plus its transitive closure of manifests and the
/// payload blobs they reference.
///
/// [`crate::write_bundle`] consumes a `Closure` together with a
/// [`TufSnapshot`] and emits a self-contained `.pkgtar`. Empty closures
/// (no manifests, no blobs) are accepted by the type; whether the writer
/// rejects them is a writer-policy decision and locked in tests once the
/// implementation lands.
#[derive(Debug, Clone)]
pub struct Closure {
    /// Manifests in the closure. Order is not significant for verification
    /// -- the writer sorts by canonical path before emitting tar entries
    /// so bundle bytes are reproducible.
    pub manifests: Vec<Manifest>,
    /// Payload blobs referenced by `manifests`, keyed by raw SHA-256.
    /// Every `sha256` referenced from any manifest in `manifests` must
    /// have a matching entry here; this invariant is checked by the
    /// writer.
    pub data_blobs: HashMap<Sha256, Vec<u8>>,
}

/// A frozen TUF metadata subset, sufficient to verify the bundle's
/// manifests offline.
///
/// Per `docs/design/format.md`, a `.pkgtar` carries `targets.json`,
/// `snapshot.json`, and `timestamp.json` under `metadata/`. The bundle
/// reader walks this snapshot to verify each manifest's signing, and the
/// snapshot itself is verified against a `Root` the caller supplies out
/// of band (the bundle deliberately does not re-ship `root.json` -- trust
/// roots travel separately).
///
/// Bytes are held verbatim (already-signed JSON envelopes per pkg-tuf's
/// `Signed<T>` shape); pkg-tar does not re-canonicalize them.
#[derive(Debug, Clone)]
pub struct TufSnapshot {
    /// `targets.json` envelope bytes, signed.
    pub targets: Vec<u8>,
    /// `snapshot.json` envelope bytes, signed.
    pub snapshot: Vec<u8>,
    /// `timestamp.json` envelope bytes, signed.
    pub timestamp: Vec<u8>,
}

impl TufSnapshot {
    pub(crate) fn entries(&self) -> [(&'static str, &[u8]); 3] {
        [
            ("metadata/targets.json", &self.targets),
            ("metadata/snapshot.json", &self.snapshot),
            ("metadata/timestamp.json", &self.timestamp),
        ]
    }
}
