use std::collections::HashMap;

use pkg_format::Manifest;

/// Raw SHA-256 digest keying [`Closure`] payload blobs; lowercase hex of it
/// names the blob's `data/` path and the manifest's `payload.sha256`.
pub type Sha256 = [u8; 32];

/// Manifests plus exactly the payload blobs they reference. An empty
/// closure writes and reads back as a bundle of TUF metadata only.
#[derive(Debug, Clone)]
pub struct Closure {
    /// Any order; the writer sorts by canonical path.
    pub manifests: Vec<Manifest>,
    /// Payload blobs keyed by raw SHA-256.
    pub data_blobs: HashMap<Sha256, Vec<u8>>,
}

/// The signed `metadata/*.json` envelopes, carried verbatim. pkg-tar checks
/// their envelope structure only; verifying signatures against a root is
/// the caller's job (pkg-cli `verify_manifests`).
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
