use std::path::PathBuf;

use crate::types::{Arch, KeyFingerprint, RegistryName, RepoName, RepoSnapshotRef};

/// Every documented failure mode for catalog loading + validation.
///
/// Declaration order below is not load order. `load()` surfaces
/// these as: read error, then signature -- verified over the raw
/// bytes before anything parses them -- then TOML, then trust roots,
/// then schema and owner key, then cross-references.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("I/O error reading catalog: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("catalog signature is missing (expected catalog.toml.sig)")]
    SignatureMissing,

    #[error("catalog signature does not verify against the supplied owner key")]
    SignatureUntrusted,

    #[error("catalog signature is malformed: {0}")]
    SignatureInvalid(String),

    #[error("declared owner-key fingerprint {declared} does not match supplied key {expected}")]
    OwnerFingerprintMismatch {
        declared: KeyFingerprint,
        expected: KeyFingerprint,
    },

    #[error("schema mismatch: expected {expected}, found {found}")]
    SchemaMismatch { expected: u32, found: u32 },

    #[error("trust root file missing at {0}")]
    TrustRootMissing(PathBuf),

    #[error("trust root hash mismatch at {path}: expected {expected}, found {found}")]
    TrustRootHashMismatch {
        path: PathBuf,
        expected: String,
        found: String,
    },

    #[error("trust root at {path} is not a valid, self-verifying TUF root: {reason}")]
    TrustRootInvalid { path: PathBuf, reason: String },

    #[error("trust root path {0} escapes the catalog trust/ directory")]
    TrustRootOutsideTrustDir(PathBuf),

    // Same tuf_root_path declared by two stage/release repos with
    // different sha256 values. Pre-fix this silently kept whichever
    // pair landed last in BTreeMap::collect order; one of the
    // intended verifications was lost. The catalog declares two
    // different things about one file -- the on-disk content cannot
    // satisfy both, so loading must refuse.
    #[error("trust root path {path} declared with conflicting sha256 values: {sha_a} vs {sha_b}")]
    DuplicateTrustRootPath {
        path: PathBuf,
        sha_a: String,
        sha_b: String,
    },

    #[error("registry {registry} publishes_to {target} which is not declared")]
    DanglingPublishesTo {
        registry: RegistryName,
        target: RepoName,
    },

    #[error("registry {registry} consumes {target} which is not resolvable")]
    DanglingConsumes {
        registry: RegistryName,
        target: RepoSnapshotRef,
    },

    #[error("registry {registry} consumes {target} with an invalid snapshot identifier")]
    InvalidConsumesSnapshot {
        registry: RegistryName,
        target: RepoSnapshotRef,
    },

    #[error("duplicate {kind} name: {name}")]
    DuplicateName { kind: &'static str, name: String },

    #[error("stage repo {repo} is targeted by multiple recipe registries: {registries:?}")]
    DuplicatePublishTarget {
        repo: RepoName,
        registries: Vec<RegistryName>,
    },

    #[error("architecture not supported: {0:?}")]
    ArchUnsupported(Arch),
}
