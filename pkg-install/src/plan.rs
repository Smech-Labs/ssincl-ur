use pkg_resolve::{Closure, Selected};

/// What `Engine::plan` produces. Reviewable / dry-runnable artefact:
/// nothing on disk has changed yet.
///
/// `closure` is the resolver's verdict; `fetches` is what bytes the
/// caller needs to make available before `Engine::apply` will succeed;
/// `gc_checks` is the pre-flight removal-safety report (empty when
/// nothing is being removed, or when the scanner found no blockers);
/// `estimated_disk` is a rough byte delta for sizing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub closure: Closure,
    pub fetches: Vec<FetchSpec>,
    pub gc_checks: Vec<RemoveBlocker>,
    pub estimated_disk: u64,
}

/// Identifies a `(.pkg-meta, .pkg-data)` pair the caller must surface
/// before `apply`. Transport is intentionally out of scope for this
/// crate -- `pkg-install` works against bytes, `pkg-cli` (or a test
/// harness) decides where they come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchSpec {
    pub selected: Selected,
    /// SHA-256 of the canonical-bytes form of the `.pkg-meta` blob.
    pub meta_sha256: String,
    /// SHA-256 of the `.pkg-data` outer blob, mirrored from
    /// `Manifest.payload.sha256`.
    pub data_sha256: String,
    /// Declared outer size in bytes, mirrored from
    /// `Manifest.payload.size`.
    pub data_size: u64,
}

/// One reason a planned removal is unsafe per pkg-gc's scan.
/// Surface in `Plan.gc_checks` for the caller to display; `--force`
/// at apply time is the only way to override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveBlocker {
    pub package: pkg_state::PackageId,
    pub reason: BlockerReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockerReason {
    /// An installed ELF still records `from` as a `DT_NEEDED` library
    /// shipped by the package being removed.
    DtNeeded { from: String },
    /// A running process has the file mapped via `/proc/<pid>/maps`.
    MappedByProcess { pid: u32, path: String },
    /// A loaded kernel module shipped by the package is still resident
    /// per `lsmod`.
    LoadedKernelModule { name: String },
}
