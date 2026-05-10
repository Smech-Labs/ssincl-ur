use pkg_resolve::{Closure, Selected};

/// What `Engine::plan` produces. Reviewable / dry-runnable artefact:
/// nothing on disk has changed yet.
///
/// `closure` is the resolver's verdict; `fetches` is what bytes the
/// caller needs to make available before `Engine::apply` will succeed;
/// `gc_checks` is the pre-flight removal-safety report (empty when
/// nothing is being removed, or when the scanner found no blockers);
/// `estimated_disk` is the sum of payload sizes for installs and the
/// new side of upgrades, in bytes.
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

/// One reason a planned removal is unsafe per pkg-gc's scan. Surface
/// in `Plan.gc_checks` for the caller to display; `--force` at apply
/// time is the only way to override.
///
/// `package` identifies the install-state instance under
/// `/var/lib/pkg/installed/`; `reason` is pkg-gc's own
/// `RemoveBlocker` enum (re-exported as `BlockerReason` so the inner
/// nesting reads naturally).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveBlocker {
    pub package: pkg_state::PackageId,
    pub reason: BlockerReason,
}

/// Re-export of `pkg_gc::RemoveBlocker`. Variants:
/// - `InstalledBinaryNeeds { binary, soname }` -- another package's
///   ELF still DT_NEEDs a soname provided by this package.
/// - `RunningProcessHolds { pid, mapped_path }` -- a live process has
///   one of this package's files mapped (via `/proc/<pid>/maps`).
/// - `KernelModuleHolds { module }` -- a `.ko` shipped by this
///   package is currently loaded (per `/proc/modules`).
pub use pkg_gc::RemoveBlocker as BlockerReason;
