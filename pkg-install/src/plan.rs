use pkg_resolve::{Closure, RepoIndex, Selected};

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

impl Plan {
    /// Build a `Plan` from a pre-resolved `Closure` without re-running
    /// resolution. `fetches` and `estimated_disk` are derived from
    /// `closure` against `repo`; `gc_checks` is left empty -- the
    /// scanner needs a live `State`, which this constructor does not
    /// take. Callers that need pre-flight removal-safety reporting on
    /// a closure-side plan should compute it separately (e.g. by
    /// running `Engine::plan` against the same goals, or scanning the
    /// removes via `pkg_gc::Scanner` directly).
    ///
    /// Intended consumer: the composition backends (`compose-fhs`,
    /// `compose-slice`, `compose-oci`, `compose-disk`), which receive
    /// a closure from `compose-core` and must not re-resolve.
    /// Re-resolution against a different state view could drift,
    /// invalidating `compose-core`'s already-performed signature
    /// verification. The buildroot use case is the load-bearing one:
    /// the closure is pinned at recipe-build time and there is no
    /// `Goal` to re-derive from.
    pub fn from_closure(repo: &RepoIndex, closure: Closure) -> Result<Self, crate::Error> {
        let fetches = crate::engine::derive_fetches(repo, &closure)?;
        let estimated_disk = crate::engine::sum_install_bytes(repo, &closure);
        Ok(Self {
            closure,
            fetches,
            gc_checks: Vec::new(),
            estimated_disk,
        })
    }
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
