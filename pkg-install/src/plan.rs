use pkg_resolve::{Closure, RepoIndex, ResolutionError, Selected};

/// What `Engine::plan` produces. Reviewable / dry-runnable artefact:
/// nothing on disk has changed yet.
///
/// `closure` is the resolver's verdict; `fetches` is what bytes the
/// caller needs to make available before `Engine::apply` will succeed;
/// `gc_checks` is the pre-flight removal-safety report (empty when
/// nothing is being removed, or when the scanner found no blockers);
/// `estimated_disk` is the sum of payload sizes for installs and the
/// new side of upgrades, in bytes; `relaxed` is what `--force` gave up
/// to produce this closure at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub closure: Closure,
    pub fetches: Vec<FetchSpec>,
    pub gc_checks: Vec<RemoveBlocker>,
    pub estimated_disk: u64,
    /// Resolution refusals `PlanOptions { force: true }` overrode: the
    /// dependency edges dropped to make this closure resolvable.
    /// Always empty for a strict plan.
    ///
    /// This is the damage half of the plan, and it is deliberately not
    /// a warning the caller may skip. `gc_checks` describes removals
    /// that might be unsafe; this describes a closure that is *known*
    /// incomplete. An operator-facing caller must show it before
    /// applying -- it is what they are agreeing to when they confirm.
    pub relaxed: Vec<ResolutionError>,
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
            relaxed: Vec::new(),
        })
    }
}

/// Resolution-time knobs for `Engine::plan_with`. Default = strict, so
/// `Engine::plan` is `plan_with(goals, PlanOptions::default())`.
///
/// Separate from [`crate::ApplyOptions`] because the two phases refuse
/// for unrelated reasons -- resolution over the dependency graph, apply
/// over live GC state -- but they answer to the same operator flag. A
/// caller honoring `--force` owes it to both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlanOptions {
    /// Resolve via `Resolver::resolve_forced`: drop dependency edges
    /// nothing can satisfy instead of refusing the plan, and record
    /// them on `Plan.relaxed`. Goals stay strict -- a package the repo
    /// does not have still fails. See `pkg-resolve`'s "Forced
    /// resolution".
    pub force: bool,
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

/// Both halves already print themselves; this just joins them, so no caller
/// has to reach for `{:?}` and hand an operator `KernelModuleHolds { module:
/// "kvm_intel" }` where "kernel module 'kvm_intel' is loaded" was available.
impl std::fmt::Display for RemoveBlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.package, self.reason)
    }
}

/// How many blockers a refusal spells out before summarizing. Enough to act
/// on, not a wall of text: a transaction touching a shared library can block
/// on hundreds of consumers, and the first few are representative.
pub const NAMED_BLOCKERS: usize = 10;

/// The blockers as indented lines, named and explained, for a refusal or a
/// bypass report.
///
/// Lives here rather than in each caller because every one of them had the
/// same bug: reporting the count alone. "1 removal(s) are blocked" tells an
/// operator neither which removal nor what held it, so the only way to find
/// out was to re-run with `--force` -- to do the thing you were unsure about
/// in order to learn whether you should.
pub fn describe_blockers(blockers: &[RemoveBlocker]) -> String {
    let mut out = String::new();
    for b in blockers.iter().take(NAMED_BLOCKERS) {
        out.push_str(&format!("\n  {b}"));
    }
    if let Some(rest) = blockers.len().checked_sub(NAMED_BLOCKERS).filter(|n| *n > 0) {
        out.push_str(&format!("\n  ... and {rest} more"));
    }
    out
}

/// Re-export of `pkg_gc::RemoveBlocker`. Variants:
/// - `InstalledBinaryNeeds { binary, soname }` -- another package's
///   ELF still DT_NEEDs a soname provided by this package.
/// - `RunningProcessHolds { pid, mapped_path }` -- a live process has
///   one of this package's files mapped (via `/proc/<pid>/maps`).
/// - `KernelModuleHolds { module, path }` -- a `.ko` shipped by this
///   package is currently loaded (per `/proc/modules`). `path` is how
///   `Engine` tells a replaced module from a removed one.
pub use pkg_gc::RemoveBlocker as BlockerReason;

#[cfg(test)]
mod blocker_tests {
    use super::*;

    fn blocker(name: &str, module: &str) -> RemoveBlocker {
        RemoveBlocker {
            package: pkg_state::PackageId::new(name, "bin"),
            reason: BlockerReason::KernelModuleHolds {
                module: module.into(),
                path: format!("/usr/lib/modules/7.1.5/{module}.ko").into(),
            },
        }
    }

    #[test]
    fn a_blocker_names_the_package_and_the_reason_in_prose() {
        let line = format!("{}", blocker("linux-kernel-stable", "kvm_intel"));
        assert_eq!(line, "linux-kernel-stable/bin: kernel module 'kvm_intel' is loaded");
    }

    #[test]
    fn every_blocker_is_listed_up_to_the_cap() {
        let few: Vec<RemoveBlocker> = (0..3).map(|i| blocker(&format!("p{i}"), "m")).collect();
        let out = describe_blockers(&few);
        assert_eq!(out.lines().count(), 4, "leading newline plus one per blocker");
        for i in 0..3 {
            assert!(out.contains(&format!("p{i}/bin")), "{out}");
        }
        assert!(!out.contains("more"), "{out}");
    }

    /// A transaction touching a shared library can block on hundreds of
    /// consumers. The operator gets a usable sample and an honest count of
    /// what was left out -- never a silent truncation.
    #[test]
    fn a_long_list_is_capped_and_says_how_many_it_dropped() {
        let many: Vec<RemoveBlocker> =
            (0..NAMED_BLOCKERS + 7).map(|i| blocker(&format!("p{i}"), "m")).collect();
        let out = describe_blockers(&many);
        assert!(out.contains("... and 7 more"), "{out}");
        assert_eq!(out.lines().count(), NAMED_BLOCKERS + 2);
    }

    #[test]
    fn no_blockers_is_no_text_at_all() {
        assert_eq!(describe_blockers(&[]), "");
    }
}
