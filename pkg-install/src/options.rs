/// Apply-time knobs. Default = strict (no overrides). Pass to
/// `Engine::apply_with`; `Engine::apply` is shorthand for
/// `apply_with(plan, ApplyOptions::default())`.
///
/// Adding a new override later means adding a field here with a
/// safe default; existing call sites stay source-compatible.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Override `Plan.gc_checks`: proceed with the transaction even
    /// if the pre-flight GC scan flagged removals as unsafe (a
    /// running process maps an outgoing library, an installed
    /// binary still DT_NEEDs a soname, a kernel module is loaded).
    /// Bypassed blockers are recorded on `TxResult.overridden_blockers`
    /// so callers can surface them; this is an override, not a
    /// silencer.
    ///
    /// Caveats from `docs/design/install.md`:
    ///   - GC misses `dlopen` / language-runtime / plugin paths,
    ///     so a clean GC report is necessary but not sufficient
    ///     evidence that removal is safe.
    ///   - GC over-reports for cross-transaction dependency
    ///     ordering: if you removed a consumer in a previous
    ///     transaction and the GC scan still claims something
    ///     depends on the candidate, force is the answer.
    pub force: bool,
}
