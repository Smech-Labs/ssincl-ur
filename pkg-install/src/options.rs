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

    /// Skip the post-commit trigger dispatch entirely. The metadata
    /// commit still happens; `TxResult.triggers_run` comes back empty.
    ///
    /// Intended consumer: composition backends materializing into a
    /// staged tree (a buildroot tmpdir, a slice-erofs builder, an
    /// OCI layer builder, a disk-image partition) where the default
    /// trigger rules would otherwise dispatch live commands against
    /// paths that aren't `/`. The spec invariant `compose-fhs`
    /// carries -- "triggers run only when `target_root == \"/\"`" --
    /// is enforced by the caller passing `skip_triggers: true` for
    /// every non-`/` materialization.
    ///
    /// For the canonical online-install path (`pkg-cli install`,
    /// `target_root == \"/\"`), leave this false.
    pub skip_triggers: bool,
}
