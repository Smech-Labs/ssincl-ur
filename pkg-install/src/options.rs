/// Apply-time knobs. Default = strict (no overrides).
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

    /// Skip the post-commit trigger dispatch. The metadata commit still
    /// happens; `TxResult.triggers_run` comes back empty.
    ///
    /// This is how compose-fhs enforces "triggers run only when
    /// `target_root == \"/\"`": a backend materializing into a staged tree
    /// passes true, or the default rules dispatch live commands against paths
    /// that are not `/`.
    pub skip_triggers: bool,

    /// When extracted payload bytes are made durable. See [`SyncPolicy`].
    pub sync: SyncPolicy,
}

/// `PerFile` fsyncs each extracted file as it lands. `Once` skips that and
/// syncs the target root's filesystem a single time after promotion, before
/// the metadata commit -- for composing a tree nothing observes until apply
/// returns (a buildroot, an image staging tree), where a journal flush per
/// file dominated wall time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SyncPolicy {
    #[default]
    PerFile,
    Once,
}
