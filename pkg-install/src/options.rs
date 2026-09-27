/// Apply-time knobs. Default = strict (no overrides).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Proceed past removal blockers the apply-time GC scan raises. What was
    /// bypassed lands on `TxResult.overridden_blockers`: an override, not a
    /// silencer.
    pub force: bool,

    /// Skip the post-commit trigger dispatch; the commit still happens. A
    /// backend composing a staged tree passes true, or the default rules run
    /// live commands against paths that are not `/`.
    pub skip_triggers: bool,

    /// When extracted payload bytes are made durable. See [`SyncPolicy`].
    pub sync: SyncPolicy,
}

/// `PerFile` fsyncs each extracted file as it lands. `Once` syncs the target
/// filesystem once, before the metadata commit, for a tree nothing observes
/// until apply returns, where a journal flush per file dominated wall time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SyncPolicy {
    #[default]
    PerFile,
    Once,
}
