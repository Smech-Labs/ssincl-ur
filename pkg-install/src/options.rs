/// Apply-time knobs. Default = strict (no overrides).
#[derive(Debug, Default)]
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

    /// Who and what this transaction is, for its history record and its
    /// `pkg.log` line. A composer passes `compose_core::compose_context()`.
    pub context: pkg_state::TxnContext,

    /// Selection-root changes that commit with this transaction.
    pub roots: pkg_state::RootsEdit,

    /// Run immediately before the commit with the sequence number it will
    /// record and the context it will record it under, which it may amend.
    /// An `Err` abandons the commit as a failed commit would: the promoted
    /// files stay, the installed set does not change.
    pub before_commit: Option<BeforeCommit>,
}

pub type BeforeCommitFn = dyn FnOnce(u64, &mut pkg_state::TxnContext) -> Result<(), String>;

pub struct BeforeCommit(pub Box<BeforeCommitFn>);

impl std::fmt::Debug for BeforeCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BeforeCommit(..)")
    }
}

/// Neither policy fsyncs per file: on a rotating disk that dominated an
/// install's wall time. Both sync the target filesystem, and any mount a
/// promote crossed, before the metadata commit. `Barrier` also syncs the
/// staged tree before the first rename, so no live path is replaced by a file
/// whose bytes are not on disk; `Once` skips it, for a tree nothing observes
/// until apply returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SyncPolicy {
    #[default]
    Barrier,
    Once,
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_before_commit_hook_debugs_as_an_opaque_placeholder() {
        let hook = super::BeforeCommit(Box::new(|_, _| Ok(())));
        assert_eq!(format!("{hook:?}"), "BeforeCommit(..)");
    }
}
