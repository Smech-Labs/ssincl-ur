use pkg_state::PackageId;
use triggers_runner::TriggerResult;

use crate::plan::RemoveBlocker;

/// What `Engine::apply` returns once the metadata transaction commits.
///
/// `installed` / `removed` are post-commit; `triggers_run` records the
/// (advisory) trigger outcomes -- failures here are warnings, not
/// rollbacks; `needs_restart` is the pre-commit DT_NEEDED /
/// `/proc/<pid>/maps` scan that names processes pinned to a now-stale
/// library; `overridden_blockers` records the GC blockers that
/// `apply_with(force=true)` deliberately bypassed (empty for strict
/// `apply`).
#[derive(Debug, Default)]
pub struct TxResult {
    pub installed: Vec<PackageId>,
    pub removed: Vec<PackageId>,
    pub triggers_run: Vec<TriggerResult>,
    pub needs_restart: Vec<NeedsRestart>,
    pub overridden_blockers: Vec<RemoveBlocker>,
}

/// Re-export of `pkg_gc::NeedsRestart`. Each entry names a process
/// (`pid` + `command`) and the list of files it had mapped that the
/// transaction touched. The same `/proc/<pid>/maps` scan that
/// powers `pkg_gc::check_removable` powers this.
pub use pkg_gc::NeedsRestart;
