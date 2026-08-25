use pkg_state::PackageId;
use triggers_runner::TriggerResult;

use crate::plan::RemoveBlocker;

/// What `Engine::apply` returns once the metadata transaction commits.
///
/// `installed` / `removed` are post-commit; `triggers_run` records the
/// (advisory) trigger outcomes -- failures here are warnings, not
/// rollbacks; `needs_restart` is the pre-commit DT_NEEDED /
/// `/proc/<pid>/maps` scan that names processes pinned to a now-stale
/// library; `needs_reboot` names the loaded kernel modules whose `.ko`
/// this transaction overwrote in place; `overridden_blockers` records the GC blockers that
/// `apply_with(force=true)` deliberately bypassed (empty for strict
/// `apply`).
#[derive(Debug, Default)]
pub struct TxResult {
    pub installed: Vec<PackageId>,
    pub removed: Vec<PackageId>,
    pub triggers_run: Vec<TriggerResult>,
    pub needs_restart: Vec<NeedsRestart>,
    pub needs_reboot: Vec<NeedsReboot>,
    pub overridden_blockers: Vec<RemoveBlocker>,
}

/// A kernel module that was loaded when this transaction overwrote the
/// `.ko` it came from. The module keeps executing the code already in
/// memory; the new file only takes effect on the next boot.
///
/// This is `needs_restart` one level down. Both name the same situation --
/// live code outliving the bytes it was loaded from -- and both exist so
/// the operator learns it from the transaction rather than from a driver
/// behaving like the old build days later.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NeedsReboot {
    pub module: String,
    pub path: std::path::PathBuf,
}

/// Re-export of `pkg_gc::NeedsRestart`. Each entry names a process
/// (`pid` + `command`) and the list of files it had mapped that the
/// transaction touched. The same `/proc/<pid>/maps` scan that
/// powers `pkg_gc::check_removable` powers this.
pub use pkg_gc::NeedsRestart;
