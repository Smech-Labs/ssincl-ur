use pkg_state::PackageId;
use triggers_runner::TriggerResult;

/// What `Engine::apply` returns once the metadata transaction commits.
///
/// `installed` / `removed` are post-commit; `triggers_run` records the
/// (advisory) trigger outcomes -- failures here are warnings, not
/// rollbacks; `needs_restart` is the upgrade-time scan answering
/// "which running processes still map a now-replaced library?"
#[derive(Debug, Default)]
pub struct TxResult {
    pub installed: Vec<PackageId>,
    pub removed: Vec<PackageId>,
    pub triggers_run: Vec<TriggerResult>,
    pub needs_restart: Vec<NeedsRestart>,
}

/// One running process pinned to an old library version after upgrade.
/// Surfaced from the same DT_NEEDED / `/proc/<pid>/maps` scan that
/// powers GC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeedsRestart {
    pub pid: u32,
    pub process: String,
    pub stale_library: String,
}
