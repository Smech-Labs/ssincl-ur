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
    /// The history record this transaction wrote; `None` when it changed
    /// nothing and so took no number.
    pub seq: Option<u64>,
    /// The `pkg.log` append failed. The transaction stands.
    pub log_failure: Option<String>,
    pub installed: Vec<PackageId>,
    pub removed: Vec<PackageId>,
    pub triggers_run: Vec<TriggerResult>,
    pub needs_restart: Vec<NeedsRestart>,
    /// Set when the live-process scan could not run: `needs_restart` is then
    /// unknown, not empty.
    pub restart_scan_unavailable: Option<String>,
    pub needs_reboot: Vec<NeedsReboot>,
    pub overridden_blockers: Vec<RemoveBlocker>,
    pub overridden_conflicts: Vec<FileConflict>,
    pub pkg_new: Vec<PkgNew>,
    /// Edited `/etc` files a removal, or an upgrade that stopped shipping
    /// them, left in place. Nothing owns them now.
    pub config_kept: Vec<std::path::PathBuf>,
    pub unlink_failures: Vec<UnlinkFailure>,
}

/// A file the post-commit unlink walk could not remove, for a reason other
/// than it already being gone: an immutable file, a read-only sub-mount.
/// The transaction stands; the file is an orphan the operator should know of.
#[derive(Debug)]
pub struct UnlinkFailure {
    pub path: std::path::PathBuf,
    pub source: std::io::Error,
}

/// A file or symlink two packages ship. `owner` is a package that stays
/// installed, or another package in the same transaction; `path` is the
/// incoming manifest's spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileConflict {
    pub path: String,
    pub incoming: PackageId,
    pub owner: PackageId,
}

/// The collision list as operator prose, capped like
/// [`crate::describe_blockers`].
pub(crate) fn describe_conflicts(conflicts: &[FileConflict]) -> String {
    const SHOWN: usize = 10;
    let mut out: String = conflicts
        .iter()
        .take(SHOWN)
        .map(|c| format!("\n  {}: {} would replace {}'s", c.path, c.incoming, c.owner))
        .collect();
    if conflicts.len() > SHOWN {
        out.push_str(&format!("\n  ... and {} more", conflicts.len() - SHOWN));
    }
    out
}

/// An `/etc` file this transaction refused to overwrite.
///
/// `path` is the rootfs copy that was kept -- it did not hash to what
/// the outgoing version shipped, so something edited it. `pkgnew` is
/// where the incoming default was written instead, always `path` with
/// a `.pkgnew` suffix. Nothing merges the two; surfacing the pair is
/// the whole contract, and the operator reconciles them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgNew {
    pub path: std::path::PathBuf,
    pub pkgnew: std::path::PathBuf,
}

/// A kernel module that was loaded when this transaction overwrote the `.ko`
/// it came from: it keeps executing the code already in memory, and the new
/// file takes effect on the next boot. `needs_restart` one level down -- live
/// code outliving the bytes it was loaded from -- reported so the operator
/// learns it from the transaction and not from a driver behaving like the old
/// build days later.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn conflicts(n: usize) -> Vec<FileConflict> {
        (0..n)
            .map(|i| FileConflict {
                path: format!("/usr/bin/f{i}"),
                incoming: PackageId::new("new", "bin"),
                owner: PackageId::new("old", "bin"),
            })
            .collect()
    }

    #[test]
    fn each_conflict_names_its_path_and_both_packages() {
        assert_eq!(describe_conflicts(&[]), "");
        assert_eq!(
            describe_conflicts(&conflicts(2)),
            concat!(
                "\n  /usr/bin/f0: new/bin would replace old/bin's",
                "\n  /usr/bin/f1: new/bin would replace old/bin's",
            )
        );
    }

    #[test]
    fn ten_conflicts_are_all_shown_and_the_eleventh_is_counted() {
        let ten = describe_conflicts(&conflicts(10));
        assert_eq!(ten.lines().count(), 11);
        assert!(!ten.contains("more"), "{ten}");
        let eleven = describe_conflicts(&conflicts(11));
        assert_eq!(eleven.lines().count(), 12);
        assert!(eleven.ends_with("\n  ... and 1 more"), "{eleven}");
        assert!(!eleven.contains("/usr/bin/f10"), "{eleven}");
    }
}
