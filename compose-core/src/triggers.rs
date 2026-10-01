use std::path::{Path, PathBuf};

use crate::TriggerResults;

/// Run the default ruleset's prebake triggers against a staged tree.
///
/// Shared by every offline backend (slice, disk, OCI): each collects its
/// own `/`-rooted changed-path set (the walk differs -- slice also hashes
/// for its manifest, disk only needs the paths) and hands it here. The
/// orchestration -- load the ruleset, narrow to the affected rules, open
/// a Prebake runner rooted at `staging_dir`, and run -- is identical and
/// lives here so a change to it lands in one place.
pub fn run_prebake_triggers(staging_dir: &Path, changed: &[PathBuf]) -> TriggerResults {
    run_prebake_triggers_at(staging_dir, changed, PREBAKE_SOURCE_DATE_EPOCH)
}

/// The `SOURCE_DATE_EPOCH` every prebake trigger sees by default:
/// 2026-01-01T00:00:00Z. A constant so the composed tree is the same on any
/// day; a past date so nothing reads it as a future clock floor; never below
/// one day, where sysusers writes shadow lastchg 0, "change at next login".
pub const PREBAKE_SOURCE_DATE_EPOCH: u64 = 1_767_225_600;

/// [`run_prebake_triggers`] with an explicit `SOURCE_DATE_EPOCH`.
///
/// # Panics
///
/// When `source_date_epoch` is below one day (see [`PREBAKE_SOURCE_DATE_EPOCH`]).
pub fn run_prebake_triggers_at(
    staging_dir: &Path,
    changed: &[PathBuf],
    source_date_epoch: u64,
) -> TriggerResults {
    assert!(
        source_date_epoch >= 86_400,
        "prebake SOURCE_DATE_EPOCH {source_date_epoch} would date /etc/shadow lastchg 0"
    );
    let ruleset = triggers_core::default_ruleset();
    let affected = triggers_core::affected_rules(&ruleset, changed);
    let mut runner = triggers_runner::open(triggers_runner::RunMode::Prebake, staging_dir)
        .with_source_date_epoch(source_date_epoch);
    let results = runner.run_with_changes(&affected, changed);
    TriggerResults { results }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_changed_paths_yields_no_trigger_results() {
        let out = run_prebake_triggers(Path::new("/nonexistent-staging"), &[]);
        assert!(out.results.is_empty());
    }

    #[test]
    fn the_default_epoch_is_2026_01_01_utc() {
        assert_eq!(PREBAKE_SOURCE_DATE_EPOCH / 86_400, 20_454);
        assert_eq!(PREBAKE_SOURCE_DATE_EPOCH % 86_400, 0);
    }

    #[test]
    #[should_panic(expected = "lastchg 0")]
    fn an_epoch_below_one_day_is_refused() {
        run_prebake_triggers_at(Path::new("/nonexistent-staging"), &[], 1);
    }
}
