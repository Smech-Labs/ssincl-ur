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
    let ruleset = triggers_core::default_ruleset();
    let affected = triggers_core::affected_rules(&ruleset, changed);
    let mut runner = triggers_runner::open(triggers_runner::RunMode::Prebake, staging_dir);
    let results = runner.run_with_changes(&affected, changed);
    TriggerResults { results }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_changed_paths_yields_no_trigger_results() {
        // Empty changes -> no rule is affected -> the runner fires
        // nothing and never reads the staging dir, so the path is inert.
        let out = run_prebake_triggers(Path::new("/nonexistent-staging"), &[]);
        assert!(out.results.is_empty());
    }
}
