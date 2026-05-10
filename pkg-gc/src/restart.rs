use std::collections::BTreeSet;
use std::path::PathBuf;

use pkg_state::{State, Transaction};

use crate::Scanner;
use crate::proc_maps;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeedsRestart {
    pub pid: i32,
    pub command: String,
    pub stale_mappings: Vec<PathBuf>,
}

pub fn needs_restart(state: &State, transaction: &Transaction<'_>) -> Vec<NeedsRestart> {
    Scanner::default().needs_restart(state, transaction)
}

impl Scanner {
    pub fn needs_restart(
        &self,
        state: &State,
        _transaction: &Transaction<'_>,
    ) -> Vec<NeedsRestart> {
        let _ = state;
        Vec::new()
    }

    /// Variant that takes the set of paths that were updated as input. This
    /// is the testable shape; the production needs_restart will derive this
    /// set from a Transaction once pkg-state exposes its add/remove view.
    pub fn needs_restart_for_paths(
        &self,
        updated_paths: &BTreeSet<PathBuf>,
    ) -> Vec<NeedsRestart> {
        if updated_paths.is_empty() {
            return Vec::new();
        }
        let entries = proc_maps::scan(&self.proc_dir).unwrap_or_default();
        let mut out = Vec::new();
        for entry in entries {
            let stale: Vec<PathBuf> = entry
                .mapped_paths
                .iter()
                .filter(|p| updated_paths.contains(*p))
                .cloned()
                .collect();
            if !stale.is_empty() {
                out.push(NeedsRestart {
                    pid: entry.pid,
                    command: entry.command,
                    stale_mappings: stale,
                });
            }
        }
        out
    }
}

