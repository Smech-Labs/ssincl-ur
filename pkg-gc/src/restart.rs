use std::collections::BTreeSet;
use std::path::PathBuf;

use pkg_format::FileEntry;
use pkg_state::Transaction;

use crate::Scanner;
use crate::proc_maps;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeedsRestart {
    pub pid: i32,
    pub command: String,
    pub stale_mappings: Vec<PathBuf>,
}

pub fn needs_restart(transaction: &Transaction<'_>) -> Vec<NeedsRestart> {
    Scanner::default().needs_restart(transaction)
}

impl Scanner {
    pub fn needs_restart(&self, transaction: &Transaction<'_>) -> Vec<NeedsRestart> {
        let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
        for (_, m) in transaction.staged_adds() {
            collect_regular_paths(m, &mut paths);
        }
        let state = transaction.state();
        for id in transaction.staged_removes() {
            if let Some(m) = state.get(id) {
                collect_regular_paths(m, &mut paths);
            }
        }
        self.needs_restart_for_paths(&paths)
    }

    /// Variant that takes the set of paths that were updated as input. The
    /// `needs_restart` entry point above derives that set from a Transaction;
    /// callers that already know the touched paths can use this directly.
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

fn collect_regular_paths(m: &pkg_format::Manifest, out: &mut BTreeSet<PathBuf>) {
    for fe in &m.files {
        if let FileEntry::Regular(r) = fe {
            out.insert(PathBuf::from(&r.path));
        }
    }
}

