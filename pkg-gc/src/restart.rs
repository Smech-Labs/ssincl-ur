use std::collections::BTreeSet;
use std::path::PathBuf;

use pkg_state::Transaction;

use crate::Scanner;
use crate::proc_maps;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeedsRestart {
    pub pid: i32,
    /// Control characters are escaped, so it is safe to print.
    pub command: String,
    pub stale_mappings: Vec<PathBuf>,
}

/// The live-process scan could not be performed, so which processes still
/// run replaced files is unknown -- never "none".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartScanUnavailable {
    pub what: String,
}

impl std::fmt::Display for RestartScanUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "restart scan unavailable: {}", self.what)
    }
}

impl std::error::Error for RestartScanUnavailable {}

pub fn needs_restart(transaction: &Transaction<'_>) -> Result<Vec<NeedsRestart>, RestartScanUnavailable> {
    Scanner::default().needs_restart(transaction)
}

impl Scanner {
    pub fn needs_restart(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<Vec<NeedsRestart>, RestartScanUnavailable> {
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
    ) -> Result<Vec<NeedsRestart>, RestartScanUnavailable> {
        if updated_paths.is_empty() {
            return Ok(Vec::new());
        }
        let entries = proc_maps::scan(&self.proc_dir).map_err(|e| RestartScanUnavailable {
            what: format!("scanning {}: {e}", self.proc_dir.display()),
        })?;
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
        Ok(out)
    }
}

fn collect_regular_paths(m: &pkg_format::Manifest, out: &mut BTreeSet<PathBuf>) {
    out.extend(crate::regular_files(m).map(|r| PathBuf::from(&r.path)));
}

