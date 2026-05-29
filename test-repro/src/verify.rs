use std::collections::BTreeMap;
use std::path::PathBuf;

use pkg_build::{BuildOutput, BuildPlan, run};

use crate::entry_digest::entry_digest;
use crate::error::Error;
use crate::report::{Mismatch, ReproReport};

/// Default number of rebuilds when callers don't specify N. Three is the
/// spec minimum -- two rebuilds catch coin-flip nondeterminism, three
/// catches a wider class of state-dependent drift.
pub const DEFAULT_N_REBUILDS: u32 = 3;

/// Minimum accepted N. `verify_repro` rejects smaller values with
/// `Error::InsufficientRebuilds` before doing any work.
pub const MIN_N_REBUILDS: u32 = 3;

/// Run `plan` N times in fresh sandboxes with distinct staging
/// directories and byte-compare the resulting trees.
///
/// Returns `Ok(ReproReport { deterministic: true, .. })` when every
/// rebuild's `BuildOutput::files_hash` is identical (fast pre-filter),
/// or `Ok(ReproReport { deterministic: false, mismatches })` with
/// per-file SHA-256 differences when drift is observed. Returns `Err`
/// when N is below the floor, when scratch-directory setup fails, or
/// when any of the N rebuilds errors out.
///
/// The same `plan.source_tree` is used for every rebuild; only the
/// staging directory varies. Plans whose build is destructive on its
/// source tree must run each rebuild against a fresh copy, which is
/// outside this function's contract.
///
/// Mismatch ordering is deterministic (alphabetical by path). When a
/// path is present in some rebuilds but absent in others, the absent
/// side surfaces as `[0u8; 32]`; this sentinel is documented and is
/// statistically distinguishable from a real SHA-256 (collision
/// probability 2^-256).
pub fn verify_repro(plan: &BuildPlan, n_rebuilds: u32) -> Result<ReproReport, Error> {
    if n_rebuilds < MIN_N_REBUILDS {
        return Err(Error::InsufficientRebuilds {
            min: MIN_N_REBUILDS,
            got: n_rebuilds,
        });
    }

    let mut outputs: Vec<BuildOutput> = Vec::with_capacity(n_rebuilds as usize);
    let mut scratch: Vec<tempfile::TempDir> = Vec::with_capacity(n_rebuilds as usize);
    for i in 0..n_rebuilds {
        let td = tempfile::Builder::new()
            .prefix("test-repro-")
            .tempdir()
            .map_err(|source| Error::Scratch {
                rebuild_index: i,
                source,
            })?;
        let staging = td.path().join("staging");
        std::fs::create_dir_all(&staging).map_err(|source| Error::Scratch {
            rebuild_index: i,
            source,
        })?;
        let out = run(plan.clone(), &staging).map_err(|source| Error::BuildFailed {
            rebuild_index: i,
            source,
        })?;
        outputs.push(out);
        scratch.push(td);
    }

    let canon = outputs[0].files_hash();
    if outputs.iter().all(|o| o.files_hash() == canon) {
        return Ok(ReproReport {
            deterministic: true,
            mismatches: Vec::new(),
        });
    }

    Ok(ReproReport {
        deterministic: false,
        mismatches: collect_mismatches(&outputs),
    })
}

fn collect_mismatches(outputs: &[BuildOutput]) -> Vec<Mismatch> {
    let n = outputs.len();
    let mut by_path: BTreeMap<String, Vec<Option<[u8; 32]>>> = BTreeMap::new();
    for (i, out) in outputs.iter().enumerate() {
        for entry in &out.files {
            let slot = by_path
                .entry(entry.path().to_string())
                .or_insert_with(|| vec![None; n]);
            slot[i] = Some(entry_digest(entry));
        }
    }

    let mut mismatches = Vec::new();
    for (path, digests) in by_path {
        let first = digests[0];
        if let Some((_, &other)) = digests
            .iter()
            .enumerate()
            .skip(1)
            .find(|&(_, &d)| d != first)
        {
            mismatches.push(Mismatch {
                path: PathBuf::from(path),
                hash_a: first.unwrap_or([0u8; 32]),
                hash_b: other.unwrap_or([0u8; 32]),
            });
        }
    }
    mismatches
}

#[cfg(test)]
mod tests {
    use pkg_build::{BuildOutput, EnvHash, NetMode};
    use pkg_format::{FileEntry, RegularFile};

    use super::*;

    fn minimal_plan() -> BuildPlan {
        BuildPlan {
            source_tree: PathBuf::from("/nonexistent"),
            phases: vec![],
            env: vec![("SOURCE_DATE_EPOCH".into(), "0".into())],
            net: NetMode::None,
            sysroot: None,
            work_dir: None,
        }
    }

    fn output_with(files: Vec<FileEntry>) -> BuildOutput {
        BuildOutput {
            staging: PathBuf::from("/staging"),
            files,
            log: Vec::new(),
            env_hash: EnvHash([0u8; 32]),
        }
    }

    fn reg(path: &str, sha: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o644,
            size: 0,
            sha256: sha.into(),
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    #[test]
    fn rejects_n_below_minimum() {
        let plan = minimal_plan();
        for n in 0..MIN_N_REBUILDS {
            match verify_repro(&plan, n) {
                Err(Error::InsufficientRebuilds { min, got }) => {
                    assert_eq!(min, MIN_N_REBUILDS);
                    assert_eq!(got, n);
                }
                other => panic!("expected InsufficientRebuilds for n={n}, got {other:?}"),
            }
        }
    }

    #[test]
    fn default_equals_min_and_is_three() {
        assert_eq!(DEFAULT_N_REBUILDS, MIN_N_REBUILDS);
        assert_eq!(MIN_N_REBUILDS, 3);
    }

    #[test]
    fn collect_mismatches_identical_outputs_empty() {
        let files = vec![reg("/usr/bin/foo", "aa")];
        let outs = vec![
            output_with(files.clone()),
            output_with(files.clone()),
            output_with(files),
        ];
        assert!(collect_mismatches(&outs).is_empty());
    }

    #[test]
    fn collect_mismatches_content_drift_emits_first_disagreement() {
        let outs = vec![
            output_with(vec![reg("/usr/bin/foo", "aa")]),
            output_with(vec![reg("/usr/bin/foo", "aa")]),
            output_with(vec![reg("/usr/bin/foo", "bb")]),
        ];
        let m = collect_mismatches(&outs);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].path, PathBuf::from("/usr/bin/foo"));
        assert_ne!(m[0].hash_a, m[0].hash_b);
    }

    #[test]
    fn collect_mismatches_missing_path_uses_zero_sentinel() {
        let outs = vec![
            output_with(vec![]),
            output_with(vec![reg("/usr/bin/foo", "aa")]),
            output_with(vec![reg("/usr/bin/foo", "aa")]),
        ];
        let m = collect_mismatches(&outs);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].path, PathBuf::from("/usr/bin/foo"));
        assert_eq!(m[0].hash_a, [0u8; 32], "absent in rebuild 0 -> zero sentinel");
        assert_ne!(m[0].hash_b, [0u8; 32]);
    }

    #[test]
    fn collect_mismatches_sorted_by_path() {
        let outs = vec![
            output_with(vec![reg("/b", "aa"), reg("/a", "aa"), reg("/c", "aa")]),
            output_with(vec![reg("/b", "bb"), reg("/a", "bb"), reg("/c", "bb")]),
            output_with(vec![reg("/b", "cc"), reg("/a", "cc"), reg("/c", "cc")]),
        ];
        let m = collect_mismatches(&outs);
        let paths: Vec<_> = m.iter().map(|x| x.path.to_string_lossy().into_owned()).collect();
        assert_eq!(paths, vec!["/a".to_string(), "/b".to_string(), "/c".to_string()]);
    }
}
