use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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

/// Run `plan` N times with distinct staging dirs and compare the outputs;
/// `files_hash` is the pre-filter, per-file digests itemise drift sorted by
/// path, and a path absent from a rebuild reports `[0u8; 32]`. Every rebuild
/// reuses `plan.source_tree` and `plan.work_dir`, so a build that mutates
/// either needs a fresh copy per rebuild from the caller.
pub fn verify_repro(plan: &BuildPlan, n_rebuilds: u32) -> Result<ReproReport, Error> {
    verify_with(plan, n_rebuilds, |p, staging| run(p.clone(), staging))
}

fn verify_with<F>(plan: &BuildPlan, n_rebuilds: u32, mut build: F) -> Result<ReproReport, Error>
where
    F: FnMut(&BuildPlan, &Path) -> Result<BuildOutput, pkg_build::Error>,
{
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
        scratch.push(td);
        match build(plan, &staging) {
            Ok(out) => outputs.push(out),
            Err(source) => {
                return Err(Error::BuildFailed {
                    rebuild_index: i,
                    source,
                    kept_trees: keep_all(scratch),
                });
            }
        }
    }

    let canon = outputs[0].files_hash();
    if outputs.iter().all(|o| o.files_hash() == canon) {
        return Ok(ReproReport {
            deterministic: true,
            mismatches: Vec::new(),
            kept_trees: Vec::new(),
        });
    }

    Ok(ReproReport {
        deterministic: false,
        mismatches: collect_mismatches(&outputs),
        kept_trees: keep_all(scratch),
    })
}

fn keep_all(scratch: Vec<tempfile::TempDir>) -> Vec<PathBuf> {
    scratch.into_iter().map(tempfile::TempDir::keep).collect()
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
    use pkg_format::{FileEntry, RegularFile, SymlinkEntry};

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
    fn collect_mismatches_absent_in_later_rebuild_uses_zero_sentinel() {
        let foo = reg("/usr/bin/foo", "aa");
        let outs = vec![
            output_with(vec![foo.clone()]),
            output_with(vec![foo.clone()]),
            output_with(vec![]),
        ];
        let m = collect_mismatches(&outs);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].hash_a, entry_digest(&foo));
        assert_eq!(m[0].hash_b, [0u8; 32], "absent in rebuild 2 -> zero sentinel");
    }

    #[test]
    fn collect_mismatches_variant_change_is_drift() {
        let file = reg("/usr/lib/libfoo.so", "aa");
        let link = FileEntry::Symlink(SymlinkEntry {
            path: "/usr/lib/libfoo.so".into(),
            target: "libfoo.so.1".into(),
            uid: 0,
            gid: 0,
        });
        let outs = vec![
            output_with(vec![file.clone()]),
            output_with(vec![link.clone()]),
            output_with(vec![file.clone()]),
        ];
        let m = collect_mismatches(&outs);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].hash_a, entry_digest(&file));
        assert_eq!(m[0].hash_b, entry_digest(&link));
    }

    #[test]
    fn collect_mismatches_reports_the_drifting_rebuild_digest() {
        let good = reg("/usr/bin/foo", "aa");
        let bad = reg("/usr/bin/foo", "bb");
        let outs = vec![
            output_with(vec![good.clone()]),
            output_with(vec![good.clone()]),
            output_with(vec![bad.clone()]),
        ];
        let m = collect_mismatches(&outs);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].hash_a, entry_digest(&good));
        assert_eq!(m[0].hash_b, entry_digest(&bad));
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

    fn remove_all(trees: &[PathBuf]) {
        for t in trees {
            std::fs::remove_dir_all(t).unwrap();
        }
    }

    #[test]
    fn deterministic_run_deletes_every_tree() {
        let mut seen = Vec::new();
        let report = verify_with(&minimal_plan(), MIN_N_REBUILDS, |_, staging| {
            seen.push(staging.parent().unwrap().to_path_buf());
            assert!(staging.is_dir());
            Ok(output_with(vec![reg("/usr/bin/foo", "aa")]))
        })
        .unwrap();
        assert!(report.deterministic);
        assert!(report.kept_trees.is_empty());
        assert_eq!(seen.len(), MIN_N_REBUILDS as usize);
        for t in &seen {
            assert!(!t.exists(), "{t:?} should be deleted");
        }
    }

    #[test]
    fn nondeterministic_run_keeps_every_tree() {
        let mut seen = Vec::new();
        let mut i = 0;
        let report = verify_with(&minimal_plan(), MIN_N_REBUILDS, |_, staging| {
            seen.push(staging.parent().unwrap().to_path_buf());
            i += 1;
            for t in &seen {
                assert!(t.is_dir(), "earlier tree {t:?} must survive later rebuilds");
            }
            Ok(output_with(vec![reg("/usr/bin/foo", &format!("{i:02}"))]))
        })
        .unwrap();
        assert!(!report.deterministic);
        assert_eq!(report.kept_trees, seen);
        assert_eq!(report.kept_trees.len(), MIN_N_REBUILDS as usize);
        for t in &report.kept_trees {
            assert!(t.join("staging").is_dir(), "{t:?} should be kept");
        }
        remove_all(&report.kept_trees);
    }

    #[test]
    fn build_failure_keeps_trees_created_so_far() {
        let mut seen = Vec::new();
        let result = verify_with(&minimal_plan(), MIN_N_REBUILDS, |_, staging| {
            seen.push(staging.parent().unwrap().to_path_buf());
            if seen.len() == 2 {
                Err(pkg_build::Error::EmptyPhases)
            } else {
                Ok(output_with(vec![]))
            }
        });
        match result {
            Err(Error::BuildFailed {
                rebuild_index,
                kept_trees,
                ..
            }) => {
                assert_eq!(rebuild_index, 1);
                assert_eq!(kept_trees, seen);
                for t in &kept_trees {
                    assert!(t.join("staging").is_dir(), "{t:?} should be kept");
                }
                remove_all(&kept_trees);
            }
            other => panic!("expected BuildFailed(1, ..), got {other:?}"),
        }
    }
}
