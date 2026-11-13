use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_format::Manifest;
use pkg_state::{PackageId, State};

use crate::Scanner;
use crate::elf;
use crate::proc_maps;
use crate::proc_modules;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoveBlocker {
    InstalledBinaryNeeds {
        /// The other-package binary that DT_NEEDs candidate's library.
        binary: PathBuf,
        /// The soname provided by candidate that the binary still needs.
        soname: String,
    },
    RunningProcessHolds {
        pid: i32,
        mapped_path: PathBuf,
    },
    KernelModuleHolds {
        module: String,
        /// The `.ko` file in the candidate that carries this module.
        /// Callers that know the transaction shape need it to tell a
        /// module whose file is being *replaced* (upgrade in place --
        /// the path survives) from one whose file is being taken away.
        path: PathBuf,
    },
    /// A required /proc safety scan could not be performed for a reason
    /// other than the path being absent (e.g. /proc unreadable). Fail
    /// closed: refuse the removal rather than treat an unverifiable live
    /// state as "nothing holds this".
    ScanUnavailable {
        what: String,
    },
}

impl std::fmt::Display for RemoveBlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoveBlocker::InstalledBinaryNeeds { binary, soname } => write!(
                f,
                "{} still requires '{}'",
                binary.display(),
                soname
            ),
            RemoveBlocker::RunningProcessHolds { pid, mapped_path } => write!(
                f,
                "pid {} maps {}",
                pid,
                mapped_path.display()
            ),
            RemoveBlocker::KernelModuleHolds { module, .. } => {
                write!(f, "kernel module '{}' is loaded", module)
            }
            RemoveBlocker::ScanUnavailable { what } => {
                write!(f, "safety scan unavailable: {}", what)
            }
        }
    }
}

impl Scanner {
    pub fn check_removable(
        &self,
        state: &State,
        candidate: &PackageId,
    ) -> Result<(), RemoveBlocker> {
        let single: BTreeSet<PackageId> = std::iter::once(candidate.clone()).collect();
        match self.check_removable_set(state, &single).remove(candidate) {
            Some(reasons) => Err(reasons.into_iter().next().expect("a blocked entry is never empty")),
            None => Ok(()),
        }
    }

    /// Checks every candidate as if all of `candidates` are removed together:
    /// a DT_NEEDED reference from a package that is itself being removed does
    /// not count as a blocker. Returns the subset that remains blocked, mapped
    /// to EVERY reason found (never empty): a caller that forgives some kinds
    /// of reason must still see the rest. Concrete reasons come first, a
    /// failed scan after them. Empty map -> all candidates removable.
    pub fn check_removable_set(
        &self,
        state: &State,
        candidates: &BTreeSet<PackageId>,
    ) -> BTreeMap<PackageId, Vec<RemoveBlocker>> {
        self.check_removable_set_keeping(state, candidates, &|_, _| false)
    }

    /// [`Self::check_removable_set`] for a transaction that goes on
    /// supplying some of what the candidates provide: an upgrade's new side
    /// ships the same soname as its old one. `survives(candidate, soname)`
    /// says the transaction still supplies `soname` once `candidate` is
    /// gone, so no binary can be left needing it, and it raises neither an
    /// `InstalledBinaryNeeds` nor, through a gap in the DT_NEEDED index, a
    /// `ScanUnavailable`. When no candidate has a soname left to lose, the
    /// DT_NEEDED walk over every retained package's ELFs -- the dearest
    /// part of the scan -- is not made at all. The /proc and module scans
    /// are unaffected.
    pub fn check_removable_set_keeping(
        &self,
        state: &State,
        candidates: &BTreeSet<PackageId>,
        survives: &dyn Fn(&PackageId, &str) -> bool,
    ) -> BTreeMap<PackageId, Vec<RemoveBlocker>> {
        let lost: Vec<(&PackageId, &Manifest, Sonames)> = candidates
            .iter()
            .filter_map(|id| state.get(id).map(|m| (id, m)))
            .map(|(id, m)| {
                let sonames = sonames_provided(self, m)
                    .map(|s| s.into_iter().filter(|soname| !survives(id, soname)).collect());
                (id, m, sonames)
            })
            .collect();
        let binary_scan = if lost.iter().any(|(_, _, s)| s.as_ref().is_ok_and(|s| !s.is_empty())) {
            self.collect_binary_needs(state, candidates)
        } else {
            BinaryScan::default()
        };
        let mut module_scan = None;
        let mut proc_scan = None;
        let mut out = BTreeMap::new();
        for (id, manifest, sonames) in lost {
            let mut reasons = self.module_blockers(manifest, &mut module_scan);
            if let Ok(s) = &sonames {
                reasons.extend(binary_blockers(s, &binary_scan));
            }
            reasons.extend(self.process_blockers(manifest, &mut proc_scan));
            reasons.extend(scan_gap(&sonames, &binary_scan));
            // Concrete evidence first, so a caller showing one reason names a
            // holder; a failed scan still rides along and is never dropped.
            reasons.sort_by_key(|r| matches!(r, RemoveBlocker::ScanUnavailable { .. }));
            reasons.dedup();
            if !reasons.is_empty() {
                out.insert(id.clone(), reasons);
            }
        }
        out
    }

    /// One pass over every retained package's regular files, collecting
    /// each binary's DT_NEEDED list. Packages in `candidates` (the set
    /// being removed together) are excluded: a DT_NEEDED from a package
    /// that is itself leaving does not block removal. Built once per
    /// `check_removable_set` and shared across candidates.
    fn collect_binary_needs(
        &self,
        state: &State,
        candidates: &BTreeSet<PackageId>,
    ) -> BinaryScan {
        let mut scan = BinaryScan::default();
        for (other_id, other_manifest) in state.list() {
            if candidates.contains(other_id) {
                continue;
            }
            for r in crate::regular_files(other_manifest) {
                let on_disk = self.resolve(Path::new(&r.path));
                let deps = match elf::read_deps(&on_disk) {
                    Ok(Some(d)) => d,
                    Ok(None) => continue,
                    // Not "this binary needs nothing" -- we do not know what
                    // it needs. Record the gap and keep scanning, so a
                    // concrete blocker elsewhere still wins over the
                    // fail-closed one.
                    Err(e) => {
                        scan.incomplete.get_or_insert(RemoveBlocker::ScanUnavailable {
                            what: e.to_string(),
                        });
                        continue;
                    }
                };
                if !deps.needed.is_empty() {
                    scan.needs.push(BinaryNeed {
                        binary: PathBuf::from(&r.path),
                        needed: deps.needed,
                    });
                }
            }
        }
        scan
    }

    fn module_blockers(
        &self,
        manifest: &Manifest,
        scan: &mut LazyScan<BTreeSet<String>>,
    ) -> Vec<RemoveBlocker> {
        let modules: Vec<(String, PathBuf)> = crate::regular_files(manifest)
            .filter(|r| r.path.ends_with(".ko") || r.path.contains(".ko."))
            .filter_map(|r| {
                Path::new(&r.path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(|stem| (sanitize_modname(stem), PathBuf::from(&r.path)))
            })
            .collect();
        if modules.is_empty() {
            return Vec::new();
        }
        let loaded = match scan.get_or_insert_with(|| self.loaded_modules()) {
            Ok(l) => l,
            Err(blocker) => return vec![blocker.clone()],
        };
        modules
            .into_iter()
            .filter(|(name, _)| loaded.contains(name))
            .map(|(module, path)| RemoveBlocker::KernelModuleHolds { module, path })
            .collect()
    }

    fn walk_proc(&self) -> Result<Vec<proc_maps::ProcEntry>, RemoveBlocker> {
        proc_maps::scan(&self.proc_dir).map_err(|e| RemoveBlocker::ScanUnavailable {
            what: format!("scanning {}: {e}", self.proc_dir.display()),
        })
    }

    fn loaded_modules(&self) -> Result<BTreeSet<String>, RemoveBlocker> {
        proc_modules::loaded(&self.proc_dir)
            .map_err(|e| RemoveBlocker::ScanUnavailable {
                what: format!("reading {}: {e}", self.proc_dir.join("modules").display()),
            })
    }

    /// One holder per mapped path: forgiveness is decided per path.
    fn process_blockers(
        &self,
        manifest: &Manifest,
        scan: &mut LazyScan<Vec<proc_maps::ProcEntry>>,
    ) -> Vec<RemoveBlocker> {
        let candidate_paths: BTreeSet<PathBuf> =
            crate::regular_files(manifest).map(|r| PathBuf::from(&r.path)).collect();
        if candidate_paths.is_empty() {
            return Vec::new();
        }
        let entries = match scan.get_or_insert_with(|| self.walk_proc()) {
            Ok(e) => e,
            Err(blocker) => return vec![blocker.clone()],
        };
        let mut held: BTreeMap<&PathBuf, i32> = BTreeMap::new();
        for entry in entries {
            for mapped in entry.mapped_paths.iter().filter(|m| candidate_paths.contains(*m)) {
                held.entry(mapped).or_insert(entry.pid);
            }
        }
        held.into_iter()
            .map(|(mapped_path, pid)| RemoveBlocker::RunningProcessHolds { pid, mapped_path: mapped_path.clone() })
            .collect()
    }
}

/// The sonames a candidate takes away with it, or why they could not be read.
type Sonames = Result<BTreeSet<String>, RemoveBlocker>;

/// A live-kernel-state read shared across one `check_removable_set`. Taken
/// at most once, and only if some candidate ships a file it can answer for.
type LazyScan<T> = Option<Result<T, RemoveBlocker>>;

/// One retained-package binary and the sonames it DT_NEEDs. Collected
/// once per `check_removable_set` so the candidate loop does not re-read
/// every installed ELF.
struct BinaryNeed {
    binary: PathBuf,
    needed: Vec<String>,
}

/// The DT_NEEDED index over every retained package, plus whether building
/// it hit an unreadable or malformed ELF -- in which case `needs` is a
/// partial view and "no entry matched" proves nothing.
#[derive(Default)]
struct BinaryScan {
    needs: Vec<BinaryNeed>,
    incomplete: Option<RemoveBlocker>,
}

/// One needing binary per soname: forgiveness is decided per soname.
fn binary_blockers(candidate_sonames: &BTreeSet<String>, binary_scan: &BinaryScan) -> Vec<RemoveBlocker> {
    let mut by_soname: BTreeMap<&str, &PathBuf> = BTreeMap::new();
    for need in &binary_scan.needs {
        for needed in need.needed.iter().filter(|n| candidate_sonames.contains(n.as_str())) {
            by_soname.entry(needed.as_str()).or_insert(&need.binary);
        }
    }
    by_soname
        .into_iter()
        .map(|(soname, binary)| RemoveBlocker::InstalledBinaryNeeds { binary: binary.clone(), soname: soname.to_string() })
        .collect()
}

/// The fail-closed fallback: nothing concrete holds the candidate, but was
/// the question actually answerable? An unreadable candidate library means
/// an unknown soname; an incomplete DT_NEEDED index means "no match" is not
/// the same as "no need". A candidate providing no sonames at all is
/// unaffected by a gap in that index -- nothing can DT_NEED it.
fn scan_gap(
    sonames: &Result<BTreeSet<String>, RemoveBlocker>,
    binary_scan: &BinaryScan,
) -> Option<RemoveBlocker> {
    match sonames {
        Err(blocker) => Some(blocker.clone()),
        Ok(s) if s.is_empty() => None,
        Ok(_) => binary_scan.incomplete.clone(),
    }
}

/// Sonames the candidate provides. Errors with `ScanUnavailable` rather
/// than under-reporting: a soname missed here is a soname `binary_blocker`
/// can never match, which reads as "nothing needs this."
fn sonames_provided(
    scanner: &Scanner,
    manifest: &Manifest,
) -> Result<BTreeSet<String>, RemoveBlocker> {
    let mut out = BTreeSet::new();
    for r in crate::regular_files(manifest).filter(|r| is_library_path(&r.path)) {
        let on_disk = scanner.resolve(Path::new(&r.path));
        match elf::read_deps(&on_disk) {
            Ok(Some(elf_read::DynInfo { soname: Some(soname), .. })) => {
                out.insert(soname);
            }
            Ok(_) => continue,
            Err(e) => {
                return Err(RemoveBlocker::ScanUnavailable { what: e.to_string() });
            }
        }
    }
    Ok(out)
}

fn is_library_path(path: &str) -> bool {
    path.ends_with(".so") || path.contains(".so.")
}

fn sanitize_modname(stem: &str) -> String {
    // Path::file_stem already removed any compression suffix (.gz/.xz/.zst).
    // For uncompressed "foo.ko" the stem is "foo"; for "foo.ko.zst" the stem
    // is "foo.ko", so a single trailing ".ko" is the only thing left to drop.
    let trimmed = stem.strip_suffix(".ko").unwrap_or(stem);
    trimmed.replace('-', "_")
}
