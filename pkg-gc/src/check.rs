use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pkg_format::{FileEntry, Manifest};
use pkg_state::{PackageId, State};

use crate::Scanner;
use crate::elf::{self, ElfDeps};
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

pub fn check_removable(
    state: &State,
    candidate: &PackageId,
) -> Result<(), RemoveBlocker> {
    Scanner::default().check_removable(state, candidate)
}

impl Scanner {
    pub fn check_removable(
        &self,
        state: &State,
        candidate: &PackageId,
    ) -> Result<(), RemoveBlocker> {
        let single: BTreeSet<PackageId> = std::iter::once(candidate.clone()).collect();
        match self.check_removable_set(state, &single).remove(candidate) {
            Some(blocker) => Err(blocker),
            None => Ok(()),
        }
    }

    /// Checks every candidate as if all of `candidates` are removed together:
    /// a DT_NEEDED reference from a package that is itself being removed does
    /// not count as a blocker. Returns the subset that remains blocked, mapped
    /// to the first reason found. Empty map -> all candidates removable.
    pub fn check_removable_set(
        &self,
        state: &State,
        candidates: &BTreeSet<PackageId>,
    ) -> BTreeMap<PackageId, RemoveBlocker> {
        // Scan every retained package's binaries for DT_NEEDED exactly
        // once, rather than re-reading every installed file for every
        // candidate (was O(K*N*F) full ELF reads). The cascade set is
        // constant across the candidate loop, so the index is too:
        // packages being removed in this set never count as blockers, so
        // skip them at build time.
        let binary_scan = self.collect_binary_needs(state, candidates);
        let mut module_scan = LazyScan::default();
        let mut proc_scan = LazyScan::default();
        let mut out = BTreeMap::new();
        for id in candidates {
            let Some(manifest) = state.get(id) else { continue };
            let sonames = sonames_provided(self, manifest);
            // Concrete evidence first. The fail-closed markers below are a
            // fallback for "we could not prove this is unheld", so they must
            // never displace a blocker that can actually name the holder.
            let blocker = self
                .module_blocker(manifest, &mut module_scan)
                .or_else(|| {
                    sonames
                        .as_ref()
                        .ok()
                        .and_then(|s| binary_blocker(s, &binary_scan))
                })
                .or_else(|| self.process_blocker(manifest, &mut proc_scan))
                .or_else(|| scan_gap(&sonames, &binary_scan));
            if let Some(b) = blocker {
                out.insert(id.clone(), b);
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
            for fe in &other_manifest.files {
                let FileEntry::Regular(r) = fe else { continue };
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

    fn module_blocker(
        &self,
        manifest: &Manifest,
        scan: &mut LazyScan<BTreeSet<String>>,
    ) -> Option<RemoveBlocker> {
        let modules: Vec<(String, PathBuf)> = manifest
            .files
            .iter()
            .filter_map(|f| match f {
                FileEntry::Regular(r) if r.path.ends_with(".ko") || r.path.contains(".ko.") => {
                    Path::new(&r.path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(|stem| (sanitize_modname(stem), PathBuf::from(&r.path)))
                }
                _ => None,
            })
            .collect();
        if modules.is_empty() {
            return None;
        }
        let loaded = match scan.get_or_run(|| self.loaded_modules()) {
            Ok(l) => l,
            Err(blocker) => return Some(blocker.clone()),
        };
        for (name, path) in &modules {
            if loaded.contains(name) {
                return Some(RemoveBlocker::KernelModuleHolds {
                    module: name.clone(),
                    path: path.clone(),
                });
            }
        }
        None
    }

    fn walk_proc(&self) -> Result<Vec<proc_maps::ProcEntry>, RemoveBlocker> {
        proc_maps::scan(&self.proc_dir).map_err(|e| RemoveBlocker::ScanUnavailable {
            what: format!("scanning {}: {e}", self.proc_dir.display()),
        })
    }

    fn loaded_modules(&self) -> Result<BTreeSet<String>, RemoveBlocker> {
        proc_modules::loaded(&self.proc_dir)
            .map(BTreeSet::from_iter)
            .map_err(|e| RemoveBlocker::ScanUnavailable {
                what: format!("reading {}: {e}", self.proc_dir.join("modules").display()),
            })
    }

    fn process_blocker(
        &self,
        manifest: &Manifest,
        scan: &mut LazyScan<Vec<proc_maps::ProcEntry>>,
    ) -> Option<RemoveBlocker> {
        let candidate_paths: BTreeSet<PathBuf> = manifest
            .files
            .iter()
            .filter_map(|f| match f {
                FileEntry::Regular(r) => Some(PathBuf::from(&r.path)),
                _ => None,
            })
            .collect();
        if candidate_paths.is_empty() {
            return None;
        }
        let entries = match scan.get_or_run(|| self.walk_proc()) {
            Ok(e) => e,
            Err(blocker) => return Some(blocker.clone()),
        };
        for entry in entries {
            for mapped in &entry.mapped_paths {
                if candidate_paths.contains(mapped) {
                    return Some(RemoveBlocker::RunningProcessHolds {
                        pid: entry.pid,
                        mapped_path: mapped.clone(),
                    });
                }
            }
        }
        None
    }
}

/// A live-kernel-state read shared across one `check_removable_set`. Taken
/// at most once, and only if some candidate gets as far as needing it -- a
/// set settled entirely by DT_NEEDED evidence never touches /proc at all.
struct LazyScan<T>(Option<Result<T, RemoveBlocker>>);

impl<T> Default for LazyScan<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> LazyScan<T> {
    fn get_or_run(
        &mut self,
        take: impl FnOnce() -> Result<T, RemoveBlocker>,
    ) -> &Result<T, RemoveBlocker> {
        self.0.get_or_insert_with(take)
    }
}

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

fn binary_blocker(
    candidate_sonames: &BTreeSet<String>,
    binary_scan: &BinaryScan,
) -> Option<RemoveBlocker> {
    for need in &binary_scan.needs {
        for needed in &need.needed {
            if candidate_sonames.contains(needed.as_str()) {
                return Some(RemoveBlocker::InstalledBinaryNeeds {
                    binary: need.binary.clone(),
                    soname: needed.clone(),
                });
            }
        }
    }
    None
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
    for fe in &manifest.files {
        let FileEntry::Regular(r) = fe else { continue };
        if !is_library_path(&r.path) {
            continue;
        }
        let on_disk = scanner.resolve(Path::new(&r.path));
        match elf::read_deps(&on_disk) {
            Ok(Some(ElfDeps { soname: Some(soname), .. })) => {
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
