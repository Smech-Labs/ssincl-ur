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
            RemoveBlocker::KernelModuleHolds { module } => {
                write!(f, "kernel module '{}' is loaded", module)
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
        let mut out = BTreeMap::new();
        for id in candidates {
            let Some(manifest) = state.get(id) else { continue };
            let blocker = match self.module_blocker(manifest) {
                Ok(Some(b)) => Some(b),
                Ok(None) => match self.binary_blocker(state, id, manifest, candidates) {
                    Ok(Some(b)) => Some(b),
                    Ok(None) => match self.process_blocker(manifest) {
                        Ok(Some(b)) => Some(b),
                        Ok(None) => None,
                        Err(e) => Some(e),
                    },
                    Err(e) => Some(e),
                },
                Err(e) => Some(e),
            };
            if let Some(b) = blocker {
                out.insert(id.clone(), b);
            }
        }
        out
    }

    fn module_blocker(&self, manifest: &Manifest) -> Result<Option<RemoveBlocker>, RemoveBlocker> {
        let module_basenames: Vec<String> = manifest
            .files
            .iter()
            .filter_map(|f| match f {
                FileEntry::Regular(r) if r.path.ends_with(".ko") || r.path.contains(".ko.") => {
                    Path::new(&r.path)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(|s| sanitize_modname(s))
                }
                _ => None,
            })
            .collect();
        if module_basenames.is_empty() {
            return Ok(None);
        }
        let loaded = proc_modules::loaded(&self.proc_dir).unwrap_or_default();
        for name in &module_basenames {
            if loaded.iter().any(|m| m == name) {
                return Ok(Some(RemoveBlocker::KernelModuleHolds { module: name.clone() }));
            }
        }
        Ok(None)
    }

    fn binary_blocker(
        &self,
        state: &State,
        candidate: &PackageId,
        manifest: &Manifest,
        cascade: &BTreeSet<PackageId>,
    ) -> Result<Option<RemoveBlocker>, RemoveBlocker> {
        let candidate_sonames = sonames_provided(self, manifest);
        if candidate_sonames.is_empty() {
            return Ok(None);
        }
        for (other_id, other_manifest) in state.list() {
            if other_id == candidate {
                continue;
            }
            if cascade.contains(other_id) {
                continue;
            }
            for fe in &other_manifest.files {
                let FileEntry::Regular(r) = fe else { continue };
                let on_disk = self.resolve(Path::new(&r.path));
                let deps = match elf::read_deps(&on_disk) {
                    Ok(Some(d)) => d,
                    _ => continue,
                };
                for needed in &deps.needed {
                    if candidate_sonames.contains(needed.as_str()) {
                        return Ok(Some(RemoveBlocker::InstalledBinaryNeeds {
                            binary: PathBuf::from(&r.path),
                            soname: needed.clone(),
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    fn process_blocker(
        &self,
        manifest: &Manifest,
    ) -> Result<Option<RemoveBlocker>, RemoveBlocker> {
        let candidate_paths: BTreeSet<PathBuf> = manifest
            .files
            .iter()
            .filter_map(|f| match f {
                FileEntry::Regular(r) => Some(PathBuf::from(&r.path)),
                _ => None,
            })
            .collect();
        if candidate_paths.is_empty() {
            return Ok(None);
        }
        let entries = proc_maps::scan(&self.proc_dir).unwrap_or_default();
        for entry in entries {
            for mapped in &entry.mapped_paths {
                if candidate_paths.contains(mapped) {
                    return Ok(Some(RemoveBlocker::RunningProcessHolds {
                        pid: entry.pid,
                        mapped_path: mapped.clone(),
                    }));
                }
            }
        }
        Ok(None)
    }
}

fn sonames_provided(scanner: &Scanner, manifest: &Manifest) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for fe in &manifest.files {
        let FileEntry::Regular(r) = fe else { continue };
        if !is_library_path(&r.path) {
            continue;
        }
        let on_disk = scanner.resolve(Path::new(&r.path));
        let Ok(Some(ElfDeps { soname: Some(soname), .. })) = elf::read_deps(&on_disk) else {
            continue;
        };
        out.insert(soname);
    }
    out
}

fn is_library_path(path: &str) -> bool {
    let lower = path;
    lower.contains(".so") && (lower.ends_with(".so") || lower.contains(".so."))
}

fn sanitize_modname(stem: &str) -> String {
    // Path::file_stem already removed any compression suffix (.gz/.xz/.zst).
    // For uncompressed "foo.ko" the stem is "foo"; for "foo.ko.zst" the stem
    // is "foo.ko", so a single trailing ".ko" is the only thing left to drop.
    let trimmed = stem.strip_suffix(".ko").unwrap_or(stem);
    trimmed.replace('-', "_")
}
