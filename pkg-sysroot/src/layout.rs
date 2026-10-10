//! The one walker of a stage repo's
//! `pkgs/<name>/<subpkg...>/<v>/<r>/<arch>/pkg-meta` tree. Expansion and
//! assembly both read it, so they agree on which directories are builds,
//! how builds order, and which repo owns a name.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use crate::Error;

pub(crate) type Nvr = (String, u32);

/// One `<version>/<release>/<arch>/pkg-meta` under a subpackage leaf.
#[derive(Debug, Clone)]
pub(crate) struct Build {
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub pkg_meta: PathBuf,
}

impl Build {
    pub fn is(&self, nvr: &Nvr) -> bool {
        self.version == nvr.0 && self.release == nvr.1
    }

    pub fn nvr(&self) -> Nvr {
        (self.version.clone(), self.release)
    }
}

/// N-V-R by rpmvercmp (a path sort would put release 9 above 11 and 1.0~rc1
/// above 1.0), then arch.
pub(crate) fn build_cmp(a: &Build, b: &Build) -> Ordering {
    pkg_resolve::cmp_nvr(&a.version, u64::from(a.release), &b.version, u64::from(b.release))
        .then_with(|| a.arch.cmp(&b.arch))
}

/// `name/subpkg` split and checked the way assembly accepts it: a safe name
/// and a subpkg of safe segments.
pub(crate) fn split_spec(spec: &str) -> Result<(&str, &str), Error> {
    match spec.split_once('/') {
        Some((name, subpkg))
            if repo_layout::is_safe_path_component(name)
                && subpkg.split('/').all(repo_layout::is_safe_path_component) =>
        {
            Ok((name, subpkg))
        }
        _ => Err(Error::InvalidSpec(spec.to_string())),
    }
}

fn read_dir(dir: &Path) -> Result<std::fs::ReadDir, Error> {
    std::fs::read_dir(dir).map_err(|source| Error::Read { path: dir.to_path_buf(), source })
}

fn is_dir(e: &std::fs::DirEntry) -> bool {
    e.file_type().map(|t| t.is_dir()).unwrap_or(false)
}

/// Every build under a subpackage leaf. A release dir that is not a u32, or
/// a version or arch dir that is not UTF-8, holds no build.
pub(crate) fn leaf_builds(leaf: &Path) -> Result<Vec<Build>, Error> {
    let mut out = Vec::new();
    for v in read_dir(leaf)?.flatten() {
        let Some(version) = v.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_dir(&v) {
            continue;
        }
        for r in read_dir(&v.path())?.flatten() {
            let Some(release) = r.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if !is_dir(&r) {
                continue;
            }
            for a in read_dir(&r.path())?.flatten() {
                let Some(arch) = a.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let pkg_meta = a.path().join("pkg-meta");
                if is_dir(&a) && pkg_meta.is_file() {
                    out.push(Build { version: version.clone(), release, arch, pkg_meta });
                }
            }
        }
    }
    Ok(out)
}

/// A subpackage leaf: its logical (decoded) name and its builds.
#[derive(Debug)]
pub(crate) struct Leaf {
    pub logical: String,
    pub builds: Vec<Build>,
}

/// Every subpackage leaf of one name in one repo, sorted by logical name.
#[derive(Debug, Default)]
pub(crate) struct NameIndex {
    pub leaves: Vec<Leaf>,
    /// Leaf dirs whose on-disk name does not decode, with the reason.
    pub undecodable: Vec<(PathBuf, String)>,
}

impl NameIndex {
    pub fn load(repo: &Path, name: &str) -> Result<Self, Error> {
        if !repo_layout::is_safe_path_component(name) {
            return Err(Error::InvalidSpec(name.to_string()));
        }
        let base = repo.join("pkgs").join(name);
        let mut index = NameIndex::default();
        if base.is_dir() {
            index.collect(&base, &base)?;
        }
        index.leaves.sort_by(|a, b| a.logical.cmp(&b.logical));
        Ok(index)
    }

    /// A leaf directly holds the `<v>/<r>/<arch>/pkg-meta` layout; anything
    /// else is a namespace dir (`lang/`).
    fn collect(&mut self, base: &Path, dir: &Path) -> Result<(), Error> {
        if has_pkg_meta_layout(dir) {
            let Ok(rel) = dir.strip_prefix(base) else {
                return Ok(());
            };
            let encoded: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
            match repo_layout::decode_subpkg_path(&encoded.join("/")) {
                Ok(logical) => self.leaves.push(Leaf { logical, builds: leaf_builds(dir)? }),
                Err(e) => self.undecodable.push((dir.to_path_buf(), e)),
            }
            return Ok(());
        }
        for entry in read_dir(dir)? {
            let entry = entry?;
            if is_dir(&entry) {
                self.collect(base, &entry.path())?;
            }
        }
        Ok(())
    }

    pub fn builds(&self) -> impl Iterator<Item = &Build> {
        self.leaves.iter().flat_map(|l| l.builds.iter())
    }

    /// The build this repo stages for the name: `pin` when some leaf has it,
    /// else (unpinned) the newest. `None` means the repo does not carry the
    /// name (at that pin), so a chain falls through it.
    pub fn select(&self, pin: Option<&Nvr>) -> Option<Nvr> {
        match pin {
            Some(p) => self.builds().any(|b| b.is(p)).then(|| p.clone()),
            None => self.builds().max_by(|a, b| build_cmp(a, b)).map(Build::nvr),
        }
    }
}

fn has_pkg_meta_layout(dir: &Path) -> bool {
    let Ok(versions) = std::fs::read_dir(dir) else {
        return false;
    };
    for v in versions.flatten().filter(is_dir) {
        let Ok(releases) = std::fs::read_dir(v.path()) else {
            continue;
        };
        for r in releases.flatten().filter(is_dir) {
            let Ok(arches) = std::fs::read_dir(r.path()) else {
                continue;
            };
            if arches.flatten().any(|a| a.path().join("pkg-meta").is_file()) {
                return true;
            }
        }
    }
    false
}

/// The repo a chain stages `name` from, its index, and the build it stages.
pub(crate) struct Owner<'r> {
    pub repo: &'r Path,
    pub index: NameIndex,
    pub build: Nvr,
}

/// Name-level shadowing: the first repo carrying `name` at `pin` owns every
/// subpackage of it. Under `soft`, a pin no repo carries falls back to the
/// newest build in the first repo carrying the name at all -- chain-level,
/// so a higher build never shadows a present named one.
pub(crate) fn owner<'r>(repos: &[&'r Path], name: &str, pin: Option<&Nvr>, soft: bool) -> Result<Option<Owner<'r>>, Error> {
    let mut walked = Vec::with_capacity(repos.len());
    for repo in repos {
        let index = NameIndex::load(repo, name)?;
        if let Some(build) = index.select(pin) {
            return Ok(Some(Owner { repo, index, build }));
        }
        walked.push((*repo, index));
    }
    if soft && pin.is_some() {
        for (repo, index) in walked {
            if let Some(build) = index.select(None) {
                return Ok(Some(Owner { repo, index, build }));
            }
        }
    }
    Ok(None)
}
