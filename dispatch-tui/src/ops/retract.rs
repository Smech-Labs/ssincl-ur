//! Retracting one build: the preflight repo-server's retract_package_nvra does not do.

use crate::client::Snapshot;
use crate::error::Error;
use crate::ops::topology::Topology;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const ARCHIVE: &str = "metadata/archive.json";
const TARGETS: &str = "metadata/targets.json";
const CURRENT: &str = "metadata/current.json";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nvra {
    pub name: String,
    pub version: String,
    pub release: u64,
    pub arch: String,
}

impl Nvra {
    /// `pkgs/<name>/<subpkg>/<version>/<release>/<arch>/pkg-meta`. A subpkg
    /// can span segments, so the coordinate is read from both ends.
    pub fn from_key(key: &str) -> Option<Nvra> {
        let parts = segments(key)?;
        let n = parts.len();
        Some(Nvra {
            name: parts[0].to_string(),
            version: parts[n - 3].to_string(),
            release: parts[n - 2].parse().ok()?,
            arch: parts[n - 1].to_string(),
        })
    }
}

impl std::fmt::Display for Nvra {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}-{}-{}.{}",
            self.name, self.version, self.release, self.arch
        )
    }
}

fn segments(key: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = key
        .strip_prefix("pkgs/")?
        .strip_suffix("/pkg-meta")?
        .split('/')
        .collect();
    (parts.len() >= 5).then_some(parts)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subpkg {
    pub key: String,
    pub on_disk: bool,
    /// Pinned by `targets.json`: part of the current set, not superseded.
    pub current: bool,
    /// Listed in `archive.json`, the only place repo-server's retract
    /// matches a key.
    pub archived: bool,
    /// Marked evicted in `archive.json`: the pkg-meta stays, the payload is
    /// gone or going.
    pub evicted: bool,
}

impl Subpkg {
    pub fn name(&self) -> String {
        segments(&self.key)
            .map(|p| p[1..p.len() - 3].join("/"))
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub nvra: Nvra,
    pub subpkgs: Vec<Subpkg>,
}

impl Build {
    pub fn on_disk(&self) -> usize {
        self.subpkgs.iter().filter(|s| s.on_disk).count()
    }

    pub fn current(&self) -> usize {
        self.subpkgs.iter().filter(|s| s.current).count()
    }
}

/// Every build of `name` the repo's metadata names, with each subpackage's
/// state on disk.
pub fn lookup(root: &Path, name: &str) -> Result<Vec<Build>, Error> {
    let archive = pkg_meta_keys(&root.join(ARCHIVE), &["targets"])?;
    let evicted = evicted_keys(root)?;
    // Judged by the file, not an empty result: a genuinely empty current set is not a pre-split repo.
    let current_path = root.join(CURRENT);
    let current = if current_path.exists() {
        pkg_meta_keys(&current_path, &["targets"])?
    } else {
        pkg_meta_keys(&root.join(TARGETS), &["signed", "targets"])?
    };
    let mut builds: BTreeMap<Nvra, Vec<Subpkg>> = BTreeMap::new();
    for key in archive.union(&current) {
        let Some(nvra) = Nvra::from_key(key) else {
            continue;
        };
        if nvra.name != name {
            continue;
        }
        builds.entry(nvra).or_default().push(Subpkg {
            key: key.clone(),
            on_disk: root.join(key).exists(),
            current: current.contains(key),
            archived: archive.contains(key),
            evicted: evicted.contains(key),
        });
    }
    Ok(builds
        .into_iter()
        .map(|(nvra, subpkgs)| Build { nvra, subpkgs })
        .collect())
}

pub(crate) fn pkg_meta_keys(path: &Path, at: &[&str]) -> Result<BTreeSet<String>, Error> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(Error::io(path, e)),
    };
    let doc: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Wire(format!("{}: {e}", path.display())))?;
    let mut v = &doc;
    for k in at {
        v = &v[*k];
    }
    Ok(v.as_object()
        .map(|o| {
            o.keys()
                .filter(|k| segments(k).is_some())
                .cloned()
                .collect()
        })
        .unwrap_or_default())
}

/// The `archive.json` keys whose target carries `custom.evicted`.
pub(crate) fn evicted_keys(root: &Path) -> Result<BTreeSet<String>, Error> {
    let path = root.join(ARCHIVE);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(Error::io(&path, e)),
    };
    let doc: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Wire(format!("{}: {e}", path.display())))?;
    let at = format!("/custom/{}", repo_layout::TARGET_CUSTOM_EVICTED);
    Ok(doc["targets"]
        .as_object()
        .map(|o| {
            o.iter()
                .filter(|(_, t)| t.pointer(&at).is_some())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default())
}

/// The builds behind a verify report's missing keys, one per repo and
/// coordinate.
pub fn missing_builds<'a>(
    missing: impl Iterator<Item = (&'a str, &'a str)>,
) -> Vec<(String, Nvra)> {
    missing
        .filter_map(|(repo, key)| Nvra::from_key(key).map(|n| (repo.to_string(), n)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Only a build with no pkg-meta left on disk: the verify-driven case,
    /// where nothing that still installs is taken along with it.
    Missing,
    /// The whole build, including subpackages still on disk.
    Whole,
}

/// A retraction that has passed preflight and has not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub repo: String,
    pub root: PathBuf,
    pub seed_path: PathBuf,
    pub build: Build,
    pub scope: Scope,
    pub notes: Vec<String>,
}

/// Everything that must hold before a build is retracted. Each refusal
/// names what to do instead.
pub fn plan(
    topo: &Topology,
    snap: &Snapshot,
    repo: &str,
    nvra: &Nvra,
    scope: Scope,
) -> Result<Plan, Error> {
    let Some(t) = topo.get(repo) else {
        let known: Vec<&str> = topo.stage_repos.iter().map(|r| r.name.as_str()).collect();
        return Err(Error::refused(format!(
            "{repo} is not in the topology. Known repos: {}",
            known.join(", ")
        )));
    };
    if t.url.is_some() {
        return Err(Error::refused(format!(
            "{repo} is a federated mirror. Its metadata is signed upstream and \
             a mirror holds no key to re-sign it with; retract at the source."
        )));
    }
    let seed_path = seed_path(snap, repo)?;

    let build = lookup(&t.root, &nvra.name)?
        .into_iter()
        .find(|b| &b.nvra == nvra)
        .ok_or_else(|| {
            Error::refused(format!(
                "{repo} names no {nvra} in archive.json or targets.json: already \
                 retracted, or never published. `dispatch-tui retract {repo} {}` \
                 lists what it does name.",
                nvra.name
            ))
        })?;
    let unarchived: Vec<String> = build
        .subpkgs
        .iter()
        .filter(|s| !s.archived)
        .map(Subpkg::name)
        .collect();
    if !unarchived.is_empty() {
        return Err(Error::refused(format!(
            "{repo} has no archive.json entry for {nvra} ({}). The repo predates \
             the current/archive split, and a retraction matches archive.json \
             only, so it would refuse after this plan. The one-time migration \
             for {} has been retired; this repo needs it by hand.",
            unarchived.join(", "),
            t.root.display()
        )));
    }
    let present: Vec<String> = build
        .subpkgs
        .iter()
        .filter(|s| s.on_disk)
        .map(Subpkg::name)
        .collect();
    if scope == Scope::Missing && !present.is_empty() {
        return Err(Error::refused(format!(
            "{nvra} still has pkg-meta on disk for {}, and a retraction removes \
             every subpackage of a build. If the whole build should go, retract \
             it by hand: `dispatch-tui retract {repo} {} {}-{} {}`.",
            present.join(", "),
            nvra.name,
            nvra.version,
            nvra.release,
            nvra.arch
        )));
    }

    let meta = t.root.join("metadata");
    enrolled(&meta, &signer(&seed_path)?)?;

    let mut notes = vec![format!(
        "drops {} pkg-meta key(s) ({}) from archive.json, and re-signs targets, \
         snapshot and timestamp with {}",
        build.subpkgs.len(),
        build
            .subpkgs
            .iter()
            .map(Subpkg::name)
            .collect::<Vec<_>>()
            .join(", "),
        seed_path.display()
    )];
    if !present.is_empty() {
        notes.push(format!(
            "deletes the pkg-meta still on disk for {}",
            present.join(", ")
        ));
    }
    if build.current() > 0 {
        notes.push(format!(
            "{} of them are the current pin: the package leaves the current set \
             until something republishes it, and metadata/resolve-index keeps \
             listing it until the next publish, so clients read manifests \
             instead of the index meanwhile",
            build.current()
        ));
    }
    notes.push("payload blobs stay; gc reaps them once nothing references them".to_string());
    notes.push("takes the repo lock every publish takes, so the daemon can stay up".to_string());

    Ok(Plan {
        repo: repo.to_string(),
        root: t.root.clone(),
        seed_path,
        build,
        scope,
        notes,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub repo: String,
    pub nvra: Nvra,
    pub removed_keys: Vec<String>,
    pub removed_files: Vec<PathBuf>,
}

/// Run the plan, re-checking what could have moved since it was made.
pub fn apply(plan: &Plan) -> Result<Outcome, Error> {
    let nvra = &plan.build.nvra;
    let now = lookup(&plan.root, &nvra.name)?
        .into_iter()
        .find(|b| &b.nvra == nvra)
        .ok_or_else(|| {
            Error::refused(format!(
                "{} no longer names {nvra}; nothing to retract",
                plan.repo
            ))
        })?;
    if plan.scope == Scope::Missing && now.on_disk() > 0 {
        return Err(Error::refused(format!(
            "a pkg-meta for {nvra} appeared on disk since the plan was made. \
             Nothing was retracted."
        )));
    }
    let signer = signer(&plan.seed_path)?;
    let meta = plan.root.join("metadata");
    enrolled(&meta, &signer)?;

    let started = std::time::SystemTime::now();
    let out = repo_server::Repo::open(&plan.root)?.retract_package_nvra(
        &signer,
        &nvra.name,
        &nvra.version,
        nvra.release,
        &nvra.arch,
    )?;
    hand_back(&meta, started);

    Ok(Outcome {
        repo: plan.repo.clone(),
        nvra: nvra.clone(),
        removed_keys: out.removed_target_keys,
        removed_files: out.removed_files,
    })
}

/// The gated seed the daemon reports for `repo`.
pub(crate) fn seed_path(snap: &Snapshot, repo: &str) -> Result<PathBuf, Error> {
    snap.repos
        .iter()
        .find(|r| r.name == repo)
        .and_then(|r| r.trust.signing_key_path.as_ref())
        .map(PathBuf::from)
        .ok_or_else(|| {
            Error::refused(format!(
                "the daemon reports no gated seed path for {repo}, so there is \
                 no key file for this tool to re-sign with."
            ))
        })
}

pub(crate) fn signer(seed_path: &Path) -> Result<pkg_tuf::Signer, Error> {
    let seed = std::fs::read_to_string(seed_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => Error::refused(format!(
            "{} is not readable by this process. The seed belongs to the \
             daemon's user; re-run under sudo.",
            seed_path.display()
        )),
        std::io::ErrorKind::NotFound => Error::refused(format!(
            "{} does not exist: this repo has no signing key to re-sign with.",
            seed_path.display()
        )),
        _ => Error::io(seed_path, e),
    })?;
    let key = pkg_sign::PrivateKey::from_seed_hex(seed.trim())
        .map_err(|e| Error::refused(format!("{}: {e}", seed_path.display())))?;
    pkg_tuf::Signer::new(key).map_err(|e| Error::Wire(format!("tuf signer: {e}")))
}

/// The newest root, walked from `1.root.json` the way a client walks it, has
/// to enroll this key for every role the retraction re-signs. repo-server
/// does not check, and a wrong key leaves the repo unverifiable to everyone.
pub(crate) fn enrolled(meta: &Path, signer: &pkg_tuf::Signer) -> Result<(), Error> {
    let mut root: Option<pkg_tuf::Root> = None;
    for n in 1u64.. {
        let Ok(bytes) = std::fs::read(meta.join(format!("{n}.root.json"))) else {
            break;
        };
        let r = pkg_tuf::verify_root(&bytes, root.as_ref()).map_err(|e| {
            Error::refused(format!(
                "{n}.root.json does not verify ({e}). Run verify before \
                 re-signing anything in this repo."
            ))
        })?;
        if r.version != n {
            return Err(Error::refused(format!(
                "{n}.root.json declares version {}. Run verify before \
                 re-signing anything in this repo.",
                r.version
            )));
        }
        root = Some(r);
    }
    let root = root.ok_or_else(|| {
        Error::refused(format!(
            "{} has no root metadata to check the key against",
            meta.display()
        ))
    })?;
    for role in [
        pkg_tuf::RoleName::Targets,
        pkg_tuf::RoleName::Snapshot,
        pkg_tuf::RoleName::Timestamp,
    ] {
        let enrolled = root
            .role(role)
            .map_err(|e| Error::Wire(format!("root v{}: {e}", root.version)))?
            .keyids
            .iter()
            .any(|k| k == signer.keyid());
        if !enrolled {
            return Err(Error::refused(format!(
                "the seed is key {}, which root v{} does not enroll for {role:?}. \
                 Re-signing with it would leave this repo unverifiable for every \
                 client.",
                signer.keyid(),
                root.version
            )));
        }
    }
    Ok(())
}

/// repo-server writes by create-and-rename, so under sudo every file the roll
/// touched lands root-owned. These are files the daemon reads and replaces as
/// its own user, so they go back to whoever owns `metadata/`.
fn hand_back(meta: &Path, since: std::time::SystemTime) {
    use std::os::unix::fs::MetadataExt;
    let Ok(dir) = std::fs::metadata(meta) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(meta) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(m) = e.metadata() else { continue };
        let touched = m.modified().is_ok_and(|t| t >= since);
        if !m.is_file() || !touched || (m.uid(), m.gid()) == (dir.uid(), dir.gid()) {
            continue;
        }
        // Best effort, as in bless: a process that cannot chown here is
        // not root, and then the files already carry its own ownership.
        let _ = std::os::unix::fs::chown(e.path(), Some(dir.uid()), Some(dir.gid()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, SystemTime};

    fn other_group(mine: u32) -> Option<u32> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find_map(|l| l.strip_prefix("Groups:"))?;
        line.split_whitespace()
            .filter_map(|g| g.parse().ok())
            .find(|&g| g != mine)
    }

    #[test]
    fn only_files_the_roll_touched_go_back_to_the_metadata_owner() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path();
        let mine = std::fs::metadata(meta).unwrap().gid();
        let Some(group) = other_group(mine) else {
            return;
        };
        std::os::unix::fs::chown(meta, None, Some(group)).unwrap();
        let since = SystemTime::now() - Duration::from_secs(60);
        std::fs::write(meta.join("targets.json"), "{}").unwrap();
        let old = std::fs::File::create(meta.join("1.root.json")).unwrap();
        old.set_modified(since - Duration::from_secs(3600)).unwrap();
        drop(old);
        std::fs::create_dir(meta.join("sub")).unwrap();

        hand_back(meta, since);
        let gid = |n: &str| std::fs::metadata(meta.join(n)).unwrap().gid();
        assert_eq!(gid("targets.json"), group);
        assert_eq!(gid("1.root.json"), mine);
        assert_eq!(gid("sub"), mine);
    }
}
