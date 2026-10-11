//! Reading what a repo *offers*, and chaining several of them.
//!
//! A repo's `pkgs/` tree holds every artifact it has ever published. Its
//! signed pointer -- `metadata/targets.json` -- names the current one. Those
//! are different sets, and only the second is the repo's current offer, so
//! everything here is a pointer read and never a tree walk.
//!
//! That distinction is not academic. Walking the tree sees subpkgs the current
//! build no longer produces (`coreutils/lib` stopped at 9.7-5 while `coreutils`
//! is 9.11-6; `util-linux/lib` moved out to `util-linux-lib`), and an obsolete
//! artifact that no pointer names at all -- `linux-kernel-stable` 7.0.11 still
//! sits in `Base/pkgs` while `Base/metadata/targets.json` names no kernel
//! whatsoever. A composer that walks the tree drags those corpses into the
//! image, and the guest's first `pkg update` removes packages nobody asked it
//! to touch.
//!
//! The pointer carries at most one N-V-R per package id, so nothing here
//! compares versions. If you find yourself reaching for `cmp_nvr`, the input
//! is wrong.
//!
//! This is the pointer-loading half of `tests/live_vm_disk.rs`, lifted into
//! the library so callers other than that one gated test can build against it.
//! `pkg-cli`'s `common::repo::load_pointer` and `common::chain` remain the
//! authority for the rules; this is the same rules over pointer-loaded indexes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use pkg_install::PayloadStore;
use pkg_resolve::RepoIndex;

use crate::error::Error;

/// One repo's current set: the artifacts its signed pointer names, nothing
/// else.
pub struct ChainRepo {
    pub name: String,
    pub index: RepoIndex,
}

/// A chain of repos, resolved to the single index a composer should use.
pub struct RepoChain {
    index: RepoIndex,
    dirs: Vec<PathBuf>,
    shadowed: usize,
}

impl RepoChain {
    /// Load a chain written lowest-precedence first (`Base:Common`), matching
    /// the `consumes` edges baked into a guest's `/etc/pkg/repos.d`. The chain
    /// itself resolves highest-precedence first.
    ///
    /// Each repo's pointer is held against its pin file on the way past; see
    /// [`check_pins_agree`].
    pub fn load(dirs: &[PathBuf]) -> Result<RepoChain, Error> {
        let mut repos = Vec::with_capacity(dirs.len());
        for dir in dirs.iter().rev() {
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("repo")
                .to_string();
            let index = load_pinned(dir)?;
            check_pins_agree(dir, &name, &index)?;
            repos.push(ChainRepo { name, index });
        }
        let (index, shadowed) = chain_index(&repos);
        Ok(RepoChain {
            index,
            dirs: dirs.to_vec(),
            shadowed,
        })
    }

    pub fn index(&self) -> &RepoIndex {
        &self.index
    }

    /// How many manifests a higher-precedence repo shadowed. Reported rather
    /// than silent: a number that jumps is a repo layout change.
    pub fn shadowed(&self) -> usize {
        self.shadowed
    }

    /// A payload store that looks in every repo in the chain, because a
    /// closure spans them.
    pub fn store(&self) -> ChainStore {
        ChainStore {
            dirs: self.dirs.clone(),
        }
    }
}

/// Payload store that resolves a blob across several repo data dirs.
pub struct ChainStore {
    dirs: Vec<PathBuf>,
}

impl PayloadStore for ChainStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        for dir in &self.dirs {
            if let Ok(path) = repo_layout::data_path(dir, sha256) {
                if let Ok(f) = std::fs::File::open(&path) {
                    return Ok(Box::new(f));
                }
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("blob {sha256} not found in any repo"),
        ))
    }
}

/// Index exactly the `pkg-meta` targets `metadata/targets.json` names.
///
/// Inherits the pointer's loudness: a target naming a pkg-meta that is missing
/// from disk is a repo inconsistency and is an error here rather than a
/// quietly smaller closure.
pub fn load_pinned(dir: &Path) -> Result<RepoIndex, Error> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        signed: pkg_tuf::Targets,
    }

    let path = dir.join("metadata/targets.json");
    let bytes = std::fs::read(&path).map_err(|source| Error::Io {
        path: path.clone(),
        source,
    })?;
    let env: Envelope = serde_json::from_slice(&bytes).map_err(|e| Error::RepoParse {
        path: path.clone(),
        detail: e.to_string(),
    })?;

    // Which pkg-meta this pointer calls current. Post-split targets.json
    // carries none of them and current.json holds the set instead, so reading
    // the wrong file composes an empty image rather than failing.
    let current_json = std::fs::read(dir.join(pkg_tuf::CURRENT_TARGET_KEY)).ok();
    let current = pkg_tuf::current_set(&env.signed, current_json.as_deref()).map_err(|e| {
        Error::RepoParse {
            path: dir.join(pkg_tuf::CURRENT_TARGET_KEY),
            detail: e.to_string(),
        }
    })?;

    let mut idx = RepoIndex::new();
    for key in current.keys() {
        if !is_pkg_meta_target(key) {
            continue;
        }
        let meta = dir.join(key);
        let bytes = std::fs::read(&meta).map_err(|_| Error::RepoInconsistent {
            pointer: path.clone(),
            target: key.clone(),
        })?;
        idx.insert(
            pkg_format::parse(&bytes).map_err(|e| Error::RepoParse {
                path: meta.clone(),
                detail: e.to_string(),
            })?,
        );
    }
    Ok(idx)
}

/// Whether a targets key names a package manifest, as opposed to a payload
/// blob or any other target the repo publishes.
fn is_pkg_meta_target(key: &str) -> bool {
    key.starts_with("pkgs/") && key.ends_with("/pkg-meta")
}

/// Hold the pointer we compose from against the pin file the *guest* will
/// resolve against, and fail if they disagree.
///
/// They answer the same question through different files. `pkg upgrade` walks
/// a tier order (`pins.json`, then `provisional_pins.json`, then
/// `targets.json`), so an image built from the pointer but updating from a pin
/// file that has moved on would reconcile against a set it was never composed
/// from, and its first `pkg update` would churn. Checking here turns that into
/// a build failure instead of an image that misbehaves once running.
///
/// Name-level, because that is what a pin is: one N-V-R per package name,
/// covering every subpkg of it.
pub fn check_pins_agree(dir: &Path, repo: &str, index: &RepoIndex) -> Result<(), Error> {
    #[derive(serde::Deserialize)]
    struct PinFile {
        pins: BTreeMap<String, PinEntry>,
    }
    #[derive(serde::Deserialize)]
    struct PinEntry {
        version: String,
        release: u32,
    }

    let Some((path, bytes)) = ["pins.json", "provisional_pins.json"]
        .iter()
        .map(|f| dir.join("metadata").join(f))
        .find_map(|p| std::fs::read(&p).ok().map(|b| (p, b)))
    else {
        // Not an error: a repo may publish no pin file, in which case the
        // guest resolves by targets.json too and the two cannot diverge.
        return Ok(());
    };

    let pf: PinFile = serde_json::from_slice(&bytes).map_err(|e| Error::RepoParse {
        path: path.clone(),
        detail: e.to_string(),
    })?;

    let mut disagree = BTreeSet::new();
    for m in index.manifests() {
        match pf.pins.get(&m.package.name) {
            None => disagree.insert(format!(
                "{}: pointer has {}-{}, pin file names it not at all",
                m.package.name, m.package.version, m.package.release
            )),
            Some(pin) if (&m.package.version, m.package.release) != (&pin.version, pin.release) => {
                disagree.insert(format!(
                    "{}: pointer has {}-{}, pin file names {}-{}",
                    m.package.name, m.package.version, m.package.release, pin.version, pin.release
                ))
            }
            Some(_) => continue,
        };
    }

    if disagree.is_empty() {
        return Ok(());
    }
    Err(Error::PinsDisagree {
        repo: repo.to_string(),
        file: path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        detail: disagree.into_iter().collect::<Vec<_>>().join("\n  "),
    })
}

/// The chain's visible index, given repos highest-precedence first, plus how
/// many manifests were shadowed.
///
/// Shadowing is **name-level**: every subpkg of a name comes from the one repo
/// that wins that name, never assembled from two at once. Common ships
/// `expect/debugsrc` where Base does not, and their `expect/bin` payloads
/// differ at an identical N-V-R, so falling through per-subpkg would build a
/// package out of two different builds.
pub fn chain_index(repos: &[ChainRepo]) -> (RepoIndex, usize) {
    let names: Vec<(&str, Vec<&str>)> = repos
        .iter()
        .map(|r| {
            (
                r.name.as_str(),
                r.index.manifests().map(|m| m.package.name.as_str()).collect(),
            )
        })
        .collect();
    let winner = winning_repo_per_name(&names);

    let mut out = RepoIndex::new();
    let mut shadowed = 0usize;
    for repo in repos {
        for m in repo.index.manifests() {
            if winner.get(m.package.name.as_str()) == Some(&repo.name.as_str()) {
                out.insert(m.clone());
            } else {
                shadowed += 1;
            }
        }
    }
    (out, shadowed)
}

/// Which repo wins each package name, given repos highest-precedence first.
///
/// Split out from [`chain_index`] because this *is* the shadowing rule, and a
/// rule that load-bearing should be testable without building manifests.
fn winning_repo_per_name<'a>(repos: &'a [(&'a str, Vec<&'a str>)]) -> BTreeMap<&'a str, &'a str> {
    let mut winner = BTreeMap::new();
    for (repo, names) in repos {
        for name in names {
            winner.entry(*name).or_insert(*repo);
        }
    }
    winner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pkg_meta_targets_are_indexed() {
        assert!(is_pkg_meta_target("pkgs/bash/bin/5.3/1/x86_64/pkg-meta"));
        // Payload blobs, signatures and anything else the repo publishes are
        // not manifests and must not be parsed as one.
        assert!(!is_pkg_meta_target("data/ab/cd/abcdef"));
        assert!(!is_pkg_meta_target("pkgs/bash/bin/5.3/1/x86_64/payload"));
        assert!(!is_pkg_meta_target("metadata/snapshot.json"));
        assert!(!is_pkg_meta_target("pkg-meta"));
    }

    /// Highest precedence first, and the win is over the *name*, so every
    /// subpkg of it follows.
    #[test]
    fn the_highest_repo_wins_a_shared_name() {
        let repos = vec![
            ("Common", vec!["expect", "linux-kernel-stable"]),
            ("Base", vec!["expect", "bash"]),
        ];
        let w = winning_repo_per_name(&repos);
        assert_eq!(w.get("expect"), Some(&"Common"));
        assert_eq!(w.get("linux-kernel-stable"), Some(&"Common"));
        // A name only the lower repo carries still resolves, from that repo.
        assert_eq!(w.get("bash"), Some(&"Base"));
    }

    /// A name repeated within one repo (several subpkgs) must not let a lower
    /// repo sneak in on the second sighting.
    #[test]
    fn repeated_names_within_a_repo_do_not_reopen_the_decision() {
        let repos = vec![
            ("Common", vec!["expect", "expect", "expect"]),
            ("Base", vec!["expect"]),
        ];
        assert_eq!(winning_repo_per_name(&repos).get("expect"), Some(&"Common"));
    }

    #[test]
    fn an_empty_chain_wins_nothing() {
        assert!(winning_repo_per_name(&[]).is_empty());
    }

    fn manifest(name: &str, version: &str, release: u32) -> pkg_format::Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: version.into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "11".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: BTreeMap::new(),
                provides: BTreeMap::new(),
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: vec![],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn meta_key(name: &str, version: &str, release: u32) -> String {
        format!("pkgs/{name}/bin/{version}/{release}/x86_64/pkg-meta")
    }

    fn target_map(keys: &[String]) -> serde_json::Value {
        keys.iter()
            .map(|k| (k.clone(), serde_json::json!({"length": 1, "hashes": {"sha256": "aa"}})))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    fn write_json(path: &Path, v: &serde_json::Value) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(v).unwrap()).unwrap();
    }

    /// A repo whose pointer names every package given, each with a pkg-meta.
    fn repo(dir: &Path, pkgs: &[(&str, &str, u32)]) {
        let keys: Vec<String> = pkgs.iter().map(|(n, v, r)| meta_key(n, v, *r)).collect();
        for ((n, v, r), key) in pkgs.iter().zip(&keys) {
            let meta = dir.join(key);
            std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
            std::fs::write(&meta, pkg_format::write(&manifest(n, v, *r))).unwrap();
        }
        write_pointer(dir, &keys);
    }

    fn write_pointer(dir: &Path, keys: &[String]) {
        let signed = serde_json::json!({
            "_type": "targets",
            "spec_version": "1.0.0",
            "version": 1,
            "expires": "2099-01-01T00:00:00Z",
            "targets": target_map(keys),
        });
        write_json(&dir.join("metadata/targets.json"), &serde_json::json!({"signed": signed}));
    }

    fn pins(dir: &Path, file: &str, pins: &[(&str, &str, u32)]) {
        let map: serde_json::Map<_, _> = pins
            .iter()
            .map(|(n, v, r)| (n.to_string(), serde_json::json!({"version": v, "release": r})))
            .collect();
        write_json(&dir.join("metadata").join(file), &serde_json::json!({"pins": map}));
    }

    fn names(idx: &RepoIndex) -> Vec<String> {
        let mut n: Vec<String> = idx.manifests().map(|m| m.package.name.clone()).collect();
        n.sort();
        n
    }

    #[test]
    fn the_pointer_is_indexed_and_nothing_else_in_the_tree() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1), ("coreutils", "9.11", 6)]);
        let stale = t.path().join(meta_key("coreutils", "9.7", 5));
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, pkg_format::write(&manifest("old", "9.7", 5))).unwrap();
        assert_eq!(names(&load_pinned(t.path()).unwrap()), ["bash", "coreutils"]);
    }

    #[test]
    fn a_current_json_pointer_is_followed() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1)]);
        write_pointer(t.path(), &[pkg_tuf::CURRENT_TARGET_KEY.to_string()]);
        write_json(
            &t.path().join(pkg_tuf::CURRENT_TARGET_KEY),
            &serde_json::json!({"schema": 1, "targets": target_map(&[meta_key("bash", "5.3", 1)])}),
        );
        assert_eq!(names(&load_pinned(t.path()).unwrap()), ["bash"]);
        std::fs::remove_file(t.path().join(pkg_tuf::CURRENT_TARGET_KEY)).unwrap();
        let r = load_pinned(t.path());
        assert!(matches!(r, Err(Error::RepoParse { .. })), "an empty image is not the fallback");
    }

    #[test]
    fn a_named_pkg_meta_missing_from_disk_is_an_inconsistency() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1)]);
        std::fs::remove_file(t.path().join(meta_key("bash", "5.3", 1))).unwrap();
        let r = load_pinned(t.path());
        assert!(
            matches!(&r, Err(Error::RepoInconsistent { target, .. }) if target.contains("bash")),
            "{:?}",
            r.err()
        );
    }

    #[test]
    fn garbage_pointer_or_pkg_meta_is_a_parse_error_naming_the_file() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1)]);
        std::fs::write(t.path().join(meta_key("bash", "5.3", 1)), b"not a manifest").unwrap();
        let r = load_pinned(t.path());
        assert!(matches!(&r, Err(Error::RepoParse { path, .. }) if path.ends_with("pkg-meta")));
        std::fs::write(t.path().join("metadata/targets.json"), b"{").unwrap();
        let r = load_pinned(t.path());
        assert!(matches!(&r, Err(Error::RepoParse { path, .. }) if path.ends_with("targets.json")));
    }

    #[test]
    fn a_repo_with_no_pin_file_agrees_vacuously() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1)]);
        let idx = load_pinned(t.path()).unwrap();
        assert_eq!(idx.manifests().count(), 1);
        let r = check_pins_agree(t.path(), "Base", &idx);
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn a_pin_that_moved_or_is_missing_disagrees_by_name() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1), ("zlib", "1.3", 2)]);
        let idx = load_pinned(t.path()).unwrap();
        pins(t.path(), "pins.json", &[("bash", "5.3", 1), ("zlib", "1.3", 2)]);
        assert!(check_pins_agree(t.path(), "Base", &idx).is_ok());

        pins(t.path(), "pins.json", &[("bash", "5.3", 2)]);
        let r = check_pins_agree(t.path(), "Base", &idx);
        let Err(Error::PinsDisagree { repo, file, detail }) = r else {
            panic!("pins should disagree: {r:?}");
        };
        assert_eq!((repo.as_str(), file.as_str()), ("Base", "pins.json"));
        assert!(detail.contains("bash: pointer has 5.3-1, pin file names 5.3-2"), "{detail}");
        let missing = "zlib: pointer has 1.3-2, pin file names it not at all";
        assert!(detail.contains(missing), "{detail}");
    }

    #[test]
    fn provisional_pins_are_read_when_there_is_no_pins_json() {
        let t = tempfile::tempdir().unwrap();
        repo(t.path(), &[("bash", "5.3", 1)]);
        let idx = load_pinned(t.path()).unwrap();
        pins(t.path(), "provisional_pins.json", &[("bash", "5.2", 9)]);
        let r = check_pins_agree(t.path(), "Base", &idx);
        assert!(
            matches!(&r, Err(Error::PinsDisagree { file, .. }) if file == "provisional_pins.json"),
            "{r:?}"
        );
        std::fs::write(t.path().join("metadata/pins.json"), b"[").unwrap();
        assert!(matches!(check_pins_agree(t.path(), "Base", &idx), Err(Error::RepoParse { .. })));
    }

    #[test]
    fn a_chain_shadows_a_lower_repo_by_name() {
        let t = tempfile::tempdir().unwrap();
        let (base, common) = (t.path().join("Base"), t.path().join("Common"));
        repo(&base, &[("bash", "5.3", 1), ("expect", "5.45", 1)]);
        repo(&common, &[("expect", "5.45", 2), ("mesa", "26.1", 1)]);
        let chain = RepoChain::load(&[base, common]).unwrap();
        assert_eq!(names(chain.index()), ["bash", "expect", "mesa"]);
        assert_eq!(chain.shadowed(), 1);
        let expect = chain.index().manifests().find(|m| m.package.name == "expect").unwrap();
        assert_eq!(expect.package.release, 2);
    }

    #[test]
    fn a_missing_pointer_is_an_io_error_naming_the_path() {
        let err = load_pinned(Path::new("/nonexistent/repo")).expect_err("should fail");
        assert!(
            format!("{err}").contains("targets.json"),
            "error should name the pointer: {err}"
        );
    }

    #[test]
    fn a_chain_counts_every_shadowed_manifest() {
        let t = tempfile::tempdir().unwrap();
        let (base, common) = (t.path().join("Base"), t.path().join("Common"));
        repo(&base, &[("bash", "5.3", 1), ("expect", "5.45", 1)]);
        repo(&common, &[("bash", "5.3", 2), ("expect", "5.45", 2)]);
        assert_eq!(RepoChain::load(&[base.clone(), common]).unwrap().shadowed(), 2);
        assert_eq!(RepoChain::load(&[base]).unwrap().shadowed(), 0);
    }
}
