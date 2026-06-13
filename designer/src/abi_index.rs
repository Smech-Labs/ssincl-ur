//! A concrete [`ReverseDepIndex`] over a stage repo's `pkgs/` tree,
//! plus the previous-build manifest lookup the ABI cascade diffs
//! against. This is the live backing for `autobuilder_rebuild::propagate`
//! (the crate ships only the trait + an in-memory test stub).
//!
//! The repo layout is `pkgs/<recipe>/<subpkg>/<version>/<release>/<arch>/pkg-meta`
//! (see repo-layout). A recipe's top-level `pkgs/<recipe>` directory name
//! equals its `package.name`, so package and recipe collapse to one
//! identifier here. Soname provides/requires are per-subpackage, so the
//! index unions them across every subpackage of a recipe's *latest* N-V-R.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use autobuilder_rebuild::{
    PackageName, RecipeName, ReverseDepIndex, Soname, classify_provides, classify_requires,
};
use pkg_format::Manifest;

/// Reverse-dependency index built from a stage repo's `pkgs/` tree.
/// Holds, per recipe, the union of soname requirements at its latest
/// N-V-R -- enough to answer "who links this soname?".
pub struct StageRepoIndex {
    requires: BTreeMap<String, BTreeSet<Soname>>,
}

impl StageRepoIndex {
    /// Walk `<stage_root>/pkgs` and index each recipe's latest build.
    /// A missing or unreadable tree yields an empty index (no consumers),
    /// which is the safe-but-conservative direction: the gate only ever
    /// under-reports when the repo is absent, never invents consumers.
    pub fn load(stage_root: &Path) -> Self {
        let mut requires: BTreeMap<String, BTreeSet<Soname>> = BTreeMap::new();
        let pkgs = stage_root.join("pkgs");
        let Ok(entries) = std::fs::read_dir(&pkgs) else {
            return Self { requires };
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let recipe = entry.file_name().to_string_lossy().into_owned();
            let manifests = latest_nvr_manifests(&entry.path());
            if manifests.is_empty() {
                continue;
            }
            let set = requires.entry(recipe).or_default();
            for m in &manifests {
                for s in classify_requires(m) {
                    set.insert(s);
                }
            }
        }
        Self { requires }
    }
}

impl ReverseDepIndex for StageRepoIndex {
    fn consumers_of(&self, soname: &Soname) -> Vec<PackageName> {
        self.requires
            .iter()
            .filter(|(_, sonames)| sonames.contains(soname))
            .map(|(recipe, _)| PackageName::from(recipe.as_str()))
            .collect()
    }

    fn recipe_of(&self, pkg: &PackageName) -> Option<RecipeName> {
        // pkgs/<recipe> dir name == package.name, so the identity map is
        // correct for every package the index knows.
        self.requires
            .contains_key(pkg.as_str())
            .then(|| RecipeName::from(pkg.as_str()))
    }

    fn all_packages(&self) -> Vec<PackageName> {
        self.requires
            .keys()
            .map(|r| PackageName::from(r.as_str()))
            .collect()
    }
}

/// Synthesize a provides-only [`Manifest`] for `recipe` at its latest
/// N-V-R under `<stage_root>/pkgs`, carrying the union of soname
/// provides across all its subpackages. `None` when the recipe has no
/// build present. The result is shaped only for `diff_abi` (which reads
/// `package.name` + provides-soname keys); other fields are stubbed.
pub fn latest_provides_manifest(stage_root: &Path, recipe: &str) -> Option<Manifest> {
    let recipe_dir = stage_root.join("pkgs").join(recipe);
    let manifests = latest_nvr_manifests(&recipe_dir);
    if manifests.is_empty() {
        return None;
    }
    let mut provides: BTreeSet<Soname> = BTreeSet::new();
    let mut version = String::new();
    for m in &manifests {
        version = m.package.version.clone();
        for s in classify_provides(m) {
            provides.insert(s);
        }
    }
    Some(provides_only_manifest(recipe, &version, &provides))
}

/// Parse every `pkg-meta` under `recipe_dir`, then keep only those at the
/// highest (version, release) seen. Unreadable / unparsable files are
/// skipped.
fn latest_nvr_manifests(recipe_dir: &Path) -> Vec<Manifest> {
    let mut all: Vec<Manifest> = Vec::new();
    collect_pkg_metas(recipe_dir, &mut all);
    let Some(best) = all
        .iter()
        .map(|m| nvr_key(&m.package.version, m.package.release))
        .max()
    else {
        return Vec::new();
    };
    all.into_iter()
        .filter(|m| nvr_key(&m.package.version, m.package.release) == best)
        .collect()
}

fn collect_pkg_metas(dir: &Path, out: &mut Vec<Manifest>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            collect_pkg_metas(&path, out);
        } else if entry.file_name() == "pkg-meta" {
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(m) = pkg_format::parse(&bytes) {
                    out.push(m);
                }
            }
        }
    }
}

/// Order key for an N-V-R: a numeric-aware version vector plus the
/// release. Non-numeric version components sort after numeric ones via a
/// (is_numeric, value, raw) tuple so e.g. `1.10` > `1.9`.
fn nvr_key(version: &str, release: u32) -> (Vec<(u64, u64, String)>, u32) {
    let vk = version
        .split('.')
        .map(|c| match c.parse::<u64>() {
            Ok(n) => (0u64, n, String::new()),
            Err(_) => (1u64, 0u64, c.to_string()),
        })
        .collect();
    (vk, release)
}

/// A provides-only [`Manifest`] carrying `provides` as soname capabilities.
/// Shaped only for `diff_abi` (which reads `package.name` + provides-soname
/// keys); callers union a build's per-subpackage provides into one set and
/// pass it here as the cascade's "candidate".
pub fn provides_only_manifest(name: &str, version: &str, provides: &BTreeSet<Soname>) -> Manifest {
    use pkg_format::{
        Capability, Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef,
        ProvideAttrs, Signature,
    };
    let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
    for s in provides {
        prov.insert(Capability::soname(s.as_str()), ProvideAttrs::default());
    }
    Manifest {
        meta: Default::default(),
        package: PackageHeader {
            name: name.to_string(),
            subpkg: "lib".to_string(),
            version: version.to_string(),
            release: 0,
            arch: "x86_64".to_string(),
        },
        payload: PayloadRef {
            algorithm: "tar.zst".to_string(),
            sha256: "0".repeat(64),
            size: 0,
        },
        deps: Deps {
            requires: BTreeMap::new(),
            provides: prov,
            conflicts: BTreeMap::new(),
        },
        multi_installable: MultiInstallable::default(),
        drops: Drops::default(),
        license: License {
            spdx: "MIT".to_string(),
            files: Vec::new(),
        },
        files: Vec::new(),
        signature: Signature {
            algorithm: "ed25519".to_string(),
            public_key: "0".repeat(64),
            value: "0".repeat(128),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Build a real `Manifest` and write its canonical bytes at the
    /// layout path, so it round-trips through `pkg_format::parse`.
    fn write_meta(
        root: &Path,
        recipe: &str,
        subpkg: &str,
        version: &str,
        release: u32,
        requires: &[&str],
        provides: &[&str],
    ) {
        use pkg_format::{
            Capability, Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef,
            ProvideAttrs, Signature,
        };
        let mut req: BTreeMap<Capability, String> = BTreeMap::new();
        for r in requires {
            req.insert(Capability::soname(*r), String::new());
        }
        let mut prov: BTreeMap<Capability, ProvideAttrs> = BTreeMap::new();
        for p in provides {
            prov.insert(Capability::soname(*p), ProvideAttrs::default());
        }
        let m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: recipe.to_string(),
                subpkg: subpkg.to_string(),
                version: version.to_string(),
                release,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires: req,
                provides: prov,
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".to_string(),
                files: Vec::new(),
            },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".to_string(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        };
        let dir = root
            .join("pkgs")
            .join(recipe)
            .join(subpkg)
            .join(version)
            .join(release.to_string())
            .join("x86_64");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pkg-meta"), pkg_format::write(&m)).unwrap();
    }

    fn fixture() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        // libxcrypt latest provides so.2 (older release provided so.1).
        write_meta(r, "libxcrypt", "lib", "4.5.2", 9, &[], &["libcrypt.so.1"]);
        write_meta(r, "libxcrypt", "lib", "4.5.2", 11, &[], &["libcrypt.so.2"]);
        // Consumers still linking so.1.
        write_meta(r, "perl", "bin", "5.40.4", 9, &["libcrypt.so.1", "libc.so.6"], &[]);
        write_meta(r, "shadow", "bin", "4.17", 2, &["libcrypt.so.1"], &[]);
        // A recipe linking the new so.2 -- not a consumer of so.1.
        write_meta(r, "newthing", "bin", "1.0", 1, &["libcrypt.so.2"], &[]);
        tmp
    }

    #[test]
    fn consumers_of_returns_only_so1_linkers() {
        let tmp = fixture();
        let idx = StageRepoIndex::load(tmp.path());
        let mut got: Vec<String> = idx
            .consumers_of(&Soname::from("libcrypt.so.1"))
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        got.sort();
        assert_eq!(got, vec!["perl".to_string(), "shadow".to_string()]);
        // so.2 consumer is distinct.
        let two: Vec<String> = idx
            .consumers_of(&Soname::from("libcrypt.so.2"))
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        assert_eq!(two, vec!["newthing".to_string()]);
    }

    #[test]
    fn recipe_of_is_identity_for_known_packages() {
        let tmp = fixture();
        let idx = StageRepoIndex::load(tmp.path());
        assert_eq!(
            idx.recipe_of(&PackageName::from("perl")),
            Some(RecipeName::from("perl"))
        );
        assert_eq!(idx.recipe_of(&PackageName::from("nope")), None);
    }

    #[test]
    fn latest_provides_manifest_picks_highest_release() {
        let tmp = fixture();
        let m = latest_provides_manifest(tmp.path(), "libxcrypt").unwrap();
        let sonames = classify_provides(&m);
        // Release 11 wins -> so.2, not so.1.
        assert_eq!(
            sonames.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            vec!["libcrypt.so.2"]
        );
    }

    #[test]
    fn latest_provides_manifest_none_when_absent() {
        let tmp = fixture();
        assert!(latest_provides_manifest(tmp.path(), "ghost").is_none());
    }

    #[test]
    fn empty_index_when_no_pkgs_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let idx = StageRepoIndex::load(tmp.path());
        assert!(idx.all_packages().is_empty());
        assert!(idx.consumers_of(&Soname::from("libcrypt.so.1")).is_empty());
    }

    #[test]
    fn all_packages_lists_every_package_with_requires() {
        let tmp = fixture();
        let idx = StageRepoIndex::load(tmp.path());
        let mut got: Vec<String> = idx
            .all_packages()
            .iter()
            .map(|p| p.as_str().to_string())
            .collect();
        got.sort();
        assert!(!got.is_empty(), "a populated index must list packages");
        assert!(got.contains(&"perl".to_string()), "got {got:?}");
        assert!(got.contains(&"shadow".to_string()), "got {got:?}");
    }

    #[test]
    fn nvr_key_orders_numeric_components() {
        assert!(nvr_key("1.10", 1) > nvr_key("1.9", 1));
        assert!(nvr_key("4.5.2", 11) > nvr_key("4.5.2", 9));
        assert!(nvr_key("2.0", 1) > nvr_key("1.99", 9));
    }

    #[test]
    fn unions_requires_across_subpackages() {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path();
        // Same recipe+NVR, two subpkgs each linking a different soname.
        write_meta(r, "thing", "bin", "1.0", 1, &["libcrypt.so.1"], &[]);
        write_meta(r, "thing", "lib", "1.0", 1, &["libssl.so.3"], &[]);
        let idx = StageRepoIndex::load(r);
        assert_eq!(
            idx.consumers_of(&Soname::from("libcrypt.so.1"))
                .iter()
                .map(|p| p.as_str().to_string())
                .collect::<Vec<_>>(),
            vec!["thing".to_string()]
        );
        assert_eq!(
            idx.consumers_of(&Soname::from("libssl.so.3"))
                .iter()
                .map(|p| p.as_str().to_string())
                .collect::<Vec<_>>(),
            vec!["thing".to_string()]
        );
    }
}
