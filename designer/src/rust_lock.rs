//! Rust-lock closure planner: a Rust app's resolved cargo graph -> ordered `rust-<crate>` recipes plus its binary.
//! Model, feature unification and naming: "rust_plan" in docs/components/designer.md and docs/design/rust-packaging.md.

use registry_layout::RegistryLayout;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::closure::{SubmitOutcome, submit_candidate_into_closure};
use crate::error::Error;
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::rows::NewClosure;

/// One planned crate package derived from the resolved graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CratePkgPlan {
    /// `rust-<crate>` for every crate library, a rustlib-only root included; only a binary root keeps its bare name.
    pub package_name: String,
    /// The real crate name (`Cargo.toml [package].name`) -- the identity that
    /// rides in the `rustlib:` capability, the `.rlib` filename, and `--extern`.
    pub crate_name: String,
    pub version: String,
    /// crates.io `.crate` sha256 (from `Cargo.lock`); empty for the root app,
    /// whose source is whatever the recipe author points at.
    pub sha256: String,
    /// Identifies the root now that a rustlib-only root is `rust-`-prefixed too; its source is the operator's tarball.
    pub is_root: bool,
    pub is_bin: bool,
    pub is_proc_macro: bool,
    /// A lib+bin dependency (weezl): forces `[rust] crate_type = "lib"` so the probe does not pick the bin.
    pub crate_type_lib: bool,
    /// cargo's unified set, emitted with `default_features = false`.
    pub features: Vec<String>,
    /// This version's own `[features]` table (feature -> what it activates),
    /// as cargo reports it. Not rendered: it is what lets a version bump tell
    /// a feature upstream REMOVED from one it merely did not select.
    pub declared_features: BTreeMap<String, Vec<String>>,
    /// Normal + build deps, dev excluded; [`apply_registry_names`] renames them to the registry's lines.
    pub host_only: Vec<String>,
    /// The `(crate, version)` behind each `host_only` entry: two semver lines are distinct packages.
    pub host_only_ids: Vec<(String, String)>,
    /// `pkgconfig:<module>` from `[package.metadata.system-deps]`, emitted into `[build_deps] needed`.
    pub pkgconfig: Vec<String>,
    /// `<dep package ident> -> <import ident>` where a dep's lib name differs (`new_debug_unreachable`),
    /// from cargo's `resolve.nodes[].deps[].name`; emitted as `[rust] dep_externs`.
    pub dep_externs: BTreeMap<String, String>,
    /// One-line end-user description (cargo `description`), empty if absent.
    pub description: String,
    /// Project homepage (cargo `homepage`, else `repository`), empty if absent.
    pub homepage: String,
    /// SPDX license expression (cargo `license`), empty if absent.
    pub license: String,
    /// Workspace-relative dir of an internal (path) crate, emitted as `[build] subdir`: every internal crate
    /// shares the app tarball. `None` for a registry crate and for a root that is the workspace root.
    pub subdir: Option<String>,
}

impl CratePkgPlan {
    /// Built from a subdirectory of the app tarball rather than a crates.io `.crate`.
    pub fn is_internal(&self) -> bool {
        self.subdir.is_some()
    }

    /// Whether this crate's source is the operator-provided app tarball: the
    /// root, and every workspace member alongside it.
    pub fn needs_app_source(&self) -> bool {
        self.is_root || self.is_internal()
    }
}

/// The planned crate-package set for one app, in topo order (dependencies
/// before dependents; the root binary last).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustLockPlan {
    pub packages: Vec<CratePkgPlan>,
}

#[cfg(test)]
impl RustLockPlan {
    /// A lib+bin root plans both halves with `is_root`, so the binary is preferred.
    pub fn root(&self) -> Option<&CratePkgPlan> {
        let roots = || self.packages.iter().filter(|p| p.is_root);
        roots().find(|p| p.is_bin).or_else(|| roots().next())
    }
}

// -- cargo metadata JSON (format-version 1), the subset we consume -----------

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<PkgMeta>,
    resolve: Resolve,
    /// Absolute path to the workspace root -- the base every internal crate's
    /// `[build] subdir` is relative to.
    #[serde(default)]
    workspace_root: String,
    /// Feature-selection roots: each resolves with default features, and only members' dev-deps resolve.
    #[serde(default)]
    workspace_members: Vec<String>,
}

#[derive(Deserialize)]
struct PkgMeta {
    name: String,
    version: String,
    id: String,
    /// `registry+<url>` for a published crate, `git+<url>` for a git dep, and
    /// `null` for a path/workspace member (the root app).
    source: Option<String>,
    /// Absolute path to this package's `Cargo.toml`. Its parent, relative to
    /// `workspace_root`, is the crate's `[build] subdir`.
    #[serde(default)]
    manifest_path: String,
    targets: Vec<Target>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    license: Option<String>,
    /// `[package.metadata]` as raw JSON. We consume only `system-deps`, to
    /// derive the `pkgconfig:<module>` build-deps a dynamic `-sys` crate needs.
    #[serde(default)]
    metadata: Option<serde_json::Value>,
    /// The `[features]` table, with cargo's implicit `<opt-dep> =
    /// ["dep:<opt-dep>"]` entries already synthesized.
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
    /// Declared dependencies, one entry per manifest line and carrying the
    /// kind -- the attribution `resolve.nodes[].features` has already lost.
    #[serde(default)]
    dependencies: Vec<DeclaredDep>,
}

#[derive(Deserialize)]
struct Target {
    kind: Vec<String>,
    /// The target's own name. For a `bin` this is what lands in `/usr/bin`,
    /// and it is not always the package name (`pkg-cli` ships `pkg`).
    name: String,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
    root: Option<String>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    features: Vec<String>,
    deps: Vec<NodeDep>,
}

#[derive(Deserialize)]
struct NodeDep {
    pkg: String,
    /// The `--extern` ident: the dep's lib target name or `package =` rename, not always its package name.
    name: String,
    dep_kinds: Vec<DepKind>,
}

#[derive(Deserialize)]
struct DepKind {
    /// `null` for a normal dependency, `"build"` for a build-dependency,
    /// `"dev"` for a dev-dependency.
    kind: Option<String>,
}

/// One `[dependencies]`/`[build-dependencies]`/`[dev-dependencies]` line as
/// the manifest wrote it, before cargo folded every line onto one resolve edge.
#[derive(Deserialize)]
struct DeclaredDep {
    name: String,
    /// The `package = ` rename, which is also the key `dep:` and `<dep>/<feat>`
    /// name this dependency by.
    #[serde(default)]
    rename: Option<String>,
    /// Same encoding as [`DepKind::kind`].
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "yes")]
    uses_default_features: bool,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    req: String,
}

fn yes() -> bool {
    true
}

/// rustc's crate identifier; mirrors autobuilder-crate's `crate_ident` without the dependency.
fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// Two versions share a key iff semver-compatible: `1.2.3 -> "1"`, `0.6.4 -> "0.6"`, `0.0.7 -> "0.0.7"`.
fn compat_key(version: &str) -> String {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut it = core.split('.');
    let maj: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    let min: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    let pat: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    if maj > 0 {
        format!("{maj}")
    } else if min > 0 {
        format!("0.{min}")
    } else {
        format!("0.0.{pat}")
    }
}

/// The `-<maj>_<min>` suffix an older semver line is packaged under
/// (`rust-getrandom-0_2` alongside `rust-getrandom`).
fn line_suffix(version: &str) -> String {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut it = core.split('.');
    let maj = it.next().unwrap_or("0");
    let min = it.next().unwrap_or("0");
    format!("{maj}_{min}")
}

/// The crate a recipe name packages: `rust-getrandom-0_2` is the getrandom
/// crate, not a crate called "getrandom-0_2". The inverse of [`line_suffix`].
fn crate_of_recipe(recipe_name: &str) -> &str {
    let stem = recipe_name.trim_start_matches("rust-");
    match stem.rsplit_once('-') {
        Some((head, tail)) if is_line_suffix(tail) => head,
        _ => stem,
    }
}

/// The crates `features` turn on, walked through a version's own `[features]`
/// table. `dep:foo` and `foo/bar` activate foo; `foo?/bar` does not, since it
/// only adds `bar` when something else already turned foo on; anything else is
/// another feature of this same crate.
fn activated_crates<'a>(
    declared: &'a BTreeMap<String, Vec<String>>,
    features: &'a [String],
) -> BTreeSet<&'a str> {
    let mut crates = BTreeSet::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = features.iter().map(String::as_str).collect();
    while let Some(feature) = stack.pop() {
        if !seen.insert(feature) {
            continue;
        }
        let Some(activates) = declared.get(feature) else {
            continue;
        };
        for entry in activates {
            if let Some(dep) = entry.strip_prefix("dep:") {
                crates.insert(dep);
            } else if let Some((dep, _)) = entry.split_once('/') {
                if !dep.ends_with('?') {
                    crates.insert(dep);
                }
            } else {
                stack.push(entry.as_str());
            }
        }
    }
    crates
}

fn is_line_suffix(tail: &str) -> bool {
    tail.split_once('_').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && a.chars().all(|c| c.is_ascii_digit())
            && b.chars().all(|c| c.is_ascii_digit())
    })
}

fn version_gt(a: &str, b: &str) -> bool {
    pkg_resolve::cmp_nvr(a, 0, b, 0) == std::cmp::Ordering::Greater
}

/// Anything else in a canonical recipe is hand-authored and carried forward ([`CrateNames::sections`]).
const RENDERED_SECTIONS: [&str; 6] = ["recipe", "source", "build_deps", "rust", "probes", "build"];

/// What the canonical registry already calls each crate line and at what release, so a plan neither renames
/// a published recipe, collapses two semver lines onto one name, nor files a release backwards.
#[derive(Debug, Default, Clone)]
pub struct CrateNames {
    /// `(crate, compat_key)` -> the recipe name the registry uses for it.
    by_line: BTreeMap<(String, String), String>,
    /// crate -> the compat key that currently owns the bare `rust-<crate>`.
    bare_key: BTreeMap<String, String>,
    /// recipe name -> its canonical `(version, release)`.
    current: BTreeMap<String, (String, u32)>,
    /// Carried forward so a regenerated recipe keeps a hand-added fix (`rust-spdx`'s `license_scan_exclude`).
    build: BTreeMap<String, toml::Value>,
    /// Unioned into a same-version re-cut: a lock that wants fewer features would shrink a shared rlib's API.
    features: BTreeMap<String, Vec<String>>,
    /// recipe name -> its `[build_deps]` `(host_only, needed)`, the edges a
    /// rehash walks backwards to find every consumer it strands.
    deps: BTreeMap<String, (Vec<String>, Vec<String>)>,
    /// Hand-authored sections this renderer does not own, carried verbatim across version bumps too.
    sections: BTreeMap<String, toml::value::Table>,
    /// Canonical wins: cargo's description is sometimes wrong and the correction lives in the recipe.
    description: BTreeMap<String, String>,
    /// The registry root this index was loaded from, so a re-cut can clone a
    /// canonical recipe dir verbatim.
    root: Option<PathBuf>,
    /// The stage repo the registry publishes into. Retention evicts a payload
    /// but keeps its pkg-meta, and the converger treats any N-V-R with a
    /// pkg-meta as built, so a plan must never re-file one.
    stage_root: Option<PathBuf>,
}

impl CrateNames {
    /// Bare names and the caller's release floor: the registry-less plan.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Unreadable or version-less recipes are an error naming each, since a dropped one re-plans at release 1;
    /// a dir without recipe.toml is skipped. Every name is indexed: the app root is a plain recipe too.
    pub fn load(registry_root: &Path) -> Result<Self, Error> {
        let mut out = Self { root: Some(registry_root.to_path_buf()), ..Self::default() };
        let recipes = registry_root.recipes_dir();
        let entries = match std::fs::read_dir(&recipes) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => {
                return Err(Error::RustLock(format!("read registry {}: {e}", recipes.display())));
            }
        };
        let mut broken: Vec<String> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    broken.push(format!("{}: {e}", recipes.display()));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path().join("recipe.toml");
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    broken.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            let doc = match text.parse::<toml::Value>() {
                Ok(d) => d,
                Err(e) => {
                    broken.push(format!("{}: {}", path.display(), e.message()));
                    continue;
                }
            };
            let Some(version) = doc
                .get("recipe")
                .and_then(|r| r.get("version"))
                .and_then(toml::Value::as_str)
            else {
                broken.push(format!("{}: no [recipe].version string", path.display()));
                continue;
            };
            let r = &doc["recipe"];
            let release = r.get("release").and_then(toml::Value::as_integer).unwrap_or(0) as u32;
            out.current.insert(name.clone(), (version.to_string(), release));
            if let Some(d) = r.get("description").and_then(toml::Value::as_str) {
                out.description.insert(name.clone(), d.to_string());
            }
            // By exclusion, so a section added to the schema later is carried without a code change.
            if let Some(tbl) = doc.as_table() {
                let carried: toml::value::Table = tbl
                    .iter()
                    .filter(|(k, _)| !RENDERED_SECTIONS.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if !carried.is_empty() {
                    out.sections.insert(name.clone(), carried);
                }
            }
            if let Some(b) = doc.get("build") {
                out.build.insert(name.clone(), b.clone());
            }
            // fmt drops `features = []` (F7), so under `[rust]` an absent key is the empty set.
            if let Some(r) = doc.get("rust") {
                let feats: Vec<String> = r
                    .get("features")
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_string)
                    .collect();
                out.features.insert(name.clone(), feats);
            }
            let edges = |k: &str| -> Vec<String> {
                doc.get("build_deps")
                    .and_then(|b| b.get(k))
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_string)
                    .collect()
            };
            out.deps.insert(name.clone(), (edges("host_only"), edges("needed")));
            if !name.starts_with("rust-") {
                continue;
            }
            let crate_name = crate_of_recipe(&name).to_string();
            let key = compat_key(version);
            if name == format!("rust-{crate_name}") {
                out.bare_key.insert(crate_name.clone(), key.clone());
            }
            out.by_line.insert((crate_name, key), name);
        }
        if !broken.is_empty() {
            broken.sort();
            return Err(Error::RustLock(format!(
                "registry {} has {} unusable recipe(s): {}",
                registry_root.display(),
                broken.len(),
                broken.join("; ")
            )));
        }
        Ok(out)
    }

    /// A line the registry names keeps that name; otherwise bare only when no other line holds it.
    fn resolve(&self, crate_name: &str, version: &str, run_top: &BTreeMap<String, String>) -> String {
        let key = compat_key(version);
        if let Some(hit) = self.by_line.get(&(crate_name.to_string(), key.clone())) {
            return hit.clone();
        }
        match (self.bare_key.get(crate_name), run_top.get(crate_name)) {
            // Another line already published under the bare name.
            (Some(bare), _) if *bare != key => {
                format!("rust-{crate_name}-{}", line_suffix(version))
            }
            // Unpublished crate, and this plan carries a higher line that will
            // take the bare name.
            (None, Some(top)) if top != version => {
                format!("rust-{crate_name}-{}", line_suffix(version))
            }
            _ => format!("rust-{crate_name}"),
        }
    }

    pub fn with_stage_root(mut self, stage_root: impl Into<PathBuf>) -> Self {
        self.stage_root = Some(stage_root.into());
        self
    }

    /// Re-filing a version the registry carries must advance the release: one N-V-R, one build.
    /// That includes one the stage repo published and canonical has since moved off
    /// (autocfg 1.5.1-1, evicted, then re-planned at 1.5.1-1 and never rebuilt).
    pub fn release_for(&self, recipe_name: &str, version: &str, floor: u32) -> u32 {
        let canonical = match self.current.get(recipe_name) {
            Some((v, r)) if v == version => r + 1,
            _ => 1,
        };
        let published = self.published_release(recipe_name, version).map_or(0, |r| r + 1);
        floor.max(canonical).max(published)
    }

    /// The highest release under `pkgs/<recipe>/<subpkg>/<version>/` in the stage repo.
    fn published_release(&self, recipe_name: &str, version: &str) -> Option<u32> {
        let pkg = self.stage_root.as_ref()?.join("pkgs").join(recipe_name);
        std::fs::read_dir(pkg)
            .ok()?
            .flatten()
            .filter_map(|sub| std::fs::read_dir(sub.path().join(version)).ok())
            .flat_map(|rels| rels.flatten())
            .filter_map(|rel| rel.file_name().to_str()?.parse::<u32>().ok())
            .max()
    }

    /// The canonical `[build]` table to carry forward onto `recipe_name`.
    fn build_table(&self, recipe_name: &str) -> Option<&toml::Value> {
        self.build.get(recipe_name)
    }

    /// The canonical set as-is, and only for the SAME version -- this feeds
    /// [`Self::feature_gap`], which classifies a re-cut and so must compare
    /// like with like. Carrying features onto a bump is
    /// [`Self::carry_features`].
    fn features_for(&self, recipe_name: &str, version: &str) -> Option<&[String]> {
        match self.current.get(recipe_name) {
            Some((v, _)) if v == version => self.features.get(recipe_name).map(Vec::as_slice),
            _ => None,
        }
    }

    /// The canonical features to carry onto a re-cut of `version`.
    ///
    /// Within one version that is the whole canonical set. Across a version
    /// bump it is the subset the new version still DECLARES. Both halves
    /// matter: naming a feature upstream removed fails the build outright,
    /// but dropping one upstream kept silently narrows a shared crate's API
    /// and breaks every other consumer that uses it -- re-cutting
    /// `rust-zvariant` 5.4 -> 5.13 from a lock that wanted neither `gvariant`
    /// nor `url` took out `rust-gvdb` and `rust-ashpd`, which were not in
    /// that lock at all.
    fn carry_features(
        &self,
        recipe_name: &str,
        version: &str,
        declared: &BTreeMap<String, Vec<String>>,
    ) -> Option<Vec<String>> {
        let have = self.features.get(recipe_name)?;
        let (canonical, _) = self.current.get(recipe_name)?;
        if canonical == version {
            return Some(have.clone());
        }
        let kept: Vec<String> =
            have.iter().filter(|f| declared.contains_key(f.as_str())).cloned().collect();
        (!kept.is_empty()).then_some(kept)
    }

    /// The matched half of [`Self::carry_features`]: a carried feature can be
    /// the implicit feature of an optional dependency, and enabling it without
    /// declaring that dependency asks the probe to link a crate the sysroot
    /// was never told to stage.
    ///
    /// Within one version that is the whole canonical `host_only`, since the
    /// crate's dependency table is fixed upstream. Across a bump it is only
    /// the entries a carried feature actually activates in the NEW version's
    /// table -- carrying every entry would stage a rustlib the new version
    /// dropped.
    fn carry_host_only(
        &self,
        recipe_name: &str,
        version: &str,
        declared: &BTreeMap<String, Vec<String>>,
        carried_features: &[String],
    ) -> Option<Vec<String>> {
        let (canonical_version, _) = self.current.get(recipe_name)?;
        let canonical = self.deps_of(recipe_name).0;
        if canonical_version == version {
            return Some(canonical.to_vec());
        }
        let wanted = activated_crates(declared, carried_features);
        let kept: Vec<String> =
            canonical.iter().filter(|e| wanted.contains(crate_of_recipe(e))).cloned().collect();
        (!kept.is_empty()).then_some(kept)
    }

    /// A plain set difference, since canonical recipes carry cargo's fully expanded set; empty when the
    /// registry lacks this version or the recipe declares no `features`.
    fn feature_gap(&self, recipe_name: &str, version: &str, planned: &[String]) -> Vec<String> {
        let Some(have) = self.features_for(recipe_name, version) else {
            return Vec::new();
        };
        let have: BTreeSet<&str> = have.iter().map(String::as_str).collect();
        planned.iter().filter(|f| !have.contains(f.as_str())).cloned().collect()
    }

    /// The canonical `[build_deps]` `(host_only, needed)` of `recipe_name`.
    fn deps_of(&self, recipe_name: &str) -> (&[String], &[String]) {
        self.deps.get(recipe_name).map_or((&[], &[]), |(h, n)| (h.as_slice(), n.as_slice()))
    }

    /// Sections, `[build]` and the description survive a bump untouched. The
    /// feature and host_only halves are version-sensitive and borrowed from
    /// owned vectors, so the caller fills them from [`Self::carry_features`]
    /// and [`Self::carry_host_only`].
    pub fn carried(&self, recipe_name: &str) -> Carried<'_> {
        Carried {
            build: self.build_table(recipe_name),
            features: None,
            host_only: None,
            description: self.description.get(recipe_name).map(String::as_str),
            sections: self.sections.get(recipe_name),
        }
    }

    /// The canonical recipe dir for `recipe_name`, when the index was loaded
    /// from a registry that carries it.
    pub fn recipe_dir(&self, recipe_name: &str) -> Option<PathBuf> {
        let dir = self.root.as_ref()?.recipe_dir(recipe_name);
        dir.join("recipe.toml").is_file().then_some(dir)
    }

    /// Transitive: a rebuilt crate moves its Merkle token and strands its consumers; binaries record the
    /// hash too but nothing links them, so the walk stops there.
    pub fn rustlib_consumers(&self, rehashed: &BTreeSet<String>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut frontier: Vec<&str> = rehashed.iter().map(String::as_str).collect();
        while let Some(dep) = frontier.pop() {
            for (name, (host_only, needed)) in &self.deps {
                if !rehashed.contains(name)
                    && host_only.iter().chain(needed).any(|e| e == dep)
                    && out.insert(name.clone())
                    && name.starts_with("rust-")
                {
                    frontier.push(name);
                }
            }
        }
        out
    }

    /// The `(version, release)` the registry carries under `recipe_name`.
    pub fn current(&self, recipe_name: &str) -> Option<(&str, u32)> {
        self.current.get(recipe_name).map(|(v, r)| (v.as_str(), *r))
    }

    /// A second coexisting semver line (`rust-getrandom-0_3`): what a reviewer most wants pulled out of a plan.
    fn has_other_line(&self, crate_name: &str, recipe_name: &str) -> bool {
        self.by_line.iter().any(|((c, _), n)| c == crate_name && n != recipe_name)
    }
}

/// What filing one planned crate would do to the registry it files into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanChange {
    /// The registry has no recipe under this name, and none for this crate.
    New,
    /// New name, but another semver line of the same crate is already
    /// published: this adds a coexisting package.
    NewLine,
    /// The registry has this line at an older version.
    VersionUp,
    /// Same version re-filed at `release + 1`: the root and members always, dependencies under `rebuild_all`.
    ReleaseUp,
    /// Same version, but this lock resolves features canonical lacks: re-cut with the union (moves the token).
    FeatureUp,
    /// Re-filed only because a crate it links is a [`Self::FeatureUp`] whose old token is gone.
    AbiUp,
    /// Older than the registry and filed anyway -- only ever the
    /// operator-provided root, whose downgrade is a deliberate ask.
    Downgrade,
    /// The registry is already at exactly this version. Not filed.
    Unchanged,
    /// Not filed: the lock is a lower bound and canonical carries a newer version.
    Superseded,
}

impl PlanChange {
    /// A new rustlib hash displaces the old exact-match provider, so every consumer must rebuild in the
    /// same closure or lose its provider at build time and at the flush gate.
    fn rehashes_rustlib(self) -> bool {
        matches!(
            self,
            Self::VersionUp
                | Self::ReleaseUp
                | Self::FeatureUp
                | Self::AbiUp
                | Self::Downgrade
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::NewLine => "new-line",
            Self::VersionUp => "version-up",
            Self::ReleaseUp => "release-up",
            Self::FeatureUp => "feature-up",
            Self::AbiUp => "abi-up",
            Self::Downgrade => "downgrade",
            Self::Unchanged => "unchanged",
            Self::Superseded => "superseded",
        }
    }

    /// Whether an entry in this class is rendered and filed as a target.
    pub fn is_filed(self) -> bool {
        !matches!(self, Self::Unchanged | Self::Superseded)
    }
}

/// One planned crate, classified against the registry it files into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    pub name: String,
    pub crate_name: String,
    pub version: String,
    /// The release it would be filed at; meaningless when not filed.
    pub release: u32,
    pub registry_version: Option<String>,
    pub registry_release: Option<u32>,
    pub is_root: bool,
    pub change: PlanChange,
}

/// The sole classifier: [`write_plan_recipes`] files exactly the `is_filed` entries, so dry run and apply agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanDiff {
    pub entries: Vec<PlanEntry>,
}

impl PlanDiff {
    pub fn filed(&self) -> usize {
        self.entries.iter().filter(|e| e.change.is_filed()).count()
    }

    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut out = BTreeMap::new();
        for e in &self.entries {
            *out.entry(e.change.as_str()).or_insert(0) += 1;
        }
        out
    }

    /// A mismatch at apply means the registry moved since the dry run the operator approved.
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for e in &self.entries {
            h.update(
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    e.name,
                    e.crate_name,
                    e.version,
                    e.release,
                    e.change.as_str(),
                    e.registry_version.as_deref().unwrap_or("-"),
                    e.registry_release.map_or(-1, i64::from),
                )
                .as_bytes(),
            );
        }
        h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
    }
}

/// `rebuild_all` is the rustc-epoch lever: a toolchain bump leaves every N-V-R `Equal`, so dependencies
/// re-file as [`PlanChange::ReleaseUp`]. A root with no operator source gets no entry.
pub fn plan_diff(
    plan: &RustLockPlan,
    names: &CrateNames,
    root_filed: bool,
    release: u32,
    rebuild_all: bool,
) -> PlanDiff {
    let mut entries = Vec::new();
    for p in &plan.packages {
        if p.is_root && !root_filed {
            continue;
        }
        let current = names.current(&p.package_name);
        let change = match current {
            None if names.has_other_line(&p.crate_name, &p.package_name) => PlanChange::NewLine,
            None => PlanChange::New,
            Some((have, _)) => match pkg_resolve::cmp_nvr(&p.version, 0, have, 0) {
                std::cmp::Ordering::Greater => PlanChange::VersionUp,
                // A member's version is the app's: filed on the root's terms.
                std::cmp::Ordering::Equal if p.needs_app_source() || rebuild_all => {
                    PlanChange::ReleaseUp
                }
                std::cmp::Ordering::Equal
                    if !names.feature_gap(&p.package_name, &p.version, &p.features).is_empty() =>
                {
                    PlanChange::FeatureUp
                }
                std::cmp::Ordering::Equal => PlanChange::Unchanged,
                std::cmp::Ordering::Less if p.needs_app_source() => PlanChange::Downgrade,
                std::cmp::Ordering::Less => PlanChange::Superseded,
            },
        };
        entries.push(PlanEntry {
            name: p.package_name.clone(),
            crate_name: p.crate_name.clone(),
            version: p.version.clone(),
            release: names.release_for(&p.package_name, &p.version, release),
            registry_version: current.map(|(v, _)| v.to_string()),
            registry_release: current.map(|(_, r)| r),
            is_root: p.is_root,
            change,
        });
    }
    // Pull every consumer of a rehashed crate into the dry run, version-ups included: otherwise the flush
    // is refused or a non-member loses its provider mid-wave (rust-pkg-lua at ur-project 0.0.56).
    let rehashed: BTreeSet<String> = entries
        .iter()
        .filter(|e| e.change.rehashes_rustlib())
        .map(|e| e.name.clone())
        .collect();
    for consumer in names.rustlib_consumers(&rehashed) {
        let Some((version, have)) = names.current(&consumer) else { continue };
        let crate_name = consumer.strip_prefix("rust-").unwrap_or(&consumer).to_string();
        match entries.iter_mut().find(|e| e.name == consumer) {
            Some(e) if e.change == PlanChange::Unchanged => e.change = PlanChange::AbiUp,
            Some(_) => {}
            None => entries.push(PlanEntry {
                name: consumer.clone(),
                crate_name,
                version: version.to_string(),
                release: names.release_for(&consumer, version, release),
                registry_version: Some(version.to_string()),
                registry_release: Some(have),
                is_root: false,
                change: PlanChange::AbiUp,
            }),
        }
    }
    PlanDiff { entries }
}

/// Every crate line lands on the registry's existing name or a minted `-<maj>_<min>` one.
pub fn apply_registry_names(plan: &mut RustLockPlan, names: &CrateNames) {
    // Highest version of each crate in this plan: when the registry has no
    // opinion, that line takes the bare name and the rest take suffixes.
    let mut run_top: BTreeMap<String, String> = BTreeMap::new();
    for p in &plan.packages {
        match run_top.get(&p.crate_name) {
            Some(cur) if !version_gt(&p.version, cur) => {}
            _ => {
                run_top.insert(p.crate_name.clone(), p.version.clone());
            }
        }
    }
    // Everything built from the app tarball is versioned in lockstep with the
    // app, so it never gets a line suffix (`-0_0`): the members, and the
    // library half of a lib+bin root, which has no subdir when the root is
    // the workspace root (a single-crate repo planned without app_subdir).
    let internal: BTreeSet<&str> = plan
        .packages
        .iter()
        .filter(|p| p.needs_app_source())
        .map(|p| p.crate_name.as_str())
        .collect();
    let resolve = |c: &str, v: &str| -> String {
        if internal.contains(c) {
            format!("rust-{c}")
        } else {
            names.resolve(c, v, &run_top)
        }
    };
    let renamed: Vec<(String, Vec<String>)> = plan
        .packages
        .iter()
        .map(|p| {
            let name = if p.is_root && p.is_bin {
                p.package_name.clone()
            } else {
                resolve(&p.crate_name, &p.version)
            };
            let mut host_only: Vec<String> =
                p.host_only_ids.iter().map(|(c, v)| resolve(c, v)).collect();
            host_only.sort();
            host_only.dedup();
            (name, host_only)
        })
        .collect();
    for (p, (name, host_only)) in plan.packages.iter_mut().zip(renamed) {
        p.package_name = name;
        p.host_only = host_only;
    }
}

/// Internal crates rarely declare a homepage; the operator supplies the project's once per plan.
pub fn apply_internal_homepage(plan: &mut RustLockPlan, homepage: &str) {
    if homepage.is_empty() {
        return;
    }
    for p in &mut plan.packages {
        if p.needs_app_source() && p.homepage.is_empty() {
            p.homepage = sanitize_meta(homepage);
        }
    }
}

/// The source is one tarball, so its version wins over a member's placeholder (`0.0.0`), which
/// would otherwise classify the whole hub as a downgrade. crates.io deps keep the lock's version.
pub fn apply_app_version(plan: &mut RustLockPlan, version: &str) {
    if version.is_empty() {
        return;
    }
    for p in &mut plan.packages {
        if p.needs_app_source() {
            p.version = sanitize_meta(version);
        }
    }
}

/// The dispatcher cannot derive these (the source is unpacked only later), so they enter the recipe here.
fn pkgconfig_deps_from_metadata(metadata: &Option<serde_json::Value>) -> Vec<String> {
    let mut modules: BTreeSet<String> = BTreeSet::new();
    if let Some(sd) = metadata.as_ref().and_then(|m| m.get("system-deps")) {
        collect_system_deps_modules(sd, &mut modules);
    }
    modules.into_iter().map(|m| format!("pkgconfig:{m}")).collect()
}

/// Crates that probe pkg-config from build.rs instead of declaring system-deps, which rust_plan cannot read.
fn pkgconfig_override(crate_name: &str) -> &'static [&'static str] {
    match crate_name {
        "yeslogic-fontconfig-sys" => &["fontconfig"],
        _ => &[],
    }
}

/// System-deps modules plus [`pkgconfig_override`]; sorted and deduped.
fn pkgconfig_deps_for(crate_name: &str, metadata: &Option<serde_json::Value>) -> Vec<String> {
    let mut deps: BTreeSet<String> =
        pkgconfig_deps_from_metadata(metadata).into_iter().collect();
    for m in pkgconfig_override(crate_name) {
        deps.insert(format!("pkgconfig:{m}"));
    }
    deps.into_iter().collect()
}

/// A string or keyed table names the key; a `name` names itself; any other table is a cfg group to recurse.
/// Gated modules count too: an unused `.pc` is harmless, a missing one breaks build.rs.
fn collect_system_deps_modules(node: &serde_json::Value, out: &mut BTreeSet<String>) {
    let Some(obj) = node.as_object() else { return };
    for (key, val) in obj {
        match val {
            serde_json::Value::String(_) => {
                out.insert(key.clone());
            }
            serde_json::Value::Object(fields) => {
                if let Some(name) = fields.get("name").and_then(|n| n.as_str()) {
                    out.insert(name.to_string());
                } else if fields.contains_key("version")
                    || fields.contains_key("feature")
                    || fields.contains_key("optional")
                {
                    out.insert(key.clone());
                } else {
                    collect_system_deps_modules(val, out);
                }
            }
            _ => {}
        }
    }
}

/// pkg-meta needs one printable ASCII line; a multi-line description breaks the meta parser.
fn sanitize_meta(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else if ch.is_ascii_graphic() {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim_end().to_string()
}

/// cargo's deprecated `MIT/Apache-2.0` is not SPDX and the pkg-meta parser rejects it.
fn normalize_license(s: &str) -> String {
    let s = sanitize_meta(s);
    if s.contains('/') {
        s.split('/').map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" OR ")
    } else {
        s
    }
}

/// A dep edge is build-relevant when any of its kinds is normal or build; a
/// purely dev edge (`criterion`, `trybuild`) is not linked and is excluded.
fn is_build_relevant(dep: &NodeDep) -> bool {
    dep.dep_kinds.iter().any(|k| matches!(k.kind.as_deref(), None | Some("build")))
}

/// A purely dev edge: what the check phase's `rustc --test` links and the
/// shipped rlib never does. An edge in both tables is build-relevant instead.
fn is_dev_only(dep: &NodeDep) -> bool {
    !is_build_relevant(dep) && dep.dep_kinds.iter().any(|k| k.kind.as_deref() == Some("dev"))
}

/// Whether a crate has a library target. Only such a crate gets a check: the
/// phase compiles `src/lib.rs` with `rustc --test`, and `check_command` skips a
/// bin outright, so a bin-only crate needs no dev-deps staged for it.
fn has_lib_target(pkg: &PkgMeta) -> bool {
    pkg.targets.iter().any(|t| {
        t.kind
            .iter()
            .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro" | "cdylib" | "staticlib"))
    })
}

/// A member whose own test harness the check phase can build, and whose
/// dev-deps therefore need staging.
fn harness_member(id: &str, by_id: &BTreeMap<&str, &PkgMeta>, members: &BTreeSet<String>) -> bool {
    members.contains(id) && by_id.get(id).is_some_and(|p| has_lib_target(p))
}

/// What `root` reaches over build-relevant edges, plus any edge `extra`
/// accepts. `extra` is called with the crate the edge leaves from.
fn reachable<F>(root: &str, node_by_id: &BTreeMap<&str, &Node>, mut extra: F) -> BTreeSet<String>
where
    F: FnMut(&str, &NodeDep) -> bool,
{
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(node) = node_by_id.get(id.as_str()) else { continue };
        for d in &node.deps {
            if is_build_relevant(d) || extra(&id, d) {
                stack.push(d.pkg.clone());
            }
        }
    }
    seen
}

/// Which dev-dep edges to stage per workspace member, for the check phase's
/// `rustc --test` compile only.
///
/// Two kinds of edge are refused, because staging them costs more than the
/// tests are worth:
///
/// * **A cycle.** Dev-deps may be cyclic in cargo and often are here --
///   `autobuilder-core` dev-depends on the probe crates that depend on it --
///   but `[build_deps]` is a build order, so a cycle there deadlocks the
///   closure. Edges are taken in a deterministic order and one that would
///   close a cycle is dropped. This covers a self edge too, the degenerate
///   case: `pkg-install` and `pkg-state` dev-depend on their own path to turn
///   a feature on under test, and must not become build-deps of themselves.
/// * **A second semver line of an ident the build already links.** Two staged
///   lines of one ident collapse `declared_rustlib_deps` to nothing for it, and
///   the build's `--extern` falls back to whichever artifact ranks top -- an
///   abi decision the harness has no business making.
///
/// A refused edge costs only that crate's own check (`failed_to_run`, as
/// before); the check is post-gate and non-fatal, so it cannot fail a build.
fn harness_edges(
    closure: &BTreeSet<String>,
    node_by_id: &BTreeMap<&str, &Node>,
    by_id: &BTreeMap<&str, &PkgMeta>,
    members: &BTreeSet<String>,
) -> BTreeMap<String, BTreeSet<String>> {
    // Build-relevant adjacency inside the closure: the order a cycle check has
    // to respect, and the graph `[build_deps]` already encodes.
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for id in closure {
        let Some(node) = node_by_id.get(id.as_str()) else { continue };
        let e = adj.entry(id.as_str()).or_default();
        for d in &node.deps {
            if is_build_relevant(d) && closure.contains(&d.pkg) {
                e.insert(d.pkg.as_str());
            }
        }
    }

    let mut accepted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // `from` reaches `to` over build edges plus the dev edges taken so far.
    let reaches = |from: &str, to: &str, taken: &BTreeMap<String, BTreeSet<String>>| {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut stack = vec![from];
        while let Some(x) = stack.pop() {
            if x == to {
                return true;
            }
            if !seen.insert(x) {
                continue;
            }
            if let Some(ds) = adj.get(x) {
                stack.extend(ds.iter().copied());
            }
            if let Some(ds) = taken.get(x) {
                stack.extend(ds.iter().map(String::as_str));
            }
        }
        false
    };

    for id in closure {
        if !harness_member(id, by_id, members) {
            continue;
        }
        let Some(node) = node_by_id.get(id.as_str()) else { continue };
        // What the build links, by ident: a harness edge may not add a second
        // line of any of these.
        let mut build_lines: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for d in &node.deps {
            if !is_build_relevant(d) {
                continue;
            }
            if let Some(p) = by_id.get(d.pkg.as_str()) {
                build_lines.entry(crate_ident(&p.name)).or_default().insert(p.version.as_str());
            }
        }
        for d in &node.deps {
            if !is_dev_only(d) || !closure.contains(&d.pkg) {
                continue;
            }
            let Some(dep_pkg) = by_id.get(d.pkg.as_str()) else { continue };
            if build_lines
                .get(&crate_ident(&dep_pkg.name))
                .is_some_and(|vs| !vs.contains(dep_pkg.version.as_str()))
            {
                continue;
            }
            if reaches(&d.pkg, id, &accepted) {
                continue;
            }
            accepted.entry(id.clone()).or_default().insert(d.pkg.clone());
        }
    }
    accepted
}

/// The name a `dep:<key>` marker and a `<key>/<feat>` feature value use for
/// this dependency: the rename when the manifest renamed it, else the package.
fn dep_key(d: &DeclaredDep) -> &str {
    d.rename.as_deref().unwrap_or(&d.name)
}

/// Only narrows between two semver lines of one crate; an unreadable req fails to narrow.
fn req_selects(req: &str, version: &str) -> bool {
    let tok: String = req
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    tok.is_empty() || compat_key(&tok) == compat_key(version)
}

/// Resolve deps are keyed by package, not manifest line; a req that narrows to nothing keeps every candidate
/// (over-requesting is clamped by the caller, under-requesting is not).
fn resolve_declared(node: &Node, by_id: &BTreeMap<&str, &PkgMeta>, d: &DeclaredDep) -> Vec<String> {
    let want = d.kind.as_deref();
    let cands: Vec<&NodeDep> = node
        .deps
        .iter()
        .filter(|e| e.dep_kinds.iter().any(|k| k.kind.as_deref() == want))
        .filter(|e| by_id.get(e.pkg.as_str()).map(|p| p.name == d.name).unwrap_or(false))
        .collect();
    if cands.len() > 1 {
        let narrowed: Vec<&NodeDep> = cands
            .iter()
            .copied()
            .filter(|e| {
                by_id.get(e.pkg.as_str()).map(|p| req_selects(&d.req, &p.version)).unwrap_or(false)
            })
            .collect();
        if !narrowed.is_empty() {
            return narrowed.iter().map(|e| e.pkg.clone()).collect();
        }
    }
    cands.iter().map(|e| e.pkg.clone()).collect()
}

/// Per-package enabled set (with `dep:<key>` markers); [`plan_from_metadata`] uses it as a diff of two runs.
fn derive_features(
    by_id: &BTreeMap<&str, &PkgMeta>,
    node_by_id: &BTreeMap<&str, &Node>,
    seeds: &[String],
    include_dev: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut enabled: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut queue: Vec<String> = Vec::new();
    for s in seeds {
        let Some(node) = node_by_id.get(s.as_str()) else { continue };
        enabled.insert(s.clone(), node.features.iter().cloned().collect());
        queue.push(s.clone());
    }
    while let Some(id) = queue.pop() {
        let (Some(pkg), Some(node)) = (by_id.get(id.as_str()), node_by_id.get(id.as_str())) else {
            continue;
        };
        let mut set = enabled.get(&id).cloned().unwrap_or_default();
        // `<dep>/<feat>` and `<dep>?/<feat>` feature values, collected per
        // dependency key and handed on with that dependency's own request.
        let mut cross: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let optional: BTreeSet<&str> =
            pkg.dependencies.iter().filter(|d| d.optional).map(dep_key).collect();
        // A `dep?/feat` activation fires once the dependency is in the graph,
        // and a dependency declared non-optional ANYWHERE is in it without any
        // feature saying so. One crate can declare the same dependency twice:
        // glycin 4.0.2 lists `glycin-external` optional with no target and
        // again non-optional under `cfg(target_os = "linux")`, so on linux
        // cargo honours `glycin-external?/async-io` while reading `optional`
        // alone calls the dep absent and drops the whole async runtime.
        // `--filter-platform` prunes the resolve but not this list, so ask
        // `resolve_declared` whether the declaration survived for this target.
        let present: BTreeSet<&str> = pkg
            .dependencies
            .iter()
            .filter(|d| !d.optional && !resolve_declared(node, by_id, d).is_empty())
            .map(dep_key)
            .collect();
        loop {
            let mut grew = false;
            for f in set.iter().cloned().collect::<Vec<_>>() {
                let Some(vals) = pkg.features.get(&f) else { continue };
                for v in vals {
                    if let Some(dep) = v.strip_prefix("dep:") {
                        grew |= set.insert(format!("dep:{dep}"));
                    } else if let Some((d, feat)) = v.split_once('/') {
                        match d.strip_suffix('?') {
                            Some(weak)
                                if !set.contains(&format!("dep:{weak}"))
                                    && !present.contains(weak) => {}
                            Some(weak) => {
                                grew |= cross
                                    .entry(weak.to_string())
                                    .or_default()
                                    .insert(feat.to_string());
                            }
                            None => {
                                if optional.contains(d) {
                                    grew |= set.insert(format!("dep:{d}"));
                                }
                                grew |=
                                    cross.entry(d.to_string()).or_default().insert(feat.to_string());
                            }
                        }
                    } else {
                        grew |= set.insert(v.clone());
                    }
                }
            }
            if !grew {
                break;
            }
        }
        enabled.insert(id.clone(), set.clone());

        for d in &pkg.dependencies {
            if !include_dev && d.kind.as_deref() == Some("dev") {
                continue;
            }
            let key = dep_key(d);
            if d.optional && !set.contains(&format!("dep:{key}")) {
                continue;
            }
            let mut req: BTreeSet<String> = d.features.iter().cloned().collect();
            if d.uses_default_features {
                req.insert("default".to_string());
            }
            if let Some(extra) = cross.get(key) {
                req.extend(extra.iter().cloned());
            }
            for target in resolve_declared(node, by_id, d) {
                let fresh = !enabled.contains_key(&target);
                let got = enabled.entry(target.clone()).or_default();
                let before = got.len();
                got.extend(req.iter().cloned());
                if fresh || got.len() != before {
                    queue.push(target);
                }
            }
        }
    }
    enabled
}

const CRATES_IO_GIT: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE: &str = "sparse+https://index.crates.io/";

/// `checksums` is keyed `"<name> <version>"`; a non-root `git+` or outside-path dep is a hard error.
pub fn plan_from_metadata(
    metadata_json: &str,
    checksums: &BTreeMap<String, String>,
) -> Result<RustLockPlan, Error> {
    let md: Metadata = serde_json::from_str(metadata_json)
        .map_err(|e| Error::RustLock(format!("parse cargo metadata: {e}")))?;

    let by_id: BTreeMap<&str, &PkgMeta> = md.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let node_by_id: BTreeMap<&str, &Node> =
        md.resolve.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let root = md
        .resolve
        .root
        .as_deref()
        .ok_or_else(|| Error::RustLock("no root package (a virtual workspace is not supported in v0)".into()))?;

    // cargo folds dev-dep feature requests in without attribution; derive with and without dev edges and
    // subtract the difference, so gaps in the re-derivation cancel and untouched crates keep cargo's answer.
    let seeds: Vec<String> = if md.workspace_members.is_empty() {
        vec![root.to_string()]
    } else {
        md.workspace_members.clone()
    };
    let with_dev = derive_features(&by_id, &node_by_id, &seeds, true);
    let without_dev = derive_features(&by_id, &node_by_id, &seeds, false);

    // The workspace members, whose dev-deps cargo resolves (a registry crate's
    // are never in the lock, so this set bounds the harness expansion below).
    let members: BTreeSet<String> = seeds.iter().cloned().collect();

    // Normal and build edges, plus a member's dev edges: those crates are not
    // linked into any shipped rlib, but the check phase's `rustc --test`
    // compile links them, so they need recipes and a place in the closure.
    // Without them `link_dev_deps` silently skips every `#[cfg(test)]` module's
    // imports and the check reports `failed_to_run` with zero tests.
    //
    // Taken in two passes, so that a crate reachable only over a dev edge
    // `harness_edges` goes on to refuse does not linger as a member no recipe
    // names: the candidate closure offers every member dev edge, and the real
    // one keeps just the edges that survived.
    let candidate = reachable(root, &node_by_id, |id, d| {
        is_dev_only(d) && harness_member(id, &by_id, &members)
    });
    let harness_edges = harness_edges(&candidate, &node_by_id, &by_id, &members);
    let closure = reachable(root, &node_by_id, |id, d| {
        harness_edges.get(id).is_some_and(|e| e.contains(&d.pkg))
    });

    let mut packages: Vec<CratePkgPlan> = Vec::new();
    for id in &closure {
        let pkg = by_id
            .get(id.as_str())
            .ok_or_else(|| Error::RustLock(format!("package {id:?} in resolve graph but not in packages")))?;
        let is_root = id == root;
        let registry = match pkg.source.as_deref() {
            Some(CRATES_IO_GIT | CRATES_IO_SPARSE) => true,
            Some(src) if src.starts_with("registry+") || src.starts_with("sparse+") => {
                return Err(Error::RustLock(format!(
                    "dependency {} {} comes from registry {src:?}; only crates.io crates can be \
                     fetched from static.crates.io",
                    pkg.name, pkg.version
                )));
            }
            _ => false,
        };
        // A path package inside the workspace is internal; any other non-registry source has no tarball.
        let subdir = if registry {
            None
        } else {
            match workspace_subdir(&md.workspace_root, &pkg.manifest_path) {
                Some(sub) => sub,
                // The root is inside its own tree even when metadata carries no paths.
                None if is_root => None,
                None => {
                    return Err(Error::RustLock(format!(
                        "dependency {} {} is neither a registry crate nor a workspace member \
                         (source {:?}, manifest {:?}); git+ deps and path deps outside the app \
                         tree are not supported -- there is no tarball to build them from",
                        pkg.name, pkg.version, pkg.source, pkg.manifest_path
                    )));
                }
            }
        };

        let is_proc_macro = pkg.targets.iter().any(|t| t.kind.iter().any(|k| k == "proc-macro"));
        let has_lib = has_lib_target(pkg);
        let has_bin = pkg.targets.iter().any(|t| t.kind.iter().any(|k| k == "bin"));
        // A lib+bin dependency is a library: building its bin fails and yields no rustlib.
        let is_bin = if is_root { has_bin } else { has_bin && !has_lib };
        // For a lib+bin dependency, force the probe's lib routing.
        let crate_type_lib = !is_root && has_lib && has_bin && !is_proc_macro;
        // One bin target names the root (`pkg-cli` ships `pkg`); several fall back to the package name, since
        // cargo sorts targets alphabetically. A rustlib-only root takes the `rust-` prefix.
        let bin_targets: Vec<&str> = pkg
            .targets
            .iter()
            .filter(|t| t.kind.iter().any(|k| k == "bin"))
            .map(|t| t.name.as_str())
            .collect();
        let bin_target = match bin_targets.as_slice() {
            [only] => Some((*only).to_string()),
            _ => None,
        };
        let package_name = match (is_root && is_bin, &bin_target) {
            (true, Some(bin)) => bin.clone(),
            (true, None) => pkg.name.clone(),
            _ => format!("rust-{}", pkg.name),
        };

        let node = node_by_id.get(id.as_str());
        let mut features = node.map(|n| n.features.clone()).unwrap_or_default();
        if let (Some(all), Some(plain)) = (with_dev.get(id), without_dev.get(id)) {
            features.retain(|f| !all.contains(f) || plain.contains(f));
        }
        features.sort();

        let mut host_only: Vec<String> = Vec::new();
        let mut host_only_ids: Vec<(String, String)> = Vec::new();
        let mut dep_externs: BTreeMap<String, String> = BTreeMap::new();
        if let Some(node) = node {
            for d in &node.deps {
                if !is_build_relevant(d) {
                    continue;
                }
                if let Some(dep_pkg) = by_id.get(d.pkg.as_str()) {
                    host_only.push(format!("rust-{}", dep_pkg.name));
                    host_only_ids.push((dep_pkg.name.clone(), dep_pkg.version.clone()));
                    // Only an override that differs; the build engine defaults to the package ident.
                    let pkg_ident = crate_ident(&dep_pkg.name);
                    let import_ident = crate_ident(&d.name);
                    if !import_ident.is_empty() && import_ident != pkg_ident {
                        dep_externs.insert(pkg_ident, import_ident);
                    }
                }
            }
        }
        host_only.sort();
        host_only.dedup();
        host_only_ids.sort();
        host_only_ids.dedup();

        let entries = packages.len();
        let sha256 = if is_root || subdir.is_some() {
            String::new()
        } else {
            checksums
                .get(&format!("{} {}", pkg.name, pkg.version))
                .cloned()
                .ok_or_else(|| Error::RustLock(format!("no checksum for {} {} in Cargo.lock", pkg.name, pkg.version)))?
        };

        packages.push(CratePkgPlan {
            package_name,
            crate_name: pkg.name.clone(),
            version: pkg.version.clone(),
            sha256,
            is_root,
            is_bin,
            is_proc_macro,
            crate_type_lib,
            features,
            declared_features: pkg.features.clone(),
            host_only,
            host_only_ids,
            dep_externs,
            pkgconfig: pkgconfig_deps_for(&pkg.name, &pkg.metadata),
            description: sanitize_meta(pkg.description.as_deref().unwrap_or_default()),
            homepage: sanitize_meta(
                pkg.homepage.as_deref().or(pkg.repository.as_deref()).unwrap_or_default(),
            ),
            license: normalize_license(pkg.license.as_deref().unwrap_or_default()),
            subdir: subdir.clone(),
        });

        // A lib+bin root splits into the bin and the library other internal crates link.
        if is_root && is_bin && has_lib && !is_proc_macro {
            let lib_name = format!("rust-{}", pkg.name);
            let mut lib = packages.last().expect("root just pushed").clone();
            let bin = packages.last_mut().expect("root just pushed");
            bin.host_only.push(lib_name.clone());
            bin.host_only.sort();
            bin.host_only_ids.push((pkg.name.clone(), pkg.version.clone()));
            bin.host_only_ids.sort();
            lib.package_name = lib_name;
            lib.is_bin = false;
            lib.crate_type_lib = true;
            packages.push(lib);
        }

        // Harness-only edges, appended after the build's own, so a crate in
        // both tables keeps the line the shipped rlib compiled against and its
        // `dep_externs` rename wins over a harness-only one for that ident.
        let edges = harness_edges.get(id.as_str());
        if let (Some(node), Some(edges)) = (node, edges) {
            // The entry that runs a check is the one carrying the library: for
            // a lib+bin root that is the half split off above, never the bin,
            // whose check `check_command` skips outright.
            if let Some(target) = packages[entries..].iter_mut().find(|p| !p.is_bin) {
                for d in node.deps.iter().filter(|d| edges.contains(&d.pkg)) {
                    let Some(dep_pkg) = by_id.get(d.pkg.as_str()) else { continue };
                    target.host_only.push(format!("rust-{}", dep_pkg.name));
                    target.host_only_ids.push((dep_pkg.name.clone(), dep_pkg.version.clone()));
                    let pkg_ident = crate_ident(&dep_pkg.name);
                    let import_ident = crate_ident(&d.name);
                    if !import_ident.is_empty() && import_ident != pkg_ident {
                        target.dep_externs.entry(pkg_ident).or_insert(import_ident);
                    }
                }
                target.host_only.sort();
                target.host_only.dedup();
                target.host_only_ids.sort();
                target.host_only_ids.dedup();
            }
        }
    }

    // Topo order (dependencies first) using designer's own ranker over the
    // package-name graph; the root binary, depending on everything, ranks last.
    let names: BTreeSet<String> = packages.iter().map(|p| p.package_name.clone()).collect();
    let host_only_of: BTreeMap<String, Vec<String>> =
        packages.iter().map(|p| (p.package_name.clone(), p.host_only.clone())).collect();
    let topo = crate::closure::topo_plan(&names, &|n| host_only_of.get(n).cloned().unwrap_or_default());
    packages.sort_by_key(|p| {
        (*topo.ranks.get(&p.package_name).unwrap_or(&i64::MAX), p.package_name.clone())
    });

    Ok(RustLockPlan { packages })
}

/// `None` outside `workspace_root`; `Some(None)` for the workspace root itself.
fn workspace_subdir(workspace_root: &str, manifest_path: &str) -> Option<Option<String>> {
    if workspace_root.is_empty() || manifest_path.is_empty() {
        return None;
    }
    let dir = Path::new(manifest_path).parent()?;
    match dir.strip_prefix(workspace_root) {
        Ok(rel) if rel.as_os_str().is_empty() => Some(None),
        Ok(rel) => Some(Some(rel.to_string_lossy().into_owned())),
        Err(_) => None,
    }
}

/// Extract crate `.crate` sha256s from a `Cargo.lock`, keyed `"<name> <version>"`.
/// Entries without a checksum (the root/path members) are skipped.
pub(crate) fn parse_lock_checksums(lock_text: &str) -> Result<BTreeMap<String, String>, Error> {
    let doc: toml::Value =
        toml::from_str(lock_text).map_err(|e| Error::RustLock(format!("parse Cargo.lock: {e}")))?;
    let mut out = BTreeMap::new();
    if let Some(pkgs) = doc.get("package").and_then(|v| v.as_array()) {
        for p in pkgs {
            let (Some(name), Some(version), Some(sum)) = (
                p.get("name").and_then(|v| v.as_str()),
                p.get("version").and_then(|v| v.as_str()),
                p.get("checksum").and_then(|v| v.as_str()),
            ) else {
                continue;
            };
            out.insert(format!("{name} {version}"), sum.to_string());
        }
    }
    Ok(out)
}

/// One field per fact cargo cannot re-derive: separate `Option` parameters are how sections got dropped.
#[derive(Debug, Default, Clone, Copy)]
pub struct Carried<'a> {
    /// The canonical `[build]` table (`rust-spdx`'s `license_scan_exclude`,
    /// pkg's completion `post_install`).
    pub build: Option<&'a toml::Value>,
    /// The canonical `[rust] features`, unioned in so a re-cut never narrows
    /// a published crate's feature set. Version-gated by the caller.
    pub features: Option<&'a [String]>,
    /// The canonical `[build_deps] host_only`, unioned in for the same reason
    /// and as the matched half of `features`: a carried feature can be the
    /// implicit feature of an optional dependency, and enabling it without
    /// declaring that dependency asks the probe to link a crate the sysroot
    /// was never told to stage. Version-gated by the caller.
    pub host_only: Option<&'a [String]>,
    /// The canonical `[recipe] description`, which may be a correction of
    /// upstream's.
    pub description: Option<&'a str>,
    /// Canonical top-level sections this renderer does not own.
    pub sections: Option<&'a toml::value::Table>,
}

/// `source_override` marks the root and supplies its `(url, sha256)`; `None` synthesizes the `.crate` source.
pub fn render_recipe(
    plan: &CratePkgPlan,
    source_override: Option<(&str, &str)>,
    release: u32,
    carried: Carried<'_>,
) -> toml::Value {
    let Carried { build, features: carry_features, host_only: carry_host_only, description, sections } =
        carried;
    let s = |v: &str| toml::Value::String(v.to_string());
    let arr = |xs: &[String]| toml::Value::Array(xs.iter().map(|x| s(x)).collect());

    let mut recipe = toml::value::Table::new();
    recipe.insert("name".into(), s(&plan.package_name));
    recipe.insert("version".into(), s(&plan.version));
    recipe.insert("release".into(), toml::Value::Integer(release as i64));
    // Canonical wins; not version-gated, since a stale description misinforms but never breaks a build.
    match description.filter(|d| !d.is_empty()) {
        Some(d) => {
            recipe.insert("description".into(), s(d));
        }
        None if !plan.description.is_empty() => {
            recipe.insert("description".into(), s(&plan.description));
        }
        None => {}
    }
    if !plan.homepage.is_empty() {
        recipe.insert("homepage".into(), s(&plan.homepage));
    }
    if !plan.license.is_empty() {
        recipe.insert("license_hint".into(), s(&plan.license));
    }

    let (url, sha) = match source_override {
        Some((u, h)) => (u.to_string(), h.to_string()),
        None => (
            format!(
                "https://static.crates.io/crates/{c}/{c}-{v}.crate",
                c = plan.crate_name,
                v = plan.version
            ),
            plan.sha256.clone(),
        ),
    };
    let mut source = toml::value::Table::new();
    // Members share the app tarball as `ur` and their `[build] subdir` picks
    // the crate. A root at the workspace root is a plain one-source recipe,
    // `main`, as every canonical single-crate app spells it; it is still the
    // app tarball, so it is not a `.crate` unpacked in place either.
    source.insert("name".into(), s(if plan.is_internal() { "ur" } else { "main" }));
    source.insert("url".into(), s(&url));
    source.insert("sha256".into(), s(&sha));
    if !plan.needs_app_source() {
        source.insert("unpack_to".into(), s("."));
    }

    let mut build_deps = toml::value::Table::new();
    // Empty for every non-sys crate.
    build_deps.insert("needed".into(), arr(&plan.pkgconfig));
    let mut host_only = plan.host_only.clone();
    if let Some(carry) = carry_host_only {
        host_only.extend(carry.iter().cloned());
        host_only.sort();
        host_only.dedup();
    }
    build_deps.insert("host_only".into(), arr(&host_only));

    let mut rust = toml::value::Table::new();
    // A member always states it: the whole app tarball does not tell the probe which half to build.
    if plan.needs_app_source() {
        rust.insert("crate_type".into(), s(if plan.is_bin { "bin" } else { "lib" }));
    } else if plan.crate_type_lib {
        rust.insert("crate_type".into(), s("lib"));
    }
    rust.insert("default_features".into(), toml::Value::Boolean(false));
    let mut features = plan.features.clone();
    if let Some(carry) = carry_features {
        features.extend(carry.iter().cloned());
        features.sort();
        features.dedup();
    }
    rust.insert("features".into(), arr(&features));
    if !plan.dep_externs.is_empty() {
        let mut externs = toml::value::Table::new();
        for (pkg_ident, import_ident) in &plan.dep_externs {
            externs.insert(pkg_ident.clone(), s(import_ident));
        }
        rust.insert("dep_externs".into(), toml::Value::Table(externs));
    }

    let mut doc = toml::value::Table::new();
    doc.insert("recipe".into(), toml::Value::Table(recipe));
    doc.insert("source".into(), toml::Value::Array(vec![toml::Value::Table(source)]));
    doc.insert("build_deps".into(), toml::Value::Table(build_deps));
    doc.insert("rust".into(), toml::Value::Table(rust));
    // Always: an in-tree build system (librsvg's meson) would outrank rustcrate, and every canonical
    // rust-* recipe carries it, so regenerated recipes stay byte-comparable.
    let mut probes = toml::value::Table::new();
    probes.insert("preferred".into(), s("rustcrate"));
    doc.insert("probes".into(), toml::Value::Table(probes));
    // Re-emitted verbatim so regenerating never drops a hand fix.
    let carried = build.and_then(toml::Value::as_table).cloned();
    match (&plan.subdir, carried) {
        (None, None) => {}
        (None, Some(b)) => {
            doc.insert("build".into(), toml::Value::Table(b));
        }
        (Some(sub), carried) => {
            // Derived `subdir` wins over a stale carried one; carried keys follow in their order.
            let mut b = toml::value::Table::new();
            b.insert("subdir".into(), s(sub));
            for (k, v) in carried.unwrap_or_default() {
                if k != "subdir" {
                    b.insert(k, v);
                }
            }
            doc.insert("build".into(), toml::Value::Table(b));
        }
    }
    // Keyed by exclusion, so no collision; format_recipe orders them afterwards.
    for (k, v) in sections.into_iter().flatten() {
        doc.insert(k.clone(), v.clone());
    }
    toml::Value::Table(doc)
}

/// The server half of a plan: the caller ran `cargo metadata` and sent its output with the lock text.
/// Both are untrusted, so what they name has to be shaped like what cargo would have named.
pub fn plan_from_parts(metadata_json: &str, lock_text: &str) -> Result<RustLockPlan, Error> {
    let checksums = parse_lock_checksums(lock_text)?;
    let plan = plan_from_metadata(metadata_json, &checksums)?;
    validate_plan(&plan)?;
    Ok(plan)
}

/// A name becomes a staging dir and a recipe name, a subdir a `[build] subdir`.
fn validate_plan(plan: &RustLockPlan) -> Result<(), Error> {
    let bad = |what: &str, v: &str| Err(Error::RustLock(format!("metadata names {what} {v:?}")));
    for p in &plan.packages {
        for (what, v) in [("package", &p.package_name), ("crate", &p.crate_name)] {
            if !is_cargo_name(v) {
                return bad(what, v);
            }
        }
        if !is_version(&p.version) {
            return bad("version", &p.version);
        }
        if !p.sha256.is_empty() && !is_sha256(&p.sha256) {
            return bad("checksum", &p.sha256);
        }
        if let Some(sub) = &p.subdir {
            let normal = Path::new(sub).components().all(|c| matches!(c, std::path::Component::Normal(_)));
            if !normal || sub.is_empty() {
                return bad("member subdir", sub);
            }
        }
        for ident in p.dep_externs.keys().chain(p.dep_externs.values()) {
            if ident.is_empty() || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return bad("extern", ident);
            }
        }
    }
    Ok(())
}

fn is_cargo_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_version(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_digit())
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

/// One recipe written out ready to submit, in topo order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCandidate {
    /// Package/recipe name (`rust-<crate>` or the app's bare name).
    pub name: String,
    /// External directory holding the rendered `recipe.toml`.
    pub dir: PathBuf,
    pub is_bin: bool,
}

/// The root is written only with `app_source`; the returned diff is what decided what got written.
pub fn write_plan_recipes(
    plan: &RustLockPlan,
    staging_dir: &Path,
    app_source: Option<(&str, &str)>,
    release: u32,
    names: &CrateNames,
    rebuild_all: bool,
) -> Result<(Vec<PlannedCandidate>, PlanDiff), Error> {
    // Fail here rather than emit internal recipes with an empty url that only break at fetch time.
    if app_source.is_none() {
        let internal: Vec<&str> = plan
            .packages
            .iter()
            .filter(|p| p.is_internal())
            .map(|p| p.package_name.as_str())
            .collect();
        if !internal.is_empty() {
            return Err(Error::RustLock(format!(
                "this plan has {} workspace-member crate(s) ({}{}) that build from the app's own \
                 release tarball, but no app_url/app_sha256 was given -- there is nothing to \
                 source them from",
                internal.len(),
                internal[..internal.len().min(5)].join(", "),
                if internal.len() > 5 { ", ..." } else { "" },
            )));
        }
    }
    let diff = plan_diff(plan, names, app_source.is_some(), release, rebuild_all);
    let filed: BTreeMap<&str, &PlanEntry> = diff
        .entries
        .iter()
        .filter(|e| e.change.is_filed())
        .map(|e| (e.name.as_str(), e))
        .collect();
    let mut out = Vec::new();
    for entry in &plan.packages {
        // Unfiled (superseded / unchanged / rootless root) entries are the
        // diff's decision, not a second one made here.
        let Some(planned) = filed.get(entry.package_name.as_str()) else {
            continue;
        };
        if planned.change == PlanChange::AbiUp {
            continue;
        }
        // Every workspace member shares the app's one release tarball.
        let source_override = if entry.needs_app_source() { app_source } else { None };
        let carry_features =
            names.carry_features(&entry.package_name, &entry.version, &entry.declared_features);
        let carry_host_only = names.carry_host_only(
            &entry.package_name,
            &entry.version,
            &entry.declared_features,
            carry_features.as_deref().unwrap_or_default(),
        );
        let carried = Carried {
            features: carry_features.as_deref(),
            host_only: carry_host_only.as_deref(),
            ..names.carried(&entry.package_name)
        };
        let doc = render_recipe(entry, source_override, planned.release, carried);
        // `needed` is always unioned (hand-maintained); `host_only` only for a feature-up, since across a
        // version bump it could stage a rustlib the new version dropped.
        let doc = with_canonical_deps(
            doc,
            names.deps_of(&entry.package_name),
            planned.change == PlanChange::FeatureUp,
        );
        let raw = toml::to_string(&doc)
            .map_err(|e| Error::RustLock(format!("serialize {} recipe: {e}", entry.package_name)))?;

        let dir = staging_dir.join(&entry.package_name);
        // A crate the registry carries is edited, not re-rendered: its
        // comments, hand-written keys and sidecar files are someone's fix.
        let text = match names.recipe_dir(&entry.package_name) {
            Some(src) => {
                crate::recipe_gen::clone_dir_contents(&src, &dir)?;
                let old = std::fs::read_to_string(dir.join("recipe.toml"))?;
                overlay_planned(&old, &doc)
                    .map_err(|e| Error::RustLock(format!("{}: {e}", entry.package_name)))?
            }
            None => raw,
        };
        let canonical = crate::recipe_fmt::format_recipe(&text)?;
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("recipe.toml"), canonical.as_bytes())?;
        out.push(PlannedCandidate {
            name: entry.package_name.clone(),
            dir,
            is_bin: entry.is_bin,
        });
    }
    for planned in diff.entries.iter().filter(|e| e.change == PlanChange::AbiUp) {
        let src = names.recipe_dir(&planned.name).ok_or_else(|| {
            Error::RustLock(format!("abi-up {}: no canonical recipe dir to re-cut", planned.name))
        })?;
        let dir = staging_dir.join(&planned.name);
        crate::recipe_gen::clone_dir_contents(&src, &dir)?;
        let text = std::fs::read_to_string(dir.join("recipe.toml"))?;
        let mut doc: toml_edit::DocumentMut = text
            .parse()
            .map_err(|e| Error::RustLock(format!("parse {} recipe: {e}", planned.name)))?;
        doc["recipe"]["release"] = toml_edit::value(i64::from(planned.release));
        std::fs::write(dir.join("recipe.toml"), doc.to_string())?;
        out.push(PlannedCandidate { name: planned.name.clone(), dir, is_bin: false });
    }
    Ok((out, diff))
}

/// The keys the planner derives from the lock, as `(table, key)`. Everything
/// else in a canonical recipe is hand-maintained and [`overlay_planned`]
/// leaves it alone. `rust.dep_externs` is derived too, and removed when the
/// new plan has none.
const PLANNED_KEYS: &[(&str, &str)] = &[
    ("recipe", "version"),
    ("recipe", "release"),
    ("build_deps", "host_only"),
    ("build_deps", "needed"),
    ("rust", "crate_type"),
    ("rust", "default_features"),
    ("rust", "features"),
    ("rust", "dep_externs"),
    ("probes", "preferred"),
    ("build", "subdir"),
];

/// The planner's half of `rendered` written into the canonical recipe
/// `canonical`, keeping its comments and every key the planner does not own.
/// A `[recipe]` key the canonical lacks (description, homepage,
/// license_hint) is filled in; one it has stands, being a correction. The
/// rendered source's url and sha256 go onto the canonical `[[source]]` entry
/// of the same name, else the first.
fn overlay_planned(canonical: &str, rendered: &toml::Value) -> Result<String, String> {
    use toml_edit::{DocumentMut, Item, Table};
    let mut doc: DocumentMut = canonical.parse().map_err(|e| format!("parse canonical recipe: {e}"))?;
    let item = |v: &toml::Value| -> Result<Item, String> {
        let mut t = toml::value::Table::new();
        t.insert("x".into(), v.clone());
        let text = toml::to_string(&toml::Value::Table(t)).map_err(|e| e.to_string())?;
        let d: DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
        Ok(d.as_table().get("x").cloned().unwrap_or(Item::None))
    };
    let table = |doc: &mut DocumentMut, name: &str| -> Result<(), String> {
        if !doc.contains_key(name) {
            doc.insert(name, Item::Table(Table::new()));
        }
        doc[name].as_table_mut().map(|_| ()).ok_or_else(|| format!("[{name}] is not a table"))
    };
    for &(tbl, key) in PLANNED_KEYS {
        match rendered.get(tbl).and_then(|t| t.get(key)) {
            Some(v) => {
                table(&mut doc, tbl)?;
                doc[tbl][key] = item(v)?;
            }
            None if key == "dep_externs" => {
                if let Some(t) = doc.get_mut(tbl).and_then(Item::as_table_mut) {
                    t.remove(key);
                }
            }
            None => {}
        }
    }
    if let Some(r) = rendered.get("recipe").and_then(toml::Value::as_table) {
        table(&mut doc, "recipe")?;
        for key in ["description", "homepage", "license_hint"] {
            if let (Some(v), false) = (r.get(key), doc["recipe"].as_table().is_some_and(|t| t.contains_key(key))) {
                doc["recipe"][key] = item(v)?;
            }
        }
    }
    if let Some(src) = rendered.get("source").and_then(toml::Value::as_array).and_then(|a| a.first()) {
        let name = src.get("name").and_then(toml::Value::as_str);
        match doc.get_mut("source").and_then(Item::as_array_of_tables_mut) {
            Some(arr) if !arr.is_empty() => {
                // Sources are fetched in order with no primary among them, so
                // with several the planned one must be found by name.
                let i = match arr.iter().position(|t| t.get("name").and_then(Item::as_str) == name) {
                    Some(i) => i,
                    None if arr.len() == 1 => 0,
                    None => {
                        return Err(format!(
                            "canonical recipe has {} [[source]] entries and none is named {:?}; \
                             cannot tell which one this plan's url and sha256 replace",
                            arr.len(),
                            name.unwrap_or("")
                        ));
                    }
                };
                let t = arr.get_mut(i).expect("index found above");
                for key in ["url", "sha256"] {
                    if let Some(v) = src.get(key) {
                        t[key] = item(v)?;
                    }
                }
            }
            _ => {
                let mut arr = toml_edit::ArrayOfTables::new();
                let t = match item(src)? {
                    Item::Table(t) => t,
                    Item::Value(toml_edit::Value::InlineTable(it)) => it.into_table(),
                    _ => return Err("rendered [[source]] is not a table".into()),
                };
                arr.push(t);
                doc.insert("source", Item::ArrayOfTables(arr));
            }
        }
    }
    Ok(doc.to_string())
}

/// `needed` always; `host_only` only for a feature-up, where a unioned feature can enable an optional dep.
fn with_canonical_deps(
    mut doc: toml::Value,
    canonical: (&[String], &[String]),
    host_only: bool,
) -> toml::Value {
    let Some(bd) = doc.get_mut("build_deps").and_then(toml::Value::as_table_mut) else {
        return doc;
    };
    let keys: &[(&str, &[String])] = if host_only {
        &[("host_only", canonical.0), ("needed", canonical.1)]
    } else {
        &[("needed", canonical.1)]
    };
    for &(key, canonical) in keys {
        let mut have: BTreeSet<String> = bd
            .get(key)
            .and_then(toml::Value::as_array)
            .map(|a| a.iter().filter_map(toml::Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        have.extend(canonical.iter().cloned());
        bd.insert(
            key.into(),
            toml::Value::Array(have.into_iter().map(toml::Value::String).collect()),
        );
    }
    doc
}

/// The per-call knobs of [`submit_plan`].
#[derive(Debug, Clone, Copy)]
pub struct SubmitPlanArgs<'a> {
    pub closure_name: &'a str,
    pub registry: &'a str,
    pub staging_dir: &'a Path,
    pub app_source: Option<(&'a str, &'a str)>,
    pub release: u32,
    pub upstream: &'a str,
    pub attribution: &'a crate::model::Attribution,
    pub rebuild_all: bool,
}

/// Creates the closure PAUSED and pinned to `registry` if absent; the caller resumes it. `plan` must
/// already have been through [`apply_registry_names`] with the same `names`.
/// A [`Carry::Held`] member blocks the apply only when its build already
/// stands. A `Pending` or `Blocked` target rebuilds from the carried recipe on
/// its own, and `Abandoned` is a decision the submit reopens -- in none of
/// those cases does the dedup hide anything.
fn a_held_carry_is_stale(state: crate::model::TargetState) -> bool {
    use crate::model::TargetState as S;
    matches!(state, S::Building | S::Proposed | S::Accepted | S::Promoted)
}

/// Name what the apply cannot reach, and both ways out. `release` is the
/// plan's floor, so raising it past the built release re-cuts every member
/// the plan files; a fresh closure has an empty store and nothing to carry.
fn held_refusal(closure_name: &str, held: &[String]) -> String {
    let shown = held.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
    let more =
        if held.len() > 8 { format!(", and {} more", held.len() - 8) } else { String::new() };
    format!(
        "rust_plan: {} member(s) of closure {closure_name:?} already built the release this plan \
         computes, so this apply would file nothing for them: {shown}{more}. Raise `release` \
         above the built one to re-cut every member the plan files, or plan into a fresh closure.",
        held.len()
    )
}

pub fn submit_plan(
    dirs: &DataDirs,
    journal: &Journal,
    plan: &RustLockPlan,
    names: &CrateNames,
    args: &SubmitPlanArgs<'_>,
) -> Result<(Vec<SubmitOutcome>, PlanDiff, Vec<String>), Error> {
    let SubmitPlanArgs {
        closure_name,
        registry,
        staging_dir,
        app_source,
        release,
        upstream,
        attribution,
        rebuild_all,
    } = *args;
    if journal.closure_by_name(closure_name)?.is_none() {
        journal.insert_closure_with_state(
            &NewClosure { name: closure_name.to_string(), spec_path: String::new() },
            crate::model::ClosureState::Paused,
            Some("rust-lock closure planner"),
            Some(registry),
        )?;
        // A lock closure lands together or not at all; only on create, an existing closure keeps its mode.
        journal.set_closure_stage_mode(closure_name, true)?;
    }

    let (candidates, diff) =
        write_plan_recipes(plan, staging_dir, app_source, release, names, rebuild_all)?;
    let plan_id = format!("rustplan:{}", diff.digest());
    // The root keeps the caller's attribution: it is what was actually bumped.
    let root = candidates.iter().find(|c| c.is_bin).map(|c| c.name.clone());
    let dep_attribution = match &root {
        Some(r) => crate::model::Attribution::new(crate::model::Origin::Converger, format!("of {r}")),
        None => crate::model::Attribution::of(crate::model::Origin::Converger),
    };
    let closure_id = journal
        .closure_by_name(closure_name)?
        .ok_or_else(|| Error::RustLock(format!("closure {closure_name:?} vanished while filing")))?
        .id;
    let mut outcomes = Vec::new();
    let mut carried = Vec::new();
    // Carry first, submit second: a refusal has to come before anything is
    // filed, or the apply lands half of itself.
    let mut held = Vec::new();
    for c in &candidates {
        let Some(target) = journal.target_by_name_in_closure(&closure_id, &c.name)? else {
            continue;
        };
        let Some(path) = target.recipe_path.as_deref() else { continue };
        match carry_closure_candidate(&c.dir, Path::new(path))? {
            Carry::Planned => {}
            Carry::Advanced => carried.push(c.name.clone()),
            Carry::Held => {
                carried.push(c.name.clone());
                // `release_for` floors on CANONICAL, so a plan re-applied into
                // a closure that already built it recomputes the same release
                // and dedups. Pending and blocked targets rebuild from the
                // carried recipe either way; one that already produced a build
                // keeps it, and the apply returns `submitted: N` having
                // changed nothing.
                if a_held_carry_is_stale(target.state) {
                    held.push(c.name.clone());
                }
            }
        }
    }
    if !held.is_empty() {
        return Err(Error::RustLock(held_refusal(closure_name, &held)));
    }
    for c in &candidates {
        let outcome = submit_candidate_into_closure(
            dirs,
            journal,
            closure_name,
            &c.name,
            &c.dir,
            upstream,
            if c.is_bin { attribution } else { &dep_attribution },
            &crate::model::Credit::default(),
        )?;
        journal.set_target_plan_id(&outcome.target_id, &plan_id)?;
        if outcome.deduped {
            retry_a_failed_build(journal, &outcome.target_id)?;
        }
        outcomes.push(outcome);
    }
    Ok((outcomes, diff, carried))
}

/// The closure's own same-version, same-source candidate is where operator fixes live (netavark's patch),
/// so union the plan into it; unchanged means keep its release and let the submit dedup.
/// What a plan entry met in the closure. The distinction that matters is
/// whether the apply can still change what gets built: `candidate_submit`
/// dedups on `(name, version, release)`, so a carry that leaves the release
/// where it was is a no-op the caller has to notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carry {
    /// Nothing to carry -- the freshly rendered recipe stands.
    Planned,
    /// The closure's candidate was taken and it is the one that will build:
    /// either its release advanced to cover what the plan added, or it already
    /// holds a NEWER version, which is the closure's own answer and not this
    /// apply's to override.
    Advanced,
    /// The closure's candidate was taken as-is, at the same N-V-R the plan
    /// computed. Nothing this apply asked for can reach a build.
    Held,
}

fn carry_closure_candidate(staged: &Path, existing: &Path) -> Result<Carry, Error> {
    let read = |dir: &Path| -> Result<String, Error> { Ok(std::fs::read_to_string(dir.join("recipe.toml"))?) };
    let Ok(plan) = read(staged)?.parse::<toml::Value>() else { return Ok(Carry::Planned) };
    let Ok(old_text) = read(existing) else { return Ok(Carry::Planned) };
    let Ok(mut doc) = old_text.parse::<toml_edit::DocumentMut>() else { return Ok(Carry::Planned) };
    let Ok(old) = old_text.parse::<toml::Value>() else { return Ok(Carry::Planned) };

    let version = |v: &toml::Value| v.get("recipe")?.get("version")?.as_str().map(str::to_string);
    let release = |v: &toml::Value| v.get("recipe")?.get("release")?.as_integer();
    let shas = |v: &toml::Value| -> BTreeSet<String> {
        v.get("source")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| s.get("sha256")?.as_str().map(str::to_string))
            .collect()
    };
    let (Some(old_release), Some(plan_release)) = (release(&old), release(&plan)) else {
        return Ok(Carry::Planned);
    };
    let (Some(old_version), Some(plan_version)) = (version(&old), version(&plan)) else {
        return Ok(Carry::Planned);
    };
    // A NEWER version in the closure wins verbatim, or the roots of a multi-root wave keep dragging each
    // other back a release (ur-project 0.0.56). Version only: a higher release is the union case below.
    if version_gt(&old_version, &plan_version) {
        std::fs::remove_dir_all(staged)?;
        crate::recipe_gen::clone_dir_contents(existing, staged)?;
        return Ok(Carry::Advanced);
    }
    if old_version != plan_version || !shas(&plan).is_subset(&shas(&old)) || old_release < plan_release {
        return Ok(Carry::Planned);
    }

    let mut changed = false;
    for (table, key) in [("build_deps", "host_only"), ("build_deps", "needed"), ("rust", "features")] {
        let wanted: Vec<&str> = plan
            .get(table)
            .and_then(|t| t.get(key))
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .collect();
        if wanted.is_empty() {
            continue;
        }
        if doc.get(table).is_none() {
            doc[table] = toml_edit::table();
        }
        if doc[table].get(key).and_then(toml_edit::Item::as_array).is_none() {
            doc[table][key] = toml_edit::value(toml_edit::Array::new());
        }
        let arr = doc[table][key].as_array_mut().expect("just ensured an array");
        for w in wanted {
            if !arr.iter().any(|v| v.as_str() == Some(w)) {
                arr.push(w);
                changed = true;
            }
        }
    }
    if changed {
        doc["recipe"]["release"] = toml_edit::value(old_release + 1);
    }

    std::fs::remove_dir_all(staged)?;
    crate::recipe_gen::clone_dir_contents(existing, staged)?;
    let text = if changed { crate::recipe_fmt::format_recipe(&doc.to_string())? } else { old_text };
    std::fs::write(staged.join("recipe.toml"), text)?;
    Ok(if changed { Carry::Advanced } else { Carry::Held })
}

/// The re-plan is what changed under a failed build, so retry it; a block waiting on a person stays.
fn retry_a_failed_build(journal: &Journal, target_id: &crate::id::TargetId) -> Result<bool, Error> {
    use crate::model::{BlockKind, TargetState};
    let Some(target) = journal.get_target(target_id)? else { return Ok(false) };
    if target.state != TargetState::Blocked {
        return Ok(false);
    }
    let Some(block) = target.blocked_on.as_ref().map(|b| journal.get_block(b)).transpose()?.flatten()
    else {
        return Ok(false);
    };
    if !matches!(block.kind, BlockKind::NovelFailure | BlockKind::BudgetExhausted) {
        return Ok(false);
    }
    journal.retry_target(target_id, "rust_plan: re-planned")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A mini app `myapp` (bin) -> sha2 (lib) -> cfg-if (lib); sha2 also pulls
    // the proc-macro `derive_thing`; a dev-dep `criterion` must NOT appear.
    // Features on cfg-if are the unified set cargo resolved.
    const META: &str = r#"{
      "packages": [
        {"name":"myapp","version":"1.0.0","id":"myapp 1.0.0 (path+file:///x)","source":null,
         "targets":[{"kind":["bin"],"name":"myapp"}]},
        {"name":"sha2","version":"0.10.9","id":"sha2 0.10.9 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "description":"SHA-2 hash functions","homepage":"https://github.com/RustCrypto/hashes","license":"MIT OR Apache-2.0",
         "targets":[{"kind":["lib"],"name":"sha2"}]},
        {"name":"cfg-if","version":"1.0.4","id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"cfg_if"}]},
        {"name":"derive_thing","version":"0.1.0","id":"derive_thing 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["proc-macro"],"name":"derive_thing"}]},
        {"name":"criterion","version":"0.5.0","id":"criterion 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"criterion"}]}
      ],
      "resolve": {
        "root": "myapp 1.0.0 (path+file:///x)",
        "nodes": [
          {"id":"myapp 1.0.0 (path+file:///x)","features":[],
           "deps":[
             {"name":"sha2","pkg":"sha2 0.10.9 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]},
             {"name":"criterion","pkg":"criterion 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":"dev"}]}
           ]},
          {"id":"sha2 0.10.9 (registry+https://github.com/rust-lang/crates.io-index)","features":["std"],
           "deps":[
             {"name":"cfg_if","pkg":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]},
             {"name":"derive_thing","pkg":"derive_thing 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}
           ]},
          {"id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","features":["alloc","default"],"deps":[]},
          {"id":"derive_thing 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]},
          {"id":"criterion 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
        ]
      }
    }"#;

    #[test]
    fn only_crates_io_registry_sources_are_planned() {
        let swap = |to: &str| {
            let from = r#"{"name":"cfg-if","version":"1.0.4","id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index""#;
            assert!(META.contains(from));
            META.replace(
                from,
                &format!(r#"{{"name":"cfg-if","version":"1.0.4","id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","source":"{to}""#),
            )
        };
        assert!(plan_from_metadata(&swap("sparse+https://index.crates.io/"), &sums()).is_ok());
        for alt in ["registry+https://my.registry/index", "sparse+https://my.registry/index/"] {
            let err = plan_from_metadata(&swap(alt), &sums()).unwrap_err().to_string();
            assert!(err.contains("cfg-if 1.0.4") && err.contains(alt), "{err}");
        }
    }

    fn sums() -> BTreeMap<String, String> {
        [
            ("sha2 0.10.9", "aaaa"),
            ("cfg-if 1.0.4", "bbbb"),
            ("derive_thing 0.1.0", "cccc"),
            ("criterion 0.5.0", "dddd"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    // A root `tool` (bin) -> `wrap` (a crate with BOTH a lib and a bin target,
    // like weezl/phf_generator) -> package `new_debug_unreachable` whose crate
    // (lib) name is `debug_unreachable` (so a consumer's source references
    // `debug_unreachable`, cargo's `resolve` dep `name`).
    const META2: &str = r#"{
      "packages": [
        {"name":"tool","version":"1.0.0","id":"tool 1.0.0 (path+file:///x)","source":null,
         "targets":[{"kind":["bin"],"name":"tool"}]},
        {"name":"wrap","version":"0.2.0","id":"wrap 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"wrap"},{"kind":["bin"],"name":"wrap"}]},
        {"name":"new_debug_unreachable","version":"1.0.6","id":"new_debug_unreachable 1.0.6 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"debug_unreachable"}]}
      ],
      "resolve": {
        "root": "tool 1.0.0 (path+file:///x)",
        "nodes": [
          {"id":"tool 1.0.0 (path+file:///x)","features":[],
           "deps":[{"name":"wrap","pkg":"wrap 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
          {"id":"wrap 0.2.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],
           "deps":[{"name":"debug_unreachable","pkg":"new_debug_unreachable 1.0.6 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
          {"id":"new_debug_unreachable 1.0.6 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
        ]
      }
    }"#;

    fn sums2() -> BTreeMap<String, String> {
        [("wrap 0.2.0", "eeee"), ("new_debug_unreachable 1.0.6", "ffff")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    // The dispatch-web wedge, in miniature. `app` declares `hbu` twice: a
    // plain normal dep, and a dev-dep asking for `channel`. cargo's resolve
    // node for hbu carries the unified ["channel", "default"] and folds both
    // manifest lines onto ONE edge with dep_kinds [null, "dev"], so no
    // edge-level filter can tell them apart. `plain` and `tokio` are the
    // control: no dev line names either, so both must keep cargo's answer.
    const META3: &str = r#"{
      "workspace_root": "/x",
      "workspace_members": ["app 1.0.0 (path+file:///x)"],
      "packages": [
        {"name":"app","version":"1.0.0","id":"app 1.0.0 (path+file:///x)","source":null,
         "targets":[{"kind":["bin"],"name":"app"}],
         "features":{},
         "dependencies":[
           {"name":"hbu","req":"^0.1","kind":null,"rename":null,"optional":false,"uses_default_features":true,"features":[]},
           {"name":"hbu","req":"^0.1","kind":"dev","rename":null,"optional":false,"uses_default_features":true,"features":["channel"]},
           {"name":"plain","req":"^1","kind":null,"rename":null,"optional":false,"uses_default_features":false,"features":["std"]}
         ]},
        {"name":"hbu","version":"0.1.3","id":"hbu 0.1.3 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"hbu"}],
         "features":{"channel":["dep:tokio"],"default":[],"full":["channel"]},
         "dependencies":[
           {"name":"tokio","req":"^1","kind":null,"rename":null,"optional":true,"uses_default_features":true,"features":["sync"]}
         ]},
        {"name":"plain","version":"1.0.0","id":"plain 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"plain"}],
         "features":{"std":[],"default":[]},"dependencies":[]},
        {"name":"tokio","version":"1.0.0","id":"tokio 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
         "targets":[{"kind":["lib"],"name":"tokio"}],
         "features":{"sync":[],"default":[]},"dependencies":[]}
      ],
      "resolve": {
        "root": "app 1.0.0 (path+file:///x)",
        "nodes": [
          {"id":"app 1.0.0 (path+file:///x)","features":[],
           "deps":[
             {"name":"hbu","pkg":"hbu 0.1.3 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null},{"kind":"dev"}]},
             {"name":"plain","pkg":"plain 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}
           ]},
          {"id":"hbu 0.1.3 (registry+https://github.com/rust-lang/crates.io-index)","features":["channel","default"],
           "deps":[{"name":"tokio","pkg":"tokio 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
          {"id":"plain 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)","features":["std"],"deps":[]},
          {"id":"tokio 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)","features":["default","sync"],"deps":[]}
        ]
      }
    }"#;

    fn sums3() -> BTreeMap<String, String> {
        [("hbu 0.1.3", "1111"), ("plain 1.0.0", "2222"), ("tokio 1.0.0", "3333")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_dev_only_feature_request_is_not_inherited_by_the_planned_rustlib() {
        // ur-project 0.0.52: dispatch-web's `[dev-dependencies] http-body-util
        // = { features = ["channel"] }` made rust_plan file a feature-up on
        // rust-http-body-util, and the moved ABI token re-filed 8 packages --
        // netavark, held at 1.17.2, among them. Nothing in a release build
        // links that feature.
        let plan = plan_from_metadata(META3, &sums3()).unwrap();
        let f = |n: &str| {
            plan.packages.iter().find(|p| p.package_name == n).unwrap().features.clone()
        };
        assert_eq!(f("rust-hbu"), vec!["default"], "dev-only feature must not be inherited");
        // Control: a crate no dev line names keeps cargo's unified set, and so
        // does one only a dev-activated optional dep reaches.
        assert_eq!(f("rust-plain"), vec!["std"]);
        assert_eq!(f("rust-tokio"), vec!["default", "sync"]);
    }

    // glycin 4.0.2, in miniature. `mid` declares `side` TWICE -- optional with
    // no target, and non-optional under a `cfg(...)` table metadata reports as
    // another entry -- and reaches its feature weakly, `side?/rt`. cargo sees a
    // non-optional declaration, so the dep is in the graph and the weak arm
    // fires; a plain `optional` test reads the first line and calls it absent.
    // `app` also dev-depends on side with `rt`, which is what turns the gap
    // into a visible defect: `rt` then looks dev-only and gets subtracted.
    // `ghost` is the control -- optional in `mid` and never turned on there, so
    // `ghost?/rt` must stay unfired even though app pulls ghost normally.
    const META4: &str = r#"{
      "workspace_root": "/x",
      "workspace_members": ["app 1.0.0 (path+file:///x)"],
      "packages": [
        {"name":"app","version":"1.0.0","id":"app 1.0.0 (path+file:///x)","source":null,
         "targets":[{"kind":["bin"],"name":"app"}],
         "features":{},
         "dependencies":[
           {"name":"mid","req":"^1","kind":null,"rename":null,"optional":false,"uses_default_features":false,"features":["async","extra"]},
           {"name":"ghost","req":"^1","kind":null,"rename":null,"optional":false,"uses_default_features":false,"features":[]},
           {"name":"side","req":"^1","kind":"dev","rename":null,"optional":false,"uses_default_features":false,"features":["rt"]}
         ]},
        {"name":"mid","version":"1.0.0","id":"mid 1.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"mid"}],
         "features":{"async":["side?/rt"],"extra":["ghost?/rt"]},
         "dependencies":[
           {"name":"side","req":"^1","kind":null,"rename":null,"optional":true,"uses_default_features":false,"features":[]},
           {"name":"side","req":"^1","kind":null,"rename":null,"optional":false,"uses_default_features":false,"features":[]},
           {"name":"ghost","req":"^1","kind":null,"rename":null,"optional":true,"uses_default_features":false,"features":[]}
         ]},
        {"name":"side","version":"1.0.0","id":"side 1.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"side"}],
         "features":{"rt":["dep:runtime"]},
         "dependencies":[
           {"name":"runtime","req":"^1","kind":null,"rename":null,"optional":true,"uses_default_features":false,"features":[]}
         ]},
        {"name":"ghost","version":"1.0.0","id":"ghost 1.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"ghost"}],
         "features":{"rt":["dep:runtime"]},
         "dependencies":[
           {"name":"runtime","req":"^1","kind":null,"rename":null,"optional":true,"uses_default_features":false,"features":[]}
         ]},
        {"name":"runtime","version":"1.0.0","id":"runtime 1.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"runtime"}],
         "features":{},"dependencies":[]}
      ],
      "resolve": {
        "root": "app 1.0.0 (path+file:///x)",
        "nodes": [
          {"id":"app 1.0.0 (path+file:///x)","features":[],
           "deps":[
             {"name":"mid","pkg":"mid 1.0.0 (REG)","dep_kinds":[{"kind":null}]},
             {"name":"ghost","pkg":"ghost 1.0.0 (REG)","dep_kinds":[{"kind":null}]},
             {"name":"side","pkg":"side 1.0.0 (REG)","dep_kinds":[{"kind":"dev"}]}
           ]},
          {"id":"mid 1.0.0 (REG)","features":["async","extra"],
           "deps":[{"name":"side","pkg":"side 1.0.0 (REG)","dep_kinds":[{"kind":null}]}]},
          {"id":"side 1.0.0 (REG)","features":["rt"],
           "deps":[{"name":"runtime","pkg":"runtime 1.0.0 (REG)","dep_kinds":[{"kind":null}]}]},
          {"id":"ghost 1.0.0 (REG)","features":[],"deps":[]},
          {"id":"runtime 1.0.0 (REG)","features":[],"deps":[]}
        ]
      }
    }"#;

    fn sums4() -> BTreeMap<String, String> {
        [("mid 1.0.0", "4444"), ("side 1.0.0", "5555"), ("ghost 1.0.0", "6666"), ("runtime 1.0.0", "7777")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_weak_activation_fires_when_the_dep_is_also_declared_non_optional() {
        // glycin 2.2.2 wave B: rust-glycin-core filed with neither async-io
        // nor gdk4 and failed to compile outright -- 34 errors, every async
        // runtime item configured out -- because the only non-dev path to both
        // ran through `glycin-external?/async-io`.
        let meta = META4.replace("REG", "registry+https://github.com/rust-lang/crates.io-index");
        let plan = plan_from_metadata(&meta, &sums4()).unwrap();
        let f = |n: &str| {
            plan.packages.iter().find(|p| p.package_name == n).unwrap().features.clone()
        };
        assert_eq!(f("rust-side"), vec!["rt"], "a weak activation on a dep declared non-optional fires");
        assert!(f("rust-ghost").is_empty(), "an optional-only dep keeps the weak arm unfired");
    }

    #[test]
    fn lib_plus_bin_dependency_builds_as_library_not_bin() {
        let plan = plan_from_metadata(META2, &sums2()).unwrap();
        let wrap = plan.packages.iter().find(|p| p.package_name == "rust-wrap").unwrap();
        // A dep with both lib+bin targets is a rustlib library, not a bin.
        assert!(!wrap.is_bin, "lib+bin dependency must not plan as a bin");
        assert!(wrap.crate_type_lib, "lib+bin dependency must force crate_type=lib");
        // The root tool (bin only) is still a bin.
        assert!(plan.root().unwrap().is_bin);

        // render_recipe emits the forcing knob.
        let doc = render_recipe(wrap, None, 1, Carried::default());
        assert_eq!(
            doc.get("rust").and_then(|r| r.get("crate_type")).and_then(|v| v.as_str()),
            Some("lib")
        );
    }

    #[test]
    fn dependency_extern_name_overrides_when_lib_name_differs() {
        let plan = plan_from_metadata(META2, &sums2()).unwrap();
        let wrap = plan.packages.iter().find(|p| p.package_name == "rust-wrap").unwrap();
        // wrap imports new_debug_unreachable by its lib name debug_unreachable.
        assert_eq!(wrap.dep_externs.get("new_debug_unreachable").map(String::as_str), Some("debug_unreachable"));
        // The dependency itself (whose lib name matches nothing consuming it in
        // a differing way) records no self-override.
        let dbg = plan.packages.iter().find(|p| p.package_name == "rust-new_debug_unreachable").unwrap();
        assert!(dbg.dep_externs.is_empty());
        assert!(!dbg.crate_type_lib && !dbg.is_bin);

        // render_recipe emits [rust].dep_externs as a table.
        let doc = render_recipe(wrap, None, 1, Carried::default());
        let ext = doc.get("rust").and_then(|r| r.get("dep_externs")).and_then(|v| v.as_table());
        assert_eq!(
            ext.and_then(|t| t.get("new_debug_unreachable")).and_then(|v| v.as_str()),
            Some("debug_unreachable")
        );
    }

    #[test]
    fn plain_library_dependency_gets_no_crate_type_or_externs() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert!(!sha2.crate_type_lib);
        assert!(sha2.dep_externs.is_empty(), "cfg_if/derive_thing lib names match their package idents");
        let doc = render_recipe(sha2, None, 1, Carried::default());
        assert!(doc.get("rust").and_then(|r| r.get("crate_type")).is_none());
        assert!(doc.get("rust").and_then(|r| r.get("dep_externs")).is_none());
    }

    /// A workspace whose members exercise every harness-edge guard: `app` is a
    /// lib+bin root, `helper` and `probe` are members, and the dev edges cover
    /// a plain stage, a rename, a self edge, a cycle and an ident clash.
    const META_DEV: &str = r#"{
      "workspace_root": "/w",
      "workspace_members": [
        "app 1.0.0 (path+file:///w/app)",
        "helper 0.1.0 (path+file:///w/helper)",
        "probe 0.2.0 (path+file:///w/probe)"
      ],
      "packages": [
        {"name":"app","version":"1.0.0","id":"app 1.0.0 (path+file:///w/app)","source":null,
         "manifest_path":"/w/app/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"app"},{"kind":["bin"],"name":"app"}]},
        {"name":"helper","version":"0.1.0","id":"helper 0.1.0 (path+file:///w/helper)","source":null,
         "manifest_path":"/w/helper/Cargo.toml","targets":[{"kind":["lib"],"name":"helper"}]},
        {"name":"probe","version":"0.2.0","id":"probe 0.2.0 (path+file:///w/probe)","source":null,
         "manifest_path":"/w/probe/Cargo.toml","targets":[{"kind":["lib"],"name":"probe"}]},
        {"name":"serde","version":"1.0.0","id":"serde 1.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"serde"}]},
        {"name":"serde","version":"2.0.0","id":"serde 2.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"serde"}]},
        {"name":"tempfile","version":"3.0.0","id":"tempfile 3.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"tempfile"}]},
        {"name":"renamed-crate","version":"1.0.0","id":"renamed-crate 1.0.0 (REG)","source":"REG",
         "targets":[{"kind":["lib"],"name":"renamed_lib"}]}
      ],
      "resolve": {
        "root": "app 1.0.0 (path+file:///w/app)",
        "nodes": [
          {"id":"app 1.0.0 (path+file:///w/app)","features":[],
           "deps":[
             {"name":"serde","pkg":"serde 1.0.0 (REG)","dep_kinds":[{"kind":null}]},
             {"name":"helper","pkg":"helper 0.1.0 (path+file:///w/helper)","dep_kinds":[{"kind":null}]},
             {"name":"tempfile","pkg":"tempfile 3.0.0 (REG)","dep_kinds":[{"kind":"dev"}]},
             {"name":"renamed_lib","pkg":"renamed-crate 1.0.0 (REG)","dep_kinds":[{"kind":"dev"}]},
             {"name":"serde","pkg":"serde 2.0.0 (REG)","dep_kinds":[{"kind":"dev"}]},
             {"name":"app","pkg":"app 1.0.0 (path+file:///w/app)","dep_kinds":[{"kind":"dev"}]}
           ]},
          {"id":"helper 0.1.0 (path+file:///w/helper)","features":[],
           "deps":[
             {"name":"probe","pkg":"probe 0.2.0 (path+file:///w/probe)","dep_kinds":[{"kind":"dev"}]}
           ]},
          {"id":"probe 0.2.0 (path+file:///w/probe)","features":[],
           "deps":[
             {"name":"helper","pkg":"helper 0.1.0 (path+file:///w/helper)","dep_kinds":[{"kind":null}]}
           ]},
          {"id":"serde 1.0.0 (REG)","features":[],"deps":[]},
          {"id":"serde 2.0.0 (REG)","features":[],"deps":[]},
          {"id":"tempfile 3.0.0 (REG)","features":[],"deps":[]},
          {"id":"renamed-crate 1.0.0 (REG)","features":[],"deps":[]}
        ]
      }
    }"#;

    fn dev_meta() -> String {
        META_DEV.replace("REG", "registry+https://github.com/rust-lang/crates.io-index")
    }

    fn dev_sums() -> BTreeMap<String, String> {
        ["serde 1.0.0", "serde 2.0.0", "tempfile 3.0.0", "renamed-crate 1.0.0"]
            .iter()
            .map(|k| (k.to_string(), "cd".repeat(32)))
            .collect()
    }

    fn dev_plan() -> RustLockPlan {
        plan_from_metadata(&dev_meta(), &dev_sums()).expect("the dev-edge workspace plans")
    }

    fn host_only_of(plan: &RustLockPlan, name: &str) -> Vec<String> {
        plan.packages
            .iter()
            .find(|p| p.package_name == name)
            .unwrap_or_else(|| {
                let have: Vec<&String> = plan.packages.iter().map(|p| &p.package_name).collect();
                panic!("{name} in plan: {have:?}")
            })
            .host_only
            .clone()
    }

    #[test]
    fn a_members_dev_dep_is_staged_for_the_check_phase() {
        let plan = dev_plan();
        // The check phase compiles src/lib.rs with `rustc --test` and links
        // dev-deps into that harness only; unstaged, every #[cfg(test)] import
        // is skipped and the check reports failed_to_run with zero tests.
        assert!(
            host_only_of(&plan, "rust-app").contains(&"rust-tempfile".to_string()),
            "a dev-dep must reach the library recipe's buildroot"
        );
        // ...and it is a planned member, so the edge does not dangle.
        assert!(plan.packages.iter().any(|p| p.package_name == "rust-tempfile"));
    }

    #[test]
    fn harness_edges_skip_the_bin_half_of_a_lib_bin_root() {
        let plan = dev_plan();
        // `check_command` returns None for a bin, so staging test-only crates
        // in the bin's buildroot would buy nothing.
        let bin = host_only_of(&plan, "app");
        assert!(bin.contains(&"rust-app".to_string()), "the bin links its own lib half");
        for dev in ["rust-tempfile", "rust-renamed-crate"] {
            assert!(!bin.contains(&dev.to_string()), "{dev} must not stage for the bin: {bin:?}");
        }
    }

    #[test]
    fn a_dev_dep_rename_reaches_dep_externs() {
        let plan = dev_plan();
        let app = plan.packages.iter().find(|p| p.package_name == "rust-app").unwrap();
        assert_eq!(app.dep_externs.get("renamed_crate").map(String::as_str), Some("renamed_lib"));
    }

    #[test]
    fn a_self_dev_edge_is_refused() {
        // A crate dev-depending on its own path (to turn a feature on under
        // test) must not declare itself a build-dep of itself.
        let plan = dev_plan();
        assert!(!host_only_of(&plan, "rust-app").contains(&"rust-app".to_string()));
    }

    #[test]
    fn a_cyclic_dev_edge_is_refused_and_drops_its_crate() {
        // helper dev-depends on probe, which depends on helper: dev-deps may be
        // cyclic in cargo, but [build_deps] is a build order and a cycle there
        // deadlocks the closure.
        let plan = dev_plan();
        assert!(
            !host_only_of(&plan, "rust-helper").contains(&"rust-probe".to_string()),
            "the cyclic edge must be dropped"
        );
        // probe is reachable only over that refused edge, so it is not a member
        // either -- no recipe that nothing names.
        assert!(
            !plan.packages.iter().any(|p| p.package_name == "rust-probe"),
            "a crate behind a refused edge must not linger as a member"
        );
    }

    #[test]
    fn a_dev_edge_may_not_add_a_second_line_of_a_built_ident() {
        // app links serde 1.0.0; staging serde 2.0.0 for the harness would
        // leave two lines under one ident, which collapses
        // declared_rustlib_deps for it and hands the build's --extern to
        // whichever artifact ranks top -- an abi decision the harness has no
        // business making.
        let plan = dev_plan();
        let app = host_only_of(&plan, "rust-app");
        assert!(app.contains(&"rust-serde".to_string()));
        assert!(!plan.packages.iter().any(|p| p.crate_name == "serde" && p.version == "2.0.0"));
    }

    #[test]
    fn plans_the_runtime_closure_excluding_dev_deps() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let names: Vec<&str> = plan.packages.iter().map(|p| p.package_name.as_str()).collect();
        // criterion (dev-only) is absent; libs get rust-, the bin does not.
        assert!(!names.contains(&"rust-criterion"), "dev-dep must be excluded: {names:?}");
        assert!(names.contains(&"rust-sha2"));
        assert!(names.contains(&"rust-cfg-if"));
        assert!(names.contains(&"rust-derive_thing"));
        assert!(names.contains(&"myapp"));
    }

    #[test]
    fn topo_order_leaves_first_root_last() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let pos = |n: &str| plan.packages.iter().position(|p| p.package_name == n).unwrap();
        assert!(pos("rust-cfg-if") < pos("rust-sha2"), "dep before dependent");
        assert!(pos("rust-sha2") < pos("myapp"), "root binary last");
        assert_eq!(plan.root().unwrap().package_name, "myapp");
    }

    #[test]
    fn carries_features_hostonly_flags_and_checksum() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert_eq!(sha2.crate_name, "sha2");
        assert_eq!(sha2.sha256, "aaaa");
        assert_eq!(sha2.features, vec!["std"]);
        assert_eq!(sha2.host_only, vec!["rust-cfg-if", "rust-derive_thing"]);
        assert!(!sha2.is_bin && !sha2.is_proc_macro);

        // The unified feature set is carried verbatim from cargo's resolve.
        let cfgif = plan.packages.iter().find(|p| p.package_name == "rust-cfg-if").unwrap();
        assert_eq!(cfgif.features, vec!["alloc", "default"]);

        let pm = plan.packages.iter().find(|p| p.package_name == "rust-derive_thing").unwrap();
        assert!(pm.is_proc_macro);

        let root = plan.root().unwrap();
        assert!(root.is_bin);
        assert_eq!(root.host_only, vec!["rust-sha2"]);
        assert!(root.sha256.is_empty());
    }

    #[test]
    fn git_or_path_dependency_is_rejected() {
        let bad = META.replace(
            "\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\n         \"description\":\"SHA-2 hash functions\"",
            "\"source\":\"git+https://example/sha2\",\n         \"description\":\"SHA-2 hash functions\"",
        );
        let err = plan_from_metadata(&bad, &sums()).unwrap_err();
        assert!(
            matches!(&err, Error::RustLock(m) if m.contains("neither a registry crate nor a workspace member")),
            "got: {err:?}"
        );
    }

    #[test]
    fn a_re_cut_unions_the_canonical_feature_set_instead_of_narrowing_it() {
        // The rustix wedge. cargo unifies features across consumers within ONE
        // lock, so re-cutting a shared crate from a lock that wants less than
        // the registry already carries silently shrinks the published rlib's
        // API -- and the next consumer fails to compile against it. Features
        // are additive; the union is the only safe render.
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert_eq!(sha2.features, vec!["std"]);

        let carried: Vec<String> =
            ["mount", "process", "thread"].iter().map(|s| s.to_string()).collect();
        let doc = render_recipe(sha2, None, 1, Carried { features: Some(&carried), ..Carried::default() });
        let feats: Vec<&str> = doc["rust"]["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(feats, vec!["mount", "process", "std", "thread"]);
    }

    #[test]
    fn a_re_cut_unions_the_canonical_host_only_set_alongside_the_features() {
        // The futures-channel wedge. `sink = ["futures-sink"]` enables an
        // OPTIONAL dep, so a lock that does not want `sink` gives cargo's
        // resolve node no futures-sink edge at all and the plan's host_only
        // loses it -- while the feature union above puts `futures-sink` and
        // `sink` straight back into [rust] features. The rendered recipe then
        // asks the rustcrate probe to link a crate the sysroot was never told
        // to stage: `dependency "futures-sink" of crate "futures-channel" is
        // not staged in the sysroot`. Features and deps are one carried pair.
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert_eq!(sha2.host_only, vec!["rust-cfg-if", "rust-derive_thing"]);

        let carried: Vec<String> = ["rust-cfg-if", "rust-derive_thing", "rust-futures-sink"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let doc =
            render_recipe(sha2, None, 1, Carried { host_only: Some(&carried), ..Carried::default() });
        let deps: Vec<&str> = doc["build_deps"]["host_only"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(deps, vec!["rust-cfg-if", "rust-derive_thing", "rust-futures-sink"]);
    }

    /// A registry where sha2 0.10.9 was built without the `std` the META lock
    /// needs, hmac links it, pbkdf2 links hmac, and a binary links sha2.
    fn feature_gap_registry() -> tempfile::TempDir {
        let td = tempfile::tempdir().unwrap();
        let put = |name: &str, body: &str| {
            let dir = td.path().join("recipes").join(name);
            std::fs::create_dir_all(dir.join("patches")).unwrap();
            std::fs::write(dir.join("recipe.toml"), body).unwrap();
        };
        put(
            "rust-sha2",
            "[recipe]\nname = \"rust-sha2\"\nversion = \"0.10.9\"\nrelease = 3\n\n\
             [build_deps]\nneeded = [\"zlib\"]\nhost_only = [\"rust-cfg-if\", \"rust-cpufeatures\"]\n\n\
             [rust]\ndefault_features = false\nfeatures = []\n",
        );
        put(
            "rust-cfg-if",
            "[recipe]\nname = \"rust-cfg-if\"\nversion = \"1.0.4\"\nrelease = 1\n\n\
             [rust]\ndefault_features = false\nfeatures = [\"alloc\", \"default\"]\n",
        );
        put(
            "rust-hmac",
            "# canonical comment kept\n[recipe]\nname = \"rust-hmac\"\nversion = \"0.12.1\"\nrelease = 2\n\n\
             [build_deps]\nhost_only = [\"rust-sha2\"]\n",
        );
        std::fs::write(td.path().join("recipes/rust-hmac/patches/0001-x.patch"), "x\n").unwrap();
        put(
            "rust-pbkdf2",
            "[recipe]\nname = \"rust-pbkdf2\"\nversion = \"0.12.2\"\nrelease = 1\n\n\
             [build_deps]\nhost_only = [\"rust-hmac\"]\n",
        );
        put(
            "hashtool",
            "[recipe]\nname = \"hashtool\"\nversion = \"1.0.0\"\nrelease = 1\n\n\
             [build_deps]\nhost_only = [\"rust-sha2\"]\n",
        );
        td
    }

    #[test]
    fn a_feature_gap_on_a_same_version_crate_is_a_feature_up_and_strands_its_consumers() {
        // netavark 1.17.2: futures-util sat in the registry at the lock's exact
        // version but without `sink`, classified unchanged, and futures failed
        // to compile against it.
        let td = feature_gap_registry();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let diff = plan_diff(&plan, &names, false, 1, false);
        let e = |n: &str| diff.entries.iter().find(|e| e.name == n).unwrap().clone();

        assert_eq!(e("rust-sha2").change, PlanChange::FeatureUp);
        assert_eq!(e("rust-sha2").release, 4);
        assert_eq!(e("rust-cfg-if").change, PlanChange::Unchanged);
        // Direct and transitive consumers, both outside the lock.
        assert_eq!(e("rust-hmac").change, PlanChange::AbiUp);
        assert_eq!(e("rust-hmac").release, 3);
        assert_eq!(e("rust-pbkdf2").change, PlanChange::AbiUp);
        // A binary records the exact hash as a rustlib require too.
        assert_eq!(e("hashtool").change, PlanChange::AbiUp);
        assert_eq!(e("hashtool").crate_name, "hashtool");
    }

    #[test]
    fn a_version_the_stage_repo_already_published_files_above_its_release() {
        let td = feature_gap_registry();
        let stage = tempfile::tempdir().unwrap();
        let meta = stage.path().join("pkgs/rust-sha2/rustlib/0.10.10/1/x86_64");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join("pkg-meta"), "").unwrap();
        std::fs::create_dir_all(stage.path().join("pkgs/rust-sha2/rustlib/0.10.10/not-a-release")).unwrap();
        let names = CrateNames::load(td.path()).unwrap().with_stage_root(stage.path());

        // Canonical is 0.10.9-3; 0.10.10-1 was published, evicted, and is still on disk.
        assert_eq!(names.release_for("rust-sha2", "0.10.10", 1), 2);
        assert_eq!(names.release_for("rust-sha2", "0.10.10", 5), 5);
        assert_eq!(names.release_for("rust-sha2", "0.10.9", 1), 4);
        assert_eq!(names.release_for("rust-sha2", "0.10.11", 1), 1);
        assert_eq!(names.release_for("rust-unknown", "1.0.0", 1), 1);
    }

    #[test]
    fn a_formatted_away_empty_feature_list_is_still_a_feature_gap() {
        let td = feature_gap_registry();
        let path = td.path().join("recipes/rust-sha2/recipe.toml");
        let body = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, crate::recipe_fmt::format_recipe(&body).unwrap()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("features = []"));
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let diff = plan_diff(&plan, &names, false, 1, false);
        let sha2 = diff.entries.iter().find(|e| e.name == "rust-sha2").unwrap();
        assert_eq!(sha2.change, PlanChange::FeatureUp);
    }

    #[test]
    fn the_consumer_walk_stops_at_a_binary() {
        // Nothing links a binary, so a recipe that names one in its
        // build_deps (a C package building against a tool) is not stranded.
        let td = feature_gap_registry();
        let dir = td.path().join("recipes/uses-hashtool");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            "[recipe]\nname = \"uses-hashtool\"\nversion = \"1\"\nrelease = 1\n\n\
             [build_deps]\nneeded = [\"hashtool\"]\n",
        )
        .unwrap();
        let names = CrateNames::load(td.path()).unwrap();
        let got = names.rustlib_consumers(&BTreeSet::from(["rust-sha2".to_string()]));
        assert!(got.contains("hashtool"));
        assert!(!got.contains("uses-hashtool"), "{got:?}");
    }

    #[test]
    fn a_consumer_inside_the_lock_is_re_filed_rather_than_left_unchanged() {
        let td = feature_gap_registry();
        // cfg-if now links sha2 in the registry, so the lock's own unchanged
        // cfg-if is stranded too.
        std::fs::write(
            td.path().join("recipes/rust-cfg-if/recipe.toml"),
            "[recipe]\nname = \"rust-cfg-if\"\nversion = \"1.0.4\"\nrelease = 1\n\n\
             [build_deps]\nhost_only = [\"rust-sha2\"]\n\n\
             [rust]\ndefault_features = false\nfeatures = [\"alloc\", \"default\"]\n",
        )
        .unwrap();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let diff = plan_diff(&plan, &names, false, 1, false);
        let cfg: Vec<_> = diff.entries.iter().filter(|e| e.name == "rust-cfg-if").collect();
        assert_eq!(cfg.len(), 1, "reclassified in place, not added twice");
        assert_eq!(cfg[0].change, PlanChange::AbiUp);
    }

    #[test]
    fn no_feature_gap_means_no_cascade() {
        let td = feature_gap_registry();
        std::fs::write(
            td.path().join("recipes/rust-sha2/recipe.toml"),
            "[recipe]\nname = \"rust-sha2\"\nversion = \"0.10.9\"\nrelease = 3\n\n\
             [rust]\ndefault_features = false\nfeatures = [\"std\"]\n",
        )
        .unwrap();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let diff = plan_diff(&plan, &names, false, 1, false);
        assert!(diff.entries.iter().all(|e| !matches!(e.change, PlanChange::FeatureUp | PlanChange::AbiUp)));
    }

    #[test]
    fn a_version_up_strands_its_consumers_exactly_as_a_feature_up_does() {
        // ur-project 0.0.56. Only a feature-up used to seed the consumer walk,
        // so a version-up of an interior crate cascaded to nobody: the closure
        // published rust-pkg-format at the new version, which displaced
        // pkg_format@8084879f, and rust-pkg-lua -- in the registry, in no
        // plan, linking the old token -- lost its provider. The buildroot
        // could not resolve it and the wave could not be assembled at all.
        let td = feature_gap_registry();
        // sha2 one patch BEHIND the lock, with the features the lock wants, so
        // it classifies as a pure version-up and not a feature-up.
        std::fs::write(
            td.path().join("recipes/rust-sha2/recipe.toml"),
            "[recipe]\nname = \"rust-sha2\"\nversion = \"0.10.8\"\nrelease = 3\n\n\
             [rust]\ndefault_features = false\nfeatures = [\"std\"]\n",
        )
        .unwrap();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let diff = plan_diff(&plan, &names, false, 1, false);
        let e = |n: &str| diff.entries.iter().find(|e| e.name == n).unwrap().clone();

        assert_eq!(e("rust-sha2").change, PlanChange::VersionUp);
        // Direct consumer, transitive consumer, and a binary that records the
        // hash as a rustlib require -- none of them in the lock.
        assert_eq!(e("rust-hmac").change, PlanChange::AbiUp);
        assert_eq!(e("rust-pbkdf2").change, PlanChange::AbiUp);
        assert_eq!(e("hashtool").change, PlanChange::AbiUp);
    }

    #[test]
    fn a_brand_new_crate_displaces_no_provider_and_cascades_to_nobody() {
        // The other half of the rule: New and NewLine have no prior build in
        // the registry, so nothing can be linking an older hash of them.
        let td = feature_gap_registry();
        std::fs::remove_dir_all(td.path().join("recipes/rust-sha2")).unwrap();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let diff = plan_diff(&plan, &names, false, 1, false);
        assert_eq!(
            diff.entries.iter().find(|e| e.name == "rust-sha2").unwrap().change,
            PlanChange::New
        );
        assert!(
            diff.entries.iter().all(|e| e.change != PlanChange::AbiUp),
            "{:?}",
            diff.entries.iter().filter(|e| e.change == PlanChange::AbiUp).collect::<Vec<_>>()
        );
    }

    #[test]
    fn write_plan_recipes_unions_a_feature_up_and_clones_an_abi_up_verbatim() {
        let td = feature_gap_registry();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let out = tempfile::tempdir().unwrap();
        let (cands, _) = write_plan_recipes(&plan, out.path(), None, 1, &names, false).unwrap();

        let sha2: toml::Value =
            std::fs::read_to_string(out.path().join("rust-sha2/recipe.toml")).unwrap().parse().unwrap();
        assert_eq!(sha2["recipe"]["release"].as_integer(), Some(4));
        assert_eq!(sha2["rust"]["features"].as_array().unwrap(), &vec![toml::Value::from("std")]);
        let host: Vec<&str> =
            sha2["build_deps"]["host_only"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(host.contains(&"rust-cpufeatures"), "canonical-only edge kept: {host:?}");
        assert!(host.contains(&"rust-cfg-if"));
        assert_eq!(sha2["build_deps"]["needed"].as_array().unwrap(), &vec![toml::Value::from("zlib")]);

        let hmac = std::fs::read_to_string(out.path().join("rust-hmac/recipe.toml")).unwrap();
        assert!(hmac.starts_with("# canonical comment kept\n"), "{hmac}");
        assert!(hmac.contains("release = 3"), "{hmac}");
        assert!(out.path().join("rust-hmac/patches/0001-x.patch").is_file());
        assert!(cands.iter().any(|c| c.name == "rust-pbkdf2" && !c.is_bin));
    }

    /// A version bump used to discard every hand-authored section, silently.
    /// live-install 0.1.26 lost `[classify]` -- so its window stopped being
    /// its own subpackage and the desktop entry fell to the data catch-all,
    /// with every consumer still resolving -- plus `[deps]` and a
    /// `description` corrected six releases earlier. `render_recipe` emits a
    /// fixed set of sections, and a version-up got nothing else carried.
    #[test]
    fn a_version_up_carries_hand_authored_sections_and_the_corrected_description() {
        const CANONICAL: &str = r#"[recipe]
name = "rust-cfg-if"
version = "1.0.3"
release = 7
description = "corrected by hand, not what cargo says"

[build_deps]
needed = ["pkgconfig:gtk4"]
host_only = ["rust-dropped-upstream"]

[rust]
default_features = false
features = []

[classify]
prepend = [{ pattern = "/usr/bin/x-gui", target = "gui" }]

[package]
exclude = ["/usr/bin/one-shot-helper"]

[deps.subpackage_requires]
bin = ["polkit/bin"]
"#;
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("recipes/rust-cfg-if");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("recipe.toml"), CANONICAL).unwrap();
        let names = CrateNames::load(td.path()).unwrap();
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let out = tempfile::tempdir().unwrap();
        write_plan_recipes(&plan, out.path(), None, 1, &names, false).unwrap();

        let got: toml::Value = std::fs::read_to_string(out.path().join("rust-cfg-if/recipe.toml"))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(got["recipe"]["version"].as_str(), Some("1.0.4"), "this is a version-up");
        assert_eq!(
            got["recipe"]["description"].as_str(),
            Some("corrected by hand, not what cargo says"),
            "the hand correction survives; cargo's does not win"
        );
        assert_eq!(
            got["classify"]["prepend"][0]["target"].as_str(),
            Some("gui"),
            "[classify] survives: {got:?}"
        );
        assert_eq!(
            got["package"]["exclude"].as_array().unwrap(),
            &vec![toml::Value::from("/usr/bin/one-shot-helper")]
        );
        assert_eq!(
            got["deps"]["subpackage_requires"]["bin"].as_array().unwrap(),
            &vec![toml::Value::from("polkit/bin")]
        );
        let needed: Vec<&str> = got["build_deps"]["needed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(toml::Value::as_str)
            .collect();
        assert!(needed.contains(&"pkgconfig:gtk4"), "hand-authored `needed` kept: {needed:?}");
        // The asymmetry is deliberate: `host_only` is derived from the lock, so
        // carrying it across a version bump would resurrect a rustlib the new
        // upstream dropped.
        let host: Vec<&str> = got["build_deps"]
            .get("host_only")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .collect();
        assert!(!host.contains(&"rust-dropped-upstream"), "stale host_only not carried: {host:?}");
    }


    #[test]
    fn a_re_apply_a_built_closure_cannot_reach_is_refused() {
        use crate::model::TargetState as S;
        // The glycin 2.2.2 re-cut, 2026-10-06: the designer feature fix was in,
        // the plan re-rendered zvariant and zbus correctly, and re-applying it
        // into the closure that had already built 223 of its members filed
        // nothing for them -- `release_for` floors on canonical, so it
        // recomputed the release the closure already held and candidate_submit
        // deduped. The wave reported `submitted: 324` and would have promoted
        // 223 packages still linked against the narrow features.
        for state in [S::Building, S::Proposed, S::Accepted, S::Promoted] {
            assert!(a_held_carry_is_stale(state), "{state:?} has a build the dedup would keep");
        }
        for state in [S::Pending, S::Blocked, S::Abandoned] {
            assert!(!a_held_carry_is_stale(state), "{state:?} rebuilds from the carried recipe");
        }
        // Both ways out are named, and a long list is truncated with a count.
        let few = ["rust-zbus".to_string(), "rust-zvariant".to_string()];
        let msg = held_refusal("glycin-2.2.2-recut", &few);
        assert!(msg.contains("rust-zbus, rust-zvariant"), "{msg}");
        assert!(msg.contains("2 member(s)") && msg.contains("glycin-2.2.2-recut"), "{msg}");
        assert!(msg.contains("Raise `release`") && msg.contains("fresh closure"), "{msg}");
        let many: Vec<String> = (0..11).map(|i| format!("rust-c{i}")).collect();
        let msg = held_refusal("c", &many);
        assert!(msg.contains("11 member(s)") && msg.contains("and 3 more"), "{msg}");
        assert!(!msg.contains("rust-c8"), "only the first eight are named: {msg}");
    }

    #[test]
    fn a_re_plan_retries_a_deduped_build_failure_but_not_a_human_block() {
        use crate::model::{BlockKind, TargetState};
        use crate::rows::{NewBlock, NewTarget};
        let j = Journal::open_in_memory().unwrap();
        let c = j.insert_closure(&NewClosure { name: "c".into(), spec_path: String::new() }).unwrap();
        let blocked = |name: &str, kind: BlockKind| {
            let t = j
                .insert_target(&NewTarget {
                    closure_id: c.clone(),
                    name: name.into(),
                    upstream: String::new(),
                    topo_rank: 0,
                    recipe_path: None,
                })
                .unwrap();
            j.open_block(&NewBlock {
                target_id: Some(t.clone()),
                closure_id: None,
                kind,
                summary: "x".into(),
                detail: "x".into(),
                attempts_ladder: "[]".into(),
                waiting_for_target_id: None,
            })
            .unwrap();
            t
        };
        let failed = blocked("rust-futures", BlockKind::NovelFailure);
        let license = blocked("rust-odd", BlockKind::LicenseUnclear);

        assert!(retry_a_failed_build(&j, &failed).unwrap());
        assert_eq!(j.get_target(&failed).unwrap().unwrap().state, TargetState::Pending);
        assert!(!retry_a_failed_build(&j, &license).unwrap());
        assert_eq!(j.get_target(&license).unwrap().unwrap().state, TargetState::Blocked);
        assert!(!retry_a_failed_build(&j, &failed).unwrap(), "not blocked any more");
    }

    const PLANNED_ROOT: &str = "[recipe]\nname = \"tool\"\nversion = \"1.0\"\nrelease = 1\n\n\
        [[source]]\nname = \"main\"\nurl = \"https://x/tool-1.0.tar.gz\"\nsha256 = \"aa\"\n\n\
        [build_deps]\nneeded = []\nhost_only = [\"rust-a\", \"rust-b\"]\n\n\
        [rust]\ndefault_features = false\nfeatures = []\n";

    const FIXED_ROOT: &str = "[recipe]\nname = \"tool\"\nversion = \"1.0\"\nrelease = 4\n\n\
        [[source]]\nname = \"main\"\nurl = \"https://x/tool-1.0.tar.gz\"\nsha256 = \"aa\"\n\n\
        # the fix a plan render cannot know about\n\
        [[patch]]\nfile = \"0001-fix.patch\"\nstrip = 1\n\n\
        [build_deps]\nneeded = []\nhost_only = [\n    \"protobuf\",\n    \"rust-a\",\n    \"rust-b\",\n]\n\n\
        [rust]\ndefault_features = false\nfeatures = []\n\n\
        [env]\nFW = \"nftables\"\n";

    fn carry_dirs(planned: &str, existing: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let td = tempfile::tempdir().unwrap();
        let staged = td.path().join("staged");
        let old = td.path().join("old");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::create_dir_all(old.join("patches")).unwrap();
        std::fs::write(staged.join("recipe.toml"), planned).unwrap();
        std::fs::write(old.join("recipe.toml"), existing).unwrap();
        std::fs::write(old.join("patches/0001-fix.patch"), "fix\n").unwrap();
        (td, staged, old)
    }

    #[test]
    fn a_re_plan_keeps_the_closures_hand_fixed_candidate() {
        // netavark: refiled at release 2, 3 and 4 by hand because every
        // re-plan rendered a release-1 root without its patch and [env].
        let (_td, staged, old) = carry_dirs(PLANNED_ROOT, FIXED_ROOT);
        // Held, not Advanced: the plan asks for nothing the candidate lacks,
        // so the release stays and the submit will dedup.
        assert_eq!(carry_closure_candidate(&staged, &old).unwrap(), Carry::Held);
        assert_eq!(std::fs::read_to_string(staged.join("recipe.toml")).unwrap(), FIXED_ROOT);
        assert!(staged.join("patches/0001-fix.patch").is_file());
    }

    #[test]
    fn a_re_plan_adds_a_new_dep_to_the_kept_candidate_at_the_next_release() {
        let planned = PLANNED_ROOT.replace("\"rust-b\"]", "\"rust-b\", \"rust-c\"]");
        let (_td, staged, old) = carry_dirs(&planned, FIXED_ROOT);
        assert_eq!(carry_closure_candidate(&staged, &old).unwrap(), Carry::Advanced);
        let got: toml::Value = std::fs::read_to_string(staged.join("recipe.toml")).unwrap().parse().unwrap();
        assert_eq!(got["recipe"]["release"].as_integer(), Some(5));
        let host: Vec<&str> =
            got["build_deps"]["host_only"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(host.contains(&"rust-c") && host.contains(&"protobuf"), "{host:?}");
        assert_eq!(got["env"]["FW"].as_str(), Some("nftables"));
        assert!(got.get("patch").is_some());
    }

    #[test]
    fn a_newer_candidate_in_the_closure_survives_an_older_re_cut() {
        // ur-project 0.0.56. Each root plan version-ups its own tree and
        // abi-ups every other root at the PREVIOUS version, so letting the
        // re-cut land drags a root the wave already filed at the new version
        // back a release -- and since every plan does it to every other, no
        // apply order converges. The closure's newer build is already rebuilt
        // against the new hashes, which is all the abi-up was for.
        let existing = FIXED_ROOT.replace("version = \"1.0\"", "version = \"1.1\"");
        let (_td, staged, old) = carry_dirs(PLANNED_ROOT, &existing);
        assert_eq!(carry_closure_candidate(&staged, &old).unwrap(), Carry::Advanced);
        let got: toml::Value =
            std::fs::read_to_string(staged.join("recipe.toml")).unwrap().parse().unwrap();
        assert_eq!(got["recipe"]["version"].as_str(), Some("1.1"));
        // Verbatim: no union, no release bump -- there is nothing to add to a
        // build that is already ahead of the plan.
        assert_eq!(got["recipe"]["release"].as_integer(), Some(4));
        assert!(staged.join("patches/0001-fix.patch").is_file(), "sidecars come too");
    }

    #[test]
    fn a_new_version_source_or_release_is_the_plans_to_render() {
        for existing in [
            FIXED_ROOT.replace("version = \"1.0\"", "version = \"0.9\""),
            FIXED_ROOT.replace("sha256 = \"aa\"", "sha256 = \"bb\""),
        ] {
            let (_td, staged, old) = carry_dirs(PLANNED_ROOT, &existing);
            assert_eq!(carry_closure_candidate(&staged, &old).unwrap(), Carry::Planned);
            assert_eq!(std::fs::read_to_string(staged.join("recipe.toml")).unwrap(), PLANNED_ROOT);
        }
        // A feature-up files past the candidate the closure holds.
        let planned = PLANNED_ROOT.replace("release = 1", "release = 5");
        let (_td, staged, old) = carry_dirs(&planned, FIXED_ROOT);
        assert_eq!(carry_closure_candidate(&staged, &old).unwrap(), Carry::Planned);
    }

    #[test]
    fn features_for_reports_the_canonical_set_only_for_the_same_version() {
        // The feature-gap classifier compares like with like, so it reads the
        // canonical set only when the registry holds this exact version. The
        // CARRY onto a bump is carry_features, which intersects instead.
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("recipes").join("rust-rustix");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            "[recipe]\nname = \"rust-rustix\"\nversion = \"1.1.4\"\nrelease = 6\n\n\
             [rust]\nfeatures = [\"fs\", \"mount\", \"process\", \"thread\"]\n",
        )
        .unwrap();
        let names = CrateNames::load(td.path()).unwrap();

        assert_eq!(
            names.features_for("rust-rustix", "1.1.4"),
            Some(["fs", "mount", "process", "thread"].map(String::from).as_slice()),
        );
        assert_eq!(names.features_for("rust-rustix", "1.2.0"), None);
        assert_eq!(names.features_for("rust-nonesuch", "1.1.4"), None);
    }

    /// A registry whose zvariant is the pre-bump one: `gvariant` and `url` on,
    /// and `rust-url` staged for the latter.
    fn zvariant_registry() -> tempfile::TempDir {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("recipes").join("rust-zvariant");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("recipe.toml"),
            "[recipe]\nname = \"rust-zvariant\"\nversion = \"5.4.0\"\nrelease = 7\n\n\
             [build_deps]\nhost_only = [\"rust-enumflags2\", \"rust-serde\", \"rust-url\"]\n\n\
             [rust]\nfeatures = [\"enumflags2\", \"gvariant\", \"url\"]\n",
        )
        .unwrap();
        td
    }

    /// zvariant 5.13 as cargo reports it: `url` is still an optional dep,
    /// `gvariant` is still a plain feature, and `ostree` never existed.
    fn zvariant_5_13_features() -> BTreeMap<String, Vec<String>> {
        [
            ("default".to_string(), vec!["gvariant".to_string()]),
            ("enumflags2".to_string(), vec!["dep:enumflags2".to_string()]),
            ("gvariant".to_string(), Vec::new()),
            ("url".to_string(), vec!["dep:url".to_string()]),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn a_version_up_keeps_the_canonical_features_the_new_version_still_declares() {
        // The zvariant wedge. Re-cutting 5.4.0 -> 5.13.1 from a lock that
        // wants neither `gvariant` nor `url` used to write only the lock's
        // set, silently narrowing a crate the rest of the registry links:
        // `rust-gvdb` lost `Context::new_gvariant` and `rust-ashpd` lost
        // `impl Type for url::Url`, and neither is in that lock.
        let td = zvariant_registry();
        let names = CrateNames::load(td.path()).unwrap();
        let declared = zvariant_5_13_features();

        let carried = names.carry_features("rust-zvariant", "5.13.1", &declared).unwrap();
        assert_eq!(carried, vec!["enumflags2", "gvariant", "url"]);
    }

    #[test]
    fn a_version_up_drops_a_canonical_feature_the_new_version_removed() {
        // The other half, and the reason the carry was version-gated to begin
        // with: naming a feature that no longer exists fails the build.
        let td = zvariant_registry();
        let names = CrateNames::load(td.path()).unwrap();
        let mut declared = zvariant_5_13_features();
        declared.remove("gvariant");

        let carried = names.carry_features("rust-zvariant", "5.13.1", &declared).unwrap();
        assert_eq!(carried, vec!["enumflags2", "url"]);

        // Nothing survives the bump -> no carry at all, as before.
        assert_eq!(names.carry_features("rust-zvariant", "5.13.1", &BTreeMap::new()), None);
    }

    #[test]
    fn a_version_up_stages_only_the_deps_its_carried_features_activate() {
        // Features and deps are one carried pair (see the futures-channel
        // wedge above): a carried `url` is useless without `rust-url` staged.
        // But an entry no carried feature activates would stage a rustlib the
        // new version may have dropped, so it stays out.
        let td = zvariant_registry();
        let names = CrateNames::load(td.path()).unwrap();
        let declared = zvariant_5_13_features();

        let features = names.carry_features("rust-zvariant", "5.13.1", &declared).unwrap();
        let host_only =
            names.carry_host_only("rust-zvariant", "5.13.1", &declared, &features).unwrap();
        assert_eq!(host_only, vec!["rust-enumflags2", "rust-url"]);
        assert!(!host_only.iter().any(|e| e == "rust-serde"), "unactivated dep stays out: {host_only:?}");

        // Same version: the whole canonical set, dependency table fixed upstream.
        assert_eq!(
            names.carry_host_only("rust-zvariant", "5.4.0", &declared, &features).unwrap(),
            vec!["rust-enumflags2", "rust-serde", "rust-url"],
        );
        assert_eq!(
            names.carry_features("rust-zvariant", "5.4.0", &declared).unwrap(),
            vec!["enumflags2", "gvariant", "url"],
        );
    }

    #[test]
    fn a_weak_dep_activation_does_not_stage_the_dep() {
        // `foo?/bar` adds bar only when something ELSE already turned foo on.
        let declared: BTreeMap<String, Vec<String>> = [
            ("weak".to_string(), vec!["url?/serde".to_string()]),
            ("strong".to_string(), vec!["enumflags2/std".to_string()]),
        ]
        .into_iter()
        .collect();
        let on = ["weak".to_string(), "strong".to_string()];
        let got = activated_crates(&declared, &on);
        assert!(got.contains("enumflags2"), "{got:?}");
        assert!(!got.contains("url"), "{got:?}");
    }

    #[test]
    fn crate_of_recipe_strips_only_a_line_suffix() {
        assert_eq!(crate_of_recipe("rust-getrandom-0_2"), "getrandom");
        assert_eq!(crate_of_recipe("rust-zvariant_utils"), "zvariant_utils");
        assert_eq!(crate_of_recipe("rust-proc-macro2"), "proc-macro2");
        assert_eq!(crate_of_recipe("rust-url"), "url");
    }

    #[test]
    fn render_recipe_emits_crate_source_features_and_hostonly() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let sha2 = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        let doc = render_recipe(sha2, None, 1, Carried::default());
        let get = |path: &[&str]| -> Option<&toml::Value> {
            let mut v = &doc;
            for k in path {
                v = v.get(k)?;
            }
            Some(v)
        };
        assert_eq!(get(&["recipe", "name"]).unwrap().as_str(), Some("rust-sha2"));
        assert_eq!(get(&["recipe", "license_hint"]).unwrap().as_str(), Some("MIT OR Apache-2.0"));
        assert_eq!(get(&["recipe", "description"]).unwrap().as_str(), Some("SHA-2 hash functions"));
        let url = get(&["source"]).unwrap().as_array().unwrap()[0].get("url").unwrap().as_str().unwrap();
        assert_eq!(url, "https://static.crates.io/crates/sha2/sha2-0.10.9.crate");
        assert_eq!(get(&["rust", "default_features"]).unwrap().as_bool(), Some(false));
        assert_eq!(get(&["rust", "features"]).unwrap().as_array().unwrap().len(), 1); // "std"
        let ho = get(&["build_deps", "host_only"]).unwrap().as_array().unwrap();
        assert_eq!(ho.len(), 2); // rust-cfg-if, rust-derive_thing
        // Every crate recipe pins the rustcrate probe, libraries included --
        // matching the canonical tree, so a regen stays byte-comparable.
        assert_eq!(get(&["probes", "preferred"]).unwrap().as_str(), Some("rustcrate"));
    }

    #[test]
    fn render_recipe_bin_gets_probes_preferred() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let doc = render_recipe(plan.root().unwrap(), None, 1, Carried::default());
        assert_eq!(
            doc.get("probes").and_then(|p| p.get("preferred")).and_then(|v| v.as_str()),
            Some("rustcrate")
        );
    }

    #[test]
    fn render_recipe_root_lib_gets_probes_preferred() {
        // A root that is a library (is_bin = false) but ships a foreign build
        // system (librsvg's meson.build) still gets the rustcrate preference --
        // source_override marks it as the root.
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let lib = plan.packages.iter().find(|p| p.package_name == "rust-sha2").unwrap();
        assert!(!lib.is_bin);
        let doc = render_recipe(lib, Some(("https://app/librsvg-2.62.1.crate", "deadbeef")), 1, Carried::default());
        assert_eq!(
            doc.get("probes").and_then(|p| p.get("preferred")).and_then(|v| v.as_str()),
            Some("rustcrate"),
        );
    }

    #[test]
    fn lib_root_is_named_with_rust_prefix() {
        // A root crate that is a rustlib (a [lib] target, no [[bin]]) -- librsvg's
        // shape -- must be named `rust-<crate>`, not the bare crate name, and
        // still be detected as the root.
        let meta = r#"{
          "packages": [
            {"name":"librsvg","version":"2.62.1","id":"librsvg 2.62.1 (path+file:///x)","source":null,
             "targets":[{"kind":["lib"],"name":"librsvg"}]},
            {"name":"cairo-rs","version":"0.22.0","id":"cairo-rs 0.22.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
             "targets":[{"kind":["lib"],"name":"cairo"}]}
          ],
          "resolve": {
            "root": "librsvg 2.62.1 (path+file:///x)",
            "nodes": [
              {"id":"librsvg 2.62.1 (path+file:///x)","features":[],
               "deps":[{"name":"cairo","pkg":"cairo-rs 0.22.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
              {"id":"cairo-rs 0.22.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
            ]
          }
        }"#;
        let sums: BTreeMap<String, String> =
            [("cairo-rs 0.22.0", "aaaa")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let plan = plan_from_metadata(meta, &sums).unwrap();
        let root = plan.root().expect("root detected via is_root, not the name heuristic");
        assert_eq!(root.package_name, "rust-librsvg");
        assert!(!root.is_bin, "a rustlib-only root is not a bin");
        assert!(root.is_root);
        // The cairo-rs -> cairo lib-name rename still records as a dep_extern.
        assert_eq!(root.dep_externs.get("cairo_rs").map(String::as_str), Some("cairo"));
    }

    #[test]
    fn write_plan_recipes_writes_topo_ordered_canonical_recipes() {
        let plan = plan_from_metadata(META, &sums()).unwrap();
        let tmp = tempfile::tempdir().unwrap();

        // With an app source, the root is written last (topo).
        let (cands, _) = write_plan_recipes(&plan, tmp.path(), Some(("https://app/myapp-1.0.0.tar.gz", "deedbeef")), 1, &CrateNames::empty(), false).unwrap();
        let names: Vec<&str> = cands.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(*names.last().unwrap(), "myapp", "root binary written last");
        assert!(names.contains(&"rust-sha2") && names.contains(&"rust-cfg-if"));

        // Each recipe.toml exists and parses; the dep uses crates.io, the root
        // uses the operator source.
        let sha2 = cands.iter().find(|c| c.name == "rust-sha2").unwrap();
        let sha2_toml = std::fs::read_to_string(sha2.dir.join("recipe.toml")).unwrap();
        assert!(sha2_toml.contains("static.crates.io/crates/sha2/sha2-0.10.9.crate"), "{sha2_toml}");
        assert!(sha2_toml.contains("default_features = false"));

        let root = cands.iter().find(|c| c.name == "myapp").unwrap();
        assert!(root.is_bin);
        let root_toml = std::fs::read_to_string(root.dir.join("recipe.toml")).unwrap();
        assert!(root_toml.contains("https://app/myapp-1.0.0.tar.gz"), "{root_toml}");
        assert!(root_toml.contains("preferred = \"rustcrate\""));

        // Without an app source, the root is skipped (deps still written).
        let tmp2 = tempfile::tempdir().unwrap();
        let (deps_only, _) = write_plan_recipes(&plan, tmp2.path(), None, 1, &CrateNames::empty(), false).unwrap();
        assert!(!deps_only.iter().any(|c| c.name == "myapp"), "root skipped without a source");
        assert!(deps_only.iter().any(|c| c.name == "rust-sha2"));
    }

    #[test]
    fn normalize_license_rewrites_slash_to_or() {
        assert_eq!(normalize_license("MIT/Apache-2.0"), "MIT OR Apache-2.0");
        assert_eq!(normalize_license("MIT/Apache-2.0/BSD-3-Clause"), "MIT OR Apache-2.0 OR BSD-3-Clause");
        // Already-valid SPDX is untouched.
        assert_eq!(normalize_license("MIT OR Apache-2.0"), "MIT OR Apache-2.0");
        assert_eq!(normalize_license("Apache-2.0 WITH LLVM-exception OR MIT"), "Apache-2.0 WITH LLVM-exception OR MIT");
        assert_eq!(normalize_license("GPL-3.0-or-later"), "GPL-3.0-or-later");
    }

    #[test]
    fn sanitize_meta_collapses_to_single_line_ascii() {
        assert_eq!(sanitize_meta("A typed\nbitmask\n  flags type."), "A typed bitmask flags type.");
        assert_eq!(sanitize_meta("  trailing and   inner  "), "trailing and inner");
        // Non-ASCII is dropped (pkg-meta requires printable ASCII).
        assert_eq!(sanitize_meta("caf\u{e9} \u{2014} math"), "caf math");
        assert!(!sanitize_meta("multi\nline").contains('\n'));
    }

    #[test]
    fn parses_lock_checksums() {
        let lock = "version = 3\n\n[[package]]\nname = \"sha2\"\nversion = \"0.10.9\"\nchecksum = \"aaaa\"\n\n[[package]]\nname = \"myapp\"\nversion = \"1.0.0\"\n";
        let sums = parse_lock_checksums(lock).unwrap();
        assert_eq!(sums.get("sha2 0.10.9").map(String::as_str), Some("aaaa"));
        // The path member (no checksum) is skipped.
        assert!(!sums.contains_key("myapp 1.0.0"));
    }

    #[test]
    fn lock_checksums_skip_malformed_entries_and_keep_the_registry_twin_of_a_git_dep() {
        let lock = r#"
[[package]]
name = "dup"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "rrrr"

[[package]]
name = "dup"
version = "1.0.0"
source = "git+https://example.invalid/dup#abc"

[[package]]
version = "1.0.0"
checksum = "noname"

[[package]]
name = "nover"
checksum = "nover"

[[package]]
name = "numsum"
version = "1.0.0"
checksum = 7
"#;
        let sums = parse_lock_checksums(lock).unwrap();
        assert_eq!(sums.len(), 1, "{sums:?}");
        assert_eq!(sums.get("dup 1.0.0").map(String::as_str), Some("rrrr"));
        assert!(parse_lock_checksums("package = 3\n").unwrap().is_empty());
        assert!(parse_lock_checksums("version = 4\n").unwrap().is_empty());
        assert!(parse_lock_checksums("[[package]\n").is_err());
    }

    #[test]
    fn system_deps_string_entry_module_is_the_key() {
        let md = Some(serde_json::json!({
            "system-deps": { "glib_2_0": "2.64", "x11": "1.0" }
        }));
        assert_eq!(
            pkgconfig_deps_from_metadata(&md),
            vec!["pkgconfig:glib_2_0".to_string(), "pkgconfig:x11".to_string()]
        );
    }

    #[test]
    fn pkgconfig_override_supplies_direct_pkg_config_users() {
        // yeslogic-fontconfig-sys probes via the pkg-config crate, ships no
        // [metadata.system-deps], so metadata alone yields nothing.
        assert!(pkgconfig_deps_from_metadata(&None).is_empty());
        assert_eq!(
            pkgconfig_deps_for("yeslogic-fontconfig-sys", &None),
            vec!["pkgconfig:fontconfig".to_string()]
        );
        // A crate not in the override table and with no metadata gets nothing.
        assert!(pkgconfig_deps_for("serde", &None).is_empty());
    }

    #[test]
    fn pkgconfig_deps_for_merges_metadata_and_override() {
        // Metadata modules and an override module both land, sorted + deduped.
        let md = Some(serde_json::json!({ "system-deps": { "freetype2": "2.0" } }));
        assert_eq!(
            pkgconfig_deps_for("yeslogic-fontconfig-sys", &md),
            vec!["pkgconfig:fontconfig".to_string(), "pkgconfig:freetype2".to_string()]
        );
    }

    #[test]
    fn system_deps_table_uses_explicit_pkgconfig_name_else_key() {
        let md = Some(serde_json::json!({
            "system-deps": {
                "glib_2_0": { "name": "glib-2.0", "version": "2.64" },
                "gio": { "version": "2.64", "optional": true }
            }
        }));
        // explicit `name` wins for glib; the keyed entry (no name) uses its key.
        assert_eq!(
            pkgconfig_deps_from_metadata(&md),
            vec!["pkgconfig:gio".to_string(), "pkgconfig:glib-2.0".to_string()]
        );
    }

    #[test]
    fn system_deps_recurses_cfg_and_feature_groups() {
        let md = Some(serde_json::json!({
            "system-deps": {
                "glib_2_0": { "name": "glib-2.0", "version": "2.0" },
                "cfg(unix)": { "x11": "1.0" }
            }
        }));
        assert_eq!(
            pkgconfig_deps_from_metadata(&md),
            vec!["pkgconfig:glib-2.0".to_string(), "pkgconfig:x11".to_string()]
        );
    }

    #[test]
    fn no_system_deps_metadata_yields_no_pkgconfig() {
        assert!(pkgconfig_deps_from_metadata(&None).is_empty());
        let md = Some(serde_json::json!({ "docs": { "rs": { "features": ["x"] } } }));
        assert!(pkgconfig_deps_from_metadata(&md).is_empty());
    }

    #[test]
    fn plan_emits_pkgconfig_from_system_deps_into_needed() {
        let meta = r#"{
          "packages": [
            {"name":"app","version":"1.0.0","id":"app 1.0.0 (path+file:///x)","source":null,
             "targets":[{"kind":["bin"],"name":"app"}]},
            {"name":"glib-sys","version":"0.19.0","id":"glib-sys 0.19.0 (registry+https://github.com/rust-lang/crates.io-index)","source":"registry+https://github.com/rust-lang/crates.io-index",
             "metadata":{"system-deps":{"glib_2_0":{"name":"glib-2.0","version":"2.56"}}},
             "targets":[{"kind":["lib"],"name":"glib_sys"}]}
          ],
          "resolve":{
            "root":"app 1.0.0 (path+file:///x)",
            "nodes":[
              {"id":"app 1.0.0 (path+file:///x)","features":[],
               "deps":[{"name":"glib_sys","pkg":"glib-sys 0.19.0 (registry+https://github.com/rust-lang/crates.io-index)","dep_kinds":[{"kind":null}]}]},
              {"id":"glib-sys 0.19.0 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
            ]
          }
        }"#;
        let checksums: BTreeMap<String, String> =
            [("glib-sys 0.19.0".to_string(), "ab".repeat(32))].into_iter().collect();
        let plan = plan_from_metadata(meta, &checksums).unwrap();
        let glib = plan
            .packages
            .iter()
            .find(|p| p.package_name == "rust-glib-sys")
            .expect("rust-glib-sys in plan");
        assert_eq!(glib.pkgconfig, vec!["pkgconfig:glib-2.0".to_string()]);

        let doc = render_recipe(glib, None, 1, Carried::default());
        let needed = doc
            .get("build_deps")
            .and_then(|b| b.get("needed"))
            .and_then(|n| n.as_array())
            .expect("[build_deps].needed array");
        assert_eq!(needed.len(), 1);
        assert_eq!(needed[0].as_str(), Some("pkgconfig:glib-2.0"));
    }

    // -- registry-aware naming + release ------------------------------------

    /// A registry tree: `<root>/recipes/<name>/recipe.toml`.
    fn registry(entries: &[(&str, &str, u32, Option<&str>)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, version, release, build) in entries {
            let d = dir.path().join("recipes").join(name);
            std::fs::create_dir_all(&d).unwrap();
            let mut s = format!(
                "[recipe]\nname = \"{name}\"\nversion = \"{version}\"\nrelease = {release}\n"
            );
            if let Some(b) = build {
                s.push_str(&format!("\n[build]\n{b}\n"));
            }
            std::fs::write(d.join("recipe.toml"), s).unwrap();
        }
        dir
    }

    #[test]
    fn compat_key_groups_semver_compatible_versions() {
        assert_eq!(compat_key("1.2.3"), "1");
        assert_eq!(compat_key("1.0.0"), "1");
        assert_eq!(compat_key("0.6.4"), "0.6");
        assert_eq!(compat_key("0.0.7"), "0.0.7");
        // Pre-release / build metadata is not part of the line.
        assert_eq!(compat_key("2.0.0-rc.1"), "2");
        assert_eq!(compat_key("0.1.13+1.0.8"), "0.1");
        // Distinct lines get distinct keys; compatible ones share.
        assert_ne!(compat_key("0.2.16"), compat_key("0.4.2"));
        assert_eq!(compat_key("1.0.228"), compat_key("1.0.149"));
    }

    #[test]
    fn line_suffix_is_major_underscore_minor() {
        assert_eq!(line_suffix("0.2.16"), "0_2");
        assert_eq!(line_suffix("1.4.0"), "1_4");
        assert_eq!(line_suffix("0.6.19+x"), "0_6");
    }

    #[test]
    fn load_recovers_the_crate_behind_a_suffixed_line_name() {
        let reg = registry(&[
            ("rust-getrandom", "0.4.2", 4, None),
            ("rust-getrandom-0_2", "0.2.16", 3, None),
            ("rust-serde", "1.0.228", 4, None),
        ]);
        let names = CrateNames::load(reg.path()).unwrap();
        let top = BTreeMap::new();
        // Each line resolves to the name the registry already uses.
        assert_eq!(names.resolve("getrandom", "0.4.2", &top), "rust-getrandom");
        assert_eq!(names.resolve("getrandom", "0.2.16", &top), "rust-getrandom-0_2");
        assert_eq!(names.resolve("serde", "1.0.228", &top), "rust-serde");
    }

    #[test]
    fn load_fails_naming_every_unusable_recipe() {
        use std::os::unix::fs::PermissionsExt as _;
        let reg = registry(&[("rust-serde", "1.0.228", 4, None)]);
        let recipes = reg.path().join("recipes");
        assert!(CrateNames::load(reg.path()).is_ok());
        std::fs::create_dir_all(recipes.join("empty-leftover/patches")).unwrap();
        assert!(CrateNames::load(reg.path()).is_ok(), "a dir with no recipe.toml is not a recipe");

        for (name, body) in [("broken", "[recipe\n"), ("noversion", "[recipe]\nname = \"noversion\"\n")] {
            std::fs::create_dir_all(recipes.join(name)).unwrap();
            std::fs::write(recipes.join(name).join("recipe.toml"), body).unwrap();
        }
        let e = CrateNames::load(reg.path()).unwrap_err().to_string();
        assert!(e.contains("2 unusable"), "{e}");
        assert!(e.contains(&format!("{}", recipes.join("broken/recipe.toml").display())), "{e}");
        assert!(e.contains(&format!("{}: no [recipe].version", recipes.join("noversion/recipe.toml").display())), "{e}");

        let gone = tempfile::tempdir().unwrap();
        assert!(CrateNames::load(gone.path()).unwrap().current.is_empty(), "no recipes/ is an empty index");

        if running_as_root() {
            return;
        }
        let locked = registry(&[("rust-serde", "1.0.228", 4, None)]);
        let dir = locked.path().join("recipes");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let e = CrateNames::load(locked.path()).map(|_| ()).unwrap_err().to_string();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(e.contains("read registry"), "{e}");
    }

    fn running_as_root() -> bool {
        std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0).unwrap_or(false)
    }

    #[test]
    fn an_older_line_never_takes_a_published_bare_name() {
        // The registry publishes getrandom 0.4; a plan pinning 0.3 must NOT
        // resolve to `rust-getrandom` -- that is the downgrade-of-a-shared-
        // package bug. It mints its own line instead.
        let reg = registry(&[("rust-getrandom", "0.4.2", 4, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let top = BTreeMap::new();
        assert_eq!(names.resolve("getrandom", "0.3.3", &top), "rust-getrandom-0_3");
        assert_eq!(names.resolve("getrandom", "0.4.2", &top), "rust-getrandom");
    }

    #[test]
    fn a_semver_break_upward_also_mints_rather_than_overwriting() {
        // Canonical toml is 0.8; a plan on 0.9 is a DIFFERENT package, not an
        // in-place upgrade of the recipe every existing consumer links.
        let reg = registry(&[("rust-toml", "0.8.23", 4, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let top = BTreeMap::new();
        assert_eq!(names.resolve("toml", "0.9.2", &top), "rust-toml-0_9");
    }

    #[test]
    fn unpublished_crate_gives_the_bare_name_to_its_highest_line() {
        let names = CrateNames::empty();
        let top: BTreeMap<String, String> =
            [("rand_core".to_string(), "0.9.3".to_string())].into_iter().collect();
        assert_eq!(names.resolve("rand_core", "0.9.3", &top), "rust-rand_core");
        assert_eq!(names.resolve("rand_core", "0.6.4", &top), "rust-rand_core-0_6");
    }

    #[test]
    fn release_advances_past_canonical_for_the_same_version() {
        let reg = registry(&[("rust-serde", "1.0.228", 4, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        // Same version as canonical -> must go past it, never back to the
        // caller's floor (that is the same-N-V-R / two-distinct-builds bug).
        assert_eq!(names.release_for("rust-serde", "1.0.228", 1), 5);
        // An explicit higher floor still wins.
        assert_eq!(names.release_for("rust-serde", "1.0.228", 9), 9);
        // A different version is a fresh line at the floor.
        assert_eq!(names.release_for("rust-serde", "1.0.229", 1), 1);
        // An unknown recipe starts at the floor.
        assert_eq!(names.release_for("rust-brand-new", "0.1.0", 1), 1);
    }

    #[test]
    fn build_stanza_is_carried_forward() {
        let reg = registry(&[(
            "rust-spdx",
            "0.10.6",
            3,
            Some("license_scan_exclude = [\"src/text/licenses/**\"]"),
        )]);
        let names = CrateNames::load(reg.path()).unwrap();
        let carried = names.build_table("rust-spdx").expect("[build] carried forward");
        assert!(
            carried
                .get("license_scan_exclude")
                .and_then(|v| v.as_array())
                .is_some_and(|a| a.len() == 1)
        );
        assert!(names.build_table("rust-serde").is_none());
    }

    #[test]
    fn apply_registry_names_rewrites_the_package_and_its_dep_edges() {
        // sha2 depends on cfg-if; the registry already publishes cfg-if on a
        // newer line, so the planned older cfg-if must land on its own name in
        // BOTH the package name and every consumer's host_only edge.
        let reg = registry(&[("rust-cfg-if", "2.0.0", 6, None), ("rust-sha2", "0.10.9", 3, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);

        let cfg = plan.packages.iter().find(|p| p.crate_name == "cfg-if").unwrap();
        assert_eq!(cfg.package_name, "rust-cfg-if-1_0", "planned 1.0.4 vs published 2.0.0");
        let sha2 = plan.packages.iter().find(|p| p.crate_name == "sha2").unwrap();
        assert_eq!(sha2.package_name, "rust-sha2");
        assert!(
            sha2.host_only.contains(&"rust-cfg-if-1_0".to_string()),
            "dep edge must follow the rename, got {:?}",
            sha2.host_only
        );
        assert!(!sha2.host_only.contains(&"rust-cfg-if".to_string()));
        // A binary root keeps its bare crate name.
        assert_eq!(plan.root().unwrap().package_name, "myapp");
    }

    #[test]
    fn apply_registry_names_is_a_no_op_against_an_empty_registry() {
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        let before: Vec<_> = plan.packages.iter().map(|p| p.package_name.clone()).collect();
        let before_deps: Vec<_> = plan.packages.iter().map(|p| p.host_only.clone()).collect();
        apply_registry_names(&mut plan, &CrateNames::empty());
        let after: Vec<_> = plan.packages.iter().map(|p| p.package_name.clone()).collect();
        let after_deps: Vec<_> = plan.packages.iter().map(|p| p.host_only.clone()).collect();
        assert_eq!(before, after);
        assert_eq!(before_deps, after_deps);
    }


    #[test]
    fn a_crate_the_registry_already_carries_newer_is_not_filed() {
        // Canonical cfg-if is 1.0.9; the lock pins 1.0.4. Same semver line, so
        // there is only one package -- and cargo's lock is a lower bound, so
        // the newer canonical build satisfies the same requirement. Filing the
        // older one would downgrade a package 58 other crates link.
        let reg = registry(&[("rust-cfg-if", "1.0.9", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);

        let tmp = tempfile::tempdir().unwrap();
        let (cands, diff) = write_plan_recipes(&plan, tmp.path(), None, 1, &names, false).unwrap();
        assert!(
            !cands.iter().any(|c| c.name == "rust-cfg-if"),
            "a downgrade within a line must not be filed"
        );
        let cfg_if = entry(&diff, "rust-cfg-if");
        assert_eq!(cfg_if.change, PlanChange::Superseded);
        assert!(!cfg_if.change.is_filed());
        assert_eq!(cfg_if.version, "1.0.4");
        assert_eq!(cfg_if.registry_version.as_deref(), Some("1.0.9"));
        // Its consumers are still filed, and still name the edge -- they
        // resolve it from canonical.
        let sha2 = cands.iter().find(|c| c.name == "rust-sha2").expect("sha2 filed");
        let toml = std::fs::read_to_string(sha2.dir.join("recipe.toml")).unwrap();
        assert!(toml.contains("rust-cfg-if"), "{toml}");
    }

    #[test]
    fn an_equal_version_is_unchanged_and_a_newer_one_is_filed() {
        let reg = registry(&[("rust-cfg-if", "1.0.4", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        // Exactly the canonical version: nothing to add, and it reads as
        // "unchanged" rather than "superseded" so a settled re-plan says so.
        let diff = plan_diff(&plan, &names, false, 1, false);
        assert_eq!(entry(&diff, "rust-cfg-if").change, PlanChange::Unchanged);
        // Genuinely newer within the line: file it, at a release past canonical.
        assert_eq!(names.release_for("rust-cfg-if", "1.0.9", 1), 1);
        // Unknown crate: brand new.
        assert_eq!(entry(&diff, "rust-sha2").change, PlanChange::New);
    }

    #[test]
    fn the_operator_provided_root_is_filed_even_when_superseded() {
        // The root is the thing being packaged; a deliberate operator
        // downgrade of it is not the planner's to veto.
        let reg = registry(&[("myapp", "9.0.0", 3, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let tmp = tempfile::tempdir().unwrap();
        let (cands, diff) = write_plan_recipes(
            &plan,
            tmp.path(),
            Some(("https://app/myapp-1.0.0.tar.gz", "deedbeef")),
            1,
            &names,
            false,
        )
        .unwrap();
        assert!(cands.iter().any(|c| c.name == "myapp"));
        let root = entry(&diff, "myapp");
        assert_eq!(root.change, PlanChange::Downgrade);
        assert!(root.change.is_filed());
        assert!(root.is_root);
    }

    #[test]
    fn a_replanned_root_at_the_canonical_version_advances_the_release() {
        // The root is a plain recipe, not `rust-*`. Before the index covered
        // non-rust names it was invisible here, so a re-plan re-filed
        // myapp-1.0.0-1 on top of the canonical build -- two distinct builds
        // at one N-V-R, which reproducibility-as-identity forbids.
        let reg = registry(&[("myapp", "1.0.0", 4, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let diff = plan_diff(&plan, &names, true, 1, false);
        let root = entry(&diff, "myapp");
        assert_eq!(root.change, PlanChange::ReleaseUp);
        assert_eq!(root.release, 5);
        assert_eq!(root.registry_release, Some(4));
    }

    #[test]
    fn a_root_with_no_operator_source_gets_no_diff_entry() {
        // write_plan_recipes skips it, so the diff must too -- otherwise the
        // dry run advertises a target the apply never files.
        let names = CrateNames::empty();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let diff = plan_diff(&plan, &names, false, 1, false);
        assert!(!diff.entries.iter().any(|e| e.is_root));
        assert!(plan_diff(&plan, &names, true, 1, false).entries.iter().any(|e| e.is_root));
    }

    #[test]
    fn a_second_semver_line_reads_as_new_line_not_new() {
        // The reviewer's single most consequential signal: this plan adds a
        // coexisting package for a crate the registry already carries.
        let reg = registry(&[("rust-cfg-if", "0.1.10", 2, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let diff = plan_diff(&plan, &names, false, 1, false);
        // 1.0.4 is a different semver line from the published 0.1.10, so it
        // takes a suffixed name and is flagged as a new coexisting line.
        let e = entry(&diff, "rust-cfg-if-1_0");
        assert_eq!(e.change, PlanChange::NewLine);
        assert!(e.registry_version.is_none());
        // A crate the registry knows nothing about is plain `new`.
        assert_eq!(entry(&diff, "rust-sha2").change, PlanChange::New);
    }

    #[test]
    fn the_diff_decides_what_is_written() {
        // One classifier: every filed entry has a recipe on disk and every
        // unfiled one does not. A dry run cannot disagree with its apply.
        let reg = registry(&[("rust-cfg-if", "1.0.9", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let tmp = tempfile::tempdir().unwrap();
        let (cands, diff) = write_plan_recipes(&plan, tmp.path(), None, 1, &names, false).unwrap();
        assert_eq!(cands.len(), diff.filed());
        for e in &diff.entries {
            assert_eq!(
                tmp.path().join(&e.name).join("recipe.toml").is_file(),
                e.change.is_filed(),
                "{} ({})",
                e.name,
                e.change.as_str()
            );
        }
    }

    #[test]
    fn the_release_the_diff_reports_is_the_release_that_is_written() {
        let reg = registry(&[("rust-cfg-if", "1.0.0", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let tmp = tempfile::tempdir().unwrap();
        let (_, diff) = write_plan_recipes(&plan, tmp.path(), None, 3, &names, false).unwrap();
        for e in diff.entries.iter().filter(|e| e.change.is_filed()) {
            let toml = std::fs::read_to_string(tmp.path().join(&e.name).join("recipe.toml")).unwrap();
            assert!(
                toml.contains(&format!("release = {}", e.release)),
                "{} wanted release {}\n{toml}",
                e.name,
                e.release
            );
        }
        // cfg-if 1.0.4 is newer than canonical 1.0.0, so it is filed -- at the
        // caller's floor, which already clears canonical's release.
        assert_eq!(entry(&diff, "rust-cfg-if").change, PlanChange::VersionUp);
        assert_eq!(entry(&diff, "rust-cfg-if").release, 3);
    }

    #[test]
    fn counts_classify_every_entry_and_filed_agrees_with_them() {
        let reg = registry(&[("rust-cfg-if", "1.0.9", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let diff = plan_diff(&plan, &names, false, 1, false);
        let counts = diff.counts();
        assert_eq!(counts.values().sum::<usize>(), diff.entries.len());
        assert_eq!(counts.get("superseded"), Some(&1));
        assert_eq!(diff.entries.len() - 1, diff.filed());
    }

    #[test]
    fn rebuild_all_re_cuts_unchanged_crates_at_the_next_release() {
        // The rustc-epoch lever. A toolchain bump leaves every crate's ABI
        // token stale while the graph stays internally consistent, so every
        // N-V-R compares equal and nothing is filed. rebuild_all is the only
        // thing that says otherwise.
        let reg = registry(&[
            ("rust-cfg-if", "1.0.4", 6, None),
            ("rust-sha2", "0.10.9", 2, None),
            ("rust-derive_thing", "0.1.0", 1, None),
        ]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);

        let quiet = plan_diff(&plan, &names, false, 1, false);
        assert_eq!(quiet.filed(), 0, "a fully matched registry files nothing");
        assert_eq!(quiet.counts().get("unchanged"), Some(&3));

        let wave = plan_diff(&plan, &names, false, 1, true);
        assert_eq!(wave.counts().get("release-up"), Some(&3));
        assert_eq!(wave.filed(), 3);
        // Each lands at the registry's release + 1, not the caller's floor.
        assert_eq!(entry(&wave, "rust-cfg-if").release, 7);
        assert_eq!(entry(&wave, "rust-sha2").release, 3);
        assert_eq!(entry(&wave, "rust-derive_thing").release, 2);
        // expect_digest must not carry an approval across the lever.
        assert_ne!(quiet.digest(), wave.digest());
    }

    #[test]
    fn rebuild_all_does_not_downgrade_a_superseded_crate() {
        // The registry is ahead of what this lock pins, so re-filing at the
        // lock's version would be a downgrade. That crate belongs to whichever
        // lock does pin it -- rebuild_all must not reach for it.
        let reg = registry(&[("rust-cfg-if", "1.0.9", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(META, &sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let wave = plan_diff(&plan, &names, false, 1, true);
        assert_eq!(entry(&wave, "rust-cfg-if").change, PlanChange::Superseded);
        assert!(!wave.entries.iter().any(|e| e.change == PlanChange::Downgrade));
    }

    #[test]
    fn the_digest_moves_when_the_registry_moves_under_an_unchanged_plan() {
        // The whole point of expect_digest: the filed set can be identical
        // while what it is filed against is not.
        let plan_of = |reg: &tempfile::TempDir| {
            let names = CrateNames::load(reg.path()).unwrap();
            let mut plan = plan_from_metadata(META, &sums()).unwrap();
            apply_registry_names(&mut plan, &names);
            plan_diff(&plan, &names, false, 1, false)
        };
        let a = plan_of(&registry(&[("rust-cfg-if", "1.0.9", 6, None)]));
        let b = plan_of(&registry(&[("rust-cfg-if", "1.0.9", 7, None)]));
        assert_eq!(a.filed(), b.filed());
        assert_ne!(a.digest(), b.digest(), "a release move must change the digest");

        // And it is stable across runs against the same registry.
        let reg = registry(&[("rust-cfg-if", "1.0.9", 6, None)]);
        assert_eq!(plan_of(&reg).digest(), plan_of(&reg).digest());
        assert_eq!(a.digest().len(), 16);
    }


    /// A two-member workspace: `tool` (lib+bin, the root) plus a path dep
    /// `helper`, and one crates.io dep. Shaped like `cargo metadata` output.
    const WS_META: &str = r#"{
      "workspace_root":"/w",
      "packages":[
        {"name":"tool","version":"0.3.0","id":"tool 0.3.0 (path+file:///w/tool)","source":null,
         "manifest_path":"/w/tool/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"tool"},{"kind":["bin"],"name":"mytool"}],
         "description":"A tool.","license":"GPL-3.0-or-later"},
        {"name":"helper","version":"0.3.0","id":"helper 0.3.0 (path+file:///w/nested/helper)","source":null,
         "manifest_path":"/w/nested/helper/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"helper"}],
         "description":"A helper.","license":"GPL-3.0-or-later"},
        {"name":"cfg-if","version":"1.0.4","id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)",
         "source":"registry+https://github.com/rust-lang/crates.io-index",
         "manifest_path":"/home/u/.cargo/registry/src/x/cfg-if-1.0.4/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"cfg_if"}],"description":"cfg if","license":"MIT"}
      ],
      "resolve":{
        "root":"tool 0.3.0 (path+file:///w/tool)",
        "nodes":[
          {"id":"tool 0.3.0 (path+file:///w/tool)","features":[],
           "deps":[{"pkg":"helper 0.3.0 (path+file:///w/nested/helper)","name":"helper","dep_kinds":[{"kind":null}]}]},
          {"id":"helper 0.3.0 (path+file:///w/nested/helper)","features":[],
           "deps":[{"pkg":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","name":"cfg_if","dep_kinds":[{"kind":null}]}]},
          {"id":"cfg-if 1.0.4 (registry+https://github.com/rust-lang/crates.io-index)","features":[],"deps":[]}
        ]
      }
    }"#;

    fn ws_sums() -> BTreeMap<String, String> {
        [("cfg-if 1.0.4".to_string(), "c".repeat(64))].into_iter().collect()
    }

    // lowerthird's shape: a single-crate repo whose one package is both the
    // app and a library, planned at the workspace root (no app_subdir).
    const LT_META: &str = r#"{
      "workspace_root":"/lt",
      "packages":[
        {"name":"lt","version":"0.0.3","id":"lt 0.0.3 (path+file:///lt)","source":null,
         "manifest_path":"/lt/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"lt"},{"kind":["bin"],"name":"lt"}],
         "description":"Upstream's words.","license":"GPL-3.0-or-later"}
      ],
      "resolve":{"root":"lt 0.0.3 (path+file:///lt)",
        "nodes":[{"id":"lt 0.0.3 (path+file:///lt)","features":[],"deps":[]}]}
    }"#;

    const LT_CANONICAL_LIB: &str = "\
# Hand notes: this edge is here because the
# probe cannot see the sudo call.
[recipe]
name = \"rust-lt\"
version = \"0.0.2\"
release = 3
description = \"Our words.\"
summary = \"\"\"
A longer summary someone wrote.
\"\"\"
license_hint = \"GPL-3.0-or-later AND OFL-1.1\"

[[source]]
name = \"main\"
url = \"https://example.org/lt-0.0.2.tar.gz\"
sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"
unpack_to = \".\"

[build_deps]
needed = [
    \"sudo\",
]

[rust]
crate_type = \"lib\"
default_features = false

[probes]
preferred = \"rustcrate\"

[classify]
# Keep the fonts with the library.
data = [\"/usr/share/lt\"]
";

    #[test]
    fn a_single_crate_roots_library_bumps_in_place_and_keeps_its_recipe() {
        let reg = registry(&[("lt", "0.0.2", 4, None)]);
        let lib = reg.path().join("recipes").join("rust-lt");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("recipe.toml"), LT_CANONICAL_LIB).unwrap();
        std::fs::write(lib.join("NOTES"), "sidecar").unwrap();
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(LT_META, &BTreeMap::new()).unwrap();
        apply_registry_names(&mut plan, &names);
        let mut got: Vec<&str> = plan.packages.iter().map(|p| p.package_name.as_str()).collect();
        got.sort();
        assert_eq!(got, ["lt", "rust-lt"], "no -0_0 line for a crate the app tarball builds");

        let sha = "a".repeat(64);
        let out = tempfile::tempdir().unwrap();
        let (_cands, diff) =
            write_plan_recipes(&plan, out.path(), Some(("https://example.org/lt-0.0.3.tar.gz", &sha)), 1, &names, false)
                .unwrap();
        assert_eq!(entry(&diff, "rust-lt").change, PlanChange::VersionUp);

        let dir = out.path().join("rust-lt");
        let text = std::fs::read_to_string(dir.join("recipe.toml")).unwrap();
        for kept in [
            "# Hand notes: this edge is here because the",
            "A longer summary someone wrote.",
            "Our words.",
            "GPL-3.0-or-later AND OFL-1.1",
            "# Keep the fonts with the library.",
            "crate_type = \"lib\"",
            "\"sudo\"",
        ] {
            assert!(text.contains(kept), "lost {kept:?}:\n{text}");
        }
        assert!(text.contains("version = \"0.0.3\""), "{text}");
        assert!(text.contains("lt-0.0.3.tar.gz") && text.contains(&sha), "{text}");
        assert!(!text.contains("Upstream's words."), "{text}");
        let doc: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(doc["source"].as_array().unwrap().len(), 1, "{text}");
        assert_eq!(std::fs::read_to_string(dir.join("NOTES")).unwrap(), "sidecar");
    }

    #[test]
    fn a_single_crate_root_filed_for_the_first_time_reads_like_its_peers() {
        // No canonical recipe, so nothing to edit: both halves render from
        // zero, as the canonical single-crate apps read (instance-setup,
        // live-init): source `main`, no unpack_to, since the app tarball
        // unpacks to one top-level directory, and crate_type stated.
        let mut plan = plan_from_metadata(LT_META, &BTreeMap::new()).unwrap();
        apply_registry_names(&mut plan, &CrateNames::empty());
        let sha = "a".repeat(64);
        let out = tempfile::tempdir().unwrap();
        write_plan_recipes(&plan, out.path(), Some(("https://example.org/lt-0.0.3.tar.gz", &sha)), 1, &CrateNames::empty(), false)
            .unwrap();
        for (name, crate_type) in [("rust-lt", "lib"), ("lt", "bin")] {
            let text = std::fs::read_to_string(out.path().join(name).join("recipe.toml")).unwrap();
            let doc: toml::Value = toml::from_str(&text).unwrap();
            let src = &doc["source"][0];
            assert_eq!(src["name"].as_str(), Some("main"), "{name}:\n{text}");
            assert!(src.get("unpack_to").is_none(), "{name}:\n{text}");
            assert_eq!(doc["rust"]["crate_type"].as_str(), Some(crate_type), "{name}:\n{text}");
        }
    }

    #[test]
    fn the_overlay_writes_every_planned_key_and_nothing_else() {
        let canonical = "\
[recipe]
name = \"rust-x\"
version = \"1.0.0\"
release = 5
homepage = \"https://ours\"
summary = \"kept\"

[[source]]
name = \"extra\"
url = \"https://extra\"
sha256 = \"e\"

[[source]]
name = \"main\"
url = \"https://old\"
sha256 = \"o\"

[build_deps]
host_only = [\"rust-old\"]
needed = [\"zlib\"]

[rust]
features = [\"old\"]
dep_externs = { a = \"b\" }
rustflags = [\"keep\"]

[probes]
preferred = \"cargo\"

[build]
subdir = \"stale\"
post_install = \"kept\"
";
        let rendered: toml::Value = toml::from_str(
            "[recipe]\nname = \"rust-x\"\nversion = \"1.1.0\"\nrelease = 1\nhomepage = \"https://cargo\"\nlicense_hint = \"MIT\"\n\
             [[source]]\nname = \"main\"\nurl = \"https://new\"\nsha256 = \"n\"\nunpack_to = \".\"\n\
             [build_deps]\nhost_only = [\"rust-new\"]\nneeded = [\"zlib\", \"zstd\"]\n\
             [rust]\ncrate_type = \"lib\"\ndefault_features = false\nfeatures = [\"std\"]\n\
             [probes]\npreferred = \"rustcrate\"\n[build]\nsubdir = \"crates/x\"\n",
        )
        .unwrap();
        let doc: toml::Value = toml::from_str(&overlay_planned(canonical, &rendered).unwrap()).unwrap();
        let r = &doc["recipe"];
        assert_eq!((r["version"].as_str(), r["release"].as_integer()), (Some("1.1.0"), Some(1)));
        assert_eq!(r["homepage"].as_str(), Some("https://ours"), "canonical's correction stands");
        assert_eq!(r["license_hint"].as_str(), Some("MIT"), "filled in where canonical had none");
        assert_eq!(r["summary"].as_str(), Some("kept"));
        let src = doc["source"].as_array().unwrap();
        assert_eq!(src[0]["url"].as_str(), Some("https://extra"), "only the same-named source moves");
        assert_eq!((src[1]["url"].as_str(), src[1]["sha256"].as_str()), (Some("https://new"), Some("n")));
        assert_eq!(doc["build_deps"]["host_only"], toml::Value::Array(vec!["rust-new".into()]));
        assert_eq!(doc["build_deps"]["needed"].as_array().unwrap().len(), 2);
        let rust = &doc["rust"];
        assert_eq!(rust["crate_type"].as_str(), Some("lib"));
        assert_eq!(rust["default_features"].as_bool(), Some(false));
        assert_eq!(rust["features"], toml::Value::Array(vec!["std".into()]));
        assert!(rust.get("dep_externs").is_none(), "a derived table the new plan lacks goes");
        let unnamed = canonical.replace("name = \"main\"", "name = \"other\"");
        let err = overlay_planned(&unnamed, &rendered).unwrap_err();
        assert!(err.contains("none is named \"main\""), "{err}");
        assert_eq!(rust["rustflags"], toml::Value::Array(vec!["keep".into()]));
        assert_eq!(doc["probes"]["preferred"].as_str(), Some("rustcrate"));
        assert_eq!(doc["build"]["subdir"].as_str(), Some("crates/x"));
        assert_eq!(doc["build"]["post_install"].as_str(), Some("kept"));
    }

    // cve-mcp's shape: one package, two executables, neither of which is the
    // first entry cargo reports (it sorts `targets` alphabetically, so
    // "cve-api" comes back ahead of "cve-mcp").
    const MULTIBIN_META: &str = r#"{
      "workspace_root":"/w",
      "packages":[
        {"name":"cve-mcp","version":"0.3.0","id":"cve-mcp 0.3.0 (path+file:///w/cve-mcp)","source":null,
         "manifest_path":"/w/cve-mcp/Cargo.toml",
         "targets":[{"kind":["lib"],"name":"cve_mcp"},{"kind":["bin"],"name":"cve-api"},{"kind":["bin"],"name":"cve-mcp"}],
         "description":"CVE services.","license":"GPL-3.0-or-later"}
      ],
      "resolve":{
        "root":"cve-mcp 0.3.0 (path+file:///w/cve-mcp)",
        "nodes":[
          {"id":"cve-mcp 0.3.0 (path+file:///w/cve-mcp)","features":[],"deps":[]}
        ]
      }
    }"#;

    #[test]
    fn a_multi_bin_root_is_named_for_its_package_not_an_arbitrary_bin() {
        let plan = plan_from_metadata(MULTIBIN_META, &BTreeMap::new()).unwrap();
        // Not "cve-api": with several bins no single one names the package,
        // and the alphabetical first is not even the primary tool.
        let bin = plan.packages.iter().find(|p| p.is_root && p.is_bin).unwrap();
        assert_eq!(bin.package_name, "cve-mcp");
        assert_eq!(bin.subdir.as_deref(), Some("cve-mcp"));
        // The library half still splits out under the rust- prefix.
        assert!(plan.packages.iter().any(|p| p.package_name == "rust-cve-mcp"));
    }

    #[test]
    fn a_workspace_member_is_planned_with_its_subdir() {
        let plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        let helper = plan.packages.iter().find(|p| p.crate_name == "helper").unwrap();
        // Nested members keep their full workspace-relative path.
        assert_eq!(helper.subdir.as_deref(), Some("nested/helper"));
        assert!(helper.is_internal());
        assert!(helper.needs_app_source());
        assert_eq!(helper.sha256, "", "an internal crate has no .crate checksum");
        // A crates.io crate is untouched by any of this.
        let cfg_if = plan.packages.iter().find(|p| p.crate_name == "cfg-if").unwrap();
        assert_eq!(cfg_if.subdir, None);
        assert!(!cfg_if.is_internal());
        assert_eq!(cfg_if.sha256, "c".repeat(64));
    }

    #[test]
    fn a_lib_plus_bin_root_splits_into_a_bin_named_for_its_target_and_a_library() {
        let plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        // The bin takes the [[bin]] target name, not the package name.
        let bin = plan.packages.iter().find(|p| p.package_name == "mytool").unwrap();
        assert!(bin.is_bin && bin.is_root);
        assert_eq!(plan.root().map(|r| r.package_name.as_str()), Some("mytool"));
        assert_eq!(bin.subdir.as_deref(), Some("tool"));
        // ...and links the library half, which is a package of its own.
        assert!(bin.host_only.contains(&"rust-tool".to_string()));
        let lib = plan.packages.iter().find(|p| p.package_name == "rust-tool").unwrap();
        assert!(!lib.is_bin);
        assert_eq!(lib.subdir.as_deref(), Some("tool"));
        // Topo order puts the library before the binary that links it.
        let pos = |n: &str| plan.packages.iter().position(|p| p.package_name == n).unwrap();
        assert!(pos("rust-tool") < pos("mytool"));
        assert!(pos("rust-helper") < pos("rust-tool"));
    }

    #[test]
    fn an_internal_crate_renders_the_shared_tarball_and_a_subdir() {
        let plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        let helper = plan.packages.iter().find(|p| p.crate_name == "helper").unwrap();
        let doc = render_recipe(helper, Some(("https://x/app-0.3.0.tar.gz", "abcd")), 2, Carried::default());
        let get = |path: &[&str]| -> Option<&toml::Value> {
            let mut cur = &doc;
            for k in path {
                cur = cur.get(k)?;
            }
            Some(cur)
        };
        let src = &get(&["source"]).unwrap().as_array().unwrap()[0];
        assert_eq!(src.get("name").unwrap().as_str(), Some("ur"));
        assert_eq!(src.get("url").unwrap().as_str(), Some("https://x/app-0.3.0.tar.gz"));
        // The tarball holds the whole app, so it is NOT unpacked in place --
        // `subdir` selects the crate.
        assert!(src.get("unpack_to").is_none(), "{src}");
        assert_eq!(get(&["build", "subdir"]).unwrap().as_str(), Some("nested/helper"));
        assert_eq!(get(&["rust", "crate_type"]).unwrap().as_str(), Some("lib"));
    }

    #[test]
    fn a_carried_build_stanza_keeps_its_keys_and_subdir_leads() {
        // `pkg` carries hand-written completion post_install; a regen must
        // keep it, and `subdir` is derived so it wins and leads the table.
        let plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        let bin = plan.packages.iter().find(|p| p.package_name == "mytool").unwrap();
        let carried: toml::Value =
            toml::from_str("subdir = \"stale\"\npost_install = [\"do a thing\"]").unwrap();
        let doc = render_recipe(
            bin,
            Some(("https://x/a.tar.gz", "abcd")),
            1,
            Carried { build: Some(&carried), ..Carried::default() },
        );
        let build = doc.get("build").unwrap().as_table().unwrap();
        let keys: Vec<&str> = build.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["subdir", "post_install"]);
        assert_eq!(build["subdir"].as_str(), Some("tool"), "derived beats carried");
        assert_eq!(doc.get("rust").unwrap().get("crate_type").unwrap().as_str(), Some("bin"));
    }

    #[test]
    fn an_internal_crate_never_takes_a_semver_line_suffix() {
        // Workspace members are versioned in lockstep with the app, so there
        // is only ever one of each. Cargo's rule that every 0.0.x patch is
        // incompatible would otherwise mint `rust-helper-0_3` beside the
        // published `rust-helper`.
        let reg = registry(&[("rust-helper", "0.3.9", 4, None), ("rust-cfg-if", "1.0.4", 6, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        assert!(plan.packages.iter().any(|p| p.package_name == "rust-helper"));
        assert!(!plan.packages.iter().any(|p| p.package_name.starts_with("rust-helper-")));
        // ...and its consumers name it that way too.
        let bin = plan.packages.iter().find(|p| p.package_name == "mytool").unwrap();
        assert!(bin.host_only.contains(&"rust-tool".to_string()), "{:?}", bin.host_only);
    }

    #[test]
    fn an_internal_crate_is_filed_even_when_the_registry_carries_a_newer_one() {
        // Its version IS the app's version. Superseding it individually would
        // file a set that half-belongs to a release the operator did not ask
        // for -- the same reason the root is exempt.
        let reg = registry(&[("rust-helper", "0.9.0", 4, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let diff = plan_diff(&plan, &names, true, 1, false);
        let helper = entry(&diff, "rust-helper");
        assert_eq!(helper.change, PlanChange::Downgrade);
        assert!(helper.change.is_filed());
    }

    #[test]
    fn a_git_dependency_and_an_out_of_tree_path_dep_are_still_rejected() {
        // Neither is in the app's tarball, so there is nothing to build from.
        let git = WS_META.replace(
            "\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",\n         \"manifest_path\":\"/home/u/.cargo/registry/src/x/cfg-if-1.0.4/Cargo.toml\"",
            "\"source\":null,\n         \"manifest_path\":\"/elsewhere/cfg-if/Cargo.toml\"",
        );
        let err = plan_from_metadata(&git, &ws_sums()).unwrap_err();
        assert!(
            matches!(&err, Error::RustLock(m) if m.contains("nor a workspace member")),
            "got: {err:?}"
        );
    }

    /// designer-api plans from caller-supplied metadata and lock; a lying
    /// caller gets a refusal, never a recipe built from the lie.
    #[test]
    fn plan_from_parts_refuses_metadata_and_locks_that_do_not_hold_together() {
        let lock = |version: &str, sum: &str| {
            format!(
                "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"{version}\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                 checksum = \"{sum}\"\n"
            )
        };
        let good = "c".repeat(64);
        plan_from_parts(WS_META, &lock("1.0.4", &good)).unwrap();
        let refused = |meta: &str, lock: &str, want: &str| {
            let err = plan_from_parts(meta, lock).unwrap_err();
            assert!(matches!(&err, Error::RustLock(m) if m.contains(want)), "{want}: got {err:?}");
        };
        refused(WS_META, "version = 4\n", "no checksum for cfg-if 1.0.4");
        refused(WS_META, &lock("1.0.4", "zz"), "metadata names checksum");
        refused(
            &WS_META.replace(r#""root":"tool 0.3.0 (path+file:///w/tool)","#, r#""root":null,"#),
            &lock("1.0.4", &good),
            "no root package",
        );
        let odd = "1.0.4;x";
        refused(&WS_META.replace("1.0.4", odd), &lock(odd, &good), "metadata names version");
        refused("{\"packages\":", &lock("1.0.4", &good), "parse cargo metadata");
    }

    #[test]
    fn writing_a_workspace_plan_without_the_app_tarball_is_a_loud_error() {
        let names = CrateNames::empty();
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let tmp = tempfile::tempdir().unwrap();
        let err = write_plan_recipes(&plan, tmp.path(), None, 1, &names, false).unwrap_err();
        let Error::RustLock(m) = err else { panic!() };
        assert!(m.contains("workspace-member crate(s)"), "{m}");
        assert!(m.contains("nothing to source them from"), "{m}");
    }

    #[test]
    fn every_workspace_member_shares_the_one_app_tarball() {
        let names = CrateNames::empty();
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_registry_names(&mut plan, &names);
        let tmp = tempfile::tempdir().unwrap();
        let (cands, _) = write_plan_recipes(
            &plan,
            tmp.path(),
            Some(("https://x/app-0.3.0.tar.gz", "abcd")),
            1,
            &names,
            false,
        )
        .unwrap();
        assert_eq!(cands.len(), 4, "helper, tool-lib, tool-bin, cfg-if");
        for n in ["rust-helper", "rust-tool", "mytool"] {
            let t = std::fs::read_to_string(tmp.path().join(n).join("recipe.toml")).unwrap();
            assert!(t.contains("https://x/app-0.3.0.tar.gz"), "{n}: {t}");
            assert!(t.contains("name = \"ur\""), "{n}: {t}");
        }
        // The crates.io dep still comes from crates.io.
        let cfg = std::fs::read_to_string(tmp.path().join("rust-cfg-if/recipe.toml")).unwrap();
        assert!(cfg.contains("static.crates.io"), "{cfg}");
    }

    #[test]
    fn app_homepage_fills_in_only_workspace_members_that_declare_none() {
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_internal_homepage(&mut plan, "https://example.org/app");
        for p in plan.packages.iter().filter(|p| p.needs_app_source()) {
            assert_eq!(p.homepage, "https://example.org/app", "{}", p.package_name);
        }
        // A crates.io crate keeps whatever it declares (here: nothing).
        let cfg = plan.packages.iter().find(|p| p.crate_name == "cfg-if").unwrap();
        assert_eq!(cfg.homepage, "");
    }

    #[test]
    fn app_version_stamps_every_package_off_the_app_tarball() {
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_app_version(&mut plan, "0.0.10");
        // Both halves of the lib+bin root and the workspace member.
        for p in plan.packages.iter().filter(|p| p.needs_app_source()) {
            assert_eq!(p.version, "0.0.10", "{}", p.package_name);
        }
        // The crates.io dep keeps the version the lock resolved.
        let cfg = plan.packages.iter().find(|p| p.crate_name == "cfg-if").unwrap();
        assert_eq!(cfg.version, "1.0.4");
    }

    #[test]
    fn app_version_overrides_what_the_member_declares() {
        // Unlike the homepage fill-in, this is not "only if absent": WS_META's
        // members declare 0.3.0 and still ship from the 0.0.10 tarball.
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        assert!(plan.packages.iter().any(|p| p.version == "0.3.0"));
        apply_app_version(&mut plan, "0.0.10");
        assert!(!plan.packages.iter().any(|p| p.version == "0.3.0"));
    }

    #[test]
    fn empty_app_version_is_a_no_op() {
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        apply_app_version(&mut plan, "");
        let tool = plan.packages.iter().find(|p| p.crate_name == "tool").unwrap();
        assert_eq!(tool.version, "0.3.0");
    }

    #[test]
    fn app_version_turns_a_placeholder_downgrade_into_a_version_up() {
        // The 0.0.10 case: a registry carrying 0.0.9 against a workspace whose
        // cargo version is a placeholder. Without the stamp the hub reads as a
        // downgrade; with it, as the release it actually is.
        let reg = registry(&[("rust-tool", "0.0.9", 1, None)]);
        let names = CrateNames::load(reg.path()).unwrap();
        let mut plan = plan_from_metadata(WS_META, &ws_sums()).unwrap();
        for p in plan.packages.iter_mut().filter(|p| p.needs_app_source()) {
            p.version = "0.0.0".into();
        }
        let before = plan_diff(&plan, &names, true, 1, false);
        let tool = before.entries.iter().find(|e| e.name == "rust-tool").unwrap();
        assert_eq!(tool.change, PlanChange::Downgrade);

        apply_app_version(&mut plan, "0.0.10");
        let after = plan_diff(&plan, &names, true, 1, false);
        let tool = after.entries.iter().find(|e| e.name == "rust-tool").unwrap();
        assert_eq!(tool.change, PlanChange::VersionUp);
        assert_ne!(before.digest(), after.digest());
    }

    #[test]
    fn workspace_subdir_rejects_paths_outside_the_root() {
        assert_eq!(workspace_subdir("/w", "/w/a/Cargo.toml"), Some(Some("a".into())));
        assert_eq!(workspace_subdir("/w", "/w/a/b/Cargo.toml"), Some(Some("a/b".into())));
        // The manifest IS the workspace root: a single-crate app, no subdir.
        assert_eq!(workspace_subdir("/w", "/w/Cargo.toml"), Some(None));
        assert_eq!(workspace_subdir("/w", "/elsewhere/a/Cargo.toml"), None);
        assert_eq!(workspace_subdir("", "/w/a/Cargo.toml"), None);
    }

    fn entry<'a>(diff: &'a PlanDiff, name: &str) -> &'a PlanEntry {
        diff.entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("no diff entry for {name}"))
    }
}


