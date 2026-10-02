//! WS7 rust-lock closure planner: translate a Rust app's resolved dependency
//! graph into the ordered set of `rust-<crate>` library packages plus the app's
//! own binary, ready to generate recipes and dispatch.
//!
//! The resolver is `cargo metadata --filter-platform <triple>` run on the app
//! at plan time (outside the hermetic build). Cargo does the cross-crate
//! feature unification and target-platform filtering for us: each dependency
//! node's `features` is the set unified across every consumer, and its `deps`
//! are already `[target.'cfg']`-filtered -- so `rust-linux-raw-sys` is planned
//! with exactly the `general`/`errno`/`ioctl`/... features rustix asked for,
//! dissolving the manual feature-qualification that Model R would otherwise
//! need (see docs/design/rust-packaging.md). The `.crate` checksums come from
//! `Cargo.lock` (cargo metadata does not carry them). One thing cargo's
//! unification gets wrong for us: it folds dev-dependency feature requests in
//! with the rest, so `plan_from_metadata` re-derives the feature sets over the
//! non-dev subgraph and subtracts the difference.
//!
//! This module is the pure translation core: `plan_from_metadata` maps parsed
//! cargo output onto [`CratePkgPlan`]s. The cargo invocation and recipe
//! generation / dispatch are thin layers on top.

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
    /// Recipe/package name: `rust-<crate>` for a dependency library/proc-macro
    /// and for a rustlib-only root (which ships a `rustlib` subpackage and no
    /// `bin`, so it must carry the `rust-` prefix like any other crate library --
    /// see docs/design/rust-packaging.md). Only a *binary* root keeps its bare
    /// crate name.
    pub package_name: String,
    /// The real crate name (`Cargo.toml [package].name`) -- the identity that
    /// rides in the `rustlib:` capability, the `.rlib` filename, and `--extern`.
    pub crate_name: String,
    pub version: String,
    /// crates.io `.crate` sha256 (from `Cargo.lock`); empty for the root app,
    /// whose source is whatever the recipe author points at.
    pub sha256: String,
    /// The operator-provided root of the plan (the app being packaged). Its
    /// source is the operator's `(url, sha256)`, not a crates.io `.crate`, and
    /// it wins the rustcrate probe over any in-tree build system it ships. The
    /// naming heuristic (`rust-` prefix) can no longer identify it, since a
    /// rustlib-only root is also `rust-`-prefixed.
    pub is_root: bool,
    pub is_bin: bool,
    pub is_proc_macro: bool,
    /// True for a dependency crate whose Cargo.toml declares BOTH a `[lib]` and
    /// a `[[bin]]` (e.g. weezl, phf_generator): the rustcrate probe's
    /// `produces_binary` auto-detection would pick the bin, but we want the
    /// library half, so the recipe carries `[rust] crate_type = "lib"` to force
    /// it. See docs/design/rust-packaging.md.
    pub crate_type_lib: bool,
    /// The unified active feature set cargo resolved for this crate, emitted as
    /// `[rust] features` (with `default_features = false`, since the set is
    /// already the full closure).
    pub features: Vec<String>,
    /// `host_only` package names -- the normal + build deps, dev-deps
    /// excluded. Defaults to `rust-<dep>`; [`apply_registry_names`] rewrites it
    /// to whatever the live registry calls each line.
    pub host_only: Vec<String>,
    /// The `(crate, version)` identity behind each `host_only` entry. Naming a
    /// dependency needs its version -- two semver-incompatible lines are
    /// distinct packages -- so the registry-aware rename works from this rather
    /// than trying to un-mangle `host_only`.
    pub host_only_ids: Vec<(String, String)>,
    /// `pkgconfig:<module>` build-deps derived from the crate's
    /// `[package.metadata.system-deps]` -- the native pkg-config modules a
    /// dynamic `-sys` crate's build.rs queries. Emitted into `[build_deps]
    /// needed`; the dispatcher's SysBuild pass stages the `.pc` chain from
    /// them. Empty for a crate with no system-deps metadata.
    pub pkgconfig: Vec<String>,
    /// Per-dependency `--extern` name overrides: `<dep package ident> -> <import
    /// ident>`, emitted only when a dependency's crate (lib) name differs from
    /// its package name (e.g. package `new_debug_unreachable` whose `[lib] name`
    /// is `debug_unreachable`, so a consumer's source does `extern crate
    /// debug_unreachable`). Sourced from cargo metadata's authoritative
    /// `resolve.nodes[].deps[].name` (the renamed/lib target name). Carried as
    /// `[rust] dep_externs` so the build engine passes `--extern
    /// debug_unreachable=lib<pkg-ident>-<token>.rlib`.
    pub dep_externs: BTreeMap<String, String>,
    /// One-line end-user description (cargo `description`), empty if absent.
    pub description: String,
    /// Project homepage (cargo `homepage`, else `repository`), empty if absent.
    pub homepage: String,
    /// SPDX license expression (cargo `license`), empty if absent.
    pub license: String,
    /// Workspace-relative directory this crate is built from, for a crate that
    /// lives in the app's own source tree (a cargo *path* dependency) rather
    /// than on crates.io. Emitted as `[build] subdir`; every internal crate
    /// shares the app's one release tarball as its source, so the subdir is
    /// what distinguishes them. `None` for a registry crate, and for a
    /// single-crate app whose root IS the workspace root.
    pub subdir: Option<String>,
}

impl CratePkgPlan {
    /// Whether this crate is a member of the app's own workspace -- built
    /// from a subdirectory of the shared release tarball rather than from a
    /// crates.io `.crate`.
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

impl RustLockPlan {
    /// The operator-provided root of the plan, if any. A lib+bin root
    /// plans both halves with `is_root`, so the binary is preferred.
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
    /// Every workspace member's package id. These are the feature-selection
    /// roots: cargo metadata resolves each with its default features, and
    /// only a member's dev-dependencies are resolved at all.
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
    /// The import ident cargo resolved for this edge: the dependency's crate
    /// (lib) target name, or the `package =` rename. This is exactly the
    /// `--extern` name a consumer's source references; it differs from the
    /// package name for crates whose `[lib] name` is distinct (e.g. package
    /// `new_debug_unreachable`, lib `debug_unreachable`).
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

/// rustc's crate identifier: hyphens become underscores (mirrors
/// autobuilder-crate's `crate_ident`, kept local so designer takes no
/// build-engine dep).
fn crate_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// Cargo's compatibility key for a version: two versions share a key iff they
/// are semver-compatible, which is exactly when they are the *same* package.
/// `1.2.3 -> "1"`, `0.6.4 -> "0.6"`, `0.0.7 -> "0.0.7"`. Pre-release and build
/// metadata are stripped first.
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

fn version_gt(a: &str, b: &str) -> bool {
    pkg_resolve::cmp_nvr(a, 0, b, 0) == std::cmp::Ordering::Greater
}

/// The top-level sections [`render_recipe`] produces itself. Anything else a
/// canonical recipe holds is hand-authored and gets carried forward; see
/// [`CrateNames::sections`].
const RENDERED_SECTIONS: [&str; 6] = ["recipe", "source", "build_deps", "rust", "probes", "build"];

/// What the live canonical registry already calls each crate line, and at what
/// release -- the input a plan needs so it neither renames a published recipe,
/// collapses two semver-incompatible lines onto one name, nor files a release
/// that goes backwards against canonical.
///
/// Two semver-incompatible lines of one crate can coexist in a closure
/// (getrandom 0.2/0.3/0.4, rand_core 0.6/0.9). They are DISTINCT packages: the
/// line the registry already names keeps that name, and any other line takes a
/// `rust-<crate>-<maj>_<min>` suffix. Without this every line resolves to
/// `rust-<crate>` and the last one planned silently wins -- or, worse, a plan
/// whose lock is older than canonical files a downgrade of the shared package.
#[derive(Debug, Default, Clone)]
pub struct CrateNames {
    /// `(crate, compat_key)` -> the recipe name the registry uses for it.
    by_line: BTreeMap<(String, String), String>,
    /// crate -> the compat key that currently owns the bare `rust-<crate>`.
    bare_key: BTreeMap<String, String>,
    /// recipe name -> its canonical `(version, release)`.
    current: BTreeMap<String, (String, u32)>,
    /// recipe name -> its canonical `[build]` table, carried forward so a
    /// regenerated recipe never drops a hand-added fix (`rust-spdx`'s
    /// `license_scan_exclude`).
    build: BTreeMap<String, toml::Value>,
    /// recipe name -> its canonical `[rust] features`, carried forward so a
    /// re-cut never NARROWS a published crate's feature set.
    ///
    /// cargo unifies features across every consumer *within one lock*. A crate
    /// shared by several app locks is filed once, from whichever lock plans it
    /// first -- so re-cutting `rust-rustix` from a lock that only wants `fs`
    /// drops the `mount`/`process`/`thread` the registry already carries, and
    /// the next consumer that needs them fails to compile against a rlib whose
    /// API silently shrank. Features are additive, so the union is always the
    /// safe direction.
    features: BTreeMap<String, Vec<String>>,
    /// recipe name -> its `[build_deps]` `(host_only, needed)`, the edges a
    /// rehash walks backwards to find every consumer it strands.
    deps: BTreeMap<String, (Vec<String>, Vec<String>)>,
    /// recipe name -> its canonical top-level sections that this renderer
    /// does not own (`[classify]`, `[deps]`, `[package]`, `[env]`,
    /// `[probe_args]`), carried forward verbatim.
    ///
    /// These are hand-authored policy cargo cannot derive, and losing one is
    /// silent: a dropped `[classify]` means live-install's window stops being
    /// its own subpackage and the desktop entry falls to the data catch-all,
    /// with every consumer still resolving. Unlike `features` this is NOT
    /// version-gated -- the whole failure was a version bump discarding them.
    sections: BTreeMap<String, toml::value::Table>,
    /// recipe name -> its canonical `[recipe] description`, carried forward
    /// because cargo's own is sometimes wrong and the correction lives here.
    /// live-install's said "the GTK4 window" for six releases after the text
    /// front end landed; a re-render kept reverting the fix.
    description: BTreeMap<String, String>,
    /// The registry root this index was loaded from, so a re-cut can clone a
    /// canonical recipe dir verbatim.
    root: Option<PathBuf>,
}

impl CrateNames {
    /// An index that knows nothing -- every crate takes the bare name and
    /// release starts at the caller's floor. The behaviour before this seam
    /// existed, kept for tests and for a registry-less plan.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Index every recipe under `<registry_root>/recipes/`. A registry with no
    /// `recipes/` yields an empty index: planning against no registry is
    /// degraded (bare names, release floor) but valid. A `recipes/` that cannot
    /// be read, or a recipe.toml that cannot be read, parsed or lacks
    /// `[recipe].version`, is an error naming every such recipe -- a dropped
    /// recipe re-plans its crate at release 1 over the canonical N-V-R. A
    /// directory with no recipe.toml at all is not a recipe and is skipped.
    ///
    /// Crate-line naming only concerns `rust-*`, but `(version, release)` and
    /// `[build]` are indexed for every name -- the app root a plan files is a
    /// plain recipe, and without its current release a re-plan at the same
    /// version files a colliding N-V-R.
    pub fn load(registry_root: &Path) -> Result<Self, Error> {
        let mut out = Self { root: Some(registry_root.to_path_buf()), ..Self::default() };
        let recipes = registry_root.join("recipes");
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
            // Everything this renderer does not emit itself. Collected by
            // exclusion rather than by an allowlist of known sections, so a
            // section added to the schema later is carried without a code
            // change here -- the failure mode we are fixing is silence.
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
            if let Some(f) = doc
                .get("rust")
                .and_then(|r| r.get("features"))
                .and_then(toml::Value::as_array)
            {
                let feats: Vec<String> = f
                    .iter()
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
            // `rust-getrandom-0_2` is the getrandom crate, not a crate called
            // "getrandom-0_2"; strip the line suffix to recover the crate.
            let stem = name.trim_start_matches("rust-");
            let crate_name = match stem.rsplit_once('-') {
                Some((head, tail))
                    if tail.split_once('_').is_some_and(|(a, b)| {
                        !a.is_empty()
                            && !b.is_empty()
                            && a.chars().all(|c| c.is_ascii_digit())
                            && b.chars().all(|c| c.is_ascii_digit())
                    }) =>
                {
                    head.to_string()
                }
                _ => stem.to_string(),
            };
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

    /// The recipe name for `crate_name` at `version`. The registry wins: a line
    /// it already names keeps that name, so re-planning never renames a
    /// published recipe. Otherwise mint -- bare only when no other line holds
    /// it, in the registry or elsewhere in this plan (`run_top`).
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

    /// The release to file `recipe_name` at. `floor` is the caller's requested
    /// minimum (the `rust_plan` `release` argument).
    ///
    /// Re-filing a version the registry already carries MUST advance the
    /// release: a same-N-V-R refile collides with the canonical build, and
    /// The Ur Project's reproducibility-as-identity rule forbids two distinct builds
    /// sharing one N-V-R. A different version is a fresh line and starts at the
    /// floor.
    pub fn release_for(&self, recipe_name: &str, version: &str, floor: u32) -> u32 {
        match self.current.get(recipe_name) {
            Some((v, r)) if v == version => floor.max(r + 1),
            _ => floor.max(1),
        }
    }

    /// The canonical `[build]` table to carry forward onto `recipe_name`.
    fn build_table(&self, recipe_name: &str) -> Option<&toml::Value> {
        self.build.get(recipe_name)
    }

    /// The canonical `[rust] features` to union into a re-cut of
    /// `recipe_name`, but only when the registry carries the SAME `version`.
    ///
    /// The version gate is the whole safety argument: carrying features across
    /// a version bump could name a feature the new upstream dropped, which
    /// fails the build outright. Within one version -- the epoch case, where
    /// only the release moves -- the feature set can only be under-rendered,
    /// never over-rendered, so the union is strictly corrective.
    fn features_for(&self, recipe_name: &str, version: &str) -> Option<&[String]> {
        match self.current.get(recipe_name) {
            Some((v, _)) if v == version => self.features.get(recipe_name).map(Vec::as_slice),
            _ => None,
        }
    }

    /// Features the plan resolves for `recipe_name` that its canonical build
    /// at this same `version` was compiled without. Every canonical recipe
    /// carries cargo's fully expanded set with `default_features = false`, so
    /// a plain set difference is the whole test. Empty for a version the
    /// registry does not carry, and for a recipe that declares no `features`
    /// at all, whose effective set cannot be read off the recipe.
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

    /// Everything a re-render of `recipe_name` must not lose. `version` gates
    /// only the feature union (see [`Self::features_for`]); the hand-authored
    /// sections and the description are carried across a version bump, which
    /// is exactly when they used to be dropped.
    pub fn carried(&self, recipe_name: &str, version: &str) -> Carried<'_> {
        Carried {
            build: self.build_table(recipe_name),
            features: self.features_for(recipe_name, version),
            description: self.description.get(recipe_name).map(String::as_str),
            sections: self.sections.get(recipe_name),
        }
    }

    /// The canonical recipe dir for `recipe_name`, when the index was loaded
    /// from a registry that carries it.
    pub fn recipe_dir(&self, recipe_name: &str) -> Option<PathBuf> {
        let dir = self.root.as_ref()?.join("recipes").join(recipe_name);
        dir.join("recipe.toml").is_file().then_some(dir)
    }

    /// Every registry recipe that links one of `rehashed`, directly or
    /// through another consumer. The token is a Merkle hash, so a crate
    /// library that rebuilds moves its own token and strands its consumers in
    /// turn. A binary links statically but still records each crate's exact
    /// hash as a rustlib require, so it is stranded too -- loupe, pkg,
    /// dispatch -- but nothing links a binary, so the walk stops there.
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

    /// Whether the registry already publishes some OTHER semver line of this
    /// crate -- so filing `recipe_name` adds a second coexisting package
    /// (`rust-getrandom-0_3` next to `rust-getrandom`) rather than a new crate.
    /// Legitimate, and the single most consequential thing a reviewer wants
    /// pulled out of a 200-line plan.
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
    /// Same version as the registry, re-filed at `release + 1` -- the root and
    /// its workspace members always, every dependency too under
    /// `rebuild_all` (otherwise a dependency at the registry's version is
    /// [`Self::Unchanged`]).
    ReleaseUp,
    /// Same version as the registry, but this lock resolves features the
    /// canonical build lacks. Re-cut at `release + 1` with the union, which
    /// moves its ABI token.
    FeatureUp,
    /// Same version and the canonical recipe untouched, re-filed at
    /// `release + 1` only because a crate it links is a [`Self::FeatureUp`]:
    /// its old build names a token that no longer exists.
    AbiUp,
    /// Older than the registry and filed anyway -- only ever the
    /// operator-provided root, whose downgrade is a deliberate ask.
    Downgrade,
    /// The registry is already at exactly this version. Not filed.
    Unchanged,
    /// The registry carries this line at a newer version. Not filed: cargo's
    /// lock is a lower bound, so the newer canonical build satisfies the same
    /// requirement and the closure resolves it from canonical.
    Superseded,
}

impl PlanChange {
    /// Whether filing this entry republishes an existing registry package's
    /// rustlib under a new `-C metadata` hash. A rustlib require is an exact
    /// hash match and `multi-installable = false`, so the new build displaces
    /// the old provider outright: every consumer must be rebuilt in the same
    /// closure or it loses its provider twice over -- the buildroot cannot
    /// resolve it at build time, and the rustlib gate refuses the flush.
    /// `New` and `NewLine` have no prior provider to displace;
    /// `Unchanged` and `Superseded` are not filed at all.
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

/// Every planned crate classified against the registry -- what a `rust_plan`
/// run would do, computed without writing anything.
///
/// This is the sole classifier: [`write_plan_recipes`] files exactly the
/// entries whose [`PlanChange::is_filed`] holds, so a dry run and the apply
/// that follows it cannot disagree.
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

    /// A short stable fingerprint of this diff, including what it was computed
    /// against. An apply quoting a digest that no longer matches means the
    /// registry moved between the dry run and the apply, and the operator
    /// approved a diff that is no longer the one that would land.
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

/// Classify every plan entry against the registry without touching the disk.
/// `root_filed` mirrors `write_plan_recipes`'s `app_source`: with no operator
/// source for the root binary it is not planned at all, so it gets no entry.
///
/// `rebuild_all` re-cuts the whole lock: a dependency the registry already
/// carries at exactly this version classifies [`PlanChange::ReleaseUp`]
/// instead of [`PlanChange::Unchanged`]. This is the rustc-epoch lever --
/// a toolchain upgrade leaves the graph internally consistent but uniformly
/// stale, so no relational detector can see it and the N-V-R comparison here
/// is `Equal` for every crate. It stays operator-driven precisely so the mass
/// wave lands when the build system can absorb it.
///
/// [`PlanChange::Superseded`] is untouched: the registry carries a newer
/// version than this lock pins, so re-filing at the lock's version would be a
/// downgrade. Such a crate is some other lock's to re-cut.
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
                // A workspace member's version IS the app's version: it moves
                // with the root and is not independently supersedable, so it
                // is filed on the same terms as the root.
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
    // Every re-filed build rehashes a crate other locks already link, and the
    // rustlib gate refuses to land it while any consumer still names the old
    // token. Filing those consumers here puts the whole wave in the dry run,
    // where it is reviewed, rather than leaving it to surface as a refused
    // flush -- or, worse, as a mid-wave build failure, because the closure's
    // stage repo displaces the provider for consumers that are not members.
    //
    // A version-up seeds this just as a feature-up does. That it did not used
    // to is why ur-project 0.0.56 could not be assembled: rust-pkg-format at
    // the new version displaced pkg_format@8084879f, and rust-pkg-lua, which
    // no plan in the wave re-filed, lost its provider.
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

/// Rewrite a plan's package and dependency names through the live registry, so
/// every crate line lands on the name the registry already uses (or a freshly
/// minted `-<maj>_<min>` line name) instead of an unconditional
/// `rust-<crate>`. A binary root keeps its bare crate name and is untouched.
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
    // Line naming exists so two semver-incompatible versions of one crates.io
    // crate can coexist. A workspace member never has a second line: it is
    // versioned in lockstep with the app, so there is exactly one of it ever,
    // and cargo's rule that every 0.0.x patch is incompatible would otherwise
    // mint `rust-pkg-format-0_0` beside the published `rust-pkg-format`.
    let internal: BTreeSet<&str> =
        plan.packages.iter().filter(|p| p.is_internal()).map(|p| p.crate_name.as_str()).collect();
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

/// Give every workspace member a homepage. A crates.io crate declares its own
/// (or its `repository`); an internal crate usually declares neither, because
/// nothing publishes it -- and the recipes still want the project's URL. The
/// operator supplies it once per plan rather than the planner guessing.
/// Crates that already declare one keep it.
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

/// Stamp the release version onto every package that ships from the app
/// tarball. A workspace usually carries a placeholder in
/// `[workspace.package] version` (the Ur Project pins `0.0.0` and bakes the real
/// version from the git tag at build time), so `cargo metadata` reports that
/// placeholder for every member -- which would classify the whole hub as a
/// downgrade against a registry that already carries the last release.
///
/// The recipe version names the *source*, and for these packages the source is
/// one tarball, so the override is unconditional: whatever a member declares
/// for its own crate version, the thing being packaged is `ur-<v>.tar.gz`.
/// crates.io dependencies are untouched -- their version is the lock's.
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

/// Extract `pkgconfig:<module>` build-deps from a crate's cargo-metadata
/// `metadata` table (`[package.metadata.system-deps]`). The dispatcher's
/// SysBuild pass resolves these to the `.pc`-shipping `-devel` provider; the
/// dispatcher cannot derive them itself (the source is not unpacked when the
/// buildroot is assembled), so this is where the module names enter the recipe.
/// Returns sorted, deduped `pkgconfig:<module>`; empty when the crate ships no
/// system-deps metadata (every non-`-sys` crate).
fn pkgconfig_deps_from_metadata(metadata: &Option<serde_json::Value>) -> Vec<String> {
    let mut modules: BTreeSet<String> = BTreeSet::new();
    if let Some(sd) = metadata.as_ref().and_then(|m| m.get("system-deps")) {
        collect_system_deps_modules(sd, &mut modules);
    }
    modules.into_iter().map(|m| format!("pkgconfig:{m}")).collect()
}

/// pkg-config modules for crates that probe with the `pkg-config` crate
/// directly (`pkg_config::Config::probe(...)` in their build script) instead of
/// declaring `[package.metadata.system-deps]`. rust_plan reads metadata, not
/// build.rs, so it cannot derive these -- the module is listed here by crate
/// name. Empty for every crate not in the table (nearly all of them).
fn pkgconfig_override(crate_name: &str) -> &'static [&'static str] {
    match crate_name {
        "yeslogic-fontconfig-sys" => &["fontconfig"],
        _ => &[],
    }
}

/// The `pkgconfig:<module>` build-deps for a crate: its
/// `[package.metadata.system-deps]` modules plus any [`pkgconfig_override`] for
/// a direct `pkg-config` user. Sorted + deduped; empty for a crate that is
/// neither a system-deps `-sys` crate nor in the override table.
fn pkgconfig_deps_for(crate_name: &str, metadata: &Option<serde_json::Value>) -> Vec<String> {
    let mut deps: BTreeSet<String> =
        pkgconfig_deps_from_metadata(metadata).into_iter().collect();
    for m in pkgconfig_override(crate_name) {
        deps.insert(format!("pkgconfig:{m}"));
    }
    deps.into_iter().collect()
}

/// Walk a `system-deps` JSON table collecting pkg-config module names. An entry
/// is either a version string (`glib_2_0 = "2.64"` -> module = the key,
/// system-deps' own default) or a table: a table carrying an explicit `name`
/// gives that module; a table with a `version`/`feature`/`optional` scalar but
/// no `name` is a keyed entry (module = the key); any other table is a
/// `cfg(...)`/feature group whose values are recursed. Feature/cfg-gated
/// modules are collected too -- an unused `.pc` staged into the sysroot is
/// harmless, a missing one breaks build.rs's pkg-config query.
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

/// Reduce a cargo metadata string field to a single line of printable ASCII, as
/// pkg-meta requires (a crate `description` is often multi-line -- that `\n`
/// breaks the meta parser when a consumer reads the dependency's manifest during
/// sysroot assembly). Whitespace runs collapse to one space, non-printable and
/// non-ASCII bytes are dropped, and the result is trimmed.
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

/// Normalize a cargo `license` string to a valid SPDX expression. cargo still
/// accepts the deprecated slash form (`MIT/Apache-2.0`) which is NOT valid SPDX
/// and is rejected by the pkg-meta parser when a consumer reads the manifest --
/// rewrite `/` (a disjunction separator in the old syntax) to ` OR `.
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

/// The name a `dep:<key>` marker and a `<key>/<feat>` feature value use for
/// this dependency: the rename when the manifest renamed it, else the package.
fn dep_key(d: &DeclaredDep) -> &str {
    d.rename.as_deref().unwrap_or(&d.name)
}

/// Whether `req` plausibly selects `version`, by semver compat line. Only used
/// to tell two semver-incompatible lines of one crate apart when a single
/// package declares both; a req this cannot read simply fails to narrow.
fn req_selects(req: &str, version: &str) -> bool {
    let tok: String = req
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    tok.is_empty() || compat_key(&tok) == compat_key(version)
}

/// The resolved package ids a declared dependency line maps onto. cargo's
/// resolve deps are keyed by package, not by manifest line, so the match is by
/// name and kind; when one package declares two semver lines of a crate the
/// version req narrows, and a req that narrows to nothing keeps every
/// candidate (over-requesting is clamped by the caller, under-requesting is not).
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

/// Re-derive every package's active feature set by walking the resolve graph
/// from the workspace members over the declared dependency lines whose kind
/// `include_dev` admits. Returns the enabled set per package id; a set carries
/// `dep:<key>` optional-dependency activation markers alongside real feature
/// names. See [`plan_from_metadata`] for why the answer is used as a diff of
/// two runs rather than on its own.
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
        loop {
            let mut grew = false;
            for f in set.iter().cloned().collect::<Vec<_>>() {
                let Some(vals) = pkg.features.get(&f) else { continue };
                for v in vals {
                    if let Some(dep) = v.strip_prefix("dep:") {
                        grew |= set.insert(format!("dep:{dep}"));
                    } else if let Some((d, feat)) = v.split_once('/') {
                        match d.strip_suffix('?') {
                            Some(weak) if !set.contains(&format!("dep:{weak}")) => {}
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

/// Map a resolved cargo graph onto the crate-package plan. `checksums` is keyed
/// `"<name> <version>"` (as `Cargo.lock` records them). Non-root dependencies
/// must be registry crates -- a `git+`/`path` dep is a hard error (the same v0
/// boundary the build engine draws).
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

    // cargo unifies `resolve.nodes[].features` across every consumer and
    // keeps no attribution, so a dev-dependency's `features = [...]` leaks
    // into the rustlib we build (dispatch-web's dev-only `http-body-util`
    // `channel` moved rust-http-body-util's ABI token and re-filed 8 packages,
    // netavark among them). Re-derive the whole graph twice, with and without
    // dev edges, and subtract only what the dev half adds: any gap in the
    // re-derivation cancels between the two runs, so a crate no dev edge
    // touches keeps cargo's answer verbatim.
    let seeds: Vec<String> = if md.workspace_members.is_empty() {
        vec![root.to_string()]
    } else {
        md.workspace_members.clone()
    };
    let with_dev = derive_features(&by_id, &node_by_id, &seeds, true);
    let without_dev = derive_features(&by_id, &node_by_id, &seeds, false);

    // The runtime + build closure: everything reachable from the root over
    // normal/build edges. Dev-deps drop out (they are never in the graph edge
    // we follow), so the whole criterion/trybuild/serde test subtree is gone.
    let mut closure: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(id) = stack.pop() {
        if !closure.insert(id.clone()) {
            continue;
        }
        if let Some(node) = node_by_id.get(id.as_str()) {
            for d in &node.deps {
                if is_build_relevant(d) {
                    stack.push(d.pkg.clone());
                }
            }
        }
    }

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
        // A path package (source null) inside the workspace is an INTERNAL
        // crate: it ships in the app's own release tarball and builds from a
        // subdirectory of it. Anything else with a non-registry source -- a
        // `git+` dep, or a path dep pointing outside the workspace -- has no
        // tarball to come from and stays a hard error.
        let subdir = if registry {
            None
        } else {
            match workspace_subdir(&md.workspace_root, &pkg.manifest_path) {
                Some(sub) => sub,
                // The root is the app being packaged: it is inside its own
                // tree by definition, so it is never rejected here even when
                // the metadata carries no paths to derive a subdir from.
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
        let has_lib = pkg.targets.iter().any(|t| {
            t.kind
                .iter()
                .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro" | "cdylib" | "staticlib"))
        });
        let has_bin = pkg.targets.iter().any(|t| t.kind.iter().any(|k| k == "bin"));
        // A dependency crate is a rustlib library whenever it has a lib target,
        // even if it also ships a bin (weezl, phf_generator): building the bin
        // fails ("couldn't read src/main.rs") and yields no rustlib. Only a
        // pure-bin crate (or the root tool) is a bin. The root keeps its own
        // bin routing (an Ur Project tool at the top of the graph).
        let is_bin = if is_root { has_bin } else { has_bin && !has_lib };
        // For a lib+bin dependency, force the probe's lib routing.
        let crate_type_lib = !is_root && has_lib && has_bin && !is_proc_macro;
        // Only a binary root keeps a bare (non-`rust-`) name. With ONE bin
        // target that name is the BIN TARGET's, not the package's: that is
        // what lands in /usr/bin, and cargo lets them differ (`pkg-cli` ships
        // `pkg`). With SEVERAL it is the package's, because no single bin
        // names the package any more -- one recipe builds all of them, and
        // cargo metadata sorts `targets` alphabetically rather than by
        // manifest order, so picking the first would name the cve-mcp package
        // `cve-api`. A rustlib-only root ships a `rustlib` subpackage and no
        // bin, so it takes the `rust-` prefix like any dependency library (see
        // docs/design/rust-packaging.md).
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
                    // cargo's `--extern` name for a dependency is its crate
                    // (lib) target name, which differs from the package name
                    // when the package sets a distinct `[lib] name` (or the
                    // consumer renames via `package =`). Record the override
                    // only when it actually differs; the build engine defaults
                    // to the package ident otherwise.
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

        // A lib+bin root is two packages: the binary that lands in /usr/bin
        // and the crate library other internal crates link. Cargo describes
        // them as one package, so the split happens here -- the bin names the
        // lib in its host_only, which the topo sort then orders behind it.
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

/// The workspace-relative directory of `manifest_path`, or `None` when it is
/// not under `workspace_root` at all. `Some(None)` for a manifest that IS the
/// workspace root (a single-crate app -- no subdir to build from).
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
fn parse_lock_checksums(lock_text: &str) -> Result<BTreeMap<String, String>, Error> {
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

/// What a canonical recipe holds that cargo metadata cannot re-derive, and
/// that a re-render therefore has to be handed explicitly.
///
/// This type exists because the alternative -- one `Option` parameter per
/// fact -- is how the sections came to be dropped in the first place: there
/// was nowhere for a new one to go, so it went nowhere.
#[derive(Debug, Default, Clone, Copy)]
pub struct Carried<'a> {
    /// The canonical `[build]` table (`rust-spdx`'s `license_scan_exclude`,
    /// pkg's completion `post_install`).
    pub build: Option<&'a toml::Value>,
    /// The canonical `[rust] features`, unioned in so a re-cut never narrows
    /// a published crate's feature set. Version-gated by the caller.
    pub features: Option<&'a [String]>,
    /// The canonical `[recipe] description`, which may be a correction of
    /// upstream's.
    pub description: Option<&'a str>,
    /// Canonical top-level sections this renderer does not own.
    pub sections: Option<&'a toml::value::Table>,
}

/// Render a crate-package `recipe.toml` (as a typed toml document -- no string
/// templating, matching `recipe_gen::write_stub`) for one plan entry. Emits the
/// source, `host_only` edges, and `[rust] default_features = false` + the
/// unified feature set; a binary and the operator-provided root additionally
/// get `[probes] preferred = "rustcrate"` (the Model R opt-in). `source_override`
/// supplies the root's operator-provided `(url, sha256)` and marks it as the
/// root; `None` synthesizes the crates.io `.crate` source from the crate
/// name/version + the lockfile sha. `carried` supplies everything the
/// canonical recipe already holds that cargo cannot re-derive; see [`Carried`].
pub fn render_recipe(
    plan: &CratePkgPlan,
    source_override: Option<(&str, &str)>,
    release: u32,
    carried: Carried<'_>,
) -> toml::Value {
    let Carried { build, features: carry_features, description, sections } = carried;
    let s = |v: &str| toml::Value::String(v.to_string());
    let arr = |xs: &[String]| toml::Value::Array(xs.iter().map(|x| s(x)).collect());

    let mut recipe = toml::value::Table::new();
    recipe.insert("name".into(), s(&plan.package_name));
    recipe.insert("version".into(), s(&plan.version));
    recipe.insert("release".into(), toml::Value::Integer(release as i64));
    // Canonical wins: a description that differs from cargo's is a
    // deliberate correction, and re-deriving it silently reverts the fix.
    // Not version-gated -- a stale description misinforms, it does not break
    // a build, and the repair is one edit on the canonical recipe.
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
    // A workspace member is one crate inside the app's single release
    // tarball, so the source is named for the app and the tree is used where
    // it unpacks -- `[build] subdir` selects the crate. A crates.io `.crate`
    // (and a single-crate root) unpacks in place as `main`.
    source.insert("name".into(), s(if plan.is_internal() { "ur" } else { "main" }));
    source.insert("url".into(), s(&url));
    source.insert("sha256".into(), s(&sha));
    if !plan.is_internal() {
        source.insert("unpack_to".into(), s("."));
    }

    let mut build_deps = toml::value::Table::new();
    // pkgconfig:<module> capability deps for a dynamic -sys crate; the
    // dispatcher's SysBuild pass stages their .pc chain. Empty for every
    // non-sys crate, so `needed` stays `[]` in the common case.
    build_deps.insert("needed".into(), arr(&plan.pkgconfig));
    build_deps.insert("host_only".into(), arr(&plan.host_only));

    let mut rust = toml::value::Table::new();
    // `crate_type` leads the table, matching the canonical tree. A workspace
    // member always states it: the tarball holds the whole app, so the probe
    // cannot infer from the tree which half of a lib+bin crate this recipe
    // is. A crates.io crate says so only to force the library half of a
    // lib+bin dependency.
    if plan.is_internal() {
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
    // Force the rustcrate probe, unconditionally. It is load-bearing for a
    // binary and for the operator-provided root -- a full upstream tree
    // (librsvg ships meson.build, others carry CMakeLists/configure) whose
    // in-tree build system would otherwise outrank rustcrate on precedence and
    // build the wrong artifact. For a plain library it is usually redundant
    // (rustcrate is the sole applicant), but not always: a `-sys` crate is free
    // to vendor a whole C project, and the day one does, precedence silently
    // picks the wrong probe. Emitting it always also keeps a regenerated recipe
    // byte-comparable with the canonical tree, where all 233 rust-* recipes
    // carry it -- otherwise every regen diffs everywhere and real changes hide
    // in the noise.
    let mut probes = toml::value::Table::new();
    probes.insert("preferred".into(), s("rustcrate"));
    doc.insert("probes".into(), toml::Value::Table(probes));
    // A hand-added [build] stanza cargo metadata cannot derive (rust-spdx's
    // license_scan_exclude). Re-emitted verbatim so regenerating never drops a
    // fix someone put on the live recipe.
    let carried = build.and_then(toml::Value::as_table).cloned();
    match (&plan.subdir, carried) {
        (None, None) => {}
        (None, Some(b)) => {
            doc.insert("build".into(), toml::Value::Table(b));
        }
        (Some(sub), carried) => {
            // `subdir` is derived, so it wins over a stale carried value and
            // leads the table; the rest of the carried keys (pkg's completion
            // post_install) ride along after it, in their original order.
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
    // Hand-authored sections, verbatim. Keyed by exclusion, so they cannot
    // collide with anything above; `recipe_fmt::format_recipe` puts them in
    // the documented order afterwards, so insertion order here is irrelevant.
    for (k, v) in sections.into_iter().flatten() {
        doc.insert(k.clone(), v.clone());
    }
    toml::Value::Table(doc)
}

/// Resolve a Rust app directory into a crate-package plan: run `cargo metadata
/// --filter-platform <triple>` in `app_dir` (at plan time, outside the hermetic
/// build) and read its `Cargo.lock` for the `.crate` checksums. Requires cargo
/// on `PATH`, a `Cargo.lock` in `app_dir`, and network/registry access the
/// first time (cargo caches thereafter). `--locked` forbids cargo from editing
/// the lock.
pub fn plan_app(app_dir: &Path, triple: &str) -> Result<RustLockPlan, Error> {
    let out = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--filter-platform", triple, "--locked"])
        .current_dir(app_dir)
        .output()
        .map_err(|e| Error::RustLock(format!("run cargo metadata: {e}")))?;
    if !out.status.success() {
        return Err(Error::RustLock(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let json = String::from_utf8(out.stdout)
        .map_err(|e| Error::RustLock(format!("cargo metadata output not utf-8: {e}")))?;
    // The lock is one per workspace, so pointing at a member (which is how you
    // choose WHICH member to plan) must still read the root's lock.
    let ws_root = serde_json::from_str::<serde_json::Value>(&json)
        .ok()
        .and_then(|v| v.get("workspace_root")?.as_str().map(PathBuf::from))
        .unwrap_or_else(|| app_dir.to_path_buf());
    let lock_path = ws_root.join("Cargo.lock");
    let lock = std::fs::read_to_string(&lock_path)
        .map_err(|e| Error::RustLock(format!("read {}: {e}", lock_path.display())))?;
    let checksums = parse_lock_checksums(&lock)?;
    plan_from_metadata(&json, &checksums)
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

/// Render every plan entry to `staging_dir/<name>/recipe.toml` (canonicalized
/// via `recipe_fmt::format_recipe`), in topo order. The root binary is written
/// only when `app_source` supplies its `(url, sha256)`; a dependency library
/// synthesizes its crates.io source. Returns the ordered candidate list plus
/// the classified diff -- which is also what decided what got written.
/// `rebuild_all` is the rustc-epoch lever; see [`plan_diff`].
pub fn write_plan_recipes(
    plan: &RustLockPlan,
    staging_dir: &Path,
    app_source: Option<(&str, &str)>,
    release: u32,
    names: &CrateNames,
    rebuild_all: bool,
) -> Result<(Vec<PlannedCandidate>, PlanDiff), Error> {
    // An internal crate has no crates.io source to fall back on, so a plan
    // that carries workspace members cannot be written without the app
    // tarball. Fail loudly here rather than emitting recipes with an empty
    // url that only break at fetch time.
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
        let doc = render_recipe(
            entry,
            source_override,
            planned.release,
            names.carried(&entry.package_name, &entry.version),
        );
        // `needed` is hand-maintained capability deps (live-install's three
        // pkgconfig modules), derived only for a -sys crate, so it is unioned
        // on every render -- dropping it fails the link on every C symbol at
        // once. `host_only` is derived accurately from the lock, and carrying
        // it across a version bump could stage a rustlib the new version no
        // longer has, so it is unioned only for a feature-up, where the
        // version is unchanged and the set can only be under-rendered.
        let doc = with_canonical_deps(
            doc,
            names.deps_of(&entry.package_name),
            planned.change == PlanChange::FeatureUp,
        );
        let raw = toml::to_string(&doc)
            .map_err(|e| Error::RustLock(format!("serialize {} recipe: {e}", entry.package_name)))?;
        let canonical = crate::recipe_fmt::format_recipe(&raw)?;

        let dir = staging_dir.join(&entry.package_name);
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

/// Union the canonical `[build_deps]` edges into a rendered recipe. `needed`
/// always: it is hand-authored capability deps that no plan can re-derive.
/// `host_only` only for a feature-up, where the unioned feature set can switch
/// on an optional dependency this lock never resolved and the build needs that
/// crate staged -- across a version bump it would instead resurrect a rustlib
/// the new upstream dropped.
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

/// Plan a Rust app into a closure: ensure the closure exists (created PAUSED and
/// pinned to `registry` if absent -- the mass-import flow, so the runner sees no
/// target until every one is filed and it is resumed), then render every crate
/// recipe to `staging_dir` and file it into the closure in topo order. Returns
/// the per-package submit outcomes, the classified diff, and the names built
/// on the closure's own candidate (see [`carry_closure_candidate`]). The caller resumes
/// the closure once this returns. The root binary is filed only when
/// `app_source` is given.
///
/// `plan` must already have been through [`apply_registry_names`] with the same
/// `names`; the caller does that so it reports resolved names too.
/// `rebuild_all` is the rustc-epoch lever; see [`plan_diff`].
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
        // A planned closure stages by default. Model R's unit of change is
        // the whole lock closure -- each crate is compiled against the exact
        // metadata hashes of the others -- so members must land together or
        // not at all. Only set on create: an existing closure keeps whatever
        // mode the operator chose. See docs/design/staged-promotion.md.
        journal.set_closure_stage_mode(closure_name, true)?;
    }

    let (candidates, diff) =
        write_plan_recipes(plan, staging_dir, app_source, release, names, rebuild_all)?;
    let plan_id = format!("rustplan:{}", diff.digest());
    // Every crate in the lock is here because the root app pulls it in.
    // The root binary itself keeps the caller's attribution -- it is the
    // thing that was actually bumped.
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
    for c in &candidates {
        let existing =
            journal.target_by_name_in_closure(&closure_id, &c.name)?.and_then(|t| t.recipe_path);
        if let Some(existing) = existing {
            if carry_closure_candidate(&c.dir, Path::new(&existing))? {
                carried.push(c.name.clone());
            }
        }
        let outcome = submit_candidate_into_closure(
            dirs,
            journal,
            closure_name,
            &c.name,
            &c.dir,
            upstream,
            if c.is_bin { attribution } else { &dep_attribution },
        )?;
        journal.set_target_plan_id(&outcome.target_id, &plan_id)?;
        if outcome.deduped {
            retry_a_failed_build(journal, &outcome.target_id)?;
        }
        outcomes.push(outcome);
    }
    Ok((outcomes, diff, carried))
}

/// Build on the closure's own candidate for this name instead of replacing it,
/// when it is the same version from the same source and at least as new as
/// what the plan would file. That candidate is where an operator's fixes live
/// -- netavark's patch, `[env]`, `post_install` and extra requires were lost to
/// a release-1 render on every re-plan. The plan's `host_only`, `needed` and
/// `[rust] features` are unioned in; if that changes nothing the candidate's
/// release is kept and the submit dedups, otherwise it files at release + 1.
/// Returns whether `staged` was rewritten from `existing`.
fn carry_closure_candidate(staged: &Path, existing: &Path) -> Result<bool, Error> {
    let read = |dir: &Path| -> Result<String, Error> { Ok(std::fs::read_to_string(dir.join("recipe.toml"))?) };
    let Ok(plan) = read(staged)?.parse::<toml::Value>() else { return Ok(false) };
    let Ok(old_text) = read(existing) else { return Ok(false) };
    let Ok(mut doc) = old_text.parse::<toml_edit::DocumentMut>() else { return Ok(false) };
    let Ok(old) = old_text.parse::<toml::Value>() else { return Ok(false) };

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
        return Ok(false);
    };
    let (Some(old_version), Some(plan_version)) = (version(&old), version(&plan)) else {
        return Ok(false);
    };
    // The closure already holds a NEWER build of this name, so the plan's is
    // redundant: a consumer re-filed at the new version is rebuilt against the
    // new hashes just as the abi-up re-cut would have been, and it is the build
    // the release actually wants. Keep it verbatim and let the submit dedup.
    //
    // Without this, a wave of N roots cannot be assembled: each root plan
    // version-ups its own tree and abi-ups every other root at the PREVIOUS
    // version, candidate_submit honours whichever candidate arrives last, and
    // the roots trade places with no apply order that converges. Seen on
    // ur-project 0.0.56, where dispatch-cli's four version-ups cascaded into 47
    // abi-ups that would each have dragged another root back a release.
    // Version only, never release: a same-version candidate at a higher release
    // is the hand-fixed one the union path below is for.
    if version_gt(&old_version, &plan_version) {
        std::fs::remove_dir_all(staged)?;
        crate::recipe_gen::clone_dir_contents(existing, staged)?;
        return Ok(true);
    }
    if old_version != plan_version || !shas(&plan).is_subset(&shas(&old)) || old_release < plan_release {
        return Ok(false);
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
    Ok(true)
}

/// A deduped member keeps its target untouched, including a block from a
/// build that failed against the previous plan's siblings -- futures against
/// a futures-util without `sink`, before the re-plan filed the feature-up.
/// The re-plan is exactly what changed under it, so a build failure is
/// retried. A block that waits on a person (license, upstream choice) is
/// left alone. Returns whether it retried.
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
        assert!(dbg.crate_type_lib == false && !dbg.is_bin);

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
        let host: Vec<&str> = got["build_deps"]["host_only"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(toml::Value::as_str)
            .collect();
        assert!(!host.contains(&"rust-dropped-upstream"), "stale host_only not carried: {host:?}");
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
        assert!(carry_closure_candidate(&staged, &old).unwrap());
        assert_eq!(std::fs::read_to_string(staged.join("recipe.toml")).unwrap(), FIXED_ROOT);
        assert!(staged.join("patches/0001-fix.patch").is_file());
    }

    #[test]
    fn a_re_plan_adds_a_new_dep_to_the_kept_candidate_at_the_next_release() {
        let planned = PLANNED_ROOT.replace("\"rust-b\"]", "\"rust-b\", \"rust-c\"]");
        let (_td, staged, old) = carry_dirs(&planned, FIXED_ROOT);
        assert!(carry_closure_candidate(&staged, &old).unwrap());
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
        assert!(carry_closure_candidate(&staged, &old).unwrap());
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
            assert!(!carry_closure_candidate(&staged, &old).unwrap());
            assert_eq!(std::fs::read_to_string(staged.join("recipe.toml")).unwrap(), PLANNED_ROOT);
        }
        // A feature-up files past the candidate the closure holds.
        let planned = PLANNED_ROOT.replace("release = 1", "release = 5");
        let (_td, staged, old) = carry_dirs(&planned, FIXED_ROOT);
        assert!(!carry_closure_candidate(&staged, &old).unwrap());
    }

    #[test]
    fn features_carry_forward_only_within_the_same_version() {
        // A version bump may drop a feature upstream, and naming a feature that
        // no longer exists fails the build outright -- so the carry is gated on
        // the registry holding this exact version.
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


