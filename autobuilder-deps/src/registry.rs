use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use autobuilder_core::{
    Abi as CoreAbi, BuildDeps as CoreBuildDeps, RecipeToml as CoreRecipeToml,
    StageRange as CoreStage, UpstreamTree, parse_recipe,
};
use serde::{Deserialize, Serialize};

use crate::{Error, Stage};

/// An Ur Project package name (matches the `name` field of a produced
/// manifest). Newtyped so misuse in API positions is a type error
/// rather than a string-stringly bug.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecipeName(pub String);

impl RecipeName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for RecipeName {
    fn from(s: String) -> Self {
        RecipeName(s)
    }
}

impl From<&str> for RecipeName {
    fn from(s: &str) -> Self {
        RecipeName(s.to_string())
    }
}

/// autobuilder-deps' view of a parsed `recipe.toml` -- a recipe's
/// identity card plus the build/stage/abi blocks the DAG needs.
///
/// The unified parser lives in autobuilder-core
/// ([`autobuilder_core::RecipeToml`]); this struct is the slice
/// `autobuilder-deps` consumes, projected at load time. Other
/// tables (`[[source]]`, `[[patch]]`, `[env]`, ...) are reachable
/// via the same parse through `UpstreamTree::load`.
#[derive(Debug, Clone)]
pub struct RecipeToml {
    pub recipe: RecipeHeader,
    pub build_deps: RecipeBuildDeps,
    pub stage: RecipeStage,
    pub abi: RecipeAbi,
}

#[derive(Debug, Clone)]
pub struct RecipeHeader {
    pub name: String,
    pub version: String,
    pub release: u64,
    pub description: String,
    /// SPDX license expression. Required: a recipe whose
    /// `recipe.toml` omits this field (or sets it to an empty
    /// string) is rejected by the parser. autobuilder-license
    /// still scans the source tree on every build and may emit a
    /// refinement proposal, but the recipe must declare
    /// *something* up front so unlicensed stubs cannot enter the
    /// canonical tree.
    pub license_hint: String,
}

#[derive(Debug, Clone, Default)]
pub struct RecipeBuildDeps {
    pub needed: Vec<String>,
    pub host_only: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RecipeStage {
    pub min: Option<String>,
    pub max: Option<String>,
}

/// `[abi]` section. Operator-declared override for ABI-rebuild
/// propagation, consumed by `autobuilder-rebuild` (spec in
/// `docs/design/abi-rebuild.md`). Default `force_rebuild_consumers
/// = false` -- the conservative soname-based trigger handles the
/// common case. Set `true` for non-soname ABI breaks (C++ STL
/// flip, Rust crate metadata changes, header-only library
/// updates) where every consumer must rebuild even though the
/// soname is unchanged. The `reason` is recorded in the rebuild
/// job's audit trail.
#[derive(Debug, Clone, Default)]
pub struct RecipeAbi {
    pub force_rebuild_consumers: bool,
    pub reason: Option<String>,
}

impl From<CoreRecipeToml> for RecipeToml {
    fn from(r: CoreRecipeToml) -> Self {
        let core_release: u64 = r.recipe.release.into();
        RecipeToml {
            recipe: RecipeHeader {
                name: r.recipe.name,
                version: r.recipe.version,
                release: core_release,
                description: r.recipe.description,
                license_hint: r.recipe.license_hint,
            },
            build_deps: RecipeBuildDeps::from(r.build_deps),
            stage: RecipeStage::from(r.stage),
            abi: RecipeAbi::from(r.abi),
        }
    }
}

impl From<CoreBuildDeps> for RecipeBuildDeps {
    fn from(b: CoreBuildDeps) -> Self {
        RecipeBuildDeps {
            needed: b.needed,
            host_only: b.host_only,
        }
    }
}

impl From<CoreStage> for RecipeStage {
    fn from(s: CoreStage) -> Self {
        RecipeStage {
            min: s.min,
            max: s.max,
        }
    }
}

impl From<CoreAbi> for RecipeAbi {
    fn from(a: CoreAbi) -> Self {
        RecipeAbi {
            force_rebuild_consumers: a.force_rebuild_consumers,
            reason: a.reason,
        }
    }
}

#[derive(Debug)]
pub struct RecipeRef {
    pub name: RecipeName,
    pub version: String,
    pub release: u64,
    pub sha256: String,
    pub tree: UpstreamTree,
    pub build_deps_needed: Vec<RecipeName>,
    pub build_deps_host_only: Vec<RecipeName>,
    pub stage_min: Stage,
    pub stage_max: Stage,
    /// `[abi]` block from `recipe.toml`. Default-constructed
    /// when absent. Consumed by `autobuilder-rebuild` -- see
    /// `docs/design/abi-rebuild.md`.
    pub abi: RecipeAbi,
}

#[derive(Debug)]
pub struct Registry {
    pub root: PathBuf,
    pub manifest: RegistryToml,
    pub recipes: BTreeMap<RecipeName, RecipeRef>,
}

/// Package sets defined under a registry's `sets/*.toml`, loaded and
/// validated by [`load_sets`]. Kept separate from [`Registry`] (rather than
/// a field on it) so the many existing in-memory `Registry` constructors --
/// tests and the dispatcher's synthetic registries -- stay untouched; sets
/// are a publisher concern, loaded on demand. See docs/design/package-sets.md.
#[derive(Debug, Default)]
pub struct LoadedSets {
    /// Set definitions in sorted-filename order (deterministic sets.json).
    pub sets: Vec<pkg_set::SetDef>,
    /// Non-fatal diagnostics: a set member naming a package no recipe in
    /// *this* registry builds. Not an error -- the member may build elsewhere
    /// in the chain -- but surfaced so a curator can catch a typo.
    pub warnings: Vec<String>,
}

/// Parsed `registry.toml`. The registry is curation policy: it lists
/// which recipes participate and optionally pins each one's version
/// and primary source sha256. Identity (name, version, release)
/// lives in each recipe's own `recipe.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct RegistryToml {
    pub registry: RegistryHeader,
    #[serde(default, rename = "recipe")]
    pub recipes: Vec<RegistryRecipeEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryHeader {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub seed: String,
    #[serde(default)]
    pub stage_max: Option<String>,
    /// When `true`, every `[[recipe]]` entry must carry both
    /// `version` and `sha256`. Used for signed registries where the
    /// signature attests to an exact build set. Defaults to `false`
    /// so dev / scratch registries can iterate without re-pinning
    /// every save.
    #[serde(default)]
    pub require_pins: bool,
    /// Name of a recipe that must appear in every non-stage-0
    /// recipe's effective `[build_deps]` closure. Typically
    /// `"filesystem"` for Ur Project registries -- catches the
    /// failure mode where a non-bootstrap recipe with
    /// `needed = []` (or with deps that don't transitively reach
    /// the FHS skeleton) silently ships pkg-meta that fabricates
    /// `/usr/bin` etc. as fresh dirs and conflicts at compose
    /// time. The assertion runs at registry-load and is exempt
    /// for the named recipe itself (self-exclusion) and for
    /// recipes whose `stage_max == stage0` (they only ever build
    /// against the seed sysroot, never against the registry's
    /// outputs). `None` disables the check, suitable for
    /// scratch / test registries.
    ///
    /// The mechanism reads this string from the registry; the
    /// name "filesystem" is not hardcoded in source. Policy
    /// stays in the registry.
    #[serde(default)]
    pub required_in_closure: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryRecipeEntry {
    pub path: String,
    /// Optional pin against `recipe.toml`'s `[recipe].version`.
    /// Required when `RegistryHeader::require_pins` is true.
    #[serde(default)]
    pub version: Option<String>,
    /// Optional pin against recipe.toml's primary `[[source]]` sha256.
    /// Required when `RegistryHeader::require_pins` is true.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Topologically ordered partition of the registry's recipes. Recipes
/// within `layers[i]` have no inter-recipe build dependency and can be
/// dispatched in parallel. Names within a single layer are sorted.
///
/// `Serialize` / `Deserialize` are derived so the runner can persist
/// a `BuildOrder` and downstream tooling (a `--graph` dry-run, a
/// signing-farm scheduler ledger) can round-trip it. With sorted
/// layers and a `serde(transparent)` `RecipeName`, identical input
/// produces byte-identical TOML output -- this underpins the
/// reproducibility-of-orchestration invariant in
/// docs/components/autobuilder-deps.md.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildOrder {
    pub layers: Vec<Vec<RecipeName>>,
}

/// Reference to a manifest in the produced stage repo. The runner
/// passes one back through `ClosureResolver`; `autobuilder-deps`
/// holds these opaquely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRef {
    pub name: String,
    pub subpackage: String,
    pub version: String,
    pub release: u64,
}

/// Hook for `pkg-resolve` (or a test double). `autobuilder-deps` does
/// not link `pkg-resolve` directly so that registry-only consumers
/// (e.g., a `--graph` CLI flag, a static-analysis pass) can skip the
/// resolver entirely.
pub trait ClosureResolver {
    fn resolve(&self, name: &RecipeName) -> Result<Vec<ManifestRef>, Error>;
}

/// Load and parse `<recipe_dir>/recipe.toml`.
///
/// Public so external tools (a recipe linter, a scratch-build
/// driver in the dispatcher) can read a recipe's identity card
/// without going through the full [`load`] registry walk.
///
/// Delegates parsing to the unified autobuilder-core parser, then
/// projects to autobuilder-deps' identity-card view.
pub fn read_recipe_toml(recipe_dir: &Path) -> Result<RecipeToml, Error> {
    let p = recipe_dir.join("recipe.toml");
    if !p.exists() {
        return Err(Error::RecipeTomlMissing {
            path: p.display().to_string(),
        });
    }
    let parsed = parse_recipe(recipe_dir).map_err(|e| map_core_error(e, &p))?;
    Ok(RecipeToml::from(parsed))
}

/// Map autobuilder-core's error shapes onto autobuilder-deps' own
/// surface. Most variants stay opaque under `Core(..)`; we surface
/// `LicenseHintMissing` and `Parse` because tests + UI distinguish
/// them.
fn map_core_error(e: autobuilder_core::Error, recipe_toml: &Path) -> Error {
    match e {
        autobuilder_core::Error::RecipeLicenseHintMissing { name } => Error::LicenseHintMissing {
            name,
            path: recipe_toml.display().to_string(),
        },
        autobuilder_core::Error::Parse { path, source } => Error::Parse {
            path: path.display().to_string(),
            source,
        },
        autobuilder_core::Error::Read { path, source } => Error::Read {
            path: path.display().to_string(),
            source,
        },
        other => Error::Core(other),
    }
}

/// Load a registry from disk. Reads `registry.toml`, then for each
/// `[[recipe]]` entry:
///
/// 1. Loads `<entry.path>/recipe.toml` for canonical identity and
///    `[build_deps]` / `[stage]`.
/// 2. Loads the source tree via `autobuilder_core::UpstreamTree::load`
///    (so the caller can pass it to autobuilder-core).
/// 3. If the entry carries a `version` pin, cross-checks against
///    `recipe.toml`'s `[recipe].version`; mismatch -> `VersionMismatch`.
/// 4. If the entry carries a `sha256` pin, cross-checks against the
///    primary `[[source]].sha256` in recipe.toml; mismatch ->
///    `Sha256Mismatch`.
/// 5. If the registry's `require_pins = true` and either pin is
///    absent on this entry, errors with `PinRequired`.
///
/// Duplicate canonical recipe names (from `recipe.toml`) across
/// `[[recipe]]` entries surface as `RecipeDuplicate`. A `path` that
/// is missing on disk surfaces as `RecipeMissing`.
pub fn load(root: &Path) -> Result<Registry, Error> {
    let manifest_path = root.join("registry.toml");
    let text = std::fs::read_to_string(&manifest_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::RegistryMissing {
                path: manifest_path.display().to_string(),
            }
        } else {
            Error::Read {
                path: manifest_path.display().to_string(),
                source: e,
            }
        }
    })?;
    let manifest: RegistryToml = toml::from_str(&text).map_err(|source| Error::Parse {
        path: manifest_path.display().to_string(),
        source,
    })?;

    let require_pins = manifest.registry.require_pins;

    let mut recipes: BTreeMap<RecipeName, RecipeRef> = BTreeMap::new();
    for entry in &manifest.recipes {
        let recipe_root = root.join(&entry.path);
        if !recipe_root.is_dir() {
            return Err(Error::RecipeMissing {
                name: entry.path.clone(),
                path: recipe_root.display().to_string(),
            });
        }

        // One parse per recipe: UpstreamTree::load runs the same
        // autobuilder-core parse_recipe this crate's identity-card view is
        // projected from, so re-reading recipe.toml would parse it twice.
        let recipe_path = recipe_root.join("recipe.toml");
        if !recipe_path.exists() {
            return Err(Error::RecipeTomlMissing {
                path: recipe_path.display().to_string(),
            });
        }
        let tree =
            UpstreamTree::load(&recipe_root).map_err(|e| map_core_error(e, &recipe_path))?;
        let recipe_toml = RecipeToml::from(tree.recipe.clone());
        let canonical_name = RecipeName::from(recipe_toml.recipe.name.as_str());

        if recipes.contains_key(&canonical_name) {
            return Err(Error::RecipeDuplicate {
                name: recipe_toml.recipe.name.clone(),
            });
        }

        if require_pins {
            if entry.version.is_none() {
                return Err(Error::PinRequired {
                    name: recipe_toml.recipe.name.clone(),
                    field: "version",
                });
            }
            if entry.sha256.is_none() {
                return Err(Error::PinRequired {
                    name: recipe_toml.recipe.name.clone(),
                    field: "sha256",
                });
            }
        }

        // Version pin cross-check: registry pins what it expects;
        // recipe.toml is the source of truth.
        if let Some(pinned) = &entry.version {
            if pinned != &recipe_toml.recipe.version {
                return Err(Error::VersionMismatch {
                    name: recipe_toml.recipe.name.clone(),
                    registry: pinned.clone(),
                    sources: recipe_toml.recipe.version.clone(),
                });
            }
        }

        // autobuilder-core rejects a recipe with no [[source]], so by the
        // time UpstreamTree::load has returned Ok there is at least
        // one source.
        let primary = &tree.sources.sources[0];

        // sha256 pin cross-check.
        if let Some(pinned) = &entry.sha256 {
            if pinned != &primary.sha256 {
                return Err(Error::Sha256Mismatch {
                    name: recipe_toml.recipe.name.clone(),
                    registry: pinned.clone(),
                    sources: primary.sha256.clone(),
                });
            }
        }

        let stage_min = parse_stage(
            recipe_toml.stage.min.as_deref(),
            Stage::MIN_DEFAULT,
            &recipe_toml.recipe.name,
        )?;
        let stage_max = parse_stage(
            recipe_toml.stage.max.as_deref(),
            Stage::MAX_DEFAULT,
            &recipe_toml.recipe.name,
        )?;

        let build_deps_needed = recipe_toml
            .build_deps
            .needed
            .iter()
            .map(|s| RecipeName::from(s.as_str()))
            .collect();
        let build_deps_host_only = recipe_toml
            .build_deps
            .host_only
            .iter()
            .map(|s| RecipeName::from(s.as_str()))
            .collect();

        recipes.insert(
            canonical_name.clone(),
            RecipeRef {
                name: canonical_name,
                version: recipe_toml.recipe.version,
                release: recipe_toml.recipe.release,
                sha256: primary.sha256.clone(),
                tree,
                build_deps_needed,
                build_deps_host_only,
                stage_min,
                stage_max,
                abi: recipe_toml.abi,
            },
        );
    }

    // An empty registry has nothing to validate: required_in_closure
    // constrains the closures of the recipes present, and with none
    // present there are no closures and no offenders. Demanding the named
    // recipe exist before any recipe exists is a chicken-and-egg that
    // makes a freshly initialised registry fail to load -- the convergence
    // page reported it as a broken registry rather than an empty one.
    if let Some(required_str) = manifest
        .registry
        .required_in_closure
        .as_deref()
        .filter(|_| !recipes.is_empty())
    {
        let required = RecipeName::from(required_str);
        if !recipes.contains_key(&required) {
            return Err(Error::RequiredInClosureNotInRegistry {
                required: required_str.to_string(),
            });
        }
        let mut offenders: Vec<String> = Vec::new();
        for r in recipes.values() {
            if r.name == required {
                continue;
            }
            if r.stage_max == Stage::Stage0 {
                continue;
            }
            if !recipe_closure_contains(&recipes, &r.name, &required) {
                offenders.push(r.name.0.clone());
            }
        }
        if !offenders.is_empty() {
            offenders.sort();
            return Err(Error::RequiredInClosureMissing {
                required: required_str.to_string(),
                offenders: offenders.join(", "),
            });
        }
    }

    Ok(Registry {
        root: root.to_path_buf(),
        manifest,
        recipes,
    })
}

/// Load and validate a registry's `sets/*.toml`. The directory is optional:
/// a registry with no sets returns an empty [`LoadedSets`], not an error.
/// The runner calls this as part of its registry-load sequence so a bad set
/// fails before publish. Validation, per docs/design/package-sets.md:
///
/// - each file parses to a set (bad name / member surfaces here),
/// - no two files define the same set name within this registry,
/// - no set name collides with a recipe name in the registry,
/// - no cycle among locally-defined set references (cross-registry nested
///   references are tolerated -- they resolve elsewhere in the chain),
/// - a member naming a package no recipe here builds is a WARNING on the
///   returned [`LoadedSets`], never a hard error (it may build elsewhere).
pub fn load_sets(registry: &Registry) -> Result<LoadedSets, Error> {
    let root = registry.root.as_path();
    let recipes = &registry.recipes;
    let sets_dir = root.join("sets");
    let read = match std::fs::read_dir(&sets_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LoadedSets::default()),
        Err(e) => {
            return Err(Error::Read {
                path: sets_dir.display().to_string(),
                source: e,
            });
        }
    };

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in read {
        let entry = entry.map_err(|e| Error::Read {
            path: sets_dir.display().to_string(),
            source: e,
        })?;
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml") {
            paths.push(p);
        }
    }
    paths.sort(); // deterministic load order -> deterministic sets.json

    let mut defs: Vec<pkg_set::SetDef> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for p in &paths {
        let text = std::fs::read_to_string(p).map_err(|e| Error::Read {
            path: p.display().to_string(),
            source: e,
        })?;
        let def = pkg_set::parse_set_toml(&text).map_err(|source| Error::SetFile {
            path: p.display().to_string(),
            source,
        })?;
        if !seen.insert(def.name.clone()) {
            return Err(Error::SetFile {
                path: p.display().to_string(),
                source: pkg_set::Error::NameCollision(def.name.clone()),
            });
        }
        defs.push(def);
    }

    let recipe_names: BTreeSet<String> = recipes.keys().map(|n| n.0.clone()).collect();
    if let Some(name) = pkg_set::collisions(defs.iter().map(|d| d.name.as_str()), &recipe_names)
        .into_iter()
        .next()
    {
        return Err(Error::SetNameCollision { name });
    }

    let merged = pkg_set::MergedSets::union_chain(&[pkg_set::SetsJson::from_defs(defs.clone())]);
    merged
        .check_cycles()
        .map_err(|e| Error::SetCycle { detail: e.to_string() })?;

    let mut warnings: Vec<String> = Vec::new();
    for def in &defs {
        for raw in &def.members {
            // A +set reference resolves through the chain (cycle/expansion
            // handles it); only a package member is checked against this
            // registry's recipes, and a `name/subpkg` coordinate is checked
            // against the recipe that builds `name` -- which subpkgs it
            // carries is a repo fact, not a registry one.
            if pkg_set::set_ref_name(raw).is_none() {
                let (name, _) = pkg_set::split_package_member(raw);
                if !recipe_names.contains(name) {
                    warnings.push(format!(
                        "set +{} member {raw} is not built by any recipe in this registry",
                        def.name
                    ));
                }
            }
        }
    }

    Ok(LoadedSets { sets: defs, warnings })
}

/// A recipe pinned to `stage_max == stage0` builds only against the seed
/// sysroot, never against the registry's own outputs. Both closure
/// assertions exempt such recipes, for that one reason.
fn builds_only_against_seed(r: &RecipeRef) -> bool {
    r.stage_max == Stage::Stage0
}

/// Caches resolver results for the length of one [`check_closed`] sweep.
/// Every recipe's closure re-asks for the same popular deps, and a real
/// resolver runs a full install-closure per call.
struct MemoResolver<'a> {
    inner: &'a dyn ClosureResolver,
    cache: RefCell<BTreeMap<RecipeName, Vec<ManifestRef>>>,
}

impl<'a> MemoResolver<'a> {
    fn new(inner: &'a dyn ClosureResolver) -> Self {
        MemoResolver {
            inner,
            cache: RefCell::new(BTreeMap::new()),
        }
    }
}

impl ClosureResolver for MemoResolver<'_> {
    fn resolve(&self, name: &RecipeName) -> Result<Vec<ManifestRef>, Error> {
        if let Some(hit) = self.cache.borrow().get(name) {
            return Ok(hit.clone());
        }
        // Only successes are cached; the first Err aborts the sweep, so a
        // failed resolve is never asked for twice anyway.
        let fresh = self.inner.resolve(name)?;
        self.cache
            .borrow_mut()
            .insert(name.clone(), fresh.clone());
        Ok(fresh)
    }
}

/// A recipe's build-dep edges. `needed` and `host_only` differ in
/// Requires emission, not in build ordering, so every graph walk in
/// this crate treats them as one edge set.
fn direct_deps(r: &RecipeRef) -> impl Iterator<Item = &RecipeName> {
    r.build_deps_needed
        .iter()
        .chain(r.build_deps_host_only.iter())
}

/// Returns true iff `target` is reachable from `start` by walking
/// build-dep edges transitively through the registry. Deps that name a
/// recipe not in the registry are silently skipped here -- they surface
/// as `UnknownDep` when [`order`] runs, which is the right layer for
/// that error.
fn recipe_closure_contains(
    recipes: &BTreeMap<RecipeName, RecipeRef>,
    start: &RecipeName,
    target: &RecipeName,
) -> bool {
    let mut visited: BTreeSet<&RecipeName> = BTreeSet::new();
    let mut queue: VecDeque<&RecipeName> = VecDeque::new();
    if let Some(r) = recipes.get(start) {
        for d in direct_deps(r) {
            if visited.insert(d) {
                queue.push_back(d);
            }
        }
    }
    while let Some(name) = queue.pop_front() {
        if name == target {
            return true;
        }
        if let Some(r) = recipes.get(name) {
            for d in direct_deps(r) {
                if visited.insert(d) {
                    queue.push_back(d);
                }
            }
        }
    }
    false
}

/// Parse an optional `[stage]` bound, defaulting when absent. Builds
/// `StageUnknown` with the recipe name already in it; `Stage::from_str`
/// alone cannot know which recipe it is parsing for.
fn parse_stage(value: Option<&str>, default: Stage, recipe: &str) -> Result<Stage, Error> {
    match value {
        Some(s) => Stage::from_str(s).map_err(|_| Error::StageUnknown {
            recipe: recipe.to_string(),
            value: s.to_string(),
        }),
        None => Ok(default),
    }
}

/// Build the build-time DAG over the registry's recipes and partition
/// it into parallel layers. Edges come from both `build_deps_needed`
/// and `build_deps_host_only` (they differ in Requires emission, not
/// in build ordering).
///
/// The `stage` parameter is the bootstrap-chain stage being built. A
/// recipe participates iff `stage_min <= stage <= stage_max`. An
/// included recipe whose dep is excluded by stage surfaces as
/// `StageIncompatible`; an entirely unknown dep surfaces as
/// `UnknownDep`. Cycles surface as `Cycle` with a node-chain.
///
/// Names within a single layer are sorted; identical input produces a
/// byte-identical `BuildOrder` (BTreeMap iteration is the only source
/// of order).
pub fn order(registry: &Registry, stage: Stage) -> Result<BuildOrder, Error> {
    let mut included: BTreeSet<RecipeName> = BTreeSet::new();
    for r in registry.recipes.values() {
        if r.stage_max < r.stage_min {
            return Err(Error::StageInversion {
                recipe: r.name.0.clone(),
                min: r.stage_min.to_string(),
                max: r.stage_max.to_string(),
            });
        }
        if stage >= r.stage_min && stage <= r.stage_max {
            included.insert(r.name.clone());
        }
    }

    let mut indegree: BTreeMap<RecipeName, usize> =
        included.iter().map(|n| (n.clone(), 0usize)).collect();
    let mut adj: BTreeMap<RecipeName, BTreeSet<RecipeName>> = included
        .iter()
        .map(|n| (n.clone(), BTreeSet::new()))
        .collect();

    for r in registry.recipes.values() {
        if !included.contains(&r.name) {
            continue;
        }
        for dep in direct_deps(r) {
            let dep_recipe = registry
                .recipes
                .get(dep)
                .ok_or_else(|| Error::UnknownDep {
                    recipe: r.name.0.clone(),
                    dep: dep.0.clone(),
                })?;
            if !included.contains(dep) {
                return Err(Error::StageIncompatible {
                    recipe: r.name.0.clone(),
                    recipe_stage: r.stage_min.to_string(),
                    dep: dep.0.clone(),
                    dep_stage: dep_recipe.stage_max.to_string(),
                });
            }
            if dep == &r.name {
                return Err(Error::Cycle {
                    chain: format!("{} -> {}", r.name.0, r.name.0),
                });
            }
            // insert() is the dedup: a dep named in both needed and
            // host_only bumps the indegree once.
            if adj
                .get_mut(dep)
                .expect("dep included")
                .insert(r.name.clone())
            {
                *indegree.get_mut(&r.name).expect("recipe included") += 1;
            }
        }
    }

    let mut layers: Vec<Vec<RecipeName>> = Vec::new();
    let mut remaining = indegree;
    while !remaining.is_empty() {
        let frontier: Vec<RecipeName> = remaining
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(n, _)| n.clone())
            .collect();
        if frontier.is_empty() {
            let chain = find_cycle(&adj, &remaining);
            return Err(Error::Cycle { chain });
        }
        for n in &frontier {
            for next in adj.get(n).into_iter().flatten() {
                if let Some(d) = remaining.get_mut(next) {
                    *d -= 1;
                }
            }
            remaining.remove(n);
        }
        layers.push(frontier);
    }

    Ok(BuildOrder { layers })
}

fn find_cycle(
    adj: &BTreeMap<RecipeName, BTreeSet<RecipeName>>,
    remaining: &BTreeMap<RecipeName, usize>,
) -> String {
    // `adj[n]` is "things that depend on n" (the direction Kahn's
    // decrement walks). A cycle is reachable by following the OPPOSITE
    // direction -- a node's dependencies -- because every remaining
    // node has indegree > 0 (it depends on something), so dependency
    // walks never dead-end inside `remaining`; they must revisit a node
    // within |remaining| hops. Walking `adj` instead would dead-end at
    // any remaining "leaf consumer" (depended-on by nothing) and
    // return a non-cyclic singleton chain.
    let mut deps_of: BTreeMap<RecipeName, BTreeSet<RecipeName>> = BTreeMap::new();
    for (src, dependents) in adj {
        for dst in dependents {
            deps_of.entry(dst.clone()).or_default().insert(src.clone());
        }
    }

    let start = remaining
        .keys()
        .next()
        .cloned()
        .expect("non-empty remaining");
    let mut chain: Vec<RecipeName> = Vec::new();
    let mut seen: BTreeMap<RecipeName, usize> = BTreeMap::new();
    let mut cur = start;
    loop {
        if let Some(&idx) = seen.get(&cur) {
            let mut cycle: Vec<String> = chain[idx..].iter().map(|n| n.0.clone()).collect();
            cycle.push(cur.0.clone());
            return cycle.join(" -> ");
        }
        seen.insert(cur.clone(), chain.len());
        chain.push(cur.clone());
        let next = deps_of
            .get(&cur)
            .and_then(|s| s.iter().find(|n| remaining.contains_key(n)).cloned());
        match next {
            Some(n) => cur = n,
            None => return chain.iter().map(|n| n.0.clone()).collect::<Vec<_>>().join(" -> "),
        }
    }
}

/// Expand a single recipe's `[build_deps]` into the full transitive
/// set of manifests the runner must install in the sandbox rootfs
/// before invoking `autobuilder-core`.
///
/// Walks `needed` + `host_only` of `recipe` and asks the resolver to
/// expand each direct dep to its runtime closure of manifests; the
/// resolver owns transitive runtime resolution (pkg-resolve). Duplicate
/// manifests across deps are deduplicated by (name, subpackage,
/// version, release). Output is sorted by the same tuple for
/// determinism.
pub fn closure(
    registry: &Registry,
    recipe: &RecipeName,
    resolver: &dyn ClosureResolver,
) -> Result<Vec<ManifestRef>, Error> {
    let r = registry
        .recipes
        .get(recipe)
        .ok_or_else(|| Error::RecipeUnknown {
            name: recipe.0.clone(),
        })?;

    // One level deep on purpose: the resolver expands each direct dep to
    // its own runtime closure, so this fans out rather than walking.
    let mut visited_deps: BTreeSet<&RecipeName> = BTreeSet::new();
    let mut out: Vec<ManifestRef> = Vec::new();
    for dep in direct_deps(r) {
        if !visited_deps.insert(dep) {
            continue;
        }
        out.extend(resolver.resolve(dep)?);
    }
    out.sort_by(|a, b| {
        (&a.name, &a.subpackage, &a.version, a.release).cmp(&(
            &b.name,
            &b.subpackage,
            &b.version,
            b.release,
        ))
    });
    // ManifestRef's Eq is exactly the sort key, so equal neighbours are
    // wholly equal and dropping either is indistinguishable.
    out.dedup();
    Ok(out)
}

/// Verify the registry is *closed* under its build-time closure: every
/// manifest that lands in any recipe's build sandbox is produced by a
/// recipe in this same registry.
///
/// This is the closed-subset invariant from
/// `docs/design/bootstrap-rebuild.md`: "the rebuild of every recipe in
/// the subset must be possible using only artifacts produced by recipes
/// in the subset (plus the seed for stage1)". [`order`] already proves
/// the *declared* build-dep graph is closed -- an undeclared recipe name
/// surfaces as [`Error::UnknownDep`]. This proves the *resolved* closure
/// is closed: it catches a declared build-dep whose transitive runtime
/// dependency, dragged into the sandbox by the resolver, is produced
/// only by the seed and by no registry recipe.
///
/// A manifest is registry-produced iff some recipe's name equals the
/// manifest's `name` field. Subpackages share their source recipe's name
/// (the attestation example in `bootstrap-rebuild.md` lists `gcc`/`lib`,
/// produced by the `gcc` recipe), so membership is by `name` alone.
/// Whether a given `glibc` manifest is the seed build or a native
/// rebuild is an orchestration concern, not a closed-set one -- the
/// invariant is only that the *name* is producible from within the
/// subset.
///
/// Recipes whose `stage_max == stage0` are exempt as subjects: they
/// build only against the seed sysroot and are never expected to be
/// closed under the registry's own outputs (symmetric with the
/// `required_in_closure` exemption in [`load`]).
///
/// Returns `Ok(())` when closed. On violation returns
/// [`Error::ClosureEscape`] listing every `consuming-recipe -> escaping
/// manifest` pair, sorted and deduplicated for deterministic output.
/// Resolver errors propagate unchanged.
pub fn check_closed(registry: &Registry, resolver: &dyn ClosureResolver) -> Result<(), Error> {
    let memo = MemoResolver::new(resolver);
    let produced: BTreeSet<&str> = registry.recipes.keys().map(|n| n.0.as_str()).collect();
    let mut escapes: Vec<String> = Vec::new();
    for r in registry.recipes.values() {
        if builds_only_against_seed(r) {
            continue;
        }
        for m in closure(registry, &r.name, &memo)? {
            if !produced.contains(m.name.as_str()) {
                escapes.push(format!(
                    "{} -> {}/{} {}-{}",
                    r.name.0, m.name, m.subpackage, m.version, m.release
                ));
            }
        }
    }
    if !escapes.is_empty() {
        escapes.sort();
        escapes.dedup();
        return Err(Error::ClosureEscape {
            count: escapes.len(),
            escapes: escapes.join("; "),
        });
    }
    Ok(())
}
