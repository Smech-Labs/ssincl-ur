use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use autobuilder_core::UpstreamTree;
use serde::{Deserialize, Serialize};

use crate::{Error, Stage};

/// A urlinux package name (matches the `name` field of a produced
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

/// One recipe in a loaded registry.
#[derive(Debug)]
pub struct RecipeRef {
    pub name: RecipeName,
    pub version: String,
    pub sha256: String,
    pub tree: UpstreamTree,
    pub build_deps_needed: Vec<RecipeName>,
    pub build_deps_host_only: Vec<RecipeName>,
    pub stage_min: Stage,
    pub stage_max: Stage,
}

/// A loaded registry: the `registry.toml` manifest plus every recipe
/// it names, parsed and cross-checked.
#[derive(Debug)]
pub struct Registry {
    pub root: PathBuf,
    pub manifest: RegistryToml,
    pub recipes: BTreeMap<RecipeName, RecipeRef>,
}

/// Parsed `registry.toml`.
///
/// Field shape mirrors `docs/design/recipes.md`. Fields are public so
/// downstream tools can introspect without round-tripping the file.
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
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryRecipeEntry {
    pub name: String,
    pub path: String,
    pub version: String,
    pub sha256: String,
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

/// Load a registry from disk. Reads `registry.toml`, parses each named
/// recipe's `sources.toml` and `overrides.toml` via
/// `autobuilder_core::UpstreamTree::load`, and cross-checks the
/// registry-level pins against what each recipe declares:
///
/// - `sha256`: must equal the recipe's primary source sha256 (first
///   entry in `sources.toml`). Mismatch -> `Error::Sha256Mismatch`.
/// - `version`: if `overrides.toml [package].version` is set, it must
///   equal the registry pin. If unset, the cross-check is skipped
///   (the autobuilder resolves version through URL parsing / tree
///   basename later in the pipeline; recipes.md does not require
///   `[package].version` to be present).
///
/// Duplicate `[[recipe]]` names in `registry.toml` are rejected with
/// `Error::RecipeDuplicate`. Recipe directories named by `registry.toml`
/// but missing on disk surface as `Error::RecipeMissing`.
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

    let mut recipes: BTreeMap<RecipeName, RecipeRef> = BTreeMap::new();
    for entry in &manifest.recipes {
        let name = RecipeName::from(entry.name.as_str());
        if recipes.contains_key(&name) {
            return Err(Error::RecipeDuplicate { name: entry.name.clone() });
        }
        let recipe_root = root.join(&entry.path);
        if !recipe_root.is_dir() {
            return Err(Error::RecipeMissing {
                name: entry.name.clone(),
                path: recipe_root.display().to_string(),
            });
        }
        let tree = UpstreamTree::load(&recipe_root)?;

        // autobuilder-core rejects an empty sources.toml, so by the time
        // UpstreamTree::load has returned Ok there is at least one source.
        let primary = &tree.sources.sources[0];
        if primary.sha256 != entry.sha256 {
            return Err(Error::Sha256Mismatch {
                name: entry.name.clone(),
                registry: entry.sha256.clone(),
                sources: primary.sha256.clone(),
            });
        }

        if let Some(v) = tree.overrides.package.version.as_deref() {
            if v != entry.version {
                return Err(Error::VersionMismatch {
                    name: entry.name.clone(),
                    registry: entry.version.clone(),
                    sources: v.to_string(),
                });
            }
        }

        let stage_min = match tree.overrides.stage.min.as_deref() {
            Some(s) => Stage::from_str(s).map_err(|e| stage_with_recipe(e, &entry.name))?,
            None => Stage::MIN_DEFAULT,
        };
        let stage_max = match tree.overrides.stage.max.as_deref() {
            Some(s) => Stage::from_str(s).map_err(|e| stage_with_recipe(e, &entry.name))?,
            None => Stage::MAX_DEFAULT,
        };

        let build_deps_needed = tree
            .overrides
            .build_deps
            .needed
            .iter()
            .map(|s| RecipeName::from(s.as_str()))
            .collect();
        let build_deps_host_only = tree
            .overrides
            .build_deps
            .host_only
            .iter()
            .map(|s| RecipeName::from(s.as_str()))
            .collect();

        recipes.insert(
            name.clone(),
            RecipeRef {
                name,
                version: entry.version.clone(),
                sha256: entry.sha256.clone(),
                tree,
                build_deps_needed,
                build_deps_host_only,
                stage_min,
                stage_max,
            },
        );
    }

    Ok(Registry {
        root: root.to_path_buf(),
        manifest,
        recipes,
    })
}

fn stage_with_recipe(err: Error, recipe: &str) -> Error {
    match err {
        Error::StageUnknown { value, .. } => Error::StageUnknown {
            recipe: recipe.to_string(),
            value,
        },
        other => other,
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
        let mut local_deps: BTreeSet<RecipeName> = BTreeSet::new();
        for dep in r
            .build_deps_needed
            .iter()
            .chain(r.build_deps_host_only.iter())
        {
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
            local_deps.insert(dep.clone());
        }
        for dep in local_deps {
            if adj
                .get_mut(&dep)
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
        let next = adj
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

    let mut seen: BTreeSet<(String, String, String, u64)> = BTreeSet::new();
    let mut out: Vec<ManifestRef> = Vec::new();
    let mut visited_deps: BTreeSet<RecipeName> = BTreeSet::new();
    let mut queue: VecDeque<RecipeName> = VecDeque::new();
    for d in r
        .build_deps_needed
        .iter()
        .chain(r.build_deps_host_only.iter())
    {
        if visited_deps.insert(d.clone()) {
            queue.push_back(d.clone());
        }
    }
    while let Some(name) = queue.pop_front() {
        let manifests = resolver.resolve(&name)?;
        for m in manifests {
            let key = (
                m.name.clone(),
                m.subpackage.clone(),
                m.version.clone(),
                m.release,
            );
            if seen.insert(key) {
                out.push(m);
            }
        }
    }
    out.sort_by(|a, b| {
        (&a.name, &a.subpackage, &a.version, a.release).cmp(&(
            &b.name,
            &b.subpackage,
            &b.version,
            b.release,
        ))
    });
    Ok(out)
}
