//! Registry -> stage-repo convergence planner.
//!
//! See `docs/design/rebuilds.md` "Convergence". The dispatcher drives
//! a stage repo toward its registry: every recipe the registry names
//! should have a build at its current N-V-R present in the stage repo.
//! This module is the pure planning core. [`plan`] partitions recipes
//! into built / buildable-now / blocked given a built-state predicate;
//! [`recipe_built_at_nvr`] is the filesystem-backed built-state check.
//! Both are decoupled from the heavy `Registry`/`RecipeRef` types so
//! they test without a loaded registry; [`plan_registry`] is the thin
//! adapter the daemon driver and `dispatch-cli converge` actually call.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use autobuilder_api::JobState;
use autobuilder_deps::{RecipeName, Registry};
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// One recipe a convergence pass dispatched, with the run it minted.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DispatchedRun {
    pub registry: String,
    /// The realizing repo this run targets. A registry realized by
    /// several repos dispatches the same recipe once per repo; the
    /// repo disambiguates which leg each run built.
    #[serde(default)]
    pub repo: String,
    pub recipe: String,
    pub run_id: String,
}

/// Result of one convergence pass, returned by the `converge`
/// endpoint and logged by the daemon driver. `dispatched` lists the
/// runs minted this pass; the counts summarise the planner's view
/// across the registries the pass covered (built / buildable-now /
/// blocked-on-a-dep), so an operator can see why little or nothing
/// got dispatched.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ConvergeReport {
    pub dispatched: Vec<DispatchedRun>,
    pub buildable: usize,
    pub blocked: usize,
    pub built: usize,
    /// Buildable recipes held out of dispatch by the failure backoff
    /// (deps unchanged + awaiting retry, or retry-exhausted). Surfaced
    /// so a quiet convergence loop is explained rather than mysterious.
    pub suppressed: usize,
}

/// Minimal per-recipe input to [`plan`]: identity plus the deps that
/// gate it. Decoupled from `RecipeRef` so the graph logic is testable
/// without constructing a full registry (which drags in `UpstreamTree`
/// and the source-tree machinery).
pub struct PlanInput<'a> {
    pub name: &'a RecipeName,
    pub build_deps: &'a [RecipeName],
    pub host_deps: &'a [RecipeName],
}

/// The outcome of one convergence pass: which recipes to dispatch now,
/// which wait on a not-yet-built dependency, and which are already
/// current. Sorted by name (the registry map iterates in name order;
/// we preserve it), so a pass is deterministic and a no-op pass is
/// trivially detectable (`buildable.is_empty()`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConvergencePlan {
    /// Not built at current N-V-R, and every build-dep IS built.
    /// Dispatchable immediately.
    pub buildable: Vec<RecipeName>,
    /// Not built, but at least one build-dep is not yet built. Left
    /// for a later pass -- when the dep lands, this unblocks.
    pub blocked: Vec<RecipeName>,
    /// For each `blocked` recipe, the deps that hold it, by the same
    /// rule that blocked it.
    pub waiting_on: BTreeMap<RecipeName, Vec<RecipeName>>,
    /// Already built at current N-V-R; nothing to do.
    pub built: Vec<RecipeName>,
    /// Deadlock cycles over `needed` (link) edges among not-yet-built
    /// recipes. Only host-only edges relax ([`dep_reaches`]); a cycle of
    /// pure needed edges has no valid order and never converges, so it is
    /// surfaced here rather than left as a silent `blocked` stall. Each
    /// inner vec is one cycle, rotated to start at its smallest name.
    pub cycles: Vec<Vec<RecipeName>>,
    /// Blocked recipes that could still be dispatched by letting them
    /// link floor copies of the registry-mates they wait on, cheapest
    /// first. Only consulted when the round is otherwise wedged (see
    /// [`select_dispatch`]); building against the floor is what costs a
    /// round, so it is the escape hatch, never the default.
    pub floor_rescuable: Vec<FloorRescue>,
}

/// A blocked recipe and the registry-mate link deps it would have to
/// take from the floor to build now. `borrowed` is the price: each one
/// is a dep this round will rebuild, so the artifact links a stale copy
/// and needs rebuilding once the real one lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRescue {
    pub name: RecipeName,
    pub borrowed: Vec<RecipeName>,
}

/// [`plan_with_available`] with no consumed repos -- the root-registry
/// case. Retained as a test convenience; production always resolves
/// the floor chain and calls [`plan_with_tools`] directly.
#[cfg(test)]
pub fn plan<F>(recipes: &[PlanInput<'_>], is_built: F) -> ConvergencePlan
where
    F: Fn(&RecipeName) -> bool,
{
    plan_with_available(recipes, is_built, |_| false)
}

/// Partition `recipes` using `is_built`. A recipe is *buildable now*
/// when it is not built, every *needed* (link) dep is built, and every
/// *host-only* (tool) dep is either built or satisfiable from the
/// stage0 seed (see [`host_dep_satisfied`]). A build dep absent from
/// `recipes` reads as not-built, keeping its consumer blocked rather
/// than dispatching a recipe whose inputs can't exist.
///
/// The needed/host-only asymmetry is what breaks bootstrap cycles. A
/// `needed` dep is linked into the artifact, so it must be the
/// Ur Project-built version and is a hard ordering edge. A `host-only`
/// dep is a build *tool*: the sysroot assembler installs the whole
/// stage0 seed first (worker_pipeline `assemble_sysroot_if_needed`
/// pass 1), so a seed copy of the tool is always present at build
/// time. When such a tool's own build cycles back to the consumer
/// (e.g. libxcrypt host-needs perl, perl links libxcrypt) there is no
/// build order that produces the Ur Project tool first; the edge is
/// dropped and the seed copy stands in, rather than deadlocking
/// convergence.
///
/// A `needed`/`host` dep also counts as satisfied when `is_available`
/// says so -- used for a registry that floors on another: a dep provided by a lower floor-chain repo (and so absent
/// from this registry's recipe set and its own stage repo) is not a
/// blocker. `is_available` is only consulted for deps not built here.
#[cfg(test)]
pub fn plan_with_available<F, G>(
    recipes: &[PlanInput<'_>],
    is_built: F,
    is_available: G,
) -> ConvergencePlan
where
    F: Fn(&RecipeName) -> bool,
    G: Fn(&RecipeName) -> bool,
{
    plan_with_tools(recipes, is_built, is_available, &BTreeMap::new())
}

/// [`plan_with_available`] plus each recipe's probe tools (`tools`, the
/// build-system packages its winning probe injects, never declared). A
/// probe tool is a weak edge: its floor copy serves until one of the
/// tool's own registry-mate deps is rebuilt this round, because only
/// then does the floor tool run against a sandbox it was not built for
/// (the 6.4 floor's meson under 7.1's python 3.15). It never joins a
/// cycle and never makes a recipe rescuable -- borrowing the floor tool
/// is the very thing that fails.
pub fn plan_with_tools<F, G>(
    recipes: &[PlanInput<'_>],
    is_built: F,
    is_available: G,
    tools: &BTreeMap<RecipeName, Vec<RecipeName>>,
) -> ConvergencePlan
where
    F: Fn(&RecipeName) -> bool,
    G: Fn(&RecipeName) -> bool,
{
    let built_set: BTreeSet<&RecipeName> = recipes
        .iter()
        .filter(|r| is_built(r.name))
        .map(|r| r.name)
        .collect();
    let by_name: BTreeMap<&RecipeName, &PlanInput<'_>> =
        recipes.iter().map(|r| (r.name, r)).collect();

    // A link dep this registry builds itself is satisfied only by a
    // build from *this* round. The floor holds a copy of every recipe in
    // a buildroot round, so consulting it for a registry-mate marks the
    // whole set buildable at once, collapsing the build order to
    // whatever the tie-break says -- and every recipe that then linked a
    // floor copy needs rebuilding when the real dep lands, which is what
    // spends rounds. `is_available` is for a dep that lives in a
    // *consumed* registry and is never built here (clang -> llvm); that
    // is the only case it answers for now. Host-only (tool) edges follow
    // the same rule, except where the tool closes a cycle through its
    // consumer: there the seed/floor copy breaks the bootstrap tie.
    let external = |d: &RecipeName| !by_name.contains_key(d);
    let satisfied = |d: &RecipeName| built_set.contains(d) || (external(d) && is_available(d));

    let mut plan = ConvergencePlan::default();
    for r in recipes {
        if built_set.contains(r.name) {
            plan.built.push(r.name.clone());
            continue;
        }
        let needed_ok = r.build_deps.iter().all(&satisfied);
        let host_ok = r
            .host_deps
            .iter()
            .all(|d| host_dep_satisfied(d, r.name, &by_name, &built_set, &is_available));
        let tool_waits: Vec<RecipeName> = tools
            .get(r.name)
            .into_iter()
            .flatten()
            .filter(|t| *t != r.name && floor_tool_is_stale(t, &by_name, &built_set))
            .cloned()
            .collect();
        if needed_ok && host_ok && tool_waits.is_empty() {
            plan.buildable.push(r.name.clone());
        } else {
            plan.blocked.push(r.name.clone());
            let host_waits = r
                .host_deps
                .iter()
                .filter(|d| !host_dep_satisfied(d, r.name, &by_name, &built_set, &is_available));
            let waits: Vec<RecipeName> =
                r.build_deps.iter().filter(|d| !satisfied(d)).chain(host_waits).cloned().collect();
            plan.waiting_on
                .insert(r.name.clone(), waits.iter().chain(&tool_waits).cloned().collect());
            // Rescuable when a floor copy exists for every dep it still
            // waits on, link or tool. A dep with no floor copy is not
            // rescuable at any price.
            let mut borrowed: Vec<RecipeName> = waits.clone();
            borrowed.sort();
            borrowed.dedup();
            if tool_waits.is_empty() && !borrowed.is_empty() && borrowed.iter().all(&is_available) {
                plan.floor_rescuable.push(FloorRescue { name: r.name.clone(), borrowed });
            }
        }
    }
    plan.cycles = find_needed_cycles(&by_name, &satisfied);

    // Dispatch order: tallest stack of waiting dependents first, so the
    // long pole starts early instead of whenever its letter comes up.
    // Name breaks ties, so a pass stays deterministic.
    let heights = dependent_heights(&by_name);
    let height_of = |n: &RecipeName| heights.get(n).copied().unwrap_or(0);
    plan.buildable.sort_by(|a, b| height_of(b).cmp(&height_of(a)).then_with(|| a.cmp(b)));
    // Cheapest lie first: fewest floor-borrowed deps, then tallest, then name.
    plan.floor_rescuable.sort_by(|a, b| {
        a.borrowed
            .len()
            .cmp(&b.borrowed.len())
            .then_with(|| height_of(&b.name).cmp(&height_of(&a.name)))
            .then_with(|| a.name.cmp(&b.name))
    });
    plan.blocked.sort();
    plan.built.sort();
    plan
}

/// Longest chain of in-registry link-dep *dependents* behind each
/// recipe: 0 for one nothing links, else 1 + the tallest consumer.
/// Computed over the whole recipe set, not just the unbuilt ones, so a
/// recipe's dispatch priority does not shift as the round fills in.
/// Cycle-safe by truncating a back edge to 0, which makes the number a
/// priority heuristic rather than an exact longest path inside a cycle
/// -- it orders work, it never decides what is buildable.
fn dependent_heights<'a>(
    by_name: &BTreeMap<&'a RecipeName, &PlanInput<'a>>,
) -> BTreeMap<&'a RecipeName, u32> {
    let mut consumers: BTreeMap<&'a RecipeName, Vec<&'a RecipeName>> = BTreeMap::new();
    for (&name, input) in by_name.iter() {
        for dep in input.build_deps.iter() {
            if let Some((&key, _)) = by_name.get_key_value(dep) {
                consumers.entry(key).or_default().push(name);
            }
        }
    }
    fn height<'a>(
        node: &'a RecipeName,
        consumers: &BTreeMap<&'a RecipeName, Vec<&'a RecipeName>>,
        memo: &mut BTreeMap<&'a RecipeName, u32>,
        on_path: &mut BTreeSet<&'a RecipeName>,
    ) -> u32 {
        if let Some(&h) = memo.get(node) {
            return h;
        }
        if !on_path.insert(node) {
            return 0;
        }
        let h = consumers
            .get(node)
            .map(|cs| cs.iter().map(|c| 1 + height(c, consumers, memo, on_path)).max().unwrap_or(0))
            .unwrap_or(0);
        on_path.remove(node);
        memo.insert(node, h);
        h
    }
    let mut memo: BTreeMap<&'a RecipeName, u32> = BTreeMap::new();
    let mut on_path: BTreeSet<&'a RecipeName> = BTreeSet::new();
    for &node in by_name.keys() {
        height(node, &consumers, &mut memo, &mut on_path);
    }
    memo
}

/// Deadlock cycles in the `needed` (link) subgraph among recipes that
/// are not yet `satisfied` (built or available from a consumed repo).
/// Only needed edges are followed: a host-only edge inside a cycle is
/// relaxed by [`dep_reaches`] (the seed copy stands in), so a cycle
/// survives to deadlock only when every edge is a hard link dep. A
/// satisfied or absent dep terminates a path (it can't loop back). Each
/// cycle is rotated to start at its smallest name and the set is
/// deduplicated, so identical input yields identical, stable output.
fn find_needed_cycles<G: Fn(&RecipeName) -> bool>(
    by_name: &BTreeMap<&RecipeName, &PlanInput<'_>>,
    satisfied: &G,
) -> Vec<Vec<RecipeName>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Gray,
        Black,
    }
    fn walk<'a, G: Fn(&RecipeName) -> bool>(
        node: &'a RecipeName,
        by_name: &BTreeMap<&'a RecipeName, &PlanInput<'a>>,
        satisfied: &G,
        color: &mut BTreeMap<&'a RecipeName, Color>,
        path: &mut Vec<&'a RecipeName>,
        cycles: &mut Vec<Vec<RecipeName>>,
    ) {
        color.insert(node, Color::Gray);
        path.push(node);
        if let Some(input) = by_name.get(node) {
            for dep in input.build_deps.iter() {
                if satisfied(dep) {
                    continue;
                }
                let Some((&key, _)) = by_name.get_key_value(dep) else {
                    continue;
                };
                match color.get(dep) {
                    None => walk(key, by_name, satisfied, color, path, cycles),
                    Some(Color::Gray) => {
                        if let Some(pos) = path.iter().position(|n| *n == dep) {
                            cycles.push(path[pos..].iter().map(|n| (*n).clone()).collect());
                        }
                    }
                    Some(Color::Black) => {}
                }
            }
        }
        path.pop();
        color.insert(node, Color::Black);
    }

    let mut color: BTreeMap<&RecipeName, Color> = BTreeMap::new();
    let mut cycles: Vec<Vec<RecipeName>> = Vec::new();
    let mut path: Vec<&RecipeName> = Vec::new();
    for &node in by_name.keys() {
        if satisfied(node) || color.contains_key(node) {
            continue;
        }
        walk(node, by_name, satisfied, &mut color, &mut path, &mut cycles);
    }

    let mut norm: BTreeSet<Vec<RecipeName>> = BTreeSet::new();
    for c in cycles {
        let Some(min) = (0..c.len()).min_by(|&a, &b| c[a].cmp(&c[b])) else {
            continue;
        };
        norm.insert(c[min..].iter().chain(c[..min].iter()).cloned().collect());
    }
    norm.into_iter().collect()
}

/// Whether a host-only (tool) dep no longer gates its consumer: it is
/// built, it comes from a consumed registry the floor provides, or it is
/// part of a build cycle through `target` and so covered by the stage0
/// seed copy of the tool (the edge is dropped). A registry-mate's floor
/// copy alone does not count: a floor python module is not importable
/// by the round's bumped python. Only host-only edges get the cycle
/// relaxation; `needed` deps stay hard.
fn host_dep_satisfied<G: Fn(&RecipeName) -> bool>(
    dep: &RecipeName,
    target: &RecipeName,
    by_name: &BTreeMap<&RecipeName, &PlanInput<'_>>,
    built_set: &BTreeSet<&RecipeName>,
    is_available: &G,
) -> bool {
    built_set.contains(dep)
        || (!by_name.contains_key(dep) && is_available(dep))
        || dep_reaches(dep, target, by_name, built_set)
}

/// A probe tool that is a registry-mate, not built this round, while one
/// of its own registry-mate deps is: the floor copy no longer matches
/// the sandbox it would run in.
fn floor_tool_is_stale(
    tool: &RecipeName,
    by_name: &BTreeMap<&RecipeName, &PlanInput<'_>>,
    built_set: &BTreeSet<&RecipeName>,
) -> bool {
    let Some(input) = by_name.get(tool) else {
        return false;
    };
    !built_set.contains(tool)
        && input
            .build_deps
            .iter()
            .chain(input.host_deps.iter())
            .any(|d| built_set.contains(d))
}

/// True when `dep` transitively build-depends on `target` through the
/// not-yet-built build-order graph (needed + host-only edges). When it
/// does, `target`'s host-only edge to `dep` closes a cycle: no order
/// builds `dep` before `target`, so the seed copy of the tool breaks
/// the tie. Built deps terminate a path (already satisfied); a dep
/// absent from the recipe set has no successors and so cannot loop.
fn dep_reaches(
    dep: &RecipeName,
    target: &RecipeName,
    by_name: &BTreeMap<&RecipeName, &PlanInput<'_>>,
    built_set: &BTreeSet<&RecipeName>,
) -> bool {
    let mut stack: Vec<&RecipeName> = vec![dep];
    let mut seen: BTreeSet<&RecipeName> = BTreeSet::new();
    while let Some(n) = stack.pop() {
        if n == target {
            return true;
        }
        if !seen.insert(n) {
            continue;
        }
        let Some(input) = by_name.get(n) else {
            continue;
        };
        for next in input.build_deps.iter().chain(input.host_deps.iter()) {
            if !built_set.contains(next) {
                stack.push(next);
            }
        }
    }
    false
}

/// True when `stage_root` already holds a build of recipe `name` at
/// the given N-V-R: at least one subpackage directory under
/// `pkgs/<name>/` has a `pkg-meta` at `<version>/<release>/<arch>`.
///
/// Subpackage names are produced by the build (classification) and so
/// aren't known from the recipe ahead of time; presence of any one
/// subpackage at the current N-V-R is the signal this recipe has been
/// built. A missing `pkgs/<name>/` directory (never built) reads as
/// false, as does any I/O error -- convergence treats "can't prove
/// it's built" as "not built" and will (re)dispatch, the safe
/// direction since the build is idempotent on a present N-V-R.
pub fn recipe_built_at_nvr(
    stage_root: &Path,
    name: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> bool {
    // A recipe's subpackages may be the target arch (compiled
    // payloads) or `noarch` (pure data/dirs/scripts -- filesystem,
    // os-release, sysusers, ...). Either at the current N-V-R means
    // this recipe has been built; checking only the target arch
    // would never see a noarch package as built and the convergence
    // loop would re-dispatch it forever.
    !pkg_metas_at_nvr(stage_root, name, version, release, arch).is_empty()
}

/// Subpackage depth bound for the walk under `pkgs/<name>/`; logical
/// names are one or two segments today (`bin`, `lang/en`).
const MAX_SUBPKG_SEGMENTS: usize = 4;

/// Every `pkg-meta` of `name` at `version`/`release` for `arch` or
/// `noarch`, as `(logical subpkg, arch, path)`. A directory carrying the
/// `<version>/<release>` coordinate is a subpackage leaf; any other is a
/// namespace segment (`lang/` above `lang/en`) and is descended. An
/// undecodable directory is skipped.
fn pkg_metas_at_nvr<'a>(
    stage_root: &Path,
    name: &str,
    version: &str,
    release: u64,
    arch: &'a str,
) -> Vec<(String, &'a str, PathBuf)> {
    let mut out = Vec::new();
    if ![name, version, arch].iter().all(|c| repo_layout::is_safe_path_component(c)) {
        return out;
    }
    let base = stage_root.join("pkgs").join(name);
    let release = release.to_string();
    let mut stack: Vec<(PathBuf, usize)> = vec![(base.clone(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let sub = entry.path();
            let leaf = sub.join(version).join(&release);
            if leaf.is_dir() {
                let Some(encoded) = sub.strip_prefix(&base).ok().and_then(|r| r.to_str()) else {
                    continue;
                };
                let Ok(logical) = repo_layout::decode_subpkg_path(encoded) else {
                    continue;
                };
                for a in [arch, "noarch"] {
                    let meta = leaf.join(a).join("pkg-meta");
                    if meta.is_file() {
                        out.push((logical.clone(), a, meta));
                    }
                }
            } else if depth + 1 < MAX_SUBPKG_SEGMENTS {
                stack.push((sub, depth + 1));
            }
        }
    }
    out
}

/// Whether some build of `name` exists in `root` -- any subpackage at
/// any N-V-R. A consumed dep (e.g. `filesystem` from `base` when planning
/// `common`) has no N-V-R in the consuming registry, so this presence
/// check, not [`recipe_built_at_nvr`], is what proves it available. A
/// missing / empty `pkgs/<name>/` reads as absent (same safe direction).
pub fn pkg_name_present(root: &Path, name: &str) -> bool {
    let pkgs_dir = root.join("pkgs").join(name);
    let Ok(entries) = std::fs::read_dir(&pkgs_dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
}

/// The `pkgconfig:<module>` capabilities published across a set of repo
/// roots. A dynamic pkg-config `-sys` crate declares its native modules as
/// `pkgconfig:<module>` build-deps (rust_plan derives them from the crate's
/// `[package.metadata.system-deps]`), and no package is ever *named* that:
/// they are satisfied by whichever `-devel` package ships the `.pc`, which
/// the build resolves in `ResolveMode::SysBuild`. So the planner cannot fall
/// back to a name lookup for them -- without this index every such recipe
/// blocks forever on a dep no build could ever produce.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PkgconfigProvides(BTreeSet<String>);

impl PkgconfigProvides {
    /// Index every `pkgs/**/pkg-meta` under each root. Unreadable or
    /// unparseable manifests are skipped: a missing provide reads as
    /// not-available, which blocks rather than dispatches (the safe
    /// direction, matching [`pkg_name_present`]). A root's result is
    /// cached against its [`repo_generation`], so a pass with no publish
    /// reads no manifest.
    pub fn scan(roots: &[PathBuf]) -> Self {
        type Cache = std::sync::Mutex<std::collections::HashMap<PathBuf, (RepoGeneration, BTreeSet<String>)>>;
        static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
        let cache = CACHE.get_or_init(Default::default);
        let mut out = BTreeSet::new();
        for root in roots {
            let generation = repo_generation(root);
            if let Some(g) = &generation {
                let hit = cache.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((cached, set)) = hit.get(root)
                    && cached == g
                {
                    out.extend(set.iter().cloned());
                    continue;
                }
            }
            let mut metas = Vec::new();
            collect_pkg_meta(&root.join("pkgs"), &mut metas);
            let mut set = BTreeSet::new();
            for meta in metas {
                if let Some(head) = read_pkg_meta_head(&meta) {
                    set.extend(pkgconfig_provides_of(&head));
                }
            }
            out.extend(set.iter().cloned());
            if let Some(g) = generation {
                cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(root.clone(), (g, set));
            }
        }
        PkgconfigProvides(out)
    }

    fn contains(&self, module: &str) -> bool {
        self.0.contains(module)
    }
}

/// The `pkgconfig` provides of one canonical manifest, read from the
/// `[deps.provides.pkgconfig]` table alone.
///
/// Only the prefix up to `[[files]]` is deserialized. Canonical order (see
/// `pkg_format::canonical::canonical_bytes`) puts every `[deps.*]` table
/// before the file list, and that list is nearly all of a manifest -- tens of
/// megabytes for a big package -- so a full `pkg_format::parse` of every
/// manifest in the floor chain costs seconds per convergence pass, and a pass
/// runs on every build completion. `pkgconfig_provides_read_canonical_bytes`
/// pins the ordering this relies on.
fn pkgconfig_provides_of(bytes: &[u8]) -> Vec<String> {
    #[derive(serde::Deserialize, Default)]
    struct Doc {
        #[serde(default)]
        deps: DepsDoc,
    }
    #[derive(serde::Deserialize, Default)]
    struct DepsDoc {
        #[serde(default)]
        provides: ProvidesDoc,
    }
    #[derive(serde::Deserialize, Default)]
    struct ProvidesDoc {
        #[serde(default)]
        pkgconfig: BTreeMap<String, toml::Value>,
    }

    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let head = match text.find("\n[[files]]\n") {
        Some(i) => &text[..i],
        None => text,
    };
    toml::from_str::<Doc>(head)
        .map(|d| d.deps.provides.pkgconfig.into_keys().collect())
        .unwrap_or_default()
}

/// Identity of a repo's published state: the mtime and length of its
/// `metadata/timestamp.json`, which every publish rewrites. `None` for a
/// repo carrying no TUF metadata, which is then never cached.
pub(crate) type RepoGeneration = (std::time::SystemTime, u64);

pub(crate) fn repo_generation(root: &Path) -> Option<RepoGeneration> {
    let md = std::fs::metadata(root.join("metadata").join("timestamp.json")).ok()?;
    Some((md.modified().ok()?, md.len()))
}

/// Each recipe's probe tools that are registry-mates of `registry`: the
/// tools `probe_tools` maps its winning probe to, minus itself and its
/// declared host deps (those already gate it, harder). The probe is the
/// one its newest build under `roots` recorded. Empty, and no file read,
/// when no probe tool is a recipe of this registry.
fn probe_tool_deps(
    registry: &Registry,
    roots: &[PathBuf],
    probe_tools: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<RecipeName, Vec<RecipeName>> {
    let mates = |t: &String| registry.recipes.contains_key(&RecipeName::from(t.as_str()));
    if !probe_tools.values().flatten().any(mates) {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for r in registry.recipes.values() {
        let probe = recipe_probe(roots, r.name.as_str());
        let Some(tools) = probe.and_then(|p| probe_tools.get(&p)) else {
            continue;
        };
        let declared = recipe_deps(&r.build_deps_host_only);
        let implicit: Vec<RecipeName> = tools
            .iter()
            .filter(|t| mates(t))
            .map(|t| RecipeName::from(t.as_str()))
            .filter(|t| *t != r.name && !declared.contains(t))
            .collect();
        if !implicit.is_empty() {
            out.insert(r.name.clone(), implicit);
        }
    }
    out
}

/// The winning probe recorded by the newest build of `name` in the first
/// of `roots` that has one, cached per root against its
/// [`repo_generation`]. `None` when no build or record is readable.
fn recipe_probe(roots: &[PathBuf], name: &str) -> Option<String> {
    type Probes = std::collections::HashMap<String, Option<String>>;
    type Cache = std::sync::Mutex<std::collections::HashMap<PathBuf, (RepoGeneration, Probes)>>;
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    for root in roots {
        let generation = repo_generation(root);
        if let Some(g) = &generation {
            let hit = cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached, probes)) = hit.get(root)
                && cached == g
                && let Some(probe) = probes.get(name)
            {
                match probe {
                    Some(p) => return Some(p.clone()),
                    None => continue,
                }
            }
        }
        let probe = newest_build_probe(root, name);
        if let Some(g) = generation {
            let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
            let entry = c.entry(root.clone()).or_insert_with(|| (g, Probes::new()));
            if entry.0 != g {
                *entry = (g, Probes::new());
            }
            entry.1.insert(name.to_string(), probe.clone());
        }
        if probe.is_some() {
            return probe;
        }
    }
    None
}

fn newest_build_probe(root: &Path, name: &str) -> Option<String> {
    let mut metas = Vec::new();
    collect_pkg_meta(&root.join("pkgs").join(name), &mut metas);
    let nvr = |meta: &PathBuf| {
        let arch_dir = meta.parent()?;
        let rel_dir = arch_dir.parent()?;
        let release: u64 = rel_dir.file_name()?.to_str()?.parse().ok()?;
        let version = rel_dir.parent()?.file_name()?.to_str()?.to_string();
        Some((version, release, arch_dir.to_path_buf()))
    };
    let mut builds: Vec<(String, u64, PathBuf)> = metas.iter().filter_map(nvr).collect();
    builds.sort_by(|a, b| pkg_resolve::vercmp(&b.0, &a.0).then(b.1.cmp(&a.1)));
    builds.iter().find_map(|(_, _, dir)| record_probe(root, &dir.join("provenance.toml")))
}

/// `winning_probe` from the record a provenance stub points at, read
/// from the record's leading `[buildroot]` table alone.
fn record_probe(root: &Path, stub: &Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Head {
        buildroot: HeadProbe,
    }
    #[derive(serde::Deserialize)]
    struct HeadProbe {
        winning_probe: String,
    }
    let stub = pkg_format::provenance::parse_stub(&std::fs::read_to_string(stub).ok()?).ok()?;
    let record = repo_layout::provenance_path(root, stub.provenance.record_sha()?).ok()?;
    let text = std::fs::read_to_string(record).ok()?;
    let head = text.split("\n[recipe]\n").next()?;
    let probe = toml::from_str::<Head>(head).ok()?.buildroot.winning_probe;
    (!probe.is_empty()).then_some(probe)
}

/// A `pkg-meta` up to its `[[files]]` line, which is all
/// [`pkgconfig_provides_of`] reads and a small part of the bytes.
fn read_pkg_meta_head(path: &Path) -> Option<Vec<u8>> {
    use std::io::BufRead;
    let mut r = std::io::BufReader::new(std::fs::File::open(path).ok()?);
    let mut head = Vec::new();
    loop {
        let start = head.len();
        if r.read_until(b'\n', &mut head).ok()? == 0 || head[start..] == *b"[[files]]\n" {
            head.truncate(start);
            return Some(head);
        }
    }
}

/// Depth-bounded walk collecting `pkg-meta` files under a `pkgs/` root
/// (`<name>/<sub...>/<version>/<release>/<arch>/pkg-meta`, where the subpkg
/// path may itself be several components deep).
fn collect_pkg_meta(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            collect_pkg_meta(&p, out);
        } else if p.file_name().and_then(|n| n.to_str()) == Some("pkg-meta") {
            out.push(p);
        }
    }
}

/// True when `dep` is provided by any of the `consumed` repos (the
/// floor-chain repos this one reads build inputs from). Used to relax the
/// convergence planner's needed/host checks for a layered registry.
/// A `pkgconfig:<module>` dep names a capability rather than a package,
/// so it resolves against `pkgconfig` instead of the by-name presence check.
fn available_in_consumed(
    consumed: &[PathBuf],
    pkgconfig: &PkgconfigProvides,
    dep: &RecipeName,
) -> bool {
    if let Some(module) = dep.as_str().strip_prefix("pkgconfig:") {
        return pkgconfig.contains(module);
    }
    consumed.iter().any(|root| pkg_name_present(root, dep.as_str()))
}

/// The pkgconfig capability index the planner needs for `inputs`, over the
/// build inputs available to them: the consumed/floor repos plus the
/// registry's own stage repo (a provider it builds itself is on disk there
/// once built). Empty -- and the scan skipped entirely -- when no recipe
/// declares a `pkgconfig:` build-dep, which is the overwhelmingly common case.
fn pkgconfig_provides_for(
    inputs: &[PlanInput<'_>],
    stage_root: &Path,
    consumed_roots: &[PathBuf],
) -> PkgconfigProvides {
    let declared = inputs.iter().any(|r| {
        r.build_deps
            .iter()
            .chain(r.host_deps.iter())
            .any(|d| d.as_str().starts_with("pkgconfig:"))
    });
    if !declared {
        return PkgconfigProvides::default();
    }
    let mut roots = consumed_roots.to_vec();
    roots.push(stage_root.to_path_buf());
    PkgconfigProvides::scan(&roots)
}

/// The recipe a build-dep entry names. A `name/subpkg` coordinate
/// (`dbus/config`, `iso-codes/lang/fr`) orders on its recipe; kept whole,
/// it matched no registry-mate and blocked its consumer forever unless a
/// floor repo happened to have a `pkgs/<name>/<subpkg>` directory. A
/// `pkgconfig:` capability is not a package and stays whole.
fn dep_recipe(dep: &RecipeName) -> RecipeName {
    let s = dep.as_str();
    if s.starts_with("pkgconfig:") {
        return dep.clone();
    }
    match s.split_once('/') {
        Some((name, _)) => RecipeName::from(name),
        None => dep.clone(),
    }
}

fn recipe_deps(deps: &[RecipeName]) -> Vec<RecipeName> {
    deps.iter().map(dep_recipe).collect()
}

/// Per-recipe build-deps with coordinates reduced to recipe names, owned
/// so [`PlanInput`] can borrow them.
struct RegistryDeps<'a> {
    rows: Vec<(&'a RecipeName, Vec<RecipeName>, Vec<RecipeName>)>,
}

impl RegistryDeps<'_> {
    fn inputs(&self) -> Vec<PlanInput<'_>> {
        self.rows
            .iter()
            .map(|(name, needed, host)| PlanInput { name, build_deps: needed, host_deps: host })
            .collect()
    }
}

fn built_and_deps<'a>(
    registry: &'a Registry,
    stage_root: &Path,
    arch: &str,
) -> (BTreeSet<&'a RecipeName>, RegistryDeps<'a>) {
    let built: BTreeSet<&RecipeName> = registry
        .recipes
        .values()
        .filter(|r| recipe_built_at_nvr(stage_root, r.name.as_str(), &r.version, r.release, arch))
        .map(|r| &r.name)
        .collect();
    let rows = registry
        .recipes
        .values()
        .map(|r| (&r.name, recipe_deps(&r.build_deps_needed), recipe_deps(&r.build_deps_host_only)))
        .collect();
    (built, RegistryDeps { rows })
}

/// Adapter the driver calls: build the planner inputs + built-state
/// set from a loaded `Registry` and the on-disk stage repo, then run
/// [`plan`]. `arch` is the target architecture (e.g. "x86_64").
/// `consumed_roots` are the published repos of this registry's floor
/// chain; deps they provide don't block (empty for a root registry).
pub fn plan_registry(
    registry: &Registry,
    stage_root: &Path,
    arch: &str,
    consumed_roots: &[PathBuf],
    probe_tools: &BTreeMap<String, Vec<String>>,
) -> ConvergencePlan {
    let (built, deps) = built_and_deps(registry, stage_root, arch);
    let inputs = deps.inputs();
    let pkgconfig = pkgconfig_provides_for(&inputs, stage_root, consumed_roots);
    let tools = probe_tool_deps(registry, &probe_roots(stage_root, consumed_roots), probe_tools);
    plan_with_tools(
        &inputs,
        |n| built.contains(n),
        |n| available_in_consumed(consumed_roots, &pkgconfig, n),
        &tools,
    )
}

/// Where a recipe's last build -- and so its probe -- is found: this
/// round's own repo first, then the floor chain.
fn probe_roots(stage_root: &Path, consumed_roots: &[PathBuf]) -> Vec<PathBuf> {
    std::iter::once(stage_root.to_path_buf()).chain(consumed_roots.iter().cloned()).collect()
}

/// A blocked recipe and the build-deps it is still waiting on.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BlockedRecipe {
    pub name: String,
    pub waiting_on: Vec<String>,
}

/// A recipe the failure backoff is holding out of dispatch, with why.
/// `reason` is flattened, so the JSON is `{name, kind, ...}`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SuppressedRecipe {
    pub name: String,
    #[serde(flatten)]
    pub reason: SuppressReason,
}

/// Read-only convergence status for one registry: the planner's
/// partition (built / buildable-now / blocked) plus, for each blocked
/// recipe, which build-deps aren't built yet. Drives the dispatch-web
/// convergence view; computed from the same `plan` + built-state the
/// driver uses, so the view never disagrees with what the daemon does.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ConvergenceStatus {
    pub registry: String,
    /// The stage repo this status is computed against. A registry
    /// realized by several repos yields one status per repo, each with
    /// its own built/buildable/blocked partition; the `(registry, repo)`
    /// pair is the identity, not the registry alone.
    #[serde(default)]
    pub repo: String,
    /// Set when the registry failed to load; the lists are then empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// True when nothing realizes this registry, so there is no repo to
    /// converge against. A DRAFT, not a failure: a registry is legally
    /// unrealized before its first repo exists and while it is detached
    /// mid-rollover. Carried as its own flag rather than left for the
    /// reader to pattern-match `error`, so presentation never hinges on
    /// the wording of a message.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unrealized: bool,
    /// True when the realizing repo has no signing key, so it cannot
    /// publish and nothing is dispatched into it. Also a configuration
    /// state rather than a failure: a repo created through the layout API
    /// is born keyless by design. Distinct from `unrealized` -- here a repo
    /// exists and is attached, it just cannot accept output yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsigned_repo: bool,
    pub built: Vec<String>,
    pub buildable: Vec<String>,
    pub blocked: Vec<BlockedRecipe>,
    /// Buildable recipes held out of dispatch by the failure backoff,
    /// each with its reason. The "why is X not converging?" surface;
    /// empty when `error` is set or the registry is fully healthy.
    pub suppressed: Vec<SuppressedRecipe>,
    /// Deadlock cycles over `needed` edges: each inner list is a cycle
    /// (`a -> b -> a`) that can never converge without breaking a link
    /// dependency. Empty when healthy; the "why is this whole set stuck?"
    /// surface, distinct from `blocked` (which is transient waiting).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cycles: Vec<Vec<String>>,
}

/// Compute the convergence status of `registry` against `stage_root`.
/// `guards` / `now` / `backoff` drive the `suppressed` set (the same
/// inputs the driver's [`select_dispatch`] uses, so the read view never
/// disagrees with what the daemon dispatches). `consumed_roots` relaxes
/// the blocked check for deps a consumed registry provides.
#[allow(clippy::too_many_arguments)]
pub fn convergence_status(
    registry_name: &str,
    repo_name: &str,
    registry: &Registry,
    stage_root: &Path,
    arch: &str,
    guards: &JobGuards,
    now: i64,
    backoff: &BackoffCfg,
    consumed_roots: &[PathBuf],
    probe_tools: &BTreeMap<String, Vec<String>>,
) -> ConvergenceStatus {
    let (built, deps) = built_and_deps(registry, stage_root, arch);
    let inputs = deps.inputs();
    let pkgconfig = pkgconfig_provides_for(&inputs, stage_root, consumed_roots);
    let avail = |n: &RecipeName| available_in_consumed(consumed_roots, &pkgconfig, n);
    let tools = probe_tool_deps(registry, &probe_roots(stage_root, consumed_roots), probe_tools);
    let plan = plan_with_tools(&inputs, |n| built.contains(n), avail, &tools);
    let names = |v: &[RecipeName]| v.iter().map(|n| n.as_str().to_string()).collect();
    let blocked = plan
        .blocked
        .iter()
        .map(|name| BlockedRecipe {
            name: name.as_str().to_string(),
            waiting_on: plan.waiting_on.get(name).map(|w| names(w)).unwrap_or_default(),
        })
        .collect();
    let current_nvr = |r: &RecipeName| {
        registry
            .recipes
            .get(r)
            .map(|rec| (rec.version.clone(), rec.release))
    };
    let current_fingerprint = |r: &RecipeName| Some(dep_fingerprint(registry, r, stage_root, arch));
    let suppressed = suppressed_recipes(&plan, guards, now, backoff, current_nvr, current_fingerprint)
        .into_iter()
        .map(|(name, reason)| SuppressedRecipe {
            name: name.as_str().to_string(),
            reason,
        })
        .collect();
    ConvergenceStatus {
        registry: registry_name.to_string(),
        repo: repo_name.to_string(),
        error: None,
        unrealized: false,
        unsigned_repo: false,
        built: names(&plan.built),
        buildable: names(&plan.buildable),
        blocked,
        suppressed,
        cycles: plan
            .cycles
            .iter()
            .map(|c| c.iter().map(|n| n.as_str().to_string()).collect())
            .collect(),
    }
}

/// Walk `recipe`'s transitive build-dep closure, name-sorted and
/// deduplicated; `recipe` itself is excluded. `deps_of` returns a
/// recipe's direct build-deps (needed + host-only); a name it doesn't
/// know yields no further edges but is still returned, so a fingerprint
/// over the closure still notices it (dis)appearing. Decoupled from
/// `Registry` so the graph walk tests without a loaded registry.
fn build_dep_closure<F>(recipe: &RecipeName, deps_of: &F) -> BTreeSet<RecipeName>
where
    F: Fn(&RecipeName) -> Vec<RecipeName>,
{
    let mut seen: BTreeSet<RecipeName> = BTreeSet::new();
    let mut queue: VecDeque<RecipeName> = deps_of(recipe).into();
    while let Some(d) = queue.pop_front() {
        if !seen.insert(d.clone()) {
            continue;
        }
        for dd in deps_of(&d) {
            queue.push_back(dd);
        }
    }
    seen
}

/// Hash the dep-closure pkg-meta into a fingerprint. `nvr_of` returns
/// each dep's current `(version, release)`; `None` (dep not in the
/// registry) and "no pkg-meta on disk" each contribute a stable marker
/// so a vanished or not-yet-built dep still moves the hash. Pure given
/// `stage_root`, so it tests without a `Registry`.
fn closure_fingerprint<F>(
    closure: &BTreeSet<RecipeName>,
    nvr_of: &F,
    stage_root: &Path,
    arch: &str,
) -> String
where
    F: Fn(&RecipeName) -> Option<(String, u64)>,
{
    let mut lines: Vec<String> = Vec::new();
    for dep in closure {
        let name = dep.as_str();
        match nvr_of(dep) {
            Some((version, release)) => {
                let metas = pkgmeta_lines(stage_root, name, &version, release, arch);
                if metas.is_empty() {
                    lines.push(format!("{name}\0\0MISSING"));
                } else {
                    for m in metas {
                        lines.push(format!("{name}\0{m}"));
                    }
                }
            }
            None => lines.push(format!("{name}\0\0UNKNOWN")),
        }
    }
    lines.sort();
    let mut h = Sha256::new();
    for l in &lines {
        h.update(l.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// Hash every subpackage pkg-meta of `name` at `version`/`release`
/// present under `stage_root`, one `"<subpkg>\0<arch>\0<sha256hex>"`
/// line per file (unsorted). Empty vec when nothing is on disk; the
/// caller turns that into a stable marker so a not-yet-built or
/// vanished dep still moves the fingerprint.
fn pkgmeta_lines(
    stage_root: &Path,
    name: &str,
    version: &str,
    release: u64,
    arch: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for (subpkg, a, meta) in pkg_metas_at_nvr(stage_root, name, version, release, arch) {
        if let Ok(bytes) = std::fs::read(&meta) {
            let mut h = Sha256::new();
            h.update(&bytes);
            out.push(format!("{subpkg}\0{a}\0{}", hex::encode(h.finalize())));
        }
    }
    out
}

/// Fingerprint the dependency-closure inputs of `recipe`: a hash over
/// the pkg-meta of every package in its transitive build-dep closure,
/// at each dep's current N-V-R in `stage_root`. The failure backoff
/// records this on a failed job and re-derives it each pass; a
/// mismatch means a dependency was rebuilt with different content --
/// payload OR manifest, since this hashes the pkg-meta the sysroot
/// assembly actually consumes, so a metadata-only fix is caught where
/// a payload hash would miss it -- and lifts the backoff. Walks the
/// registry graph rather than pkg-resolve's runtime closure:
/// deterministic and in-process, at the build-dep granularity the
/// backoff cares about. See `docs/design/rebuilds.md` "Failure
/// backoff".
pub fn dep_fingerprint(
    registry: &Registry,
    recipe: &RecipeName,
    stage_root: &Path,
    arch: &str,
) -> String {
    let deps_of = |r: &RecipeName| {
        registry
            .recipes
            .get(r)
            .map(|rec| {
                rec.build_deps_needed
                    .iter()
                    .chain(rec.build_deps_host_only.iter())
                    .map(dep_recipe)
                    .collect()
            })
            .unwrap_or_default()
    };
    let nvr_of = |r: &RecipeName| {
        registry
            .recipes
            .get(r)
            .map(|rec| (rec.version.clone(), rec.release))
    };
    let closure = build_dep_closure(recipe, &deps_of);
    closure_fingerprint(&closure, &nvr_of, stage_root, arch)
}

/// Tunables for the timed-retry arm of the failure backoff. See
/// `docs/design/rebuilds.md` "Failure backoff".
#[derive(Debug, Clone, Copy)]
pub struct BackoffCfg {
    /// Base delay (seconds) before the first same-input retry; doubles
    /// with each subsequent consecutive failure.
    pub retry_base_secs: u64,
    /// Same-input retries after the first attempt (1 + N attempts in
    /// all); past them the recipe is suppressed permanently until its
    /// inputs change or an operator rebuilds.
    pub max_auto_retries: u32,
}

/// Why a buildable recipe is held out of the dispatch set by the
/// failure backoff. Rendered in the convergence status surface so a
/// stuck recipe is never silently invisible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SuppressReason {
    /// Same recipe + same dep-closure fingerprint failed; waiting for
    /// the timed retry. `retry_at` is the unix second it next fires.
    AwaitingRetry { retry_at: i64, failures: u32 },
    /// Hit `max_auto_retries`; frozen until inputs change or an
    /// operator rebuild.
    Exhausted { failures: u32 },
}

/// The latest-failure record for one recipe: the N-V-R and
/// dependency-closure fingerprint it failed at, plus how many
/// consecutive same-recipe failures lead up to now and when the last
/// one finished (the clock the timed retry counts from).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedGuard {
    pub version: String,
    pub release: u64,
    pub fingerprint: String,
    pub consecutive: u32,
    pub last_finished: String,
}

/// Recipe-name guard sets derived from the job store, keyed by name
/// (job rows carry the recipe name but not its N-V-R, so the guards
/// are per-recipe). String-keyed so they bridge the two `RecipeName`
/// newtypes (`autobuilder_api` on jobs, `autobuilder_deps` on the
/// plan) without a conversion dance at the call site.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct JobGuards {
    /// Recipes with a Pending or Running job -- a build is in flight,
    /// so convergence must not dispatch a duplicate (its N-V-R isn't
    /// on disk yet, so the built-state check alone wouldn't stop it).
    pub in_flight: BTreeSet<String>,
    /// Recipes whose most-recent terminal job Failed, mapped to the
    /// [`FailedGuard`] describing that failure. A recipe is suppressed
    /// only when its current N-V-R *and* dep-closure fingerprint both
    /// still match the failed job's -- the same recipe failing on the
    /// same dependency artifacts. A release bump or a rebuilt
    /// dependency lifts it; an unchanged-input failure gets a bounded
    /// timed retry. See `docs/design/rebuilds.md` "Failure backoff".
    pub failed: BTreeMap<String, FailedGuard>,
}

/// Partition jobs into the convergence guard sets. Takes
/// `(recipe, version, release, state, finished_at, dep_fingerprint)`
/// tuples rather than `Job` so it tests without constructing the full
/// job row. `finished_at` is the RFC3339 timestamp (lexicographically
/// ordered == chronological). For each recipe the latest terminal job
/// decides whether it is in backoff; `consecutive` counts the trailing
/// run of failures (most-recent terminal jobs that all Failed, back to
/// the first Succeeded).
pub fn partition_jobs<'a, I>(jobs: I) -> JobGuards
where
    I: IntoIterator<Item = (&'a str, &'a str, u64, JobState, Option<&'a str>, &'a str)>,
{
    struct TerminalJob {
        finished_at: String,
        version: String,
        release: u64,
        failed: bool,
        fingerprint: String,
    }
    let mut in_flight = BTreeSet::new();
    let mut terminal: BTreeMap<String, Vec<TerminalJob>> = BTreeMap::new();
    for (recipe, version, release, state, finished_at, fingerprint) in jobs {
        match state {
            JobState::Pending | JobState::Running => {
                in_flight.insert(recipe.to_string());
            }
            JobState::Succeeded | JobState::Failed => {
                terminal.entry(recipe.to_string()).or_default().push(TerminalJob {
                    finished_at: finished_at.unwrap_or_default().to_string(),
                    version: version.to_string(),
                    release,
                    failed: matches!(state, JobState::Failed),
                    fingerprint: fingerprint.to_string(),
                });
            }
            // Cancelled / Interrupted / Skipped: not a verdict on the
            // recipe; ignore for backoff.
            _ => {}
        }
    }
    let mut failed = BTreeMap::new();
    for (recipe, mut terminals) in terminal {
        terminals.sort_by(|a, b| a.finished_at.cmp(&b.finished_at));
        let latest = terminals.last().expect("non-empty by construction");
        if !latest.failed {
            continue; // latest terminal succeeded -> not in backoff
        }
        let consecutive = terminals.iter().rev().take_while(|t| t.failed).count() as u32;
        failed.insert(
            recipe,
            FailedGuard {
                version: latest.version.clone(),
                release: latest.release,
                fingerprint: latest.fingerprint.clone(),
                consecutive,
                last_finished: latest.finished_at.clone(),
            },
        );
    }
    JobGuards { in_flight, failed }
}

fn parse_unix(rfc3339: &str) -> Option<i64> {
    OffsetDateTime::parse(rfc3339, &Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp())
}

/// The backoff verdict for one buildable recipe.
enum Verdict {
    /// Dispatchable now: no guard, or the guard lifted (N-V-R bumped,
    /// dependency changed, or the timed retry came due).
    Ready,
    /// A build is in flight; skip, but not "stuck".
    InFlight,
    /// Held by the failure backoff, with the reason for the surface.
    Suppressed(SuppressReason),
}

/// Decide the backoff verdict for `recipe`. `current_fingerprint` is
/// invoked lazily -- only when there is a same-N-V-R failed guard to
/// compare against -- so the (I/O-bearing) hash is computed only for
/// suppression candidates, not every buildable recipe.
fn backoff_verdict<N, P>(
    recipe: &RecipeName,
    guards: &JobGuards,
    now: i64,
    cfg: &BackoffCfg,
    current_nvr: &N,
    current_fingerprint: &P,
) -> Verdict
where
    N: Fn(&RecipeName) -> Option<(String, u64)>,
    P: Fn(&RecipeName) -> Option<String>,
{
    if guards.in_flight.contains(recipe.as_str()) {
        return Verdict::InFlight;
    }
    let Some(g) = guards.failed.get(recipe.as_str()) else {
        return Verdict::Ready;
    };
    // N-V-R changed (release bump) -> inputs changed, retry.
    match current_nvr(recipe) {
        Some((cv, cr)) if cv == g.version && cr == g.release => {}
        _ => return Verdict::Ready,
    }
    // Dep-closure fingerprint changed -> a dependency was rebuilt,
    // retry. An empty recorded fingerprint (pre-v6 row or a build
    // dispatched outside convergence) never matches, so it never
    // freezes -- the safe direction.
    match current_fingerprint(recipe) {
        Some(fp) if !g.fingerprint.is_empty() && fp == g.fingerprint => {}
        _ => return Verdict::Ready,
    }
    // Same recipe, same dependency artifacts: bounded timed retry.
    if g.consecutive > cfg.max_auto_retries {
        return Verdict::Suppressed(SuppressReason::Exhausted {
            failures: g.consecutive,
        });
    }
    let shift = g.consecutive.saturating_sub(1).min(20);
    let delay = cfg.retry_base_secs.saturating_mul(1u64 << shift);
    let retry_at = parse_unix(&g.last_finished)
        .map(|t| t.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX)))
        .unwrap_or(i64::MAX);
    if now >= retry_at {
        Verdict::Ready
    } else {
        Verdict::Suppressed(SuppressReason::AwaitingRetry {
            retry_at,
            failures: g.consecutive,
        })
    }
}

/// From a plan + the job guards, pick the recipes to dispatch this
/// pass: buildable, not in flight, and not held by the failure backoff
/// (see [`backoff_verdict`]), capped at `budget`. Preserves the plan's
/// dispatch order (tallest dependent stack first, name breaking ties)
/// so a pass is deterministic. `now` is the current unix second (the
/// timed-retry clock); `current_nvr` and `current_fingerprint` return a
/// recipe's present N-V-R and dependency-closure fingerprint.
///
/// When that set is empty the round is wedged -- a needed-dep cycle, or
/// a low recipe whose failures are exhausted with its whole subtree
/// behind it -- and convergence would otherwise stall forever. Only
/// then does it fall back to [`ConvergencePlan::floor_rescuable`] and
/// take **one** recipe, the one borrowing fewest deps from the floor.
/// One, because a rescue builds against a copy this round will replace,
/// so it buys liveness at the cost of a rebuild: take the cheapest and
/// re-plan rather than lying wholesale. Held back while anything is in
/// flight or merely awaiting a timed retry -- both mean waiting still
/// makes progress, and waiting is always cheaper than a stale build.
pub fn select_dispatch<N, P>(
    plan: &ConvergencePlan,
    guards: &JobGuards,
    budget: usize,
    now: i64,
    cfg: &BackoffCfg,
    current_nvr: N,
    current_fingerprint: P,
) -> Vec<RecipeName>
where
    N: Fn(&RecipeName) -> Option<(String, u64)>,
    P: Fn(&RecipeName) -> Option<String>,
{
    let ready: Vec<RecipeName> = plan
        .buildable
        .iter()
        .filter(|r| {
            matches!(
                backoff_verdict(r, guards, now, cfg, &current_nvr, &current_fingerprint),
                Verdict::Ready
            )
        })
        .take(budget)
        .cloned()
        .collect();
    if !ready.is_empty() || budget == 0 || !guards.in_flight.is_empty() {
        return ready;
    }
    let awaiting_retry = plan.buildable.iter().any(|r| {
        matches!(
            backoff_verdict(r, guards, now, cfg, &current_nvr, &current_fingerprint),
            Verdict::Suppressed(SuppressReason::AwaitingRetry { .. })
        )
    });
    if awaiting_retry {
        return ready;
    }
    plan.floor_rescuable
        .iter()
        .find(|c| {
            matches!(
                backoff_verdict(&c.name, guards, now, cfg, &current_nvr, &current_fingerprint),
                Verdict::Ready
            )
        })
        .map(|c| vec![c.name.clone()])
        .unwrap_or_default()
}

/// The buildable recipes the failure backoff is holding out of
/// dispatch, each with why. Drives the convergence status surface;
/// computed from the same [`backoff_verdict`] [`select_dispatch`] uses,
/// so the surface never disagrees with what got dispatched. In-flight
/// recipes are not surfaced -- they are progressing, not stuck.
pub fn suppressed_recipes<N, P>(
    plan: &ConvergencePlan,
    guards: &JobGuards,
    now: i64,
    cfg: &BackoffCfg,
    current_nvr: N,
    current_fingerprint: P,
) -> Vec<(RecipeName, SuppressReason)>
where
    N: Fn(&RecipeName) -> Option<(String, u64)>,
    P: Fn(&RecipeName) -> Option<String>,
{
    plan.buildable
        .iter()
        .filter_map(
            |r| match backoff_verdict(r, guards, now, cfg, &current_nvr, &current_fingerprint) {
                Verdict::Suppressed(reason) => Some((r.clone(), reason)),
                _ => None,
            },
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use repo_layout::pkgs_path;

    fn names(v: &[&str]) -> Vec<RecipeName> {
        v.iter().map(|s| RecipeName::from(*s)).collect()
    }

    #[test]
    fn consumed_dep_does_not_block_a_layered_registry() {
        // `clang` needs `llvm` + `filesystem`, neither of which is a
        // recipe of this registry (they live in a consumed one). Without
        // availability they block; marked available (present downstairs)
        // clang is buildable, matching the sysroot the worker assembles.
        let clang = RecipeName::from("clang");
        let deps = names(&["llvm", "filesystem"]);
        let empty: Vec<RecipeName> = Vec::new();
        let inputs = vec![PlanInput { name: &clang, build_deps: &deps, host_deps: &empty }];

        let blocked = plan_with_available(&inputs, |_| false, |_| false);
        assert_eq!(blocked.blocked, names(&["clang"]));
        assert!(blocked.buildable.is_empty());

        let ok = plan_with_available(&inputs, |_| false, |_| true);
        assert_eq!(ok.buildable, names(&["clang"]));
        assert!(ok.blocked.is_empty());
    }

    #[test]
    fn a_floor_copy_of_a_registry_mate_still_shows_as_waited_on() {
        // jinja2 -> markupsafe, both in this round; the floor holding a
        // markupsafe copy does not unblock jinja2, so the status must
        // name it rather than show an empty wait list.
        let g = Graph::new(&[("markupsafe", &[]), ("jinja2", &["markupsafe"])]);
        let p = plan_with_available(&g.inputs(), |_| false, |_| true);
        assert_eq!(p.blocked, names(&["jinja2"]));
        assert_eq!(p.waiting_on[&RecipeName::from("jinja2")], names(&["markupsafe"]));
    }

    #[test]
    fn pkg_name_present_detects_built_package_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // filesystem is built (a subpkg dir under pkgs/); zlib is not.
        std::fs::create_dir_all(root.join("pkgs/filesystem/data")).unwrap();
        std::fs::create_dir_all(root.join("pkgs/empty")).unwrap(); // dir, no subpkg
        assert!(pkg_name_present(root, "filesystem"));
        assert!(!pkg_name_present(root, "zlib")); // absent
        assert!(!pkg_name_present(root, "empty")); // present dir, no subpkg
        let pc = PkgconfigProvides::default();
        assert!(available_in_consumed(
            &[root.to_path_buf()],
            &pc,
            &RecipeName::from("filesystem")
        ));
        assert!(!available_in_consumed(&[root.to_path_buf()], &pc, &RecipeName::from("zlib")));
    }

    /// A canonical manifest carrying pkgconfig provides plus a file list
    /// large enough that the prefix cut matters. Pins the two things
    /// [`pkgconfig_provides_of`] relies on: that `[deps.*]` precedes
    /// `[[files]]` in canonical order, and that a quoted key (a module name
    /// with a dot) round-trips.
    fn manifest_with_pkgconfig(modules: &[&str]) -> Vec<u8> {
        use pkg_format::*;
        let provides = modules
            .iter()
            .map(|m| (Capability::pkgconfig(*m), ProvideAttrs::default()))
            .collect();
        let m = Manifest {
            package: PackageHeader {
                name: "glib".into(),
                subpkg: "dev".into(),
                version: "2.84.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 1,
            },
            deps: Deps { requires: Default::default(), provides, conflicts: Default::default() },
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            meta: Default::default(),
            license: License { spdx: "MIT".into(), files: vec![] },
            files: (0..64)
                .map(|i| {
                    FileEntry::Directory(DirectoryEntry {
                        path: format!("/usr/include/glib/d{i}"),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                    })
                })
                .collect(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };
        pkg_format::canonical_bytes(&m)
    }

    #[test]
    fn pkgconfig_provides_read_canonical_bytes() {
        let bytes = manifest_with_pkgconfig(&["cairo", "cairo-gobject", "glib-2.0"]);
        assert!(
            std::str::from_utf8(&bytes).unwrap().contains("\n[[files]]\n"),
            "fixture must exercise the prefix cut"
        );
        let mut got = pkgconfig_provides_of(&bytes);
        got.sort();
        assert_eq!(got, vec!["cairo", "cairo-gobject", "glib-2.0"]);
    }

    #[test]
    fn pkgconfig_provides_of_tolerates_a_manifest_with_no_provides() {
        assert!(pkgconfig_provides_of(&manifest_with_pkgconfig(&[])).is_empty());
        assert!(pkgconfig_provides_of(b"not toml at all \x00").is_empty());
        assert!(pkgconfig_provides_of(b"").is_empty());
    }

    #[test]
    fn pkgconfig_dep_resolves_against_the_capability_index_not_a_package_name() {
        // `pkgconfig:glib-2.0` is a capability: no package is named that, so
        // a by-name presence check can never satisfy it and the recipe would
        // block forever. The index is what unblocks it.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join("pkgs/glib/dev/2.84.0/1/x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), manifest_with_pkgconfig(&["glib-2.0"])).unwrap();

        let roots = vec![root.to_path_buf()];
        let pc = PkgconfigProvides::scan(&roots);
        assert!(available_in_consumed(&roots, &pc, &RecipeName::from("pkgconfig:glib-2.0")));
        // A module nobody ships still blocks.
        assert!(!available_in_consumed(&roots, &pc, &RecipeName::from("pkgconfig:gtk4")));
        // And the package name behind it is not itself the dep: `glib` is
        // present by name, `pkgconfig:glib` is not a provided module.
        assert!(available_in_consumed(&roots, &pc, &RecipeName::from("glib")));
        assert!(!available_in_consumed(&roots, &pc, &RecipeName::from("pkgconfig:glib")));
    }

    #[test]
    fn pkgconfig_scan_reads_only_the_head_of_each_pkg_meta() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("pkg-meta");
        let bytes = manifest_with_pkgconfig(&["glib-2.0"]);
        std::fs::write(&meta, &bytes).unwrap();
        let head = read_pkg_meta_head(&meta).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(head, &bytes[..text.find("[[files]]\n").unwrap()]);
        assert_eq!(pkgconfig_provides_of(&head), vec!["glib-2.0"]);
    }

    #[test]
    fn pkgconfig_scan_is_cached_until_the_repo_publishes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let meta = root.join("pkgs/glib/dev/2.84.0/1/x86_64/pkg-meta");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, manifest_with_pkgconfig(&["glib-2.0"])).unwrap();
        let ts = root.join("metadata/timestamp.json");
        std::fs::create_dir_all(ts.parent().unwrap()).unwrap();
        std::fs::write(&ts, b"{}").unwrap();
        let roots = vec![root.to_path_buf()];
        assert!(PkgconfigProvides::scan(&roots).contains("glib-2.0"));

        std::fs::write(&meta, manifest_with_pkgconfig(&["gtk4"])).unwrap();
        let pc = PkgconfigProvides::scan(&roots);
        assert!(pc.contains("glib-2.0") && !pc.contains("gtk4"), "no publish, no re-read");

        let f = std::fs::File::options().write(true).open(&ts).unwrap();
        f.set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(7))
            .unwrap();
        let pc = PkgconfigProvides::scan(&roots);
        assert!(pc.contains("gtk4") && !pc.contains("glib-2.0"), "a publish invalidates");
    }

    #[test]
    fn pkgconfig_scan_without_tuf_metadata_is_never_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let meta = tmp.path().join("pkgs/glib/dev/2.84.0/1/x86_64/pkg-meta");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, manifest_with_pkgconfig(&["glib-2.0"])).unwrap();
        let roots = vec![tmp.path().to_path_buf()];
        assert!(PkgconfigProvides::scan(&roots).contains("glib-2.0"));
        std::fs::write(&meta, manifest_with_pkgconfig(&["gtk4"])).unwrap();
        assert!(PkgconfigProvides::scan(&roots).contains("gtk4"));
    }

    #[test]
    fn pkgconfig_index_is_skipped_when_no_recipe_declares_one() {
        // The scan walks every manifest in the floor chain, so it must not
        // run for the overwhelming majority of registries that declare no
        // `pkgconfig:` build-dep at all.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = root.join("pkgs/glib/dev/2.84.0/1/x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), manifest_with_pkgconfig(&["glib-2.0"])).unwrap();

        let g = Graph::new(&[("bc", &["glib"])]);
        assert_eq!(
            pkgconfig_provides_for(&g.inputs(), root, &[root.to_path_buf()]),
            PkgconfigProvides::default()
        );
        // Declaring one flips the scan on.
        let g = Graph::new(&[("rust-glib-sys", &["pkgconfig:glib-2.0"])]);
        assert!(
            pkgconfig_provides_for(&g.inputs(), root, &[root.to_path_buf()])
                .contains("glib-2.0")
        );
    }

    /// Build a `PlanInput` list from (name, build_deps) pairs; no
    /// host-only deps. Returns owned name vecs the inputs borrow.
    struct Graph {
        names: Vec<RecipeName>,
        deps: Vec<Vec<RecipeName>>,
        host: Vec<Vec<RecipeName>>,
    }
    impl Graph {
        fn new(spec: &[(&str, &[&str])]) -> Self {
            Graph {
                names: spec.iter().map(|(n, _)| RecipeName::from(*n)).collect(),
                deps: spec.iter().map(|(_, d)| names(d)).collect(),
                host: spec.iter().map(|_| Vec::new()).collect(),
            }
        }
        fn inputs(&self) -> Vec<PlanInput<'_>> {
            (0..self.names.len())
                .map(|i| PlanInput {
                    name: &self.names[i],
                    build_deps: &self.deps[i],
                    host_deps: &self.host[i],
                })
                .collect()
        }
    }

    #[test]
    fn nothing_built_only_leaves_are_buildable() {
        // c -> b -> a. With nothing built, only leaf `a` is buildable.
        let g = Graph::new(&[("a", &[]), ("b", &["a"]), ("c", &["b"])]);
        let p = plan(&g.inputs(), |_| false);
        assert_eq!(p.buildable, names(&["a"]));
        assert_eq!(p.blocked, names(&["b", "c"]));
        assert!(p.built.is_empty());
    }

    #[test]
    fn building_a_dep_unblocks_its_consumer() {
        let g = Graph::new(&[("a", &[]), ("b", &["a"]), ("c", &["b"])]);
        let built: BTreeSet<RecipeName> = [RecipeName::from("a")].into_iter().collect();
        let p = plan(&g.inputs(), |n| built.contains(n));
        assert_eq!(p.built, names(&["a"]));
        assert_eq!(p.buildable, names(&["b"]));
        assert_eq!(p.blocked, names(&["c"]));
    }

    #[test]
    fn fully_built_registry_is_a_noop_pass() {
        let g = Graph::new(&[("a", &[]), ("b", &["a"])]);
        let p = plan(&g.inputs(), |_| true);
        assert!(p.buildable.is_empty());
        assert!(p.blocked.is_empty());
        assert_eq!(p.built, names(&["a", "b"]));
    }

    #[test]
    fn host_only_deps_also_gate_buildability() {
        let names_a = names(&["a"]);
        let b = RecipeName::from("b");
        let a = RecipeName::from("a");
        let empty: Vec<RecipeName> = Vec::new();
        let inputs = vec![
            PlanInput { name: &a, build_deps: &empty, host_deps: &empty },
            PlanInput { name: &b, build_deps: &empty, host_deps: &names_a },
        ];
        let p = plan(&inputs, |_| false);
        assert_eq!(p.buildable, names(&["a"]));
        assert_eq!(p.blocked, names(&["b"]));
    }

    #[test]
    fn host_only_cycle_is_broken_by_seed() {
        // libxcrypt host-needs perl (a build tool); perl + util-linux
        // link (need) libxcrypt. The libxcrypt->perl host-only edge
        // closes a cycle, so it is dropped (the stage0 seed perl stands
        // in) and libxcrypt is buildable; perl/util-linux still wait on
        // the hard libxcrypt link dep. This is the bootstrap deadlock
        // the planner must not stall on.
        let filesystem = RecipeName::from("filesystem");
        let libxcrypt = RecipeName::from("libxcrypt");
        let perl = RecipeName::from("perl");
        let util_linux = RecipeName::from("util-linux");
        let empty: Vec<RecipeName> = Vec::new();
        let fs_only = names(&["filesystem"]);
        let fs_and_xcrypt = names(&["filesystem", "libxcrypt"]);
        let perl_host = names(&["perl"]);
        let inputs = vec![
            PlanInput { name: &filesystem, build_deps: &empty, host_deps: &empty },
            PlanInput { name: &libxcrypt, build_deps: &fs_only, host_deps: &perl_host },
            PlanInput { name: &perl, build_deps: &fs_and_xcrypt, host_deps: &empty },
            PlanInput { name: &util_linux, build_deps: &fs_and_xcrypt, host_deps: &empty },
        ];
        let built: BTreeSet<RecipeName> = [RecipeName::from("filesystem")].into_iter().collect();
        let p = plan(&inputs, |n| built.contains(n));
        assert_eq!(p.buildable, names(&["libxcrypt"]));
        assert_eq!(p.blocked, names(&["perl", "util-linux"]));
        // The loop runs through a host-only edge (libxcrypt->perl), which
        // relaxes -- so it must NOT be reported as a deadlock cycle.
        assert!(p.cycles.is_empty());

        // Next pass: libxcrypt landed -> the link consumers unblock.
        let built2: BTreeSet<RecipeName> =
            ["filesystem", "libxcrypt"].iter().map(|s| RecipeName::from(*s)).collect();
        let p2 = plan(&inputs, |n| built2.contains(n));
        assert_eq!(p2.buildable, names(&["perl", "util-linux"]));
        assert!(p2.blocked.is_empty());
    }

    #[test]
    fn needed_dep_cycle_stays_blocked() {
        // A cycle over *needed* (link) deps has no valid order and no
        // seed escape hatch: neither recipe is buildable. The relaxation
        // is host-only; needed deps stay hard so a genuine recipe cycle
        // surfaces as a stall rather than dispatching an unbuildable job.
        let g = Graph::new(&[("a", &["b"]), ("b", &["a"])]);
        let p = plan(&g.inputs(), |_| false);
        assert!(p.buildable.is_empty());
        assert_eq!(p.blocked, names(&["a", "b"]));
        // ... and it is now reported as a cycle rather than a silent stall.
        assert_eq!(p.cycles, vec![names(&["a", "b"])]);
    }

    #[test]
    fn dag_reports_no_cycles() {
        let g = Graph::new(&[("a", &[]), ("b", &["a"]), ("c", &["b"])]);
        let p = plan(&g.inputs(), |_| false);
        assert!(p.cycles.is_empty());
    }

    #[test]
    fn three_node_needed_cycle_reported_once_rotated() {
        // a -> b -> c -> a, all needed edges. One cycle, rotated to its
        // smallest name regardless of the DFS entry point.
        let g = Graph::new(&[("a", &["b"]), ("b", &["c"]), ("c", &["a"])]);
        let p = plan(&g.inputs(), |_| false);
        assert!(p.buildable.is_empty());
        assert_eq!(p.cycles, vec![names(&["a", "b", "c"])]);
    }

    #[test]
    fn cycle_with_a_built_member_is_not_a_deadlock() {
        // a -> b -> a, but b is already built: a's edge to b is satisfied
        // and b has nothing unbuilt to loop back through, so a is
        // buildable and nothing is reported.
        let g = Graph::new(&[("a", &["b"]), ("b", &["a"])]);
        let built: BTreeSet<RecipeName> = [RecipeName::from("b")].into_iter().collect();
        let p = plan(&g.inputs(), |n| built.contains(n));
        assert_eq!(p.buildable, names(&["a"]));
        assert!(p.cycles.is_empty());
    }

    #[test]
    fn host_only_dep_outside_a_cycle_still_gates() {
        // `b` host-needs tool `a`; `a` does not depend back on `b`, so
        // there is a valid order (a then b). The edge is NOT dropped:
        // b waits for a rather than racing ahead on a maybe-absent seed.
        let a = RecipeName::from("a");
        let b = RecipeName::from("b");
        let empty: Vec<RecipeName> = Vec::new();
        let a_needs = names(&["x"]); // a depends on unrelated x, not b
        let x = RecipeName::from("x");
        let a_host = names(&["a"]);
        let inputs = vec![
            PlanInput { name: &x, build_deps: &empty, host_deps: &empty },
            PlanInput { name: &a, build_deps: &a_needs, host_deps: &empty },
            PlanInput { name: &b, build_deps: &empty, host_deps: &a_host },
        ];
        let p = plan(&inputs, |_| false);
        assert_eq!(p.buildable, names(&["x"]));
        assert_eq!(p.blocked, names(&["a", "b"]));
    }

    #[test]
    fn missing_dep_keeps_consumer_blocked() {
        // `b` depends on `ghost`, not present in the input set.
        let g = Graph::new(&[("b", &["ghost"])]);
        let p = plan(&g.inputs(), |_| false);
        assert!(p.buildable.is_empty());
        assert_eq!(p.blocked, names(&["b"]));
    }

    #[test]
    fn built_state_reads_pkgs_path_presence() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert!(!recipe_built_at_nvr(root, "bzip2", "1.0.8", 1, "x86_64"));
        let meta = pkgs_path(root, "bzip2", "bin", "1.0.8", 1, "x86_64").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"name = \"bzip2\"\n").unwrap();
        assert!(recipe_built_at_nvr(root, "bzip2", "1.0.8", 1, "x86_64"));
    }

    #[test]
    fn built_state_accepts_noarch_subpackages() {
        // filesystem ships its main subpackage as noarch; convergence
        // must recognize it as built when the target arch is x86_64,
        // or it re-dispatches the recipe every pass (the loop bug).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let meta = pkgs_path(root, "filesystem", "bin", "0.1.0", 2, "noarch").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        assert!(recipe_built_at_nvr(root, "filesystem", "0.1.0", 2, "x86_64"));
    }

    #[test]
    fn partition_jobs_splits_in_flight_and_latest_failed() {
        let guards = partition_jobs([
            ("a", "1", 1, JobState::Running, None, ""),
            ("b", "1", 1, JobState::Pending, None, ""),
            // c failed, then later succeeded -> not in failure backoff.
            ("c", "1", 1, JobState::Failed, Some("2026-05-26T01:00:00Z"), "fp"),
            ("c", "1", 1, JobState::Succeeded, Some("2026-05-26T02:00:00Z"), "fp"),
            // d succeeded, then later failed -> in backoff at NVR (9.0, 2),
            // fingerprint "fpd", one trailing failure.
            ("d", "9.0", 2, JobState::Succeeded, Some("2026-05-26T01:00:00Z"), "fpd"),
            ("d", "9.0", 2, JobState::Failed, Some("2026-05-26T02:00:00Z"), "fpd"),
            // e was cancelled -> ignored entirely.
            ("e", "1", 1, JobState::Cancelled, Some("2026-05-26T03:00:00Z"), ""),
        ]);
        assert_eq!(
            guards.in_flight,
            ["a", "b"].iter().map(|s| s.to_string()).collect()
        );
        let mut want = BTreeMap::new();
        want.insert("d".to_string(), fg("9.0", 2, "fpd", 1, "2026-05-26T02:00:00Z"));
        assert_eq!(guards.failed, want);
    }

    #[test]
    fn partition_jobs_counts_trailing_consecutive_failures() {
        // succeed, then three failures in a row at the same N-V-R ->
        // consecutive = 3; an earlier success does not count.
        let guards = partition_jobs([
            ("z", "1", 1, JobState::Succeeded, Some("2026-05-26T00:00:00Z"), "f0"),
            ("z", "1", 1, JobState::Failed, Some("2026-05-26T01:00:00Z"), "f1"),
            ("z", "1", 1, JobState::Failed, Some("2026-05-26T02:00:00Z"), "f1"),
            ("z", "1", 1, JobState::Failed, Some("2026-05-26T03:00:00Z"), "f1"),
        ]);
        let g = guards.failed.get("z").expect("z in backoff");
        assert_eq!(g.consecutive, 3);
        assert_eq!(g.last_finished, "2026-05-26T03:00:00Z");
        assert_eq!(g.fingerprint, "f1");
    }

    const TEST_CFG: BackoffCfg = BackoffCfg {
        retry_base_secs: 3600,
        max_auto_retries: 3,
    };

    fn fg(version: &str, release: u64, fingerprint: &str, consecutive: u32, last: &str) -> FailedGuard {
        FailedGuard {
            version: version.to_string(),
            release,
            fingerprint: fingerprint.to_string(),
            consecutive,
            last_finished: last.to_string(),
        }
    }

    /// Current-N-V-R lookup from a static table (owned, matching the
    /// `select_dispatch` closure contract).
    fn nvr_table<'a>(
        pairs: &'a [(&'a str, &'a str, u64)],
    ) -> impl Fn(&RecipeName) -> Option<(String, u64)> + 'a {
        move |r: &RecipeName| {
            pairs
                .iter()
                .find(|(n, _, _)| *n == r.as_str())
                .map(|(_, v, rel)| (v.to_string(), *rel))
        }
    }

    /// Current dep-closure fingerprint lookup from a static table.
    fn fp_table<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&RecipeName) -> Option<String> + 'a {
        move |r: &RecipeName| {
            pairs
                .iter()
                .find(|(n, _)| *n == r.as_str())
                .map(|(_, f)| f.to_string())
        }
    }

    fn unix(rfc3339: &str) -> i64 {
        parse_unix(rfc3339).expect("parse")
    }

    #[test]
    fn select_dispatch_filters_guards_and_caps_budget() {
        let plan = ConvergencePlan {
            buildable: names(&["a", "b", "c", "d"]),
            ..Default::default()
        };
        let mut failed = BTreeMap::new();
        // c failed at its current N-V-R + fingerprint, within the retry
        // window -> suppressed.
        failed.insert("c".to_string(), fg("1.0", 1, "fpc", 1, "2026-05-26T00:00:00Z"));
        let guards = JobGuards {
            in_flight: ["b"].iter().map(|s| s.to_string()).collect(),
            failed,
        };
        let nvr = nvr_table(&[("a", "1.0", 1), ("b", "1.0", 1), ("c", "1.0", 1), ("d", "1.0", 1)]);
        let fp = fp_table(&[("c", "fpc")]);
        // Ten seconds after the failure: well inside the 3600s base.
        let now = unix("2026-05-26T00:00:00Z") + 10;
        // a and d are eligible; budget 1 takes only the first (sorted).
        assert_eq!(select_dispatch(&plan, &guards, 1, now, &TEST_CFG, &nvr, &fp), names(&["a"]));
        assert_eq!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp), names(&["a", "d"]));
        // Zero budget dispatches nothing.
        assert!(select_dispatch(&plan, &guards, 0, now, &TEST_CFG, &nvr, &fp).is_empty());
    }

    #[test]
    fn select_dispatch_retries_failed_recipe_after_release_bump() {
        // c failed at (1.0, 1); the registry now carries (1.0, 2). The
        // failed N-V-R no longer matches, so c is dispatched again.
        let plan = ConvergencePlan {
            buildable: names(&["c"]),
            ..Default::default()
        };
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "fpc", 1, "2026-05-26T00:00:00Z"));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let fp = fp_table(&[("c", "fpc")]);
        let now = unix("2026-05-26T00:00:00Z") + 10;
        // Same N-V-R + fingerprint, inside window -> suppressed.
        let same = nvr_table(&[("c", "1.0", 1)]);
        assert!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &same, &fp).is_empty());
        // Release bumped to 2 -> backoff lifts.
        let bumped = nvr_table(&[("c", "1.0", 2)]);
        assert_eq!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &bumped, &fp), names(&["c"]));
    }

    #[test]
    fn select_dispatch_retries_when_dependency_fingerprint_changes() {
        // The gmp -> gcc case: c failed at (1.0, 1) with dep fingerprint
        // "old"; a dependency has since been rebuilt so the current
        // fingerprint is "new". Same N-V-R, but inputs changed -> retry
        // immediately, even inside the timed-retry window.
        let plan = ConvergencePlan {
            buildable: names(&["c"]),
            ..Default::default()
        };
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "old", 1, "2026-05-26T00:00:00Z"));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let nvr = nvr_table(&[("c", "1.0", 1)]);
        let now = unix("2026-05-26T00:00:00Z") + 10;
        // Fingerprint unchanged -> still suppressed.
        let same_fp = fp_table(&[("c", "old")]);
        assert!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &same_fp).is_empty());
        // Dependency rebuilt -> fingerprint changed -> dispatched.
        let new_fp = fp_table(&[("c", "new")]);
        assert_eq!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &new_fp), names(&["c"]));
    }

    #[test]
    fn select_dispatch_empty_recorded_fingerprint_never_freezes() {
        // A pre-v6 failure (or a build dispatched outside convergence)
        // has an empty recorded fingerprint. Empty never matches a
        // current fingerprint, so the recipe is retried, not frozen.
        let plan = ConvergencePlan { buildable: names(&["c"]), ..Default::default() };
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "", 1, "2026-05-26T00:00:00Z"));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let nvr = nvr_table(&[("c", "1.0", 1)]);
        let fp = fp_table(&[("c", "anything")]);
        let now = unix("2026-05-26T00:00:00Z") + 10;
        assert_eq!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp), names(&["c"]));
    }

    #[test]
    fn select_dispatch_timed_retry_fires_and_widens() {
        let plan = ConvergencePlan { buildable: names(&["c"]), ..Default::default() };
        let nvr = nvr_table(&[("c", "1.0", 1)]);
        let fp = fp_table(&[("c", "fpc")]);
        let t0 = "2026-05-26T00:00:00Z";

        // First failure (consecutive 1): retry due at t0 + base(3600).
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "fpc", 1, t0));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        assert!(select_dispatch(&plan, &guards, 9, unix(t0) + 3599, &TEST_CFG, &nvr, &fp).is_empty());
        assert_eq!(
            select_dispatch(&plan, &guards, 9, unix(t0) + 3600, &TEST_CFG, &nvr, &fp),
            names(&["c"])
        );

        // Second failure (consecutive 2): window doubles to 2*base.
        let mut failed2 = BTreeMap::new();
        failed2.insert("c".to_string(), fg("1.0", 1, "fpc", 2, t0));
        let guards2 = JobGuards { in_flight: BTreeSet::new(), failed: failed2 };
        assert!(select_dispatch(&plan, &guards2, 9, unix(t0) + 7199, &TEST_CFG, &nvr, &fp).is_empty());
        assert_eq!(
            select_dispatch(&plan, &guards2, 9, unix(t0) + 7200, &TEST_CFG, &nvr, &fp),
            names(&["c"])
        );
    }

    #[test]
    fn select_dispatch_exhausts_after_max_retries() {
        // consecutive (4) > max_auto_retries (3): frozen for good, even
        // far in the future. Only a release bump / dep change / operator
        // rebuild gets it moving.
        let plan = ConvergencePlan { buildable: names(&["c"]), ..Default::default() };
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "fpc", 4, "2026-05-26T00:00:00Z"));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let nvr = nvr_table(&[("c", "1.0", 1)]);
        let fp = fp_table(&[("c", "fpc")]);
        let far = unix("2026-05-26T00:00:00Z") + 10_000_000;
        assert!(select_dispatch(&plan, &guards, 9, far, &TEST_CFG, &nvr, &fp).is_empty());
    }

    #[test]
    fn suppressed_recipes_surfaces_reasons() {
        // c: awaiting a timed retry; d: exhausted. Both buildable.
        let plan = ConvergencePlan { buildable: names(&["c", "d"]), ..Default::default() };
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "fpc", 1, "2026-05-26T00:00:00Z"));
        failed.insert("d".to_string(), fg("2.0", 1, "fpd", 5, "2026-05-26T00:00:00Z"));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let nvr = nvr_table(&[("c", "1.0", 1), ("d", "2.0", 1)]);
        let fp = fp_table(&[("c", "fpc"), ("d", "fpd")]);
        let now = unix("2026-05-26T00:00:00Z") + 10;
        let sup = suppressed_recipes(&plan, &guards, now, &TEST_CFG, &nvr, &fp);
        assert_eq!(sup.len(), 2);
        let c = &sup.iter().find(|(r, _)| r.as_str() == "c").unwrap().1;
        assert_eq!(
            *c,
            SuppressReason::AwaitingRetry { retry_at: unix("2026-05-26T00:00:00Z") + 3600, failures: 1 }
        );
        let d = &sup.iter().find(|(r, _)| r.as_str() == "d").unwrap().1;
        assert_eq!(*d, SuppressReason::Exhausted { failures: 5 });
    }

    #[test]
    fn build_dep_closure_is_transitive() {
        // c -> b -> a (each direct dep listed). Closure of c is {a, b}.
        let edges = |r: &RecipeName| match r.as_str() {
            "c" => names(&["b"]),
            "b" => names(&["a"]),
            _ => Vec::new(),
        };
        let cl = build_dep_closure(&RecipeName::from("c"), &edges);
        assert_eq!(cl, [RecipeName::from("a"), RecipeName::from("b")].into_iter().collect());
    }

    #[test]
    fn closure_fingerprint_tracks_pkgmeta_byte_changes() {
        // The crux of the gmp incident: a manifest-only change (same
        // path, different bytes) must move the fingerprint.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let meta = pkgs_path(root, "gmp", "dev", "6.3.0", 2, "noarch").unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"filesystem = \"\"\n").unwrap();

        let closure: BTreeSet<RecipeName> = [RecipeName::from("gmp")].into_iter().collect();
        let nvr = |r: &RecipeName| (r.as_str() == "gmp").then(|| ("6.3.0".to_string(), 2u64));
        let before = closure_fingerprint(&closure, &nvr, root, "x86_64");

        // Same N-V-R, manifest rewritten with new bytes.
        std::fs::write(&meta, b"[deps.requires]\n").unwrap();
        let after = closure_fingerprint(&closure, &nvr, root, "x86_64");
        assert_ne!(before, after, "manifest byte change must move the fingerprint");

        // A dep with no pkg-meta on disk is stable but distinct from a
        // present one.
        let nvr_missing = |r: &RecipeName| (r.as_str() == "gmp").then(|| ("9.9".to_string(), 9u64));
        let missing = closure_fingerprint(&closure, &nvr_missing, root, "x86_64");
        assert_ne!(missing, after);
        assert_eq!(missing, closure_fingerprint(&closure, &nvr_missing, root, "x86_64"));
    }

    fn put_meta(root: &Path, name: &str, subpkg: &str, arch: &str, bytes: &[u8]) -> PathBuf {
        let meta = pkgs_path(root, name, subpkg, "1.0", 1, arch).unwrap();
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, bytes).unwrap();
        meta
    }

    #[test]
    fn built_state_sees_nested_and_escaped_subpackages() {
        let tmp = tempfile::tempdir().unwrap();
        put_meta(tmp.path(), "nm", "lang/en", "noarch", b"x");
        assert!(recipe_built_at_nvr(tmp.path(), "nm", "1.0", 1, "x86_64"));

        let tmp = tempfile::tempdir().unwrap();
        put_meta(tmp.path(), "tool", "x+y", "x86_64", b"x");
        assert!(recipe_built_at_nvr(tmp.path(), "tool", "1.0", 1, "x86_64"));
        assert!(!recipe_built_at_nvr(tmp.path(), "tool", "1.0", 2, "x86_64"));
    }

    #[test]
    fn pkgmeta_lines_hash_nested_and_escaped_subpackages_by_logical_name() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put_meta(root, "nm", "bin", "x86_64", b"a");
        let lang = put_meta(root, "nm", "lang/sr@latin", "noarch", b"b");
        let mut lines = pkgmeta_lines(root, "nm", "1.0", 1, "x86_64");
        lines.sort();
        let subs: Vec<&str> = lines.iter().map(|l| l.split('\0').next().unwrap()).collect();
        assert_eq!(subs, vec!["bin", "lang/sr@latin"]);

        let closure: BTreeSet<RecipeName> = [RecipeName::from("nm")].into_iter().collect();
        let nvr = |_: &RecipeName| Some(("1.0".to_string(), 1u64));
        let before = closure_fingerprint(&closure, &nvr, root, "x86_64");
        std::fs::write(&lang, b"c").unwrap();
        assert_ne!(before, closure_fingerprint(&closure, &nvr, root, "x86_64"));
    }

    #[test]
    fn built_state_is_nvr_and_arch_specific() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // A build at a different release, and one at a different arch.
        for (rel, arch) in [(2u64, "x86_64"), (1, "aarch64")] {
            let m = pkgs_path(root, "bzip2", "bin", "1.0.8", rel, arch).unwrap();
            std::fs::create_dir_all(m.parent().unwrap()).unwrap();
            std::fs::write(&m, b"x").unwrap();
        }
        // Neither matches version 1.0.8 / release 1 / x86_64.
        assert!(!recipe_built_at_nvr(root, "bzip2", "1.0.8", 1, "x86_64"));
    }

    #[test]
    fn parse_unix_round_trips_a_timestamp_and_rejects_garbage() {
        assert_eq!(parse_unix("2024-01-01T00:00:00Z"), Some(1_704_067_200));
        assert_eq!(parse_unix("not-a-timestamp"), None);
    }

    #[test]
    fn backoff_verdict_still_retries_exactly_at_the_failure_cap() {
        // consecutive == max_auto_retries (3) is the last allowed timed
        // retry, not yet exhausted -- the guard is `> max`, not `>= max`.
        let mut failed = BTreeMap::new();
        failed.insert(
            "c".to_string(),
            fg("1.0", 1, "fpc", 3, "2026-05-26T00:00:00Z"),
        );
        let guards = JobGuards {
            in_flight: BTreeSet::new(),
            failed,
        };
        let nvr = nvr_table(&[("c", "1.0", 1)]);
        let fp = fp_table(&[("c", "fpc")]);
        // shift = (3-1).min(20) = 2 -> delay = 3600 * 4 = 14400s; step just
        // past the window so the timed retry is due.
        let now = unix("2026-05-26T00:00:00Z") + 14_400 + 1;
        let v = backoff_verdict(&RecipeName::from("c"), &guards, now, &TEST_CFG, &nvr, &fp);
        assert!(
            matches!(v, Verdict::Ready),
            "consecutive == cap must still get its retry, not be suppressed"
        );
    }

    #[test]
    fn backoff_verdict_huge_retry_base_stays_suppressed() {
        let mut failed = BTreeMap::new();
        failed.insert("c".to_string(), fg("1.0", 1, "fpc", 1, "2026-05-26T00:00:00Z"));
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let nvr = nvr_table(&[("c", "1.0", 1)]);
        let fp = fp_table(&[("c", "fpc")]);
        let cfg = BackoffCfg { retry_base_secs: u64::MAX, max_auto_retries: 3 };
        let now = unix("2026-05-26T00:00:00Z") + 1;
        let v = backoff_verdict(&RecipeName::from("c"), &guards, now, &cfg, &nvr, &fp);
        assert!(matches!(v, Verdict::Suppressed(SuppressReason::AwaitingRetry { .. })));
    }

    /// The buildroot-round case this ordering exists for. `python` links
    /// `zlib`, both are recipes of this registry, and the floor (the
    /// previous round) holds a copy of everything. The floor copy must
    /// NOT satisfy the link edge: if it did, both would be buildable at
    /// once, the name tie-break would put `python` first, and it would
    /// link the stale zlib and need rebuilding next round.
    #[test]
    fn a_floor_copy_does_not_satisfy_a_registry_mate_link_dep() {
        let g = Graph::new(&[("python", &["zlib"]), ("zlib", &[])]);
        let p = plan_with_available(&g.inputs(), |_| false, |_| true);
        assert_eq!(p.buildable, names(&["zlib"]), "zlib must build before its consumer");
        assert_eq!(p.blocked, names(&["python"]));
        // ... and python is rescuable, at the price of one borrowed dep.
        assert_eq!(p.floor_rescuable.len(), 1);
        assert_eq!(p.floor_rescuable[0].name, RecipeName::from("python"));
        assert_eq!(p.floor_rescuable[0].borrowed, names(&["zlib"]));
    }

    /// Buildroot-7.1: systemd host-needs meson, a registry-mate. The 6.4
    /// floor's meson sits in python3.14 site-packages, which the round's
    /// python 3.15 cannot import, so the floor copy must not satisfy the
    /// tool edge -- systemd waits for this round's meson. Blocked only on
    /// a tool, it is still rescuable when the round wedges.
    #[test]
    fn a_floor_copy_does_not_satisfy_a_registry_mate_tool_dep() {
        let meson = RecipeName::from("meson");
        let systemd = RecipeName::from("systemd");
        let host_meson = names(&["meson"]);
        let empty: Vec<RecipeName> = Vec::new();
        let inputs = vec![
            PlanInput { name: &meson, build_deps: &empty, host_deps: &empty },
            PlanInput { name: &systemd, build_deps: &empty, host_deps: &host_meson },
        ];
        let p = plan_with_available(&inputs, |_| false, |_| true);
        assert_eq!(p.buildable, names(&["meson"]));
        assert_eq!(p.blocked, names(&["systemd"]));
        assert_eq!(p.waiting_on[&systemd], names(&["meson"]));
        assert_eq!(p.floor_rescuable.len(), 1);
        assert_eq!(p.floor_rescuable[0].borrowed, names(&["meson"]));
    }

    fn tool_graph() -> (Vec<RecipeName>, Vec<Vec<RecipeName>>, Vec<Vec<RecipeName>>) {
        // markupsafe's pep517 probe injects pip; pip host-needs python.
        let n = names(&["markupsafe", "pip", "python"]);
        (n, vec![vec![], vec![], vec![]], vec![vec![], names(&["python"]), vec![]])
    }

    fn tool_inputs<'a>(
        n: &'a [RecipeName],
        need: &'a [Vec<RecipeName>],
        host: &'a [Vec<RecipeName>],
    ) -> Vec<PlanInput<'a>> {
        (0..n.len())
            .map(|i| PlanInput { name: &n[i], build_deps: &need[i], host_deps: &host[i] })
            .collect()
    }

    /// Buildroot-7.1: markupsafe's probe runs pip, never declared. Before
    /// the round rebuilds python the floor's pip still matches the floor
    /// python it runs under; once python is rebuilt and pip is not, the
    /// floor pip is unusable and markupsafe waits for this round's pip.
    #[test]
    fn a_probe_tool_waits_once_its_own_dep_is_rebuilt() {
        let (n, need, host) = tool_graph();
        let inputs = tool_inputs(&n, &need, &host);
        let mut tools = BTreeMap::new();
        tools.insert(RecipeName::from("markupsafe"), names(&["pip"]));
        let markupsafe = RecipeName::from("markupsafe");
        let built = |b: &'static [&'static str]| move |r: &RecipeName| b.contains(&r.as_str());

        let p = plan_with_tools(&inputs, built(&[]), |_| true, &tools);
        assert!(p.buildable.contains(&markupsafe), "floor pip still matches the floor python");

        let p = plan_with_tools(&inputs, built(&["python"]), |_| true, &tools);
        assert_eq!(p.blocked, names(&["markupsafe"]));
        assert_eq!(p.waiting_on[&markupsafe], names(&["pip"]));
        assert!(p.floor_rescuable.is_empty(), "borrowing the stale floor pip is what fails");

        let p = plan_with_tools(&inputs, built(&["python", "pip"]), |_| true, &tools);
        assert_eq!(p.buildable, names(&["markupsafe"]));
    }

    /// python links bzip2, bzip2 is meson-built, meson host-needs python.
    /// The probe edge must not close that cycle: bzip2 takes the floor
    /// meson (consistent with the floor python), and meson still waits
    /// for this round's python instead of building against the floor's.
    #[test]
    fn a_probe_tool_edge_never_relaxes_a_declared_one() {
        let n = names(&["bzip2", "meson", "python"]);
        let need = vec![vec![], vec![], names(&["bzip2"])];
        let host = vec![vec![], names(&["python"]), vec![]];
        let inputs = tool_inputs(&n, &need, &host);
        let mut tools = BTreeMap::new();
        tools.insert(RecipeName::from("bzip2"), names(&["meson"]));
        let p = plan_with_tools(&inputs, |_| false, |_| true, &tools);
        assert_eq!(p.buildable, names(&["bzip2"]));
        assert_eq!(p.blocked, names(&["meson", "python"]));
        assert_eq!(p.waiting_on[&RecipeName::from("meson")], names(&["python"]));
    }

    fn publish_build(root: &Path, name: &str, version: &str, release: u32, probe: &str) {
        let dir = root.join("pkgs").join(name).join("lib").join(version);
        let dir = dir.join(release.to_string()).join("x86_64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pkg-meta"), "").unwrap();
        let body =
            format!("[buildroot]\nwinning_probe = \"{probe}\"\n\n[recipe]\nname = \"{name}\"\n");
        let sha = hex::encode(Sha256::digest(body.as_bytes()));
        let record = repo_layout::provenance_path(root, &sha).unwrap();
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::write(&record, &body).unwrap();
        let stub = pkg_format::provenance::stub_bytes("b", &format!("sha256:{sha}"));
        std::fs::write(dir.join("provenance.toml"), stub).unwrap();
    }

    #[test]
    fn a_recipe_probe_is_read_from_its_newest_build() {
        let tmp = tempfile::tempdir().unwrap();
        let (round, floor) = (tmp.path().join("round"), tmp.path().join("floor"));
        publish_build(&floor, "jinja2", "3.1.6", 9, "setuptools");
        publish_build(&floor, "jinja2", "3.1.6", 10, "pep517");
        publish_build(&floor, "jinja2", "3.1.10", 1, "make");
        assert_eq!(newest_build_probe(&floor, "jinja2").as_deref(), Some("make"));
        let roots = [round.clone(), floor.clone()];
        assert_eq!(recipe_probe(&roots, "jinja2").as_deref(), Some("make"));
        publish_build(&round, "jinja2", "3.1.6", 13, "pep517");
        let probe = recipe_probe(&roots, "jinja2");
        assert_eq!(probe.as_deref(), Some("pep517"), "the round's own build wins");
        assert_eq!(recipe_probe(&roots, "absent"), None);
    }

    /// A tool from a consumed registry is never built here, so its floor
    /// copy satisfies the edge; waiting would be a deadlock.
    #[test]
    fn a_consumed_tool_dep_relaxes_to_the_floor() {
        let b = RecipeName::from("b");
        let host_a = names(&["a"]);
        let empty: Vec<RecipeName> = Vec::new();
        let inputs = vec![PlanInput { name: &b, build_deps: &empty, host_deps: &host_a }];
        let p = plan_with_available(&inputs, |_| false, |_| true);
        assert_eq!(p.buildable, names(&["b"]));
        assert!(p.blocked.is_empty());
    }

    #[test]
    fn dep_recipe_reduces_a_coordinate_to_its_recipe() {
        let r = |s: &str| dep_recipe(&RecipeName::from(s)).as_str().to_string();
        assert_eq!(r("iso-codes/lang/fr"), "iso-codes");
        assert_eq!(r("dbus/config"), "dbus");
        assert_eq!(r("zlib"), "zlib");
        assert_eq!(r("pkgconfig:glib-2.0"), "pkgconfig:glib-2.0");
    }

    /// ki18n host_only = ["iso-codes/lang/fr"]: iso-codes is a built
    /// registry-mate absent from every floor repo. Kept whole, the
    /// coordinate matched no recipe and ki18n sat blocked forever.
    #[test]
    fn a_coordinate_on_a_built_registry_mate_unblocks() {
        let iso = RecipeName::from("iso-codes");
        let ki18n = RecipeName::from("ki18n");
        let empty: Vec<RecipeName> = Vec::new();
        let host = recipe_deps(&names(&["iso-codes/lang/fr"]));
        let needed = recipe_deps(&names(&["iso-codes/dev"]));
        let inputs = vec![
            PlanInput { name: &iso, build_deps: &empty, host_deps: &empty },
            PlanInput { name: &ki18n, build_deps: &needed, host_deps: &host },
        ];
        let p = plan_with_available(&inputs, |n| *n == iso, |_| false);
        assert_eq!(p.buildable, names(&["ki18n"]));
        assert!(p.blocked.is_empty());
    }

    /// A dep with no floor copy is not rescuable at any price -- there is
    /// nothing to fall back to.
    #[test]
    fn a_dep_with_no_floor_copy_is_not_rescuable() {
        let g = Graph::new(&[("python", &["zlib"]), ("zlib", &[])]);
        let p = plan_with_available(&g.inputs(), |_| false, |_| false);
        assert_eq!(p.blocked, names(&["python"]));
        assert!(p.floor_rescuable.is_empty());
    }

    /// Dispatch order is by how much work waits behind a recipe, not by
    /// name. `zlib` is last alphabetically and gates a three-deep stack;
    /// `aaa` is first alphabetically and gates nothing. zlib goes first.
    #[test]
    fn dispatch_order_puts_the_tallest_dependent_stack_first() {
        let g = Graph::new(&[
            ("aaa", &[]),
            ("zlib", &[]),
            ("python", &["zlib"]),
            ("meson", &["python"]),
        ]);
        let p = plan_with_available(&g.inputs(), |_| false, |_| false);
        assert_eq!(p.buildable, names(&["zlib", "aaa"]), "tall pole before the leaf");
    }

    /// Two recipes gating nothing sort by name -- the tie-break keeps a
    /// pass deterministic.
    #[test]
    fn equal_height_recipes_fall_back_to_name_order() {
        let g = Graph::new(&[("b", &[]), ("a", &[]), ("c", &[])]);
        let p = plan_with_available(&g.inputs(), |_| false, |_| false);
        assert_eq!(p.buildable, names(&["a", "b", "c"]));
    }

    /// Rescue ranks by how much each borrower lies: `one` takes a single
    /// dep from the floor, `two` takes a pair, so `one` is offered first.
    #[test]
    fn rescue_is_ranked_by_how_much_it_borrows() {
        // x and y are mutually cyclic with one/two so nothing is buildable.
        let g = Graph::new(&[
            ("x", &["two"]),
            ("y", &["two"]),
            ("one", &["x"]),
            ("two", &["one", "y"]),
        ]);
        let p = plan_with_available(&g.inputs(), |_| false, |_| true);
        assert!(p.buildable.is_empty(), "a pure link cycle has no buildable member");
        let ranked: Vec<(&str, usize)> = p
            .floor_rescuable
            .iter()
            .map(|c| (c.name.as_str(), c.borrowed.len()))
            .collect();
        assert_eq!(ranked.first().map(|(_, n)| *n), Some(1), "cheapest lie first");
        assert!(ranked.windows(2).all(|w| w[0].1 <= w[1].1), "ranked ascending: {ranked:?}");
    }

    /// A wedged round dispatches exactly one rescue -- the cheapest --
    /// rather than lying wholesale, then re-plans.
    #[test]
    fn a_wedged_round_dispatches_one_cheapest_rescue() {
        let plan = ConvergencePlan {
            buildable: Vec::new(),
            floor_rescuable: vec![
                FloorRescue { name: RecipeName::from("cheap"), borrowed: names(&["z"]) },
                FloorRescue { name: RecipeName::from("dear"), borrowed: names(&["y", "z"]) },
            ],
            ..Default::default()
        };
        let guards = JobGuards { in_flight: BTreeSet::new(), failed: BTreeMap::new() };
        let nvr = nvr_table(&[("cheap", "1.0", 1), ("dear", "1.0", 1)]);
        let fp = fp_table(&[]);
        let now = unix("2026-05-26T00:00:00Z");
        assert_eq!(
            select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp),
            names(&["cheap"]),
            "one rescue at a time, even with budget to spare"
        );
    }

    /// Rescue is held while anything real is still running: an in-flight
    /// build may land the very dep the blocked set is waiting on.
    #[test]
    fn rescue_is_held_while_a_build_is_in_flight() {
        let plan = ConvergencePlan {
            buildable: Vec::new(),
            floor_rescuable: vec![FloorRescue {
                name: RecipeName::from("cheap"),
                borrowed: names(&["z"]),
            }],
            ..Default::default()
        };
        let guards = JobGuards {
            in_flight: ["zlib"].iter().map(|s| s.to_string()).collect(),
            failed: BTreeMap::new(),
        };
        let nvr = nvr_table(&[("cheap", "1.0", 1)]);
        let fp = fp_table(&[]);
        let now = unix("2026-05-26T00:00:00Z");
        assert!(select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp).is_empty());
    }

    /// Rescue is held while a buildable recipe is merely awaiting its
    /// timed retry -- waiting still makes progress, and waiting is
    /// cheaper than a stale build. Once that failure is exhausted the
    /// wait is pointless and the rescue goes out.
    #[test]
    fn rescue_waits_for_a_pending_retry_but_not_an_exhausted_one() {
        let mut failed = BTreeMap::new();
        failed.insert("zlib".to_string(), fg("1.0", 1, "fpz", 1, "2026-05-26T00:00:00Z"));
        let plan = ConvergencePlan {
            buildable: names(&["zlib"]),
            floor_rescuable: vec![FloorRescue {
                name: RecipeName::from("python"),
                borrowed: names(&["zlib"]),
            }],
            ..Default::default()
        };
        let guards = JobGuards { in_flight: BTreeSet::new(), failed };
        let nvr = nvr_table(&[("zlib", "1.0", 1), ("python", "1.0", 1)]);
        let fp = fp_table(&[("zlib", "fpz")]);
        let now = unix("2026-05-26T00:00:00Z") + 10;
        assert!(
            select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp).is_empty(),
            "a retry is coming -- wait for it rather than build stale"
        );

        // Same shape, but zlib's failures are past the cap: no retry is
        // coming, so the round would stall forever without the rescue.
        let mut exhausted = BTreeMap::new();
        exhausted.insert(
            "zlib".to_string(),
            fg("1.0", 1, "fpz", TEST_CFG.max_auto_retries + 1, "2026-05-26T00:00:00Z"),
        );
        let guards = JobGuards { in_flight: BTreeSet::new(), failed: exhausted };
        assert_eq!(
            select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp),
            names(&["python"]),
            "nothing left to wait for -- rescue keeps the round alive"
        );
    }

    /// Rescue never preempts real work: with something genuinely ready,
    /// the rescue set is not touched.
    #[test]
    fn rescue_never_preempts_a_ready_recipe() {
        let plan = ConvergencePlan {
            buildable: names(&["zlib"]),
            floor_rescuable: vec![FloorRescue {
                name: RecipeName::from("python"),
                borrowed: names(&["zlib"]),
            }],
            ..Default::default()
        };
        let guards = JobGuards { in_flight: BTreeSet::new(), failed: BTreeMap::new() };
        let nvr = nvr_table(&[("zlib", "1.0", 1), ("python", "1.0", 1)]);
        let fp = fp_table(&[]);
        let now = unix("2026-05-26T00:00:00Z");
        assert_eq!(
            select_dispatch(&plan, &guards, 9, now, &TEST_CFG, &nvr, &fp),
            names(&["zlib"])
        );
    }
}
