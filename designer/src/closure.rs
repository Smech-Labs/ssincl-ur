//! Closure-spec parsing + journal application.
//!
//! A **closure spec** is `data/designer/closures/<name>/closure.toml`:
//! the named goal designer commits to ("build everything in gnome").
//! The on-disk TOML carries the intent; this module parses it and
//! turns it into a `closures` row plus N `targets` rows in the
//! journal.
//!
//! Today seeds become flat `targets` rows at `topo_rank = 0`. A real
//! topological planner that walks `build_deps.needed` to expand the
//! transitive closure lands in a follow-up; the journal schema
//! supports it now (the planner only needs to fill `topo_rank`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::decision::RegistryStack;
use crate::error::Error;
use crate::id::{ClosureId, TargetId};
use crate::journal::Journal;
use crate::layout::DataDirs;
use crate::model::{BlockKind, ClosureState, SuggestionConfidence, SuggestionSource, TargetState};
use crate::rows::{NewBlock, NewClosure, NewSeedSuggestion, NewTarget, Target};

/// The on-disk TOML shape. Free-form `description` and `base_stage`
/// are advisory metadata for the operator + future planner; designer
/// doesn't act on them yet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClosureSpec {
    pub closure: ClosureHeader,
    #[serde(default, rename = "seeds")]
    pub seeds: Vec<ClosureSeed>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClosureHeader {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub base_stage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClosureSeed {
    pub name: String,
    pub upstream: String,
    /// Optional absolute path to a pre-existing recipe directory.
    /// When present, designer dispatches that recipe as-is; when
    /// absent, designer opens a `dep_inference_uncertain` block
    /// asking the operator for a recipe. Eventually designer
    /// generates recipes itself and this field becomes
    /// "operator override".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_path: Option<String>,
}

impl ClosureSpec {
    /// Find the seed with this name. Used by the runner to map a
    /// `targets` row back to its seed (which carries the optional
    /// `recipe_path`).
    pub fn find_seed(&self, name: &str) -> Option<&ClosureSeed> {
        self.seeds.iter().find(|s| s.name == name)
    }

    /// Parse `closure.toml` from disk.
    pub fn parse(path: &Path) -> Result<Self, Error> {
        let bytes = std::fs::read(path)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::ConfigInvalid {
            field: "closure.toml",
            reason: format!("{} is not UTF-8", path.display()),
        })?;
        Self::parse_str(text).map_err(|e| match e {
            Error::TomlParse { source, .. } => Error::TomlParse {
                path: path.to_path_buf(),
                source,
            },
            other => other,
        })
    }

    /// Parse from an in-memory string. Used by both `parse()` and
    /// tests so the validation path is the same.
    pub fn parse_str(text: &str) -> Result<Self, Error> {
        let spec: ClosureSpec = toml::from_str(text).map_err(|source| Error::TomlParse {
            // parse_str doesn't have a path; the caller wrapping us
            // overrides this in `parse()`.
            path: std::path::PathBuf::new(),
            source,
        })?;
        spec.validate()?;
        Ok(spec)
    }

    /// Shape checks beyond what TOML deserialisation guarantees.
    pub fn validate(&self) -> Result<(), Error> {
        if self.closure.name.is_empty() {
            return Err(Error::ConfigInvalid {
                field: "closure.name",
                reason: "must not be empty".into(),
            });
        }
        if !is_valid_name(&self.closure.name) {
            return Err(Error::ConfigInvalid {
                field: "closure.name",
                reason: format!(
                    "{:?} must match [a-z0-9][a-z0-9._-]*",
                    self.closure.name
                ),
            });
        }
        if self.seeds.is_empty() {
            return Err(Error::ConfigInvalid {
                field: "seeds",
                reason: "at least one seed is required".into(),
            });
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for seed in &self.seeds {
            if seed.name.is_empty() {
                return Err(Error::ConfigInvalid {
                    field: "seed.name",
                    reason: "must not be empty".into(),
                });
            }
            // A seed name becomes a target name, which is joined into
            // filesystem paths verbatim (canonical recipes/<name>, the
            // per-closure store, license/manifest scan dirs). Constrain
            // it to the same path-safe charset as the closure name so a
            // name like "../x" can never escape those roots. The closure
            // name is checked above; its members must be held to the
            // same bar.
            if !is_valid_name(&seed.name) {
                return Err(Error::ConfigInvalid {
                    field: "seed.name",
                    reason: format!(
                        "{:?} must match [a-z0-9][a-z0-9._-]*",
                        seed.name
                    ),
                });
            }
            if seed.upstream.is_empty() {
                return Err(Error::ConfigInvalid {
                    field: "seed.upstream",
                    reason: format!("seed {:?} has empty upstream", seed.name),
                });
            }
            if !seen.insert(seed.name.as_str()) {
                return Err(Error::ConfigInvalid {
                    field: "seed.name",
                    reason: format!("duplicate seed {:?}", seed.name),
                });
            }
        }
        Ok(())
    }
}

/// Reject names that would be awkward -- or unsafe -- in a path or in a
/// CLI argument. Used for both the closure name and every seed (target)
/// name, since both are joined into filesystem paths verbatim.
fn is_valid_name(s: &str) -> bool {
    let mut chars = s.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Hard guard: a closure seed or operator-submitted candidate must
/// point at a recipe OUTSIDE the data root. A path inside
/// `UR_DATA_ROOT` means the "candidate" is, or aliases, a recipe in
/// the canonical tree (`data/recipes/.../recipes/<name>`), so designer
/// would dispatch and reconcile the canonical recipe in place instead of
/// an isolated copy -- exactly the footgun that let an unreviewed in-tree
/// edit get treated as a build candidate and auto-advanced. There is no
/// exemption (no "just a test / verify closure"): every closure is real.
/// Canonicalizing prefix test. Both sides are resolved first so a
/// symlinked data root (or a `..` in either path) cannot make an inside
/// path read as outside.
fn path_within(path: &Path, root: &Path) -> bool {
    let p = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let r = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    p.starts_with(r)
}

pub fn reject_recipe_path_in_data_root(recipe_path: &str, data_root: &Path) -> Result<(), Error> {
    let root = data_root
        .canonicalize()
        .unwrap_or_else(|_| data_root.to_path_buf());
    let candidate = Path::new(recipe_path);
    let candidate_abs = candidate
        .canonicalize()
        .unwrap_or_else(|_| candidate.to_path_buf());
    if candidate_abs.starts_with(&root) {
        return Err(Error::ConfigInvalid {
            field: "seed.recipe_path",
            reason: format!(
                "recipe path {recipe_path:?} is inside the data root {}; a closure seed or \
                 submitted candidate must point at a recipe OUTSIDE UR_DATA_ROOT -- \
                 designer works on an isolated copy, never the canonical tree in place",
                root.display()
            ),
        });
    }
    Ok(())
}

/// Apply a parsed spec to the journal: insert one `closures` row +
/// one `targets` row per seed (at `topo_rank = 0`). Refuses if a
/// closure with this name already exists; the operator should
/// abandon-and-recreate explicitly to avoid silent overwrites. Every
/// seed `recipe_path` is hard-checked to be outside `data_root`.
pub fn load_to_journal(
    journal: &Journal,
    spec: &ClosureSpec,
    spec_path: &Path,
    data_root: &Path,
    stack: Option<&RegistryStack<'_>>,
) -> Result<ClosureId, Error> {
    spec.validate()?;
    for seed in &spec.seeds {
        if let Some(rp) = seed.recipe_path.as_deref() {
            reject_recipe_path_in_data_root(rp, data_root)?;
        }
    }
    if journal.closure_by_name(&spec.closure.name)?.is_some() {
        return Err(Error::ConfigInvalid {
            field: "closure.name",
            reason: format!(
                "closure {:?} already exists; abandon it first to recreate",
                spec.closure.name
            ),
        });
    }
    let closure_id = journal.insert_closure(&NewClosure {
        name: spec.closure.name.clone(),
        spec_path: spec_path.to_string_lossy().into_owned(),
    })?;
    for seed in &spec.seeds {
        journal.insert_target(&NewTarget {
            closure_id: closure_id.clone(),
            name: seed.name.clone(),
            upstream: seed.upstream.clone(),
            topo_rank: 0,
            recipe_path: seed.recipe_path.clone(),
        })?;
        // Auto-seed every recipe build_dep as a ClosureExpand
        // suggestion. The operator decides via designer-mcp's
        // suggestion_accept which of those names actually belong
        // in this closure (vs already covered by stage0 etc).
        // Best-effort: a missing or malformed recipe.toml skips
        // the scan without unwinding the load.
        if let Some(recipe_dir) = seed.recipe_path.as_deref() {
            let _ = seed_build_deps_from_recipe(
                journal,
                &closure_id,
                Path::new(recipe_dir),
                &seed.name,
                stack,
            );
        }
    }
    let _ = replan_closure_ranks(journal, &closure_id);
    Ok(closure_id)
}

/// A closure's targets ranked over their `needed` build edges, plus any
/// dependency cycles found. `ranks` maps target name -> layer index
/// (0 = no in-closure needed deps); a name missing from `ranks` sits in
/// or behind a cycle. `cycles` lists each needed-edge cycle (rotated to
/// its smallest name) -- the deadlocks a closure can neither order nor
/// converge.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TopoPlan {
    pub ranks: BTreeMap<String, i64>,
    pub cycles: Vec<Vec<String>>,
}

/// Topologically rank `names` over the `needed` edges `deps_of` returns,
/// restricted to edges between members of `names` (a dep resolved from a
/// lower registry is not an in-closure ordering edge). Kahn layering
/// gives each orderable node its layer index; nodes still unplaced when
/// the frontier empties are in cycles, extracted by DFS. Pure and
/// deterministic: identical input yields identical output.
pub fn topo_plan<F>(names: &BTreeSet<String>, deps_of: &F) -> TopoPlan
where
    F: Fn(&str) -> Vec<String>,
{
    let deps: BTreeMap<&str, BTreeSet<String>> = names
        .iter()
        .map(|n| {
            let d = deps_of(n)
                .into_iter()
                .filter(|x| x != n && names.contains(x))
                .collect();
            (n.as_str(), d)
        })
        .collect();

    let mut ranks: BTreeMap<String, i64> = BTreeMap::new();
    let mut placed: BTreeSet<&str> = BTreeSet::new();
    let mut layer = 0i64;
    loop {
        let frontier: Vec<&str> = deps
            .iter()
            .filter(|(n, d)| !placed.contains(**n) && d.iter().all(|x| placed.contains(x.as_str())))
            .map(|(n, _)| *n)
            .collect();
        if frontier.is_empty() {
            break;
        }
        for n in frontier {
            ranks.insert(n.to_string(), layer);
            placed.insert(n);
        }
        layer += 1;
    }

    let unplaced: BTreeSet<&str> = deps.keys().copied().filter(|n| !placed.contains(n)).collect();
    let cycles = find_dep_cycles(&unplaced, &deps);
    TopoPlan { ranks, cycles }
}

/// DFS cycle extraction over the `needed` subgraph restricted to
/// `nodes`, following `deps` (node -> its in-set needed deps). Each
/// back edge yields a cycle; results are rotated to their smallest name
/// and deduplicated for stable output.
fn find_dep_cycles(
    nodes: &BTreeSet<&str>,
    deps: &BTreeMap<&str, BTreeSet<String>>,
) -> Vec<Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Gray,
        Black,
    }
    fn walk<'a>(
        node: &'a str,
        nodes: &BTreeSet<&'a str>,
        deps: &BTreeMap<&'a str, BTreeSet<String>>,
        color: &mut BTreeMap<&'a str, Color>,
        path: &mut Vec<&'a str>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        color.insert(node, Color::Gray);
        path.push(node);
        if let Some(ds) = deps.get(node) {
            for d in ds {
                let ds = d.as_str();
                if !nodes.contains(ds) {
                    continue;
                }
                let Some((&key, _)) = deps.get_key_value(ds) else {
                    continue;
                };
                match color.get(ds) {
                    None => walk(key, nodes, deps, color, path, cycles),
                    Some(Color::Gray) => {
                        if let Some(pos) = path.iter().position(|n| *n == ds) {
                            cycles.push(path[pos..].iter().map(|s| s.to_string()).collect());
                        }
                    }
                    Some(Color::Black) => {}
                }
            }
        }
        path.pop();
        color.insert(node, Color::Black);
    }

    let mut color: BTreeMap<&str, Color> = BTreeMap::new();
    let mut path: Vec<&str> = Vec::new();
    let mut cycles: Vec<Vec<String>> = Vec::new();
    for &n in nodes {
        if !color.contains_key(n) {
            walk(n, nodes, deps, &mut color, &mut path, &mut cycles);
        }
    }

    let mut norm: BTreeSet<Vec<String>> = BTreeSet::new();
    for c in cycles {
        let Some(min) = (0..c.len()).min_by(|&a, &b| c[a].cmp(&c[b])) else {
            continue;
        };
        norm.insert(c[min..].iter().chain(c[..min].iter()).cloned().collect());
    }
    norm.into_iter().collect()
}

/// Read a target's `[build_deps].needed` off its recipe.toml. A target
/// with no recipe path, or an unreadable/unparseable recipe, contributes
/// no edges (best-effort, same direction as the seed-expansion parse).
fn recipe_needed(recipe_path: Option<&str>) -> Vec<String> {
    let Some(dir) = recipe_path else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(Path::new(dir).join("recipe.toml")) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
        return Vec::new();
    };
    doc.get("build_deps")
        .and_then(|b| b.get("needed"))
        .and_then(|n| n.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Re-rank a closure's non-abandoned targets over their `needed` edges
/// and write each `topo_rank`. Any needed-dep cycle among the targets is
/// surfaced as a `DepCycle` block on every member (idempotent -- a member
/// already carrying an open `DepCycle` is left alone), so a deadlock
/// announces itself instead of the closure silently never converging.
/// Returns the cycles found. Best-effort per target-recipe read.
pub fn replan_closure_ranks(
    journal: &Journal,
    closure_id: &ClosureId,
) -> Result<Vec<Vec<String>>, Error> {
    let targets: Vec<Target> = journal
        .all_targets_in_closure(closure_id)?
        .into_iter()
        .filter(|t| !matches!(t.state, TargetState::Abandoned))
        .collect();
    let names: BTreeSet<String> = targets.iter().map(|t| t.name.clone()).collect();
    let deps: BTreeMap<String, Vec<String>> = targets
        .iter()
        .map(|t| (t.name.clone(), recipe_needed(t.recipe_path.as_deref())))
        .collect();

    let plan = topo_plan(&names, &|n: &str| deps.get(n).cloned().unwrap_or_default());

    for t in &targets {
        let rank = plan.ranks.get(&t.name).copied().unwrap_or(0);
        if t.topo_rank != rank {
            journal.set_target_topo_rank(&t.id, rank)?;
        }
    }

    let by_name: BTreeMap<&str, &Target> = targets.iter().map(|t| (t.name.as_str(), t)).collect();
    for cycle in &plan.cycles {
        let rendered = {
            let mut c: Vec<&str> = cycle.iter().map(|s| s.as_str()).collect();
            if let Some(first) = c.first().copied() {
                c.push(first);
            }
            c.join(" -> ")
        };
        for name in cycle {
            let Some(t) = by_name.get(name.as_str()) else {
                continue;
            };
            if journal.has_open_block_of_kind(&t.id, BlockKind::DepCycle)? {
                continue;
            }
            journal.open_block(&NewBlock {
                target_id: Some(t.id.clone()),
                closure_id: None,
                kind: BlockKind::DepCycle,
                summary: format!("dependency cycle: {rendered}"),
                detail: format!(
                    "this target is in a needed-dep cycle ({rendered}); no build order exists -- break the loop (make an edge host_only, or split a library out) before the closure can converge"
                ),
                attempts_ladder: "[]".into(),
                waiting_for_target_id: None,
            })?;
        }
    }
    Ok(plan.cycles)
}

/// Read `recipe_dir/recipe.toml`, parse its `[build_deps].needed`,
/// and emit a `ClosureExpand` suggestion for each dep that isn't
/// already a target in this closure and isn't already a pending
/// suggestion. Returns the number of new suggestions emitted.
///
/// Used by `load_to_journal` and the operator-facing `add-seed`
/// path so an operator can see the full transitive surface a
/// recipe wants without having to read recipe.toml by hand.
///
/// When `stack` is `Some`, a dep already published across the registry
/// stack the closure resolves to -- its target registry plus the floor
/// chain the dispatcher topology reports -- is skipped: it is already
/// built and available, so seeding it would be noise. `None` disables
/// the registry filter (the within-closure dedup still applies) -- the
/// shape tests and any caller without resolved config use.
pub fn seed_build_deps_from_recipe(
    journal: &Journal,
    closure_id: &ClosureId,
    recipe_dir: &Path,
    parent_target_name: &str,
    stack: Option<&RegistryStack<'_>>,
) -> Result<u32, Error> {
    let provided = match stack {
        Some(stack) => registry_provided_names(journal, closure_id, stack),
        None => HashSet::new(),
    };
    let recipe_path = recipe_dir.join("recipe.toml");
    let bytes = match std::fs::read(&recipe_path) {
        Ok(b) => b,
        Err(_) => return Ok(0),
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => return Ok(0),
    };
    let doc: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(_) => return Ok(0),
    };
    let Some(needed) = doc
        .get("build_deps")
        .and_then(|bd| bd.get("needed"))
        .and_then(|n| n.as_array())
    else {
        return Ok(0);
    };
    let mut emitted: u32 = 0;
    for entry in needed {
        let Some(dep) = entry.as_str() else { continue };
        if dep.is_empty() {
            continue;
        }
        if provided.contains(dep) {
            continue;
        }
        if journal.target_name_exists_in_closure(closure_id, dep)? {
            continue;
        }
        if journal.pending_suggestion_exists_in_closure(closure_id, dep)? {
            continue;
        }
        journal.insert_suggestion(&NewSeedSuggestion {
            name: dep.to_string(),
            detail: format!(
                "auto-seeded from {parent_target_name}'s recipe build_deps.needed"
            ),
            source_kind: SuggestionSource::ClosureExpand,
            source_attempt_id: None,
            confidence: SuggestionConfidence::High,
            version: None,
            closure_id: Some(closure_id.clone()),
            derived_from_rule_id: None,
        })?;
        emitted += 1;
    }
    Ok(emitted)
}

/// Names already published across the registry stack the closure
/// resolves to. A build_dep in this set is already built and
/// registered, so emitting a `ClosureExpand` suggestion for it is
/// noise.
///
/// The stack is the closure's own target registry plus its transitive
/// floor chain, read from the dispatcher topology -- the same substrate
/// the build resolves against. A `common` closure floors on Base, so a
/// base-registered dep (pcre2, zlib, expat) is filtered rather than
/// re-suggested to the operator once per closure. Presence is a union,
/// so floor precedence/shadowing does not affect this filter.
///
/// Best-effort: an unresolvable closure, a missing default, an
/// unreachable dispatcher, or an unreadable `registry.toml` yields less
/// filtering rather than suppressing every suggestion. Without a
/// topology the stack degrades to the target registry alone.
fn registry_provided_names(
    journal: &Journal,
    closure_id: &ClosureId,
    stack: &RegistryStack<'_>,
) -> HashSet<String> {
    let registry = journal
        .get_closure(closure_id)
        .ok()
        .flatten()
        .and_then(|c| c.registry);
    let mut names = HashSet::new();
    for root in stack.recipe_roots(registry.as_deref()) {
        if let Ok(Some(found)) =
            crate::reconcile::read_registered_recipe_names(&root.join("registry.toml"))
        {
            names.extend(found);
        }
    }
    names
}

/// What [`import_registry_tree`] did.
#[derive(Debug)]
pub struct ImportOutcome {
    pub closure_id: ClosureId,
    pub closure_name: String,
    /// The synthesized `closure.toml` written under `data/designer/`.
    pub spec_path: PathBuf,
    /// Recipes filed as `Pending` targets.
    pub recipes: usize,
    /// `ClosureExpand` suggestions emitted for build_deps not already
    /// in the imported set.
    pub suggestions: u32,
    /// Recipes whose release was bumped past a canonical-registry entry
    /// (the rest got release 1 as new packages).
    pub release_bumped: usize,
    /// True when the closure was resumed to `Active` at the end.
    pub activated: bool,
}

/// Import an exported registry tree -- a directory holding
/// `registry.toml` plus a `recipes/<pkg>/recipe.toml` layout, e.g. an
/// untarred `make export` slice -- as a fresh closure.
///
/// Each registered recipe is cloned into a designer-owned candidate
/// dir with `[recipe].release` stamped so the rebuild lands a distinct
/// N-V-R: if the package is already in the canonical registry
/// (`canonical_root/recipes/<name>/recipe.toml`) the release is one
/// past that promoted release (superseding the built artifact);
/// otherwise it is 1 (a new package). The source tree is never
/// mutated -- designer owns the release bump in its own data dir.
///
/// The closure is filed in `Paused` state first, then every recipe
/// becomes a `Pending` target pointing at its candidate. Filing while
/// paused keeps the runner from claiming a half-loaded closure
/// (`pick_next_target` only sees `Active` closures). Once every target
/// exists, build_deps are scanned -- in a second pass, so a dep
/// already present in the import doesn't surface as a spurious
/// suggestion -- and, when `activate`, the closure flips to `Active`
/// so a resident designer picks it up.
///
/// Validation is front-loaded: a missing `registry.toml`, an empty
/// listing, a duplicate or traversing recipe path, any registered path
/// lacking a `recipe.toml`, or a clash on the closure name aborts
/// before the journal is touched.
pub fn import_registry_tree(
    journal: &Journal,
    dirs: &DataDirs,
    tree_dir: &Path,
    canonical_root: Option<&Path>,
    closure_name: &str,
    note: Option<&str>,
    activate: bool,
    stack: Option<&RegistryStack<'_>>,
) -> Result<ImportOutcome, Error> {
    if !is_valid_name(closure_name) {
        return Err(Error::ConfigInvalid {
            field: "closure.name",
            reason: format!("{closure_name:?} must match [a-z0-9][a-z0-9._-]*"),
        });
    }
    let tree = tree_dir.canonicalize().map_err(|e| Error::ConfigInvalid {
        field: "tree-dir",
        reason: format!("{}: {e}", tree_dir.display()),
    })?;
    if !tree.is_dir() {
        return Err(Error::ConfigInvalid {
            field: "tree-dir",
            reason: format!("{} is not a directory", tree.display()),
        });
    }

    let registry_path = tree.join("registry.toml");
    let rel_paths = parse_registry_recipe_paths(&registry_path)?;
    if rel_paths.is_empty() {
        return Err(Error::ConfigInvalid {
            field: "registry.toml",
            reason: format!("{} lists no [[recipe]] entries", registry_path.display()),
        });
    }

    // Resolve + validate every recipe before mutating the journal.
    let mut sources: Vec<(String, PathBuf)> = Vec::with_capacity(rel_paths.len());
    let mut seen: HashSet<String> = HashSet::new();
    let mut missing: Vec<String> = Vec::new();
    for rel in &rel_paths {
        let rel_p = Path::new(rel);
        if rel_p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
        {
            return Err(Error::ConfigInvalid {
                field: "registry.toml",
                reason: format!("recipe path {rel:?} escapes the tree"),
            });
        }
        let name = rel_p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            return Err(Error::ConfigInvalid {
                field: "registry.toml",
                reason: format!("recipe path {rel:?} has no final component"),
            });
        }
        if !seen.insert(name.clone()) {
            return Err(Error::ConfigInvalid {
                field: "registry.toml",
                reason: format!("duplicate recipe name {name:?}"),
            });
        }
        let recipe_dir = tree.join(rel_p);
        if !recipe_dir.join("recipe.toml").is_file() {
            missing.push(rel.clone());
            continue;
        }
        sources.push((name, recipe_dir));
    }
    if !missing.is_empty() {
        return Err(Error::ConfigInvalid {
            field: "registry.toml",
            reason: format!(
                "{} registered path(s) have no recipe.toml: {}",
                missing.len(),
                missing.join(", ")
            ),
        });
    }
    if journal.closure_by_name(closure_name)?.is_some() {
        return Err(Error::ConfigInvalid {
            field: "closure.name",
            reason: format!("closure {closure_name:?} already exists; abandon it first to recreate"),
        });
    }

    // Clone each recipe into a candidate with the release stamped per
    // the canonical-registry rule. All disk work (and any malformed-
    // recipe error) happens here, before the journal is touched.
    let mut prepared: Vec<(String, PathBuf, u32)> = Vec::with_capacity(sources.len());
    let mut release_bumped = 0usize;
    for (name, src_dir) in &sources {
        let release = match canonical_recipe_release(canonical_root, name)? {
            Some(r) => {
                release_bumped += 1;
                (r.max(0) + 1) as u32
            }
            None => 1,
        };
        let candidate =
            crate::recipe_gen::clone_recipe_with_release(dirs, name, src_dir, release)?;
        prepared.push((name.clone(), candidate, release));
    }

    // Persist a synthesized closure.toml for the record -- seeds point
    // at the durable import source (provenance); the runner builds the
    // candidate recorded on each target row, not this file.
    let spec = ClosureSpec {
        closure: ClosureHeader {
            name: closure_name.to_string(),
            description: note.unwrap_or("").to_string(),
            base_stage: String::new(),
        },
        seeds: sources
            .iter()
            .map(|(name, src_dir)| ClosureSeed {
                name: name.clone(),
                upstream: format!("intree:{name}"),
                recipe_path: Some(src_dir.display().to_string()),
            })
            .collect(),
    };
    let spec_path = dirs.closures.join(closure_name).join("closure.toml");
    write_spec_file(&spec_path, &spec)?;

    let closure_id = journal.insert_closure_with_state(
        &NewClosure {
            name: closure_name.to_string(),
            spec_path: spec_path.to_string_lossy().into_owned(),
        },
        ClosureState::Paused,
        note,
        None,
    )?;
    for (name, candidate, _release) in &prepared {
        journal.insert_target(&NewTarget {
            closure_id: closure_id.clone(),
            name: name.clone(),
            upstream: format!("intree:{name}"),
            topo_rank: 0,
            recipe_path: Some(candidate.display().to_string()),
        })?;
    }
    let mut suggestions = 0u32;
    for (name, candidate, _release) in &prepared {
        suggestions +=
            seed_build_deps_from_recipe(journal, &closure_id, candidate, name, stack)?;
    }
    if activate {
        journal.set_closure_state(
            closure_name,
            ClosureState::Active,
            &[ClosureState::Paused],
            None,
        )?;
    }

    let _ = replan_closure_ranks(journal, &closure_id);

    Ok(ImportOutcome {
        closure_id,
        closure_name: closure_name.to_string(),
        spec_path,
        recipes: prepared.len(),
        suggestions,
        release_bumped,
        activated: activate,
    })
}

/// The `[recipe].release` of
/// `<canonical_root>/recipes/<name>/recipe.toml`, or `None` when the
/// package is not in the canonical registry (no root configured, or no
/// recipe.toml on disk). A present-but-malformed canonical recipe is a
/// hard error, not a silent "absent".
fn canonical_recipe_release(
    canonical_root: Option<&Path>,
    name: &str,
) -> Result<Option<i64>, Error> {
    let Some(root) = canonical_root else {
        return Ok(None);
    };
    let recipe_dir = root.join("recipes").join(name);
    if !recipe_dir.join("recipe.toml").is_file() {
        return Ok(None);
    }
    let (_, _, release) = recipe_nvr(&recipe_dir)?;
    Ok(Some(release))
}

/// Parse the `path` field of every `[[recipe]]` in a `registry.toml`,
/// preserving the raw path strings (unlike
/// [`crate::reconcile::read_registered_recipe_names`], which strips
/// the `recipes/` prefix). A missing file or a `[[recipe]]` without a
/// string `path` is an error -- the import refuses to silently drop a
/// recipe.
fn parse_registry_recipe_paths(registry: &Path) -> Result<Vec<String>, Error> {
    let text = std::fs::read_to_string(registry).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::ConfigInvalid {
                field: "registry.toml",
                reason: format!(
                    "{} not found (is this an exported registry tree?)",
                    registry.display()
                ),
            }
        } else {
            Error::from(e)
        }
    })?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "registry.toml",
        reason: format!("parse {}: {e}", registry.display()),
    })?;
    let Some(arr) = doc.get("recipe").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let path = entry
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::ConfigInvalid {
                field: "registry.toml",
                reason: format!(
                    "a [[recipe]] entry in {} has no string `path`",
                    registry.display()
                ),
            })?;
        out.push(path.to_string());
    }
    Ok(out)
}

/// Serialize a [`ClosureSpec`] to `path` via tmp + rename.
fn write_spec_file(path: &Path, spec: &ClosureSpec) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = toml::to_string(spec).map_err(|e| Error::ConfigInvalid {
        field: "closure.toml",
        reason: format!("serialize {}: {e}", path.display()),
    })?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read a recipe's `[build_deps].needed` names. Best-effort: a missing
/// or unparseable recipe yields an empty list (the same lenient stance
/// [`seed_build_deps_from_recipe`] takes).
pub(crate) fn read_build_deps_needed(recipe_dir: &Path) -> Vec<String> {
    let recipe_path = recipe_dir.join("recipe.toml");
    let Ok(bytes) = std::fs::read(&recipe_path) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let Some(needed) = doc
        .get("build_deps")
        .and_then(|bd| bd.get("needed"))
        .and_then(|n| n.as_array())
    else {
        return Vec::new();
    };
    needed
        .iter()
        .filter_map(|e| e.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn read_build_deps_host_only(recipe_dir: &Path) -> Vec<String> {
    let recipe_path = recipe_dir.join("recipe.toml");
    let Ok(bytes) = std::fs::read(&recipe_path) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let Some(host_only) = doc
        .get("build_deps")
        .and_then(|bd| bd.get("host_only"))
        .and_then(|n| n.as_array())
    else {
        return Vec::new();
    };
    host_only
        .iter()
        .filter_map(|e| e.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// What an abandon cascade did to a closure's other members.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CascadeOutcome {
    /// Proposed (un-reviewed) dependents reset to Pending to rebuild.
    pub reopened: Vec<String>,
    /// Staged (`Accepted`) dependents whose acceptance was taken back
    /// and which were then reopened to rebuild. Distinguished from
    /// `reopened` because a human decision was undone, which the
    /// operator needs told about.
    pub reverted: Vec<String>,
    /// Promoted (human-approved) dependents that build-dep'd the
    /// abandoned member -- surfaced as possibly stale, state untouched.
    pub stale_promoted: Vec<String>,
}

/// Whether a dispositioned dependent's own consumers are contaminated
/// in turn, and so whether [`walk_dropped_option_dependents`] keeps
/// going past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Propagation {
    /// Its build was invalidated -- reopened, or un-staged and held.
    /// Whatever consumed it consumed bytes that are about to change,
    /// even when the rebuild lands on the same N-V-R.
    Broke,
    /// Left as it stood: a promoted member we only surface, or a state
    /// with no current build to invalidate. Nothing flows past it,
    /// because we broke nothing here.
    Left,
}

/// Visit every member whose build transitively consumed `dropped_name`,
/// breadth-first over the closure's reverse build-dep graph, and let
/// `visit` disposition each one. Contamination is transitive: a member
/// that consumed a member we just invalidated consumed bytes that are
/// about to change, so the walk continues wherever `visit` reports
/// [`Propagation::Broke`] and stops wherever it reports `Left`.
///
/// Costs one recipe read per closure member -- the same I/O a
/// direct-only pass did, because the graph is built once and the walk
/// itself is in memory. Depth is free; only the resulting rebuilds
/// cost anything, and those are the point.
///
/// Cycle-safe (bootstrap build-dep graphs have them): each member is
/// visited at most once. Edges are `[build_deps].needed` only, not
/// `host_only` -- widening to build tools would fan out to most of the
/// closure on every drop, which is a different decision than this one.
pub(crate) fn walk_dropped_option_dependents(
    journal: &Journal,
    closure_id: &ClosureId,
    dropped_name: &str,
    mut visit: impl FnMut(&Target) -> Result<Propagation, Error>,
) -> Result<(), Error> {
    let targets = journal.all_targets_in_closure(closure_id)?;
    let needs: Vec<Vec<String>> = targets
        .iter()
        .map(|t| {
            t.recipe_path
                .as_deref()
                .map(|rp| read_build_deps_needed(Path::new(rp)))
                .unwrap_or_default()
        })
        .collect();
    let mut consumers: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, deps) in needs.iter().enumerate() {
        for d in deps {
            consumers.entry(d.as_str()).or_default().push(i);
        }
    }
    let mut seen: HashSet<&str> = HashSet::from([dropped_name]);
    let mut frontier: Vec<&str> = vec![dropped_name];
    while let Some(name) = frontier.pop() {
        for &i in consumers.get(name).map(Vec::as_slice).unwrap_or_default() {
            let t = &targets[i];
            if !seen.insert(t.name.as_str()) {
                continue;
            }
            if visit(t)? == Propagation::Broke {
                frontier.push(t.name.as_str());
            }
        }
    }
    Ok(())
}

/// Cascade an abandonment to the closure members that consumed the
/// abandoned package, directly or through another member. A Proposed
/// dependent is `reopen_target`ed (back to Pending, its pending
/// proposal superseded) so it rebuilds against the now-changed closure
/// -- designer iterating in its own working area. The runner rebuilds
/// the requeued set in `topo_rank` order, so a consumer reopened
/// alongside its provider still builds after it.
///
/// A Promoted dependent is left alone and merely reported: it already
/// passed human review and lives in the canonical tree, so
/// auto-reopening it would second-guess a human gate; a human decides.
/// The walk stops there for the same reason -- we changed nothing, so
/// nothing downstream of it was invalidated by us. Other states
/// (Pending/Building/Blocked) need nothing and likewise end the walk.
pub fn cascade_abandoned_dependents(
    journal: &Journal,
    closure_id: &ClosureId,
    abandoned_name: &str,
) -> Result<CascadeOutcome, Error> {
    let mut out = CascadeOutcome::default();
    walk_dropped_option_dependents(journal, closure_id, abandoned_name, |t| {
        let Some(rp) = t.recipe_path.as_deref() else {
            return Ok(Propagation::Left);
        };
        match t.state {
            TargetState::Proposed => {
                journal.reopen_target(&t.id, rp, "system:reopen")?;
                out.reopened.push(t.name.clone());
                Ok(Propagation::Broke)
            }
            // A staged dependent is one flush away from canonical, so
            // it must not be left holding a dependency on a dropped
            // option. Revert the acceptance rather than abandoning it:
            // reverting keeps it rebuildable, and the reopen below puts
            // it back in the build queue. See
            // docs/design/staged-promotion.md.
            TargetState::Accepted => {
                journal.revert_acceptance(
                    &t.id,
                    "system:cascade",
                    Some(&format!("built against dropped option {abandoned_name}")),
                )?;
                journal.reopen_target(&t.id, rp, "system:reopen")?;
                out.reverted.push(t.name.clone());
                Ok(Propagation::Broke)
            }
            TargetState::Promoted => {
                out.stale_promoted.push(t.name.clone());
                Ok(Propagation::Left)
            }
            _ => Ok(Propagation::Left),
        }
    })?;
    Ok(out)
}

/// Outcome of [`redo_into_closure`]: the materialized candidate dir
/// plus the journal row it was filed as.
pub struct RedoOutcome {
    pub closure_id: ClosureId,
    pub target_id: TargetId,
    pub candidate_dir: PathBuf,
    /// `Some(release)` when the candidate's `[recipe].release` was
    /// bumped, `None` when `bump_release` was false.
    pub bumped: Option<u32>,
    /// True when an existing same-name target was reopened rather than
    /// a fresh row inserted.
    pub reopened: bool,
    /// The reopened target's state before reopening (`None` on insert).
    pub prior_state: Option<String>,
    pub build_deps_seeded: u32,
}

/// Operator-supplied human-facing metadata applied to the cloned
/// candidate (the `redo --description` / `--homepage` /
/// `--summary-file` flags and the MCP `redo` tool's matching
/// arguments). `None` fields leave the recipe's existing values
/// untouched. All three are end-user text ("what does this package
/// do"); see docs/design/recipes.md L10/L11 for the content
/// contract.
#[derive(Debug, Clone, Default)]
pub struct RedoMeta {
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub summary: Option<String>,
}

/// Clone a canonical recipe into a fresh candidate (release bumped by
/// default) and file it as a target in `closure_name`, creating the
/// closure if absent. If a same-name target already exists in the
/// closure -- including a terminal `promoted` one -- it is reopened
/// against the new candidate rather than inserted (which would collide
/// on the `(closure_id, name)` unique key). A closure that had gone
/// terminal (`abandoned` / `completed`) and/or been reaped is revived to
/// `active` here, since filing a fresh candidate is an edit. This is the
/// journal half of `designer redo`; both the CLI and the `redo` MCP tool
/// call it so the two paths stay byte-for-byte identical.
#[allow(clippy::too_many_arguments)]
pub fn redo_into_closure(
    dirs: &DataDirs,
    journal: &Journal,
    closure_name: &str,
    name: &str,
    src_recipe_dir: &Path,
    upstream: Option<&str>,
    bump_release: bool,
    meta: &RedoMeta,
    attribution: &crate::model::Attribution,
    stack: Option<&RegistryStack<'_>>,
) -> Result<RedoOutcome, Error> {
    let (candidate_dir, bumped) =
        crate::recipe_gen::redo_from_recipe(dirs, name, src_recipe_dir, bump_release)?;
    crate::recipe_gen::set_candidate_meta(
        &candidate_dir,
        meta.description.as_deref(),
        meta.homepage.as_deref(),
        meta.summary.as_deref(),
    )?;

    let closure_id = journal
        .closure_by_name(closure_name)?
        .ok_or_else(|| Error::ClosureNotFound { name: closure_name.to_string() })?
        .id;

    // Filing a fresh candidate is an edit: resurrect a closure that was
    // driven terminal and/or reaped so the runner works it again. Reaping
    // is a disk-reclamation marker, not a tombstone -- re-editing a recipe
    // brings the closure back to `active`.
    journal.revive_closure(closure_name)?;

    let recipe_path_str = candidate_dir.display().to_string();
    let upstream_for_row = upstream
        .map(str::to_string)
        .unwrap_or_else(|| format!("(redo of {})", src_recipe_dir.display()));

    let (target_id, reopened, prior_state) =
        match journal.target_by_name_in_closure(&closure_id, name)? {
            Some(t) => {
                let prior = t.state.as_str().to_string();
                let rerow = journal.reopen_target(&t.id, &recipe_path_str, "system:reopen")?;
                (rerow.id, true, Some(prior))
            }
            None => {
                let id = journal.insert_target(&NewTarget {
                    closure_id: closure_id.clone(),
                    name: name.to_string(),
                    upstream: upstream_for_row,
                    topo_rank: 0,
                    recipe_path: Some(recipe_path_str.clone()),
                })?;
                (id, false, None)
            }
        };

    // Attribute the target to its submitter and the fact behind it;
    // inserts and reopens both land here so a watcher bump of a
    // promoted target re-attributes it. Operator/no-cause is the column
    // default, so a redundant set is cheap.
    journal.set_target_attribution(&target_id, attribution)?;

    let build_deps_seeded = seed_build_deps_from_recipe(
        journal,
        &closure_id,
        Path::new(&recipe_path_str),
        name,
        stack,
    )
    .unwrap_or(0);

    let _ = replan_closure_ranks(journal, &closure_id);

    Ok(RedoOutcome {
        closure_id,
        target_id,
        candidate_dir,
        bumped,
        reopened,
        prior_state,
        build_deps_seeded,
    })
}

/// Outcome of [`submit_candidate_into_closure`].
pub struct SubmitOutcome {
    pub closure_id: ClosureId,
    pub target_id: TargetId,
    /// The candidate dir filed against the target: the fresh clone
    /// on a real submission, the target's existing recipe_path on a
    /// dedup.
    pub candidate_dir: PathBuf,
    /// True when the closure already held a same-name target whose
    /// current candidate has the same version+release: nothing was
    /// cloned or reopened, the existing target is the answer.
    pub deduped: bool,
    pub reopened: bool,
    pub prior_state: Option<String>,
    pub build_deps_seeded: u32,
}

/// `[recipe]` name/version/release of the recipe.toml in `dir`.
/// Crate-visible: reconcile compares candidate vs canonical NVR.
pub(crate) fn recipe_nvr(dir: &Path) -> Result<(String, String, i64), Error> {
    let path = dir.join("recipe.toml");
    let text = std::fs::read_to_string(&path)?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| Error::ConfigInvalid {
        field: "recipe.toml",
        reason: format!("parse {}: {e}", path.display()),
    })?;
    let recipe = doc
        .get("recipe")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| Error::ConfigInvalid {
            field: "recipe.toml [recipe]",
            reason: format!("[recipe] in {} is missing or not a table", path.display()),
        })?;
    let field = |key: &'static str| {
        recipe
            .get(key)
            .and_then(toml::Value::as_str)
            .map(str::to_string)
            .ok_or(Error::ConfigInvalid {
                field: "recipe.toml [recipe]",
                reason: format!(
                    "[recipe].{key} in {} is missing or not a string",
                    path.display()
                ),
            })
    };
    let release = recipe
        .get("release")
        .and_then(toml::Value::as_integer)
        .ok_or_else(|| Error::ConfigInvalid {
            field: "recipe.toml [recipe].release",
            reason: format!(
                "[recipe].release in {} is missing or not an integer",
                path.display()
            ),
        })?;
    Ok((field("name")?, field("version")?, release))
}

/// File an externally-produced candidate recipe dir (e.g. an
/// upstream-watcher version bump) as a target in `closure_name`.
///
/// The submitted dir is cloned into a designer-owned candidate via
/// [`redo_into_closure`] with no release bump -- the producer
/// already stamped the version/release it wants built. Designer-side
/// idempotency: when the closure already holds a same-name target
/// whose current candidate carries the same version+release, the
/// submission is a no-op returning that target (`deduped = true`),
/// so a producer that re-submits after losing its own state never
/// stacks duplicate work or resets an in-flight target.
pub fn submit_candidate_into_closure(
    dirs: &DataDirs,
    journal: &Journal,
    closure_name: &str,
    name: &str,
    src_recipe_dir: &Path,
    upstream: &str,
    attribution: &crate::model::Attribution,
    stack: Option<&RegistryStack<'_>>,
) -> Result<SubmitOutcome, Error> {
    // A submitted candidate is externally produced -- it must live outside
    // the data root, never inside the canonical tree. (redo, which clones a
    // canonical recipe into a fresh candidate, is a separate path.)
    //
    // Designer's own candidate staging area is the one exemption. A stub
    // that the web new-recipe flow just wrote to candidates/<name>/<ulid>/
    // is by construction a fresh isolated copy, not an alias of any
    // canonical recipe -- the same reasoning that exempts
    // redo_into_closure, which writes to that very directory.
    if !path_within(src_recipe_dir, &dirs.candidates) {
        reject_recipe_path_in_data_root(&src_recipe_dir.to_string_lossy(), &dirs.root)?;
    }
    let (recipe_name, version, release) = recipe_nvr(src_recipe_dir)?;
    if recipe_name != name {
        return Err(Error::ConfigInvalid {
            field: "recipe.toml [recipe].name",
            reason: format!(
                "candidate at {} is named {recipe_name:?}, submitted as {name:?}",
                src_recipe_dir.display()
            ),
        });
    }

    if let Some(closure) = journal.closure_by_name(closure_name)? {
        if let Some(target) = journal.target_by_name_in_closure(&closure.id, name)? {
            if let Some(existing_dir) = target.recipe_path.as_deref() {
                if let Ok((_, v, r)) = recipe_nvr(Path::new(existing_dir)) {
                    if v == version && r == release {
                        return Ok(SubmitOutcome {
                            closure_id: closure.id,
                            target_id: target.id,
                            candidate_dir: PathBuf::from(existing_dir),
                            deduped: true,
                            reopened: false,
                            prior_state: Some(target.state.as_str().to_string()),
                            build_deps_seeded: 0,
                        });
                    }
                }
            }
        }
    }

    let outcome = redo_into_closure(
        dirs,
        journal,
        closure_name,
        name,
        src_recipe_dir,
        Some(upstream),
        false,
        &RedoMeta::default(),
        attribution,
        stack,
    )?;
    Ok(SubmitOutcome {
        closure_id: outcome.closure_id,
        target_id: outcome.target_id,
        candidate_dir: outcome.candidate_dir,
        deduped: false,
        reopened: outcome.reopened,
        prior_state: outcome.prior_state,
        build_deps_seeded: outcome.build_deps_seeded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TargetState;
    use tempfile::tempdir;

    const GNOME_TOML: &str = r#"
[closure]
name        = "gnome"
description = "Full GNOME desktop"
base_stage  = "stage1"

[[seeds]]
name     = "gnome-shell"
upstream = "https://download.gnome.org/gnome-shell.tar.xz"

[[seeds]]
name     = "mutter"
upstream = "https://download.gnome.org/mutter.tar.xz"
"#;

    /// Lay out `<root>/recipes/dev/` with a `registry.toml` listing
    /// `recipes/<name>` for each name and a real recipe.toml per dir
    /// (version "1", release 1). `extra_unbacked` are listed in the
    /// registry but get NO dir.
    fn make_registry_tree(root: &Path, recipes: &[(&str, &[&str])], extra_unbacked: &[&str]) -> PathBuf {
        let tree = root.join("recipes/dev");
        std::fs::create_dir_all(tree.join("recipes")).unwrap();
        let mut reg = String::from("[registry]\nname = \"t\"\n");
        for (name, needed) in recipes {
            let dir = tree.join("recipes").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let mut body = format!("[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = 1\n");
            if !needed.is_empty() {
                let list = needed
                    .iter()
                    .map(|d| format!("\"{d}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                body.push_str(&format!("\n[build_deps]\nneeded = [{list}]\n"));
            }
            std::fs::write(dir.join("recipe.toml"), body).unwrap();
            reg.push_str(&format!("\n[[recipe]]\npath = \"recipes/{name}\"\n"));
        }
        for name in extra_unbacked {
            reg.push_str(&format!("\n[[recipe]]\npath = \"recipes/{name}\"\n"));
        }
        std::fs::write(tree.join("registry.toml"), reg).unwrap();
        tree
    }

    /// A canonical registry holding `<name>` at the given release.
    fn make_canonical(root: &Path, recipes: &[(&str, i64)]) -> PathBuf {
        let canon = root.join("canonical");
        for (name, release) in recipes {
            let dir = canon.join("recipes").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("recipe.toml"),
                format!("[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = {release}\n"),
            )
            .unwrap();
        }
        canon
    }

    /// `[recipe].release` of the recipe.toml in `dir`.
    fn release_of(dir: &Path) -> i64 {
        recipe_nvr(dir).unwrap().2
    }

    fn nameset(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn topo_plan_ranks_a_dag_by_layer() {
        let names = nameset(&["a", "b", "c"]);
        let deps = |n: &str| match n {
            "b" => vec!["a".to_string()],
            "c" => vec!["b".to_string()],
            _ => vec![],
        };
        let p = topo_plan(&names, &deps);
        assert_eq!(p.ranks.get("a"), Some(&0));
        assert_eq!(p.ranks.get("b"), Some(&1));
        assert_eq!(p.ranks.get("c"), Some(&2));
        assert!(p.cycles.is_empty());
    }

    #[test]
    fn topo_plan_flags_a_needed_cycle_and_leaves_it_unranked() {
        let names = nameset(&["util-linux", "systemd"]);
        let deps = |n: &str| match n {
            "util-linux" => vec!["systemd".to_string()],
            "systemd" => vec!["util-linux".to_string()],
            _ => vec![],
        };
        let p = topo_plan(&names, &deps);
        assert_eq!(p.cycles, vec![vec!["systemd".to_string(), "util-linux".to_string()]]);
        assert!(p.ranks.is_empty(), "cyclic nodes get no rank");
    }

    #[test]
    fn topo_plan_ignores_deps_outside_the_closure() {
        // `a` needs zlib, which is not a target here (resolved from a
        // lower registry) -> no in-closure edge, so `a` ranks at 0.
        let names = nameset(&["a"]);
        let deps = |_n: &str| vec!["zlib".to_string()];
        let p = topo_plan(&names, &deps);
        assert_eq!(p.ranks.get("a"), Some(&0));
        assert!(p.cycles.is_empty());
    }

    #[test]
    fn import_ranks_the_dag_and_opens_dep_cycle_blocks() {
        let tmp = tempdir().unwrap();
        // b -> a is a clean DAG; x <-> y is a needed cycle.
        let tree = make_registry_tree(
            tmp.path(),
            &[("a", &[]), ("b", &["a"]), ("x", &["y"]), ("y", &["x"])],
            &[],
        );
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let out =
            import_registry_tree(&j, &dirs, &tree, None, "imp", None, true, None).unwrap();

        let targets = j.all_targets_in_closure(&out.closure_id).unwrap();
        let t = |n: &str| targets.iter().find(|t| t.name == n).unwrap();
        // DAG ranked by layer.
        assert_eq!(t("a").topo_rank, 0);
        assert_eq!(t("b").topo_rank, 1);
        // Cycle members each carry an open DepCycle block.
        assert!(j.has_open_block_of_kind(&t("x").id, BlockKind::DepCycle).unwrap());
        assert!(j.has_open_block_of_kind(&t("y").id, BlockKind::DepCycle).unwrap());
        // The clean DAG members do not.
        assert!(!j.has_open_block_of_kind(&t("a").id, BlockKind::DepCycle).unwrap());
    }

    #[test]
    fn replan_is_idempotent_and_does_not_pile_cycle_blocks() {
        let tmp = tempdir().unwrap();
        let tree = make_registry_tree(tmp.path(), &[("x", &["y"]), ("y", &["x"])], &[]);
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let out =
            import_registry_tree(&j, &dirs, &tree, None, "imp", None, true, None).unwrap();
        // Import already replanned once; a second explicit pass must not
        // open a duplicate DepCycle block.
        replan_closure_ranks(&j, &out.closure_id).unwrap();
        let x = j
            .all_targets_in_closure(&out.closure_id)
            .unwrap()
            .into_iter()
            .find(|t| t.name == "x")
            .unwrap();
        let open = j.count("blocks").unwrap();
        // 2 cycle members -> exactly 2 blocks, not 4.
        assert_eq!(open, 2);
        assert!(j.has_open_block_of_kind(&x.id, BlockKind::DepCycle).unwrap());
    }

    #[test]
    fn import_registry_tree_activates_and_files_targets() {
        let tmp = tempdir().unwrap();
        let tree = make_registry_tree(tmp.path(), &[("acl", &[]), ("attr", &[])], &[]);
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();

        let out = import_registry_tree(&j, &dirs, &tree, None, "import-x", Some("an import"), true, None)
            .unwrap();
        assert_eq!(out.recipes, 2);
        assert_eq!(out.release_bumped, 0);
        assert!(out.activated);

        let closure = j.get_closure(&out.closure_id).unwrap().unwrap();
        assert_eq!(closure.state, ClosureState::Active);
        assert_eq!(closure.spec_path, out.spec_path.to_string_lossy());
        assert!(out.spec_path.is_file(), "closure.toml not written");

        let pending = j
            .list_targets_by_state(&out.closure_id, TargetState::Pending)
            .unwrap();
        assert_eq!(pending.len(), 2);
        for t in &pending {
            assert_eq!(t.topo_rank, 0);
            assert_eq!(t.upstream, format!("intree:{}", t.name));
            // recipe_path is a designer-owned candidate, not the source.
            let rp = t.recipe_path.as_deref().unwrap();
            assert!(rp.contains(&format!("candidates/{}", t.name)), "{rp}");
            let cand = Path::new(rp);
            assert!(cand.join("recipe.toml").is_file());
            // No canonical registry -> fresh package at release 1.
            assert_eq!(release_of(cand), 1);
        }
    }

    #[test]
    fn import_registry_tree_bumps_release_past_canonical() {
        let tmp = tempdir().unwrap();
        // acl is already in the canonical registry at release 4; attr is
        // not. Import should stamp acl release 5, attr release 1.
        let tree = make_registry_tree(tmp.path(), &[("acl", &[]), ("attr", &[])], &[]);
        let canon = make_canonical(tmp.path(), &[("acl", 4)]);
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();

        let out =
            import_registry_tree(&j, &dirs, &tree, Some(&canon), "rel-x", None, true, None).unwrap();
        assert_eq!(out.release_bumped, 1);

        let by_name = |n: &str| {
            let t = j
                .target_by_name_in_closure(&out.closure_id, n)
                .unwrap()
                .unwrap();
            release_of(Path::new(t.recipe_path.as_deref().unwrap()))
        };
        assert_eq!(by_name("acl"), 5, "acl should bump past canonical release 4");
        assert_eq!(by_name("attr"), 1, "attr is new -> release 1");
        // The source tree is never mutated.
        assert_eq!(release_of(&tree.join("recipes/acl")), 1);
    }

    #[test]
    fn import_registry_tree_paused_leaves_runner_blind() {
        let tmp = tempdir().unwrap();
        let tree = make_registry_tree(tmp.path(), &[("acl", &[])], &[]);
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let out = import_registry_tree(&j, &dirs, &tree, None, "paused-x", None, false, None).unwrap();
        assert!(!out.activated);
        let closure = j.get_closure(&out.closure_id).unwrap().unwrap();
        assert_eq!(closure.state, ClosureState::Paused);
    }

    #[test]
    fn import_registry_tree_seeds_only_absent_build_deps() {
        let tmp = tempdir().unwrap();
        // acl needs attr (in the set) and libfoo (absent). Only libfoo
        // should surface as a suggestion.
        let tree = make_registry_tree(
            tmp.path(),
            &[("acl", &["attr", "libfoo"]), ("attr", &[])],
            &[],
        );
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let out = import_registry_tree(&j, &dirs, &tree, None, "deps-x", None, true, None).unwrap();
        assert_eq!(out.suggestions, 1);
        assert!(j
            .pending_suggestion_exists_in_closure(&out.closure_id, "libfoo")
            .unwrap());
        assert!(!j
            .pending_suggestion_exists_in_closure(&out.closure_id, "attr")
            .unwrap());
    }

    #[test]
    fn import_registry_tree_rejects_unbacked_path() {
        let tmp = tempdir().unwrap();
        let tree = make_registry_tree(tmp.path(), &[("acl", &[])], &["ghost"]);
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let err = import_registry_tree(&j, &dirs, &tree, None, "x", None, true, None).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("ghost") && msg.contains("recipe.toml"), "{msg}");
        // Nothing was filed.
        assert!(j.closure_by_name("x").unwrap().is_none());
    }

    #[test]
    fn import_registry_tree_refuses_duplicate_closure() {
        let tmp = tempdir().unwrap();
        let tree = make_registry_tree(tmp.path(), &[("acl", &[])], &[]);
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        import_registry_tree(&j, &dirs, &tree, None, "dup", None, false, None).unwrap();
        let err =
            import_registry_tree(&j, &dirs, &tree, None, "dup", None, false, None).unwrap_err();
        assert!(format!("{err}").contains("already exists"));
    }

    #[test]
    fn import_registry_tree_missing_registry_is_error() {
        let tmp = tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("empty")).unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let err = import_registry_tree(&j, &dirs, &tmp.path().join("empty"), None, "x", None, true, None)
            .unwrap_err();
        assert!(format!("{err}").contains("registry.toml"));
    }

    #[test]
    fn import_registry_tree_rejects_traversing_path() {
        let tmp = tempdir().unwrap();
        let tree = tmp.path().join("recipes/dev");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(
            tree.join("registry.toml"),
            "[registry]\nname = \"t\"\n\n[[recipe]]\npath = \"../escape\"\n",
        )
        .unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let err = import_registry_tree(&j, &dirs, &tree, None, "x", None, true, None).unwrap_err();
        assert!(format!("{err}").contains("escapes"));
    }

    #[test]
    fn parse_str_round_trip() {
        let spec = ClosureSpec::parse_str(GNOME_TOML).unwrap();
        assert_eq!(spec.closure.name, "gnome");
        assert_eq!(spec.closure.base_stage, "stage1");
        assert_eq!(spec.seeds.len(), 2);
        assert_eq!(spec.seeds[0].name, "gnome-shell");
    }

    #[test]
    fn parse_file_carries_path_into_error() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("closure.toml");
        std::fs::write(&path, "this = [ broken").unwrap();
        let err = ClosureSpec::parse(&path).unwrap_err();
        match err {
            Error::TomlParse { path: got, .. } => assert_eq!(got, path),
            other => panic!("expected TomlParse, got {other:?}"),
        }
    }

    #[test]
    fn empty_name_rejected() {
        let toml = r#"
[closure]
name = ""
[[seeds]]
name     = "s"
upstream = "u"
"#;
        assert!(ClosureSpec::parse_str(toml).is_err());
    }

    #[test]
    fn invalid_name_chars_rejected() {
        for bad in &["Gnome", "_gn", "/gn", "gn!", "-gn"] {
            let toml = format!(
                "[closure]\nname=\"{bad}\"\n[[seeds]]\nname=\"s\"\nupstream=\"u\"\n"
            );
            let err = ClosureSpec::parse_str(&toml).unwrap_err();
            assert!(matches!(err, Error::ConfigInvalid { .. }), "{bad}: {err:?}");
        }
    }

    #[test]
    fn missing_seeds_rejected() {
        let toml = r#"
[closure]
name = "gnome"
"#;
        let err = ClosureSpec::parse_str(toml).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("seeds"), "{msg}");
    }

    #[test]
    fn empty_seed_name_rejected() {
        let toml = r#"
[closure]
name = "x"
[[seeds]]
name     = ""
upstream = "u"
"#;
        assert!(ClosureSpec::parse_str(toml).is_err());
    }

    #[test]
    fn path_unsafe_seed_name_rejected() {
        // A seed name is joined into filesystem paths verbatim, so it
        // must be held to the same path-safe charset as the closure
        // name. Traversal / separator / uppercase forms all fail.
        for bad in &["../x", "a/b", "..", "Gnome", "gn!", "-gn"] {
            let toml = format!(
                "[closure]\nname=\"x\"\n[[seeds]]\nname=\"{bad}\"\nupstream=\"u\"\n"
            );
            let err = ClosureSpec::parse_str(&toml).unwrap_err();
            assert!(matches!(err, Error::ConfigInvalid { .. }), "{bad}: {err:?}");
        }
    }

    #[test]
    fn empty_seed_upstream_rejected() {
        let toml = r#"
[closure]
name = "x"
[[seeds]]
name     = "s"
upstream = ""
"#;
        assert!(ClosureSpec::parse_str(toml).is_err());
    }

    #[test]
    fn duplicate_seed_names_rejected() {
        let toml = r#"
[closure]
name = "x"
[[seeds]]
name     = "dup"
upstream = "u1"
[[seeds]]
name     = "dup"
upstream = "u2"
"#;
        let err = ClosureSpec::parse_str(toml).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("duplicate"), "{msg}");
    }

    #[test]
    fn reject_recipe_path_in_data_root_catches_in_tree_paths() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let inside = root.join("recipes/common/recipes/clang");
        std::fs::create_dir_all(&inside).unwrap();
        let err = reject_recipe_path_in_data_root(inside.to_str().unwrap(), root).unwrap_err();
        assert!(format!("{err}").contains("inside the data root"), "{err}");
        // A path outside the data root is fine.
        assert!(reject_recipe_path_in_data_root("/home/dev/external/clang", root).is_ok());
    }

    /// The web new-recipe flow writes its stub to
    /// candidates/<name>/<ulid>/ and submits that path straight back.
    /// The in-data-root guard must let designer's own staging area
    /// through, or seed-from-url can never file anything.
    #[test]
    fn submit_accepts_a_candidate_designer_itself_staged() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        j.insert_closure(&NewClosure {
            name: "web-new-cb".to_string(),
            spec_path: String::new(),
        })
        .unwrap();

        let staged = dirs.candidates.join("cb/01STAGED");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::write(
            staged.join("recipe.toml"),
            "[recipe]\nname = \"cb\"\nversion = \"0.27.0\"\nrelease = 1\n",
        )
        .unwrap();

        let out = submit_candidate_into_closure(
            &dirs,
            &j,
            "web-new-cb",
            "cb",
            &staged,
            "https://example.invalid/cb-0.27.0.tar.gz",
            &crate::model::Attribution::operator(),
            None,
        )
        .unwrap();
        assert!(!out.deduped);
        // Cloned into a fresh candidate dir, not adopted in place.
        assert_ne!(out.candidate_dir, staged);
        assert!(out.candidate_dir.join("recipe.toml").is_file());
    }

    /// The exemption is exactly candidates/ -- anywhere else under the
    /// data root still hard-errors.
    #[test]
    fn submit_still_rejects_other_paths_inside_the_data_root() {
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();
        let inside = dirs.root.join("recipes/common/recipes/cb");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::write(
            inside.join("recipe.toml"),
            "[recipe]\nname = \"cb\"\nversion = \"0.27.0\"\nrelease = 1\n",
        )
        .unwrap();

        let res = submit_candidate_into_closure(
            &dirs,
            &j,
            "web-new-cb",
            "cb",
            &inside,
            "https://example.invalid/cb-0.27.0.tar.gz",
            &crate::model::Attribution::operator(),
            None,
        );
        match res {
            Err(e) => assert!(format!("{e}").contains("inside the data root"), "{e}"),
            Ok(_) => panic!("expected an in-data-root rejection"),
        }
    }

    #[test]
    fn load_to_journal_rejects_a_seed_pointing_inside_the_data_root() {
        // The exact footgun: a closure seeded against a recipe in the
        // canonical tree (data/recipes/.../recipes/clang). Hard error,
        // nothing written to the journal.
        let tmp = tempdir().unwrap();
        let data_root = tmp.path().join("data");
        let inside = data_root.join("recipes/common/recipes/clang");
        std::fs::create_dir_all(&inside).unwrap();
        let j = Journal::open_in_memory().unwrap();
        let spec = ClosureSpec {
            closure: ClosureHeader {
                name: "verify-common-clang".into(),
                description: String::new(),
                base_stage: String::new(),
            },
            seeds: vec![ClosureSeed {
                name: "clang".into(),
                upstream: "https://github.com/llvm/llvm-project".into(),
                recipe_path: Some(inside.to_str().unwrap().to_string()),
            }],
        };
        let err = load_to_journal(&j, &spec, Path::new("p"), &data_root, None).unwrap_err();
        assert!(format!("{err}").contains("inside the data root"), "{err}");
        assert!(
            j.closure_by_name("verify-common-clang").unwrap().is_none(),
            "guard must fire before any journal write"
        );
    }

    #[test]
    fn load_to_journal_creates_closure_and_targets() {
        let j = Journal::open_in_memory().unwrap();
        let spec = ClosureSpec::parse_str(GNOME_TOML).unwrap();
        let cid =
            load_to_journal(&j, &spec, Path::new("data/designer/closures/gnome/closure.toml"), Path::new("/nonexistent-data-root"), None)
                .unwrap();

        let closure = j.get_closure(&cid).unwrap().unwrap();
        assert_eq!(closure.name, "gnome");

        let pending = j.list_targets_by_state(&cid, TargetState::Pending).unwrap();
        assert_eq!(pending.len(), 2);
        let names: Vec<_> = pending.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"gnome-shell"));
        assert!(names.contains(&"mutter"));
        for t in &pending {
            assert_eq!(t.topo_rank, 0);
            assert_eq!(t.state, TargetState::Pending);
            assert!(t.upstream.starts_with("https://"));
        }
    }

    #[test]
    fn load_to_journal_refuses_duplicate_closure_name() {
        let j = Journal::open_in_memory().unwrap();
        let spec = ClosureSpec::parse_str(GNOME_TOML).unwrap();
        let path = Path::new("p");
        load_to_journal(&j, &spec, path, Path::new("/nonexistent-data-root"), None).unwrap();
        let err = load_to_journal(&j, &spec, path, Path::new("/nonexistent-data-root"), None).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("already exists"), "{msg}");
    }

    #[test]
    fn next_pending_target_works_against_loaded_closure() {
        let j = Journal::open_in_memory().unwrap();
        let spec = ClosureSpec::parse_str(GNOME_TOML).unwrap();
        let cid = load_to_journal(&j, &spec, Path::new("p"), Path::new("/nonexistent-data-root"), None).unwrap();
        let next = j.next_pending_target(&cid).unwrap().unwrap();
        // Order is topo_rank ASC, name ASC -- "gnome-shell" < "mutter"
        assert_eq!(next.name, "gnome-shell");
    }

    #[test]
    fn load_to_journal_auto_seeds_build_deps_as_suggestions() {
        let tmp = tempdir().unwrap();
        let recipe_dir = tmp.path().join("m4-recipe");
        std::fs::create_dir_all(recipe_dir.join("patches")).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
description = "GNU m4"

[build_deps]
needed = ["gcc", "binutils", "glibc-devel", "make"]
host_only = []
"#,
        ).unwrap();

        let toml = format!(
            r#"
[closure]
name = "stage1"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec = ClosureSpec::parse_str(&toml).unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = load_to_journal(&j, &spec, Path::new("p"), Path::new("/nonexistent-data-root"), None).unwrap();

        let pending = j
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        let names: std::collections::HashSet<&str> =
            pending.iter().map(|s| s.name.as_str()).collect();
        // All four build_deps should be suggested.
        for dep in &["gcc", "binutils", "glibc-devel", "make"] {
            assert!(names.contains(dep), "missing {dep}; got {names:?}");
        }
        // Each suggestion carries the closure id.
        for s in &pending {
            assert_eq!(s.closure_id.as_ref(), Some(&cid));
            assert_eq!(s.source_kind, crate::model::SuggestionSource::ClosureExpand);
            assert!(s.detail.contains("m4"));
        }
    }

    #[test]
    fn load_to_journal_dedups_build_deps_against_existing_targets() {
        let tmp = tempdir().unwrap();
        let recipe_dir = tmp.path().join("m4-recipe");
        std::fs::create_dir_all(recipe_dir.join("patches")).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
description = ""

[build_deps]
needed = ["gcc", "m4"]
"#,
        ).unwrap();
        let toml = format!(
            r#"
[closure]
name = "stage1"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec = ClosureSpec::parse_str(&toml).unwrap();
        let j = Journal::open_in_memory().unwrap();
        let _cid = load_to_journal(&j, &spec, Path::new("p"), Path::new("/nonexistent-data-root"), None).unwrap();
        let pending = j
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        let names: std::collections::HashSet<&str> =
            pending.iter().map(|s| s.name.as_str()).collect();
        // gcc -> suggested. m4 -> already a target, skipped.
        assert!(names.contains("gcc"));
        assert!(!names.contains("m4"));
    }

    #[test]
    fn seed_build_deps_skips_deps_already_published_in_the_registry() {
        let tmp = tempdir().unwrap();
        // The closure resolves to registry "dev", which already
        // publishes gcc + make. binutils + glibc-devel are not in it.
        let registry_root =
            make_registry_tree(tmp.path(), &[("gcc", &[]), ("make", &[])], &[]);
        let registry_set = crate::config::RegistrySet::single("dev", registry_root);

        let recipe_dir = tmp.path().join("m4-recipe");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            r#"[recipe]
name = "m4"
version = "1.4.19"
release = 1
description = "GNU m4"

[build_deps]
needed = ["gcc", "binutils", "glibc-devel", "make"]
"#,
        )
        .unwrap();
        let toml = format!(
            r#"
[closure]
name = "stage1"
[[seeds]]
name = "m4"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec = ClosureSpec::parse_str(&toml).unwrap();
        let j = Journal::open_in_memory().unwrap();
        // Closure registry is unset -> resolves to the single set's default.
        let stack = RegistryStack::new(&registry_set);
        load_to_journal(&j, &spec, Path::new("p"), Path::new("/nonexistent-data-root"), Some(&stack)).unwrap();

        let pending = j
            .list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap();
        let names: std::collections::HashSet<&str> =
            pending.iter().map(|s| s.name.as_str()).collect();
        // Published in the registry -> filtered out.
        assert!(!names.contains("gcc"), "gcc is in the registry; got {names:?}");
        assert!(!names.contains("make"), "make is in the registry; got {names:?}");
        // Not published -> still surfaced.
        assert!(names.contains("binutils"), "missing binutils; got {names:?}");
        assert!(names.contains("glibc-devel"), "missing glibc-devel; got {names:?}");
    }

    /// base publishes filesystem+llvm and realizes stage repo Base; common
    /// publishes make, realizes Common, and floors on Base. A `clang` recipe in
    /// a common closure needs all three plus `cmake` (registered nowhere).
    fn floor_chain_fixture() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        crate::config::RegistrySet,
        ClosureSpec,
    ) {
        let base_tmp = tempdir().unwrap();
        let base_root = make_registry_tree(base_tmp.path(), &[("filesystem", &[]), ("llvm", &[])], &[]);
        let common_tmp = tempdir().unwrap();
        let common_root = make_registry_tree(common_tmp.path(), &[("make", &[])], &[]);

        let mut cfg = crate::config::Config::default_for_init();
        cfg.canonical_recipes_root = None;
        cfg.canonical_registry_name = None;
        cfg.registries = vec![
            crate::config::RegistryRoot {
                name: "common".into(),
                root: common_root.to_str().unwrap().into(),
                stage_repo: Some("Common".into()),
                git: None,
                ..Default::default()
            },
            crate::config::RegistryRoot {
                name: "base".into(),
                root: base_root.to_str().unwrap().into(),
                stage_repo: Some("Base".into()),
                git: None,
                ..Default::default()
            },
        ];
        let registry_set = cfg.registry_set();

        let recipe_dir = common_tmp.path().join("clang-recipe");
        std::fs::create_dir_all(&recipe_dir).unwrap();
        std::fs::write(
            recipe_dir.join("recipe.toml"),
            r#"[recipe]
name = "clang"
version = "21"
release = 1
description = "clang"

[build_deps]
needed = ["filesystem", "llvm", "make", "cmake"]
"#,
        )
        .unwrap();
        let toml = format!(
            r#"
[closure]
name = "stage1"
[[seeds]]
name = "clang"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec = ClosureSpec::parse_str(&toml).unwrap();
        (base_tmp, common_tmp, registry_set, spec)
    }

    fn pending_suggestion_names(j: &Journal) -> std::collections::HashSet<String> {
        j.list_suggestions_by_state(crate::model::SuggestionState::Pending)
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect()
    }

    fn seeded_names(stack: &RegistryStack<'_>, spec: &ClosureSpec) -> std::collections::HashSet<String> {
        let j = Journal::open_in_memory().unwrap();
        // Closure registry unset -> resolves to the default ("common").
        load_to_journal(&j, spec, Path::new("p"), Path::new("/nonexistent-data-root"), Some(stack))
            .unwrap();
        pending_suggestion_names(&j)
    }

    #[test]
    fn seed_build_deps_skips_names_the_floor_chain_already_publishes() {
        // The bug this fixes: a common closure re-suggested every base-provided
        // build_dep (pcre2, zlib, expat in production) because the filter read
        // only its own target registry. With the dispatcher topology in hand it
        // reads the floor chain too -- Common floors on Base -- so a
        // base-registered dep is filtered exactly like a common-registered one.
        let (_base_tmp, _common_tmp, registry_set, spec) = floor_chain_fixture();
        let topology = crate::decision::TopologyView {
            repos: vec![
                crate::decision::TopologyRepo {
                    name: "Common".into(),
                    root: "/repo/Common".into(),
                    buildroot_repo: Some("Base".into()),
                    realizes: Some("common".into()),
                    primary: true,
                    watch: Default::default(),
                },
                crate::decision::TopologyRepo {
                    name: "Base".into(),
                    root: "/repo/Base".into(),
                    buildroot_repo: None,
                    realizes: Some("base".into()),
                    primary: true,
                    watch: Default::default(),
                },
            ],
            registries: Vec::new(),
        };
        let stack = RegistryStack::with_topology(&registry_set, Some(&topology));
        let names = seeded_names(&stack, &spec);

        // Provided by the target `common` registry itself -> filtered out.
        assert!(!names.contains("make"), "make is in common (the target); got {names:?}");
        // Provided by the `base` floor -> filtered out. This is the fix.
        assert!(!names.contains("filesystem"), "filesystem is in the base floor; got {names:?}");
        assert!(!names.contains("llvm"), "llvm is in the base floor; got {names:?}");
        // Registered nowhere in the stack -> still surfaced.
        assert!(names.contains("cmake"), "missing cmake; got {names:?}");
    }

    #[test]
    fn seed_build_deps_without_a_topology_skips_only_the_targets_own_names() {
        // No dispatcher answer -> no floor chain to fold, so the stack degrades
        // to the target registry alone. Less filtering (a redundant, human-
        // reviewed suggestion), never a wrong seed.
        let (_base_tmp, _common_tmp, registry_set, spec) = floor_chain_fixture();
        let names = seeded_names(&RegistryStack::new(&registry_set), &spec);

        assert!(!names.contains("make"), "make is in common (the target); got {names:?}");
        assert!(names.contains("filesystem"), "filesystem should surface; got {names:?}");
        assert!(names.contains("llvm"), "llvm should surface; got {names:?}");
        assert!(names.contains("cmake"), "missing cmake; got {names:?}");
    }

    #[test]
    fn load_to_journal_with_missing_recipe_toml_no_ops_cleanly() {
        let tmp = tempdir().unwrap();
        let recipe_dir = tmp.path().join("does-not-exist-recipe");
        let toml = format!(
            r#"
[closure]
name = "stage1"
[[seeds]]
name = "ghost"
upstream = "u"
recipe_path = "{}"
"#,
            recipe_dir.display(),
        );
        let spec = ClosureSpec::parse_str(&toml).unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = load_to_journal(&j, &spec, Path::new("p"), Path::new("/nonexistent-data-root"), None).unwrap();
        // Closure + target inserted; suggestions empty.
        assert!(j.get_closure(&cid).unwrap().is_some());
        assert!(
            j.list_suggestions_by_state(crate::model::SuggestionState::Pending)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn validate_on_already_parsed_spec_independent_of_io() {
        let mut spec = ClosureSpec::parse_str(GNOME_TOML).unwrap();
        spec.closure.name = String::new();
        assert!(spec.validate().is_err());
    }

    fn member(
        j: &Journal,
        root: &Path,
        cid: &ClosureId,
        name: &str,
        needs: &[&str],
        state: TargetState,
    ) -> TargetId {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let needed = needs
            .iter()
            .map(|d| format!("\"{d}\""))
            .collect::<Vec<_>>()
            .join(", ");
        std::fs::write(
            dir.join("recipe.toml"),
            format!("[recipe]\nname = \"{name}\"\nversion = \"1\"\nrelease = 1\n[build_deps]\nneeded = [{needed}]\n"),
        )
        .unwrap();
        let id = j
            .insert_target(&NewTarget {
                closure_id: cid.clone(),
                name: name.to_string(),
                upstream: "u".into(),
                topo_rank: 0,
                recipe_path: Some(dir.display().to_string()),
            })
            .unwrap();
        if state != TargetState::Pending {
            j.advance_target_state(&id, state).unwrap();
        }
        id
    }

    #[test]
    fn cascade_reopens_proposed_and_surfaces_promoted_dependents() {
        let tmp = tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "gnome".into(),
                spec_path: String::new(),
            })
            .unwrap();
        // gtk4 is the dep; gnome-shell (Proposed) and nautilus (Promoted)
        // build-dep it; mutter does not. A self-edge on gtk4 is ignored.
        member(&j, tmp.path(), &cid, "gtk4", &[], TargetState::Proposed);
        let shell = member(&j, tmp.path(), &cid, "gnome-shell", &["gtk4"], TargetState::Proposed);
        member(&j, tmp.path(), &cid, "nautilus", &["gtk4"], TargetState::Promoted);
        member(&j, tmp.path(), &cid, "mutter", &["glib"], TargetState::Proposed);

        let out = cascade_abandoned_dependents(&j, &cid, "gtk4").unwrap();
        assert_eq!(out.reopened, vec!["gnome-shell".to_string()]);
        assert_eq!(out.stale_promoted, vec!["nautilus".to_string()]);

        // The reopened Proposed dependent is back to Pending; the
        // Promoted one is untouched.
        assert_eq!(j.get_target(&shell).unwrap().unwrap().state, TargetState::Pending);
    }

    #[test]
    fn cascade_reverts_a_staged_dependent_and_leaves_it_rebuildable() {
        // The gcr/gnome-shell shape: a dependent was accepted into a
        // staged batch against a provider whose option is now dropped.
        // It must not stay one flush away from canonical, and it must
        // stay rebuildable. See docs/design/closure-resolution.md.
        let tmp = tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "dev-bumps".into(),
                spec_path: String::new(),
            })
            .unwrap();
        member(&j, tmp.path(), &cid, "gcr", &[], TargetState::Proposed);
        let shell = member(&j, tmp.path(), &cid, "gnome-shell", &["gcr"], TargetState::Proposed);
        // Stage the dependent: propose, then accept.
        let a = j
            .insert_attempt(&crate::rows::NewAttempt {
                target_id: shell.clone(),
                parent_id: None,
                recipe_path: "p".into(),
                mutation: "{}".into(),
                rule_id: None,
                budget_class: None,
            })
            .unwrap();
        let p = j
            .propose_promotion(&crate::rows::NewProposal {
                target_id: shell.clone(),
                winning_attempt_id: a,
                rationale: "x".into(),
            })
            .unwrap();
        j.accept_proposal_advancing_target(&p, "sofar", None).unwrap();
        assert_eq!(j.get_target(&shell).unwrap().unwrap().state, TargetState::Accepted);

        let out = cascade_abandoned_dependents(&j, &cid, "gcr").unwrap();

        assert_eq!(out.reverted, vec!["gnome-shell".to_string()]);
        assert!(out.reopened.is_empty(), "a staged member is reverted, not merely reopened");
        // Reverted *and* requeued: it drops out of the flush and
        // rebuilds, rather than being stranded terminal.
        assert_eq!(j.get_target(&shell).unwrap().unwrap().state, TargetState::Pending);
        assert_eq!(j.get_proposal(&p).unwrap().unwrap().state, crate::model::ProposalState::Withdrawn);
    }

    #[test]
    fn cascade_reaches_a_consumer_two_hops_from_the_dropped_option() {
        // gcr -> gnome-shell -> gnome-session. gnome-shell rebuilds at
        // the same N-V-R, so gnome-session's build is against bytes that
        // are about to change even though nothing it names moved.
        // Contamination is transitive; the walk has to be too.
        let tmp = tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure { name: "dev-bumps".into(), spec_path: String::new() })
            .unwrap();
        member(&j, tmp.path(), &cid, "gcr", &[], TargetState::Proposed);
        let shell = member(&j, tmp.path(), &cid, "gnome-shell", &["gcr"], TargetState::Proposed);
        let session = member(
            &j,
            tmp.path(),
            &cid,
            "gnome-session",
            &["gnome-shell"],
            TargetState::Proposed,
        );

        let out = cascade_abandoned_dependents(&j, &cid, "gcr").unwrap();

        assert!(out.reopened.contains(&"gnome-shell".to_string()));
        assert!(
            out.reopened.contains(&"gnome-session".to_string()),
            "the second hop must be reopened too, got {:?}",
            out.reopened
        );
        assert_eq!(j.get_target(&shell).unwrap().unwrap().state, TargetState::Pending);
        assert_eq!(j.get_target(&session).unwrap().unwrap().state, TargetState::Pending);
    }

    #[test]
    fn cascade_stops_at_a_promoted_member() {
        // A promoted member is surfaced and left alone, so we invalidated
        // nothing there -- and its own consumers were not invalidated by
        // us either. Walking past it would reopen work on the strength of
        // a decision we deliberately did not take.
        let tmp = tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure { name: "dev-bumps".into(), spec_path: String::new() })
            .unwrap();
        member(&j, tmp.path(), &cid, "gcr", &[], TargetState::Proposed);
        member(&j, tmp.path(), &cid, "gnome-shell", &["gcr"], TargetState::Promoted);
        let session = member(
            &j,
            tmp.path(),
            &cid,
            "gnome-session",
            &["gnome-shell"],
            TargetState::Proposed,
        );

        let out = cascade_abandoned_dependents(&j, &cid, "gcr").unwrap();

        assert_eq!(out.stale_promoted, vec!["gnome-shell".to_string()]);
        assert!(out.reopened.is_empty(), "got {:?}", out.reopened);
        assert_eq!(
            j.get_target(&session).unwrap().unwrap().state,
            TargetState::Proposed,
            "nothing flows past a member we left standing",
        );
    }

    #[test]
    fn cascade_visits_each_member_once_through_a_dependency_cycle() {
        // Bootstrap graphs have cycles. The walk must terminate and must
        // not disposition a member twice (the second reopen_target would
        // be harmless, but a second revert_acceptance would refuse).
        let tmp = tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure { name: "boot".into(), spec_path: String::new() })
            .unwrap();
        member(&j, tmp.path(), &cid, "gcc", &["binutils"], TargetState::Proposed);
        member(&j, tmp.path(), &cid, "binutils", &["gcc"], TargetState::Proposed);
        member(&j, tmp.path(), &cid, "glibc", &["gcc"], TargetState::Proposed);

        let out = cascade_abandoned_dependents(&j, &cid, "gcc").unwrap();

        let mut names = out.reopened.clone();
        names.sort();
        assert_eq!(names, vec!["binutils".to_string(), "glibc".to_string()]);
    }

    #[test]
    fn cascade_noop_when_no_dependents() {
        let tmp = tempdir().unwrap();
        let j = Journal::open_in_memory().unwrap();
        let cid = j
            .insert_closure(&NewClosure {
                name: "gnome".into(),
                spec_path: String::new(),
            })
            .unwrap();
        member(&j, tmp.path(), &cid, "mutter", &["glib"], TargetState::Proposed);
        let out = cascade_abandoned_dependents(&j, &cid, "gtk4").unwrap();
        assert_eq!(out, CascadeOutcome::default());
    }

    #[test]
    fn redo_revives_a_terminal_reaped_closure() {
        // The web-edit-bc footgun: the closure was abandoned + reaped,
        // and re-editing bc must bring it back to life so the runner
        // (which only sees `active`) rebuilds the new candidate.
        let tmp = tempdir().unwrap();
        let dirs = DataDirs::at(tmp.path().join("designer"));
        let j = Journal::open_in_memory().unwrap();

        // Canonical-ish source recipe living OUTSIDE the data root.
        let src = tmp.path().join("src/bc");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("recipe.toml"),
            "[recipe]\nname = \"bc\"\nversion = \"1.07\"\nrelease = 1\n",
        )
        .unwrap();

        j.insert_closure(&NewClosure {
            name: "web-edit-bc".into(),
            spec_path: String::new(),
        })
        .unwrap();
        j.set_closure_state(
            "web-edit-bc",
            ClosureState::Abandoned,
            &[ClosureState::Active],
            Some("done editing"),
        )
        .unwrap();
        j.mark_closure_reaped("web-edit-bc").unwrap();

        let out = redo_into_closure(
            &dirs,
            &j,
            "web-edit-bc",
            "bc",
            &src,
            None,
            true,
            &RedoMeta::default(),
            &crate::model::Attribution::operator(),
            None,
        )
        .unwrap();

        // Closure is back to active with the reap stamp cleared.
        let closure = j.get_closure(&out.closure_id).unwrap().unwrap();
        assert_eq!(closure.state, ClosureState::Active);
        assert!(closure.reaped_at.is_none());
        // The bc target is a fresh Pending candidate the runner will pick.
        let t = j.get_target(&out.target_id).unwrap().unwrap();
        assert_eq!(t.state, TargetState::Pending);
    }
}
