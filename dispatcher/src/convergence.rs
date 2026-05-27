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

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use autobuilder_api::JobState;
use autobuilder_deps::{RecipeName, Registry};
use repo_layout::pkgs_path;
use serde::Serialize;

/// One recipe a convergence pass dispatched, with the run it minted.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DispatchedRun {
    pub registry: String,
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
    /// Already built at current N-V-R; nothing to do.
    pub built: Vec<RecipeName>,
}

/// Partition `recipes` using `is_built`. A recipe is *buildable now*
/// when it is not built and every one of its build dependencies
/// (needed + host-only) is built. A build dep absent from `recipes`
/// reads as not-built, keeping its consumer blocked rather than
/// dispatching a recipe whose inputs can't exist (a loaded `Registry`
/// has already validated dep presence via `autobuilder_deps::order`,
/// so this is just defensive).
pub fn plan<F>(recipes: &[PlanInput<'_>], is_built: F) -> ConvergencePlan
where
    F: Fn(&RecipeName) -> bool,
{
    let built_set: BTreeSet<&RecipeName> = recipes
        .iter()
        .filter(|r| is_built(r.name))
        .map(|r| r.name)
        .collect();

    let mut plan = ConvergencePlan::default();
    for r in recipes {
        if built_set.contains(r.name) {
            plan.built.push(r.name.clone());
            continue;
        }
        let all_deps_built = r
            .build_deps
            .iter()
            .chain(r.host_deps.iter())
            .all(|d| built_set.contains(d));
        if all_deps_built {
            plan.buildable.push(r.name.clone());
        } else {
            plan.blocked.push(r.name.clone());
        }
    }
    plan.buildable.sort();
    plan.blocked.sort();
    plan.built.sort();
    plan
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
    let pkgs_dir = stage_root.join("pkgs").join(name);
    let Ok(entries) = std::fs::read_dir(&pkgs_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let subpkg = entry.file_name();
        let Some(subpkg) = subpkg.to_str() else {
            continue;
        };
        // A recipe's subpackages may be the target arch (compiled
        // payloads) or `noarch` (pure data/dirs/scripts -- filesystem,
        // os-release, sysusers, ...). Either at the current N-V-R means
        // this recipe has been built; checking only the target arch
        // would never see a noarch package as built and the convergence
        // loop would re-dispatch it forever.
        for a in [arch, "noarch"] {
            let meta = pkgs_path(stage_root, name, subpkg, version, release, a);
            if meta.is_file() {
                return true;
            }
        }
    }
    false
}

/// Adapter the driver calls: build the planner inputs + built-state
/// set from a loaded `Registry` and the on-disk stage repo, then run
/// [`plan`]. `arch` is the target architecture (e.g. "x86_64").
pub fn plan_registry(registry: &Registry, stage_root: &Path, arch: &str) -> ConvergencePlan {
    let built: BTreeSet<&RecipeName> = registry
        .recipes
        .values()
        .filter(|r| recipe_built_at_nvr(stage_root, r.name.as_str(), &r.version, r.release, arch))
        .map(|r| &r.name)
        .collect();
    let inputs: Vec<PlanInput<'_>> = registry
        .recipes
        .values()
        .map(|r| PlanInput {
            name: &r.name,
            build_deps: &r.build_deps_needed,
            host_deps: &r.build_deps_host_only,
        })
        .collect();
    plan(&inputs, |n| built.contains(n))
}

/// A blocked recipe and the build-deps it is still waiting on.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BlockedRecipe {
    pub name: String,
    pub waiting_on: Vec<String>,
}

/// Read-only convergence status for one registry: the planner's
/// partition (built / buildable-now / blocked) plus, for each blocked
/// recipe, which build-deps aren't built yet. Drives the dispatch-web
/// convergence view; computed from the same `plan` + built-state the
/// driver uses, so the view never disagrees with what the daemon does.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ConvergenceStatus {
    pub registry: String,
    /// Set when the registry failed to load; the lists are then empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub built: Vec<String>,
    pub buildable: Vec<String>,
    pub blocked: Vec<BlockedRecipe>,
}

/// Compute the convergence status of `registry` against `stage_root`.
pub fn convergence_status(
    registry_name: &str,
    registry: &Registry,
    stage_root: &Path,
    arch: &str,
) -> ConvergenceStatus {
    let built: BTreeSet<&RecipeName> = registry
        .recipes
        .values()
        .filter(|r| recipe_built_at_nvr(stage_root, r.name.as_str(), &r.version, r.release, arch))
        .map(|r| &r.name)
        .collect();
    let inputs: Vec<PlanInput<'_>> = registry
        .recipes
        .values()
        .map(|r| PlanInput {
            name: &r.name,
            build_deps: &r.build_deps_needed,
            host_deps: &r.build_deps_host_only,
        })
        .collect();
    let plan = plan(&inputs, |n| built.contains(n));
    let names = |v: &[RecipeName]| v.iter().map(|n| n.as_str().to_string()).collect();
    let blocked = plan
        .blocked
        .iter()
        .map(|name| {
            let r = &registry.recipes[name];
            let waiting_on = r
                .build_deps_needed
                .iter()
                .chain(r.build_deps_host_only.iter())
                .filter(|d| !built.contains(d))
                .map(|d| d.as_str().to_string())
                .collect();
            BlockedRecipe {
                name: name.as_str().to_string(),
                waiting_on,
            }
        })
        .collect();
    ConvergenceStatus {
        registry: registry_name.to_string(),
        error: None,
        built: names(&plan.built),
        buildable: names(&plan.buildable),
        blocked,
    }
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
    /// Recipes whose most-recent terminal job Failed -- left out of
    /// the dispatch set so a permanently-broken recipe doesn't get
    /// re-dispatched every tick. An operator `rebuild` (a new job) or
    /// a later Succeeded job clears it.
    pub failed: BTreeSet<String>,
}

/// Partition jobs into the convergence guard sets. Takes
/// `(recipe, state, finished_at)` triples rather than `Job` so it
/// tests without constructing the full job row. `finished_at` is the
/// RFC3339 timestamp (lexicographically ordered == chronological);
/// for each recipe the latest terminal job decides `failed`.
pub fn partition_jobs<'a, I>(jobs: I) -> JobGuards
where
    I: IntoIterator<Item = (&'a str, JobState, Option<&'a str>)>,
{
    let mut in_flight = BTreeSet::new();
    // recipe -> (latest finished_at seen, that job failed)
    let mut latest: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for (recipe, state, finished_at) in jobs {
        match state {
            JobState::Pending | JobState::Running => {
                in_flight.insert(recipe.to_string());
            }
            JobState::Succeeded | JobState::Failed => {
                let fa = finished_at.unwrap_or_default().to_string();
                let failed = matches!(state, JobState::Failed);
                latest
                    .entry(recipe.to_string())
                    .and_modify(|(prev_fa, prev_failed)| {
                        if fa >= *prev_fa {
                            *prev_fa = fa.clone();
                            *prev_failed = failed;
                        }
                    })
                    .or_insert((fa, failed));
            }
            // Cancelled / Interrupted / Skipped: not a verdict on the
            // recipe; ignore for backoff.
            _ => {}
        }
    }
    let failed = latest
        .into_iter()
        .filter(|(_, (_, failed))| *failed)
        .map(|(name, _)| name)
        .collect();
    JobGuards { in_flight, failed }
}

/// From a plan + the job guards, pick the recipes to dispatch this
/// pass: buildable, not already in flight, not in failure backoff,
/// capped at `budget`. Preserves the plan's (name-sorted) order so
/// dispatch is deterministic.
pub fn select_dispatch(
    plan: &ConvergencePlan,
    guards: &JobGuards,
    budget: usize,
) -> Vec<RecipeName> {
    plan.buildable
        .iter()
        .filter(|r| {
            !guards.in_flight.contains(r.as_str()) && !guards.failed.contains(r.as_str())
        })
        .take(budget)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<RecipeName> {
        v.iter().map(|s| RecipeName::from(*s)).collect()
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
        let meta = pkgs_path(root, "bzip2", "main", "1.0.8", 1, "x86_64");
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
        let meta = pkgs_path(root, "filesystem", "main", "0.1.0", 2, "noarch");
        std::fs::create_dir_all(meta.parent().unwrap()).unwrap();
        std::fs::write(&meta, b"x").unwrap();
        assert!(recipe_built_at_nvr(root, "filesystem", "0.1.0", 2, "x86_64"));
    }

    #[test]
    fn partition_jobs_splits_in_flight_and_latest_failed() {
        let guards = partition_jobs([
            ("a", JobState::Running, None),
            ("b", JobState::Pending, None),
            // c failed, then later succeeded -> not in failure backoff.
            ("c", JobState::Failed, Some("2026-05-26T01:00:00Z")),
            ("c", JobState::Succeeded, Some("2026-05-26T02:00:00Z")),
            // d succeeded, then later failed -> in backoff.
            ("d", JobState::Succeeded, Some("2026-05-26T01:00:00Z")),
            ("d", JobState::Failed, Some("2026-05-26T02:00:00Z")),
            // e was cancelled -> ignored entirely.
            ("e", JobState::Cancelled, Some("2026-05-26T03:00:00Z")),
        ]);
        assert_eq!(
            guards.in_flight,
            ["a", "b"].iter().map(|s| s.to_string()).collect()
        );
        assert_eq!(
            guards.failed,
            ["d"].iter().map(|s| s.to_string()).collect()
        );
    }

    #[test]
    fn select_dispatch_filters_guards_and_caps_budget() {
        let plan = ConvergencePlan {
            buildable: names(&["a", "b", "c", "d"]),
            ..Default::default()
        };
        let guards = JobGuards {
            in_flight: ["b"].iter().map(|s| s.to_string()).collect(),
            failed: ["c"].iter().map(|s| s.to_string()).collect(),
        };
        // a and d are eligible; budget 1 takes only the first (sorted).
        assert_eq!(select_dispatch(&plan, &guards, 1), names(&["a"]));
        assert_eq!(select_dispatch(&plan, &guards, 9), names(&["a", "d"]));
        // Zero budget dispatches nothing.
        assert!(select_dispatch(&plan, &guards, 0).is_empty());
    }

    #[test]
    fn built_state_is_nvr_and_arch_specific() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        // A build at a different release, and one at a different arch.
        for (rel, arch) in [(2u64, "x86_64"), (1, "aarch64")] {
            let m = pkgs_path(root, "bzip2", "main", "1.0.8", rel, arch);
            std::fs::create_dir_all(m.parent().unwrap()).unwrap();
            std::fs::write(&m, b"x").unwrap();
        }
        // Neither matches version 1.0.8 / release 1 / x86_64.
        assert!(!recipe_built_at_nvr(root, "bzip2", "1.0.8", 1, "x86_64"));
    }
}
