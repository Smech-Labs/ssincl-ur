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
//!
// The driver that consumes `plan_registry` is the next slice (see
// rebuilds.md "Convergence" -> "The driver"); until it lands these
// items have no in-crate caller. Drop this allow when the daemon
// background task + the converge endpoint are wired.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::Path;

use autobuilder_deps::{RecipeName, Registry};
use repo_layout::pkgs_path;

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
        let meta = pkgs_path(stage_root, name, subpkg, version, release, arch);
        if meta.is_file() {
            return true;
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
