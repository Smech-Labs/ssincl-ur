use std::collections::{BTreeMap, BTreeSet};

use crate::cap::AbiCap;
use crate::diff::AbiDiff;
use crate::types::{PackageName, RecipeName};

/// Reverse-dependency lookup over a stage repo: given an ABI
/// capability, who requires it?
///
/// Trait-only so this crate doesn't link the concrete repo
/// backend. A naive in-memory impl lives in the tests; production
/// callers (e.g. designer's `StageRepoIndex`) back it with the
/// stage repo's `pkgs/` tree.
pub trait ReverseDepIndex {
    /// Packages whose `Deps::requires` contained `cap` (matched by full
    /// capability identity -- namespace, base, and token). Order is
    /// implementation-defined; this crate sorts after collection to keep
    /// its own outputs deterministic.
    fn consumers_of(&self, cap: &AbiCap) -> Vec<PackageName>;

    /// The recipe that produced `pkg`, or None if the package
    /// is not registered in the index. Used to map per-package
    /// hits up to per-recipe rebuild jobs.
    fn recipe_of(&self, pkg: &PackageName) -> Option<RecipeName>;

    /// All packages the index knows about. Used for the
    /// `force_rebuild_consumers` blast-radius case, where every
    /// package that requires anything from the parent is a
    /// consumer. Order is implementation-defined.
    fn all_packages(&self) -> Vec<PackageName>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedConsumers {
    /// Per-capability breakdown: which packages were pulled in by
    /// which removed capability. Empty when only the
    /// `force_rebuild_consumers` knob fired.
    pub by_cap: BTreeMap<AbiCap, Vec<PackageName>>,
    /// Union of all affected packages, deduplicated and sorted.
    pub all_packages: BTreeSet<PackageName>,
    /// The recipes that produced those packages, deduplicated
    /// and sorted. The rebuild jobs are emitted per-recipe.
    pub recipes: BTreeSet<RecipeName>,
}

/// Walk the reverse-dep index for a given diff and return the
/// affected consumers.
///
/// When `diff.force_rebuild_consumers` is true the result is
/// every package the index knows about (the blunt-instrument
/// case from the design doc). `by_cap` is empty in that case
/// since the trigger isn't capability-specific.
///
/// When `diff.force_rebuild_consumers` is false, only
/// `diff.caps_removed` drives the walk. `caps_added`
/// never triggers a rebuild; it's recorded on the diff for
/// audit only.
pub fn affected_consumers(
    diff: &AbiDiff,
    index: &dyn ReverseDepIndex,
) -> AffectedConsumers {
    let mut by_cap: BTreeMap<AbiCap, Vec<PackageName>> = BTreeMap::new();
    let mut all_packages: BTreeSet<PackageName> = BTreeSet::new();

    if diff.force_rebuild_consumers {
        for pkg in index.all_packages() {
            all_packages.insert(pkg);
        }
    } else {
        for cap in &diff.caps_removed {
            let mut consumers = index.consumers_of(cap);
            consumers.sort();
            consumers.dedup();
            for c in &consumers {
                all_packages.insert(c.clone());
            }
            by_cap.insert(cap.clone(), consumers);
        }
    }

    let mut recipes: BTreeSet<RecipeName> = BTreeSet::new();
    for pkg in &all_packages {
        if let Some(recipe) = index.recipe_of(pkg) {
            recipes.insert(recipe);
        }
    }

    AffectedConsumers {
        by_cap,
        all_packages,
        recipes,
    }
}
