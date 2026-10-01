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
    /// capability identity -- namespace, base, and token), each with the
    /// recipe that produced it. Paired so a consumer can never lose its
    /// rebuild job to a failed recipe lookup. Order is
    /// implementation-defined; this crate sorts after collection to keep
    /// its own outputs deterministic.
    fn consumers_of(&self, cap: &AbiCap) -> Vec<(PackageName, RecipeName)>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedConsumers {
    /// Per-capability breakdown: which packages were pulled in by
    /// which removed capability.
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
/// Only `diff.caps_removed` drives the walk. `caps_added`
/// never triggers a rebuild; it's recorded on the diff for
/// audit only.
pub fn affected_consumers(
    diff: &AbiDiff,
    index: &dyn ReverseDepIndex,
) -> AffectedConsumers {
    let mut by_cap: BTreeMap<AbiCap, Vec<PackageName>> = BTreeMap::new();
    let mut all_packages: BTreeSet<PackageName> = BTreeSet::new();
    let mut recipes: BTreeSet<RecipeName> = BTreeSet::new();

    for cap in &diff.caps_removed {
        let mut consumers = Vec::new();
        for (pkg, recipe) in index.consumers_of(cap) {
            all_packages.insert(pkg.clone());
            recipes.insert(recipe);
            consumers.push(pkg);
        }
        consumers.sort();
        consumers.dedup();
        by_cap.insert(cap.clone(), consumers);
    }

    AffectedConsumers {
        by_cap,
        all_packages,
        recipes,
    }
}
