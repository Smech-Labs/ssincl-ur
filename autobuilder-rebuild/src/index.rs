use std::collections::{BTreeMap, BTreeSet};

use crate::diff::AbiDiff;
use crate::soname::Soname;
use crate::types::{PackageName, RecipeName};

/// Reverse-dependency lookup over a stage repo: given a soname,
/// who requires it?
///
/// Trait-only so this crate doesn't link the concrete repo
/// backend. A naive in-memory impl lives in
/// `tests/common/mod.rs`; production callers (e.g.
/// `signing-farm-controller`) provide one backed by `repo-server`.
pub trait ReverseDepIndex {
    /// Packages whose `Deps::requires` contained `soname`.
    /// Order is implementation-defined; this crate sorts after
    /// collection to keep its own outputs deterministic.
    fn consumers_of(&self, soname: &Soname) -> Vec<PackageName>;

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

/// Result of walking the reverse-dep index for a given diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedConsumers {
    /// Per-soname breakdown: which packages were pulled in by
    /// which removed soname. Empty when only the
    /// `force_rebuild_consumers` knob fired.
    pub by_soname: BTreeMap<Soname, Vec<PackageName>>,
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
/// case from the design doc). `by_soname` is empty in that case
/// since the trigger isn't soname-specific.
///
/// When `diff.force_rebuild_consumers` is false, only
/// `diff.sonames_removed` drives the walk. `sonames_added`
/// never triggers a rebuild; it's recorded on the diff for
/// audit only.
pub fn affected_consumers(
    diff: &AbiDiff,
    index: &dyn ReverseDepIndex,
) -> AffectedConsumers {
    let mut by_soname: BTreeMap<Soname, Vec<PackageName>> = BTreeMap::new();
    let mut all_packages: BTreeSet<PackageName> = BTreeSet::new();

    if diff.force_rebuild_consumers {
        for pkg in index.all_packages() {
            all_packages.insert(pkg);
        }
    } else {
        for soname in &diff.sonames_removed {
            let mut consumers = index.consumers_of(soname);
            consumers.sort();
            consumers.dedup();
            for c in &consumers {
                all_packages.insert(c.clone());
            }
            by_soname.insert(soname.clone(), consumers);
        }
    }

    let mut recipes: BTreeSet<RecipeName> = BTreeSet::new();
    for pkg in &all_packages {
        if let Some(recipe) = index.recipe_of(pkg) {
            recipes.insert(recipe);
        }
    }

    AffectedConsumers {
        by_soname,
        all_packages,
        recipes,
    }
}
