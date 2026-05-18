use pkg_format::Manifest;

use crate::Error;
use crate::diff::{diff_abi, is_abi_break};
use crate::filter::{AbiSymbolsFilter, FilterCtx};
use crate::index::{ReverseDepIndex, affected_consumers};
use crate::jobs::{JobId, RebuildJob, rebuild_jobs};
use crate::types::RecipeName;

/// End-to-end entry point. Given a just-built manifest and its
/// build context, return the rebuild jobs to dispatch.
///
/// Composition:
/// 1. `diff_abi` -- compute the soname diff against the previous
///    build.
/// 2. `is_abi_break` -- short-circuit with an empty list if there
///    is no trigger.
/// 3. `affected_consumers` -- walk the reverse-dep index.
/// 4. `rebuild_jobs` -- materialize per-recipe rebuild jobs.
/// 5. Optional `symbols_filter` -- precision-prune the list.
///
/// The optional filter is the hook for `autobuilder-abi-symbols`.
/// Passing `None` keeps every job (i.e. the conservative
/// MVP-only behaviour); passing `Some(&filter)` lets the filter
/// drop jobs it can prove are unnecessary.
#[allow(clippy::too_many_arguments)]
pub fn propagate(
    candidate: &Manifest,
    parent_recipe: &RecipeName,
    previous: Option<&Manifest>,
    force_rebuild_consumers: bool,
    index: &dyn ReverseDepIndex,
    parent_job: JobId,
    depth: u32,
    symbols_filter: Option<&dyn AbiSymbolsFilter>,
) -> Result<Vec<RebuildJob>, Error> {
    let diff = diff_abi(
        previous,
        candidate,
        parent_recipe.clone(),
        force_rebuild_consumers,
    )?;
    if !is_abi_break(&diff) {
        return Ok(Vec::new());
    }
    let affected = affected_consumers(&diff, index);
    let jobs = rebuild_jobs(
        &affected,
        parent_job,
        parent_recipe,
        &diff.new_version,
        depth,
    );
    let filtered: Vec<RebuildJob> = match symbols_filter {
        None => jobs,
        Some(f) => jobs
            .iter()
            .filter_map(|j| {
                let ctx = FilterCtx::new(&diff, &j.recipe);
                f.filter(j, &ctx)
            })
            .collect(),
    };
    Ok(filtered)
}
