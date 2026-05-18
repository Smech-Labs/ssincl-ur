use crate::diff::AbiDiff;
use crate::jobs::RebuildJob;
use crate::types::RecipeName;

/// Context passed to an `AbiSymbolsFilter` for a single rebuild
/// decision. The trait implementor inspects this together with the
/// proposed `RebuildJob` and returns Some(job) to keep the job or
/// None to drop it.
///
/// MVP fields are intentionally minimal. As
/// `autobuilder-abi-symbols` lands, this struct grows references
/// to the parent's old/new manifests and the consumer's manifest
/// (so the filter can do per-symbol analysis). Callers should
/// construct via the public field literal; future field
/// additions are non-breaking semver-patch changes as long as
/// existing callers' construction continues to compile (which is
/// true for `#[non_exhaustive]`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FilterCtx<'a> {
    /// The parent build's diff -- which sonames changed and
    /// whether the recipe declared a force-rebuild.
    pub diff: &'a AbiDiff,
    /// Recipe of the rebuild candidate (same as the
    /// `RebuildJob`'s `recipe`).
    pub consumer_recipe: &'a RecipeName,
}

impl<'a> FilterCtx<'a> {
    pub fn new(diff: &'a AbiDiff, consumer_recipe: &'a RecipeName) -> Self {
        Self {
            diff,
            consumer_recipe,
        }
    }
}

/// Precision filter hook for downstream symbol-level analysis.
///
/// Implementations decide whether a proposed rebuild job is
/// actually necessary. Returning Some(job) keeps it; returning
/// None drops it. The default-and-safe implementation is the
/// identity function -- never drop a job -- shipped as
/// [`NoopFilter`].
///
/// Concrete implementations live in `autobuilder-abi-symbols`
/// (planned). See `docs/components/autobuilder-abi-symbols.md`.
pub trait AbiSymbolsFilter {
    fn filter(&self, job: &RebuildJob, ctx: &FilterCtx<'_>) -> Option<RebuildJob>;
}

/// Identity filter. Always keeps the proposed job.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopFilter;

impl AbiSymbolsFilter for NoopFilter {
    fn filter(&self, job: &RebuildJob, _ctx: &FilterCtx<'_>) -> Option<RebuildJob> {
        Some(job.clone())
    }
}
