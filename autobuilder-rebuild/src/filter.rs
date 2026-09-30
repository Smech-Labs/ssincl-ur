use crate::diff::AbiDiff;
use crate::jobs::RebuildJob;
use crate::types::RecipeName;

/// Per-job context for an `AbiSymbolsFilter`; grows the manifests once abi-symbols lands.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FilterCtx<'a> {
    /// The parent build's diff -- which ABI capabilities changed.
    pub diff: &'a AbiDiff,
    /// Same as the `RebuildJob`'s `recipe`.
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

/// Symbol-level precision hook: Some(job) keeps a rebuild, None drops it.
pub trait AbiSymbolsFilter {
    fn filter(&self, job: &RebuildJob, ctx: &FilterCtx<'_>) -> Option<RebuildJob>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopFilter;

impl AbiSymbolsFilter for NoopFilter {
    fn filter(&self, job: &RebuildJob, _ctx: &FilterCtx<'_>) -> Option<RebuildJob> {
        Some(job.clone())
    }
}
