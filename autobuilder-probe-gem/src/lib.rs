#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct GemProbe;

pub fn probe() -> GemProbe {
    GemProbe
}

impl Probe for GemProbe {
    fn name(&self) -> &str {
        "gem"
    }

    // The members of a released .gem, not a *.gemspec: an upstream gemspec commonly lists its files with `git ls-files`.
    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("metadata.gz").is_file() && source_tree.join("data.tar.gz").is_file()
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("gem", source_tree, env)
    }
}
