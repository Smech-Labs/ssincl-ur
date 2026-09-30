#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct PerlProbe;

pub fn probe() -> PerlProbe {
    PerlProbe
}

impl Probe for PerlProbe {
    fn name(&self) -> &str {
        "perl"
    }

    // Build.PL (Module::Build) is deliberately not a marker: different phase set, and dists shipping it also ship a working Makefile.PL.
    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("Makefile.PL").is_file()
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("perl", source_tree, env)
    }
}
