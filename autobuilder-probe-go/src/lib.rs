#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct GoProbe;

pub fn probe() -> GoProbe {
    GoProbe
}

impl Probe for GoProbe {
    fn name(&self) -> &str {
        "go"
    }

    // The plan builds with -mod=vendor and no network, so an unvendored module cannot build.
    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("go.mod").is_file() && source_tree.join("vendor").is_dir()
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("go", source_tree, env)
    }
}
