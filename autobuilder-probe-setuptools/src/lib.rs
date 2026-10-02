#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy, pyproject_has_build_system};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct SetuptoolsProbe;

pub fn probe() -> SetuptoolsProbe {
    SetuptoolsProbe
}

impl Probe for SetuptoolsProbe {
    fn name(&self) -> &str {
        "setuptools"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("setup.py").is_file() && !pyproject_has_build_system(source_tree)
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("setuptools", source_tree, env)
    }
}
