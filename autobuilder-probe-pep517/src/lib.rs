#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy, pyproject_has_build_system};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct Pep517Probe;

pub fn probe() -> Pep517Probe {
    Pep517Probe
}

impl Probe for Pep517Probe {
    fn name(&self) -> &str {
        "pep517"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("pyproject.toml").is_file()
            && (pyproject_has_build_system(source_tree) || source_tree.join("setup.py").is_file())
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("pep517", source_tree, env)
    }
}
