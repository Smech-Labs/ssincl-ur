#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

// npm installs the yarn-produced node_modules; yarn global install differs between yarn 1 and berry.

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct YarnProbe;

pub fn probe() -> YarnProbe {
    YarnProbe
}

impl Probe for YarnProbe {
    fn name(&self) -> &str {
        "yarn"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("package.json").is_file()
            && source_tree.join("yarn.lock").is_file()
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("yarn", source_tree, env)
    }
}
