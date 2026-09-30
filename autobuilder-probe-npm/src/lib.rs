#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct NpmProbe;

pub fn probe() -> NpmProbe {
    NpmProbe
}

impl Probe for NpmProbe {
    fn name(&self) -> &str {
        "npm"
    }

    // npm ci needs a lockfile; a lockfile-less tree would break the applies() precision invariant.
    fn applies(&self, source_tree: &Path) -> bool {
        let has_pkg = source_tree.join("package.json").is_file();
        let has_lock = source_tree.join("package-lock.json").is_file()
            || source_tree.join("npm-shrinkwrap.json").is_file();
        let has_yarn = source_tree.join("yarn.lock").is_file();
        let has_pnpm = source_tree.join("pnpm-lock.yaml").is_file();
        has_pkg && has_lock && !has_yarn && !has_pnpm
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("npm", source_tree, env)
    }
}
