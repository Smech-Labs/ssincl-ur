#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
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

    // A lockfile is a precondition, not a nicety: the build phase is
    // `npm ci`, which refuses to run without `package-lock.json` or
    // `npm-shrinkwrap.json`, and `--offline` leaves no way to synthesize
    // one. Claiming a lockfile-less tree would break the applies()
    // precision invariant in docs/components/autobuilder-probes.md.
    fn applies(&self, source_tree: &Path) -> bool {
        let has_pkg = source_tree.join("package.json").is_file();
        let has_lock = source_tree.join("package-lock.json").is_file()
            || source_tree.join("npm-shrinkwrap.json").is_file();
        let has_yarn = source_tree.join("yarn.lock").is_file();
        let has_pnpm = source_tree.join("pnpm-lock.yaml").is_file();
        has_pkg && has_lock && !has_yarn && !has_pnpm
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/node_modules/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("npm", source_tree, env)
    }
}
