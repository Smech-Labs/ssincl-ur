#![forbid(unsafe_code)]

//! Node.js / npm build-system probe.
//!
//! Detects source trees with a top-level `package.json` and no
//! `yarn.lock` / `pnpm-lock.yaml` (those yield to the yarn / pnpm
//! probes). Build via `npm ci` against `package-lock.json`; install
//! globally under `/usr` so binaries land in `/usr/bin` and modules
//! in `/usr/lib/node_modules`.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct NpmProbe;

pub fn probe() -> NpmProbe {
    NpmProbe
}

impl Probe for NpmProbe {
    fn name(&self) -> &str {
        "npm"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let has_pkg = source_tree.join("package.json").is_file();
        let has_yarn = source_tree.join("yarn.lock").is_file();
        let has_pnpm = source_tree.join("pnpm-lock.yaml").is_file();
        has_pkg && !has_yarn && !has_pnpm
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
