#![forbid(unsafe_code)]

//! Node.js / yarn build-system probe.
//!
//! Detects source trees with a top-level `package.json` and a
//! `yarn.lock`. Build via `yarn install --frozen-lockfile`; install
//! globally via npm (yarn's global-install story is unstable across
//! yarn 1 / berry; npm understands yarn-installed `node_modules`).
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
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

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/node_modules/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("yarn", source_tree, env)
    }
}
