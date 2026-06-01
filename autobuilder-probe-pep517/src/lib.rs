#![forbid(unsafe_code)]

//! PEP 517 (modern Python `pyproject.toml`) build-system probe.
//!
//! Detects source trees with a top-level `pyproject.toml`. Builds and
//! installs in a single hermetic `pip install` invocation: no build
//! isolation, no network, no implicit dependency resolution.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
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
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/python*/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("pep517", source_tree, env)
    }
}
