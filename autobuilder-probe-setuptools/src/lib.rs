#![forbid(unsafe_code)]

//! Python setuptools (`setup.py`) build-system probe.
//!
//! Detects legacy-style Python projects: a `setup.py` at the root and
//! no `pyproject.toml`. Projects shipping `pyproject.toml` go to the
//! `pep517` probe, which is the modern path.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct SetuptoolsProbe;

pub fn probe() -> SetuptoolsProbe {
    SetuptoolsProbe
}

impl Probe for SetuptoolsProbe {
    fn name(&self) -> &str {
        "setuptools"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let has_setup_py = source_tree.join("setup.py").is_file();
        let has_pyproject = source_tree.join("pyproject.toml").is_file();
        has_setup_py && !has_pyproject
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/python*/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("setuptools", source_tree, env)
    }
}
