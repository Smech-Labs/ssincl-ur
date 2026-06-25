#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct AutotoolsProbe;

pub fn probe() -> AutotoolsProbe {
    AutotoolsProbe
}

impl Probe for AutotoolsProbe {
    fn name(&self) -> &str {
        "autotools"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        if source_tree.join("configure").is_file() {
            return true;
        }
        let has_autoconf_input =
            source_tree.join("configure.ac").is_file() || source_tree.join("configure.in").is_file();
        let has_automake_input = source_tree.join("Makefile.am").is_file();
        has_autoconf_input && has_automake_input
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
            PathPattern::new("/var/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("autotools", source_tree, env)
    }
}
