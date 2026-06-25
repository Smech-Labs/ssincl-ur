#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct GradleProbe;

pub fn probe() -> GradleProbe {
    GradleProbe
}

const GRADLE_MARKERS: &[&str] = &[
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
];

impl Probe for GradleProbe {
    fn name(&self) -> &str {
        "gradle"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        GRADLE_MARKERS
            .iter()
            .any(|m| source_tree.join(m).is_file())
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/share/java/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("gradle", source_tree, env)
    }
}
