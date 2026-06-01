#![forbid(unsafe_code)]

//! Java / Gradle build-system probe.
//!
//! Detects source trees with a top-level `build.gradle`,
//! `build.gradle.kts`, `settings.gradle`, or `settings.gradle.kts`.
//! Build via `gradle assemble`; the install phase invokes
//! `installDist` (provided by the application plugin) -- projects
//! that don't apply that plugin must wire the install via overrides.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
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
