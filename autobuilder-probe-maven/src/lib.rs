#![forbid(unsafe_code)]

//! Java / Maven build-system probe.
//!
//! Detects source trees with a top-level `pom.xml`. Build via
//! `mvn package`; install via `mvn install` (writes to the
//! sandbox-local m2 cache). The FHS handoff (target/*.jar ->
//! /usr/share/java) is overrides territory, same caveat as gradle.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct MavenProbe;

pub fn probe() -> MavenProbe {
    MavenProbe
}

impl Probe for MavenProbe {
    fn name(&self) -> &str {
        "maven"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("pom.xml").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/share/java/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("maven", source_tree, env)
    }
}
