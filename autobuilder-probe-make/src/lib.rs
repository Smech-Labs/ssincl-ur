#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct MakeProbe;

pub fn probe() -> MakeProbe {
    MakeProbe
}

/// Top-level files whose presence means a more specific probe
/// should own this source tree, not the plain-Makefile probe.
const FOREIGN_MARKERS: &[&str] = &[
    "configure",
    "configure.ac",
    "configure.in",
    "CMakeLists.txt",
    "meson.build",
    "Cargo.toml",
    "go.mod",
];

impl Probe for MakeProbe {
    fn name(&self) -> &str {
        "make"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        if !source_tree.join("Makefile").is_file() {
            return false;
        }
        for marker in FOREIGN_MARKERS {
            if source_tree.join(marker).is_file() {
                return false;
            }
        }
        true
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
            PathPattern::new("/var/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("make", source_tree, env)
    }
}
