#![forbid(unsafe_code)]

//! CMake build-system probe.
//!
//! Detects source trees with a top-level `CMakeLists.txt`. Out-of-
//! tree builds in `build/`; install via `cmake --install`.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct CmakeProbe;

pub fn probe() -> CmakeProbe {
    CmakeProbe
}

impl Probe for CmakeProbe {
    fn name(&self) -> &str {
        "cmake"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("CMakeLists.txt").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("cmake", source_tree, env)
    }
}
