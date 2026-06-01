#![forbid(unsafe_code)]

//! Meson + Ninja build-system probe.
//!
//! Detects source trees with a top-level `meson.build`. Standard
//! flow: `meson setup` -> `meson compile` -> `meson install`.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct MesonProbe;

pub fn probe() -> MesonProbe {
    MesonProbe
}

impl Probe for MesonProbe {
    fn name(&self) -> &str {
        "meson"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("meson.build").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
            PathPattern::new("/var/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("meson", source_tree, env)
    }
}
