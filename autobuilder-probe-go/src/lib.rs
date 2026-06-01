#![forbid(unsafe_code)]

//! Go modules build-system probe.
//!
//! Detects source trees with a top-level `go.mod`. Build phase
//! invokes `go install ./...` with `GOBIN=<staging>/usr/bin` so all
//! produced binaries land under the FHS bin path.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct GoProbe;

pub fn probe() -> GoProbe {
    GoProbe
}

impl Probe for GoProbe {
    fn name(&self) -> &str {
        "go"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("go.mod").is_file()
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![PathPattern::new("/usr/bin/**")]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("go", source_tree, env)
    }
}
