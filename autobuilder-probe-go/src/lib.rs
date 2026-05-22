#![forbid(unsafe_code)]

//! Go modules build-system probe.
//!
//! Detects source trees with a top-level `go.mod`. Build phase
//! invokes `go install ./...` with `GOBIN=<staging>/usr/bin` so all
//! produced binaries land under the FHS bin path.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use pkg_build::{BuildPlan, Phase};
use pkg_sandbox::{Command, NetMode};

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
        let install = Command::new("/usr/bin/go")
            .arg("install")
            .arg("-mod=vendor")
            .arg("-trimpath")
            .arg("-buildvcs=false")
            .arg("./...");

        let mut plan_env: Vec<(String, String)> = Vec::new();
        plan_env.push((
            "SOURCE_DATE_EPOCH".to_string(),
            env.source_date_epoch.to_string(),
        ));
        plan_env.push((
            "GOBIN".to_string(),
            format!("{}/usr/bin", env.staging.display()),
        ));
        plan_env.push(("GOFLAGS".to_string(), "-mod=vendor".to_string()));
        plan_env.push(("GO111MODULE".to_string(), "on".to_string()));
        plan_env.push(("CGO_ENABLED".to_string(), "0".to_string()));
        for (k, v) in &env.extra_env {
            plan_env.push((k.clone(), v.clone()));
        }

        BuildPlan {
            source_tree: source_tree.to_path_buf(),
            phases: vec![Phase::Install(install)],
            env: plan_env,
            net: NetMode::None,
            sysroot: env.sysroot.clone(),
            bind_mounts: Vec::new(),
        }
    }
}
