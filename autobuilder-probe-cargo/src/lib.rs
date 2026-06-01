#![forbid(unsafe_code)]

//! Cargo (Rust) build-system probe.
//!
//! Detects source trees built with cargo: a top-level `Cargo.toml`
//! containing a `[package]` block. Workspace-only `Cargo.toml`
//! (no `[package]`) is rejected -- workspace roots are typically not
//! shipped as upstream tarballs; the publishable crates inside are.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Default, Clone, Copy)]
pub struct CargoProbe;

pub fn probe() -> CargoProbe {
    CargoProbe
}

fn has_package_block(manifest: &Path) -> bool {
    let Ok(text) = fs::read_to_string(manifest) else {
        return false;
    };
    text.lines().any(|l| l.trim_start().starts_with("[package]"))
}

impl Probe for CargoProbe {
    fn name(&self) -> &str {
        "cargo"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        let manifest = source_tree.join("Cargo.toml");
        manifest.is_file() && has_package_block(&manifest)
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![PathPattern::new("/usr/bin/**")]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("cargo", source_tree, env)
    }
}
