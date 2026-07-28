#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::fs;
use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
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

// The cargo probe's build plan is `cargo install --path .`, which
// stages only binary targets. A library-only crate satisfies
// has_package_block yet `cargo install` fails with "there is nothing
// to install" and stages zero /usr/bin -- so the probe must apply only
// when the tree actually produces a binary. Mirrors cargo's default
// target auto-discovery: src/main.rs, any src/bin/ entry, or an
// explicit [[bin]] target in the manifest.
fn produces_binary(source_tree: &Path, manifest: &Path) -> bool {
    if source_tree.join("src/main.rs").is_file() {
        return true;
    }
    if let Ok(mut entries) = fs::read_dir(source_tree.join("src/bin")) {
        if entries.any(|e| e.is_ok()) {
            return true;
        }
    }
    if let Ok(text) = fs::read_to_string(manifest) {
        if text.lines().any(|l| l.trim_start().starts_with("[[bin]]")) {
            return true;
        }
    }
    false
}

impl Probe for CargoProbe {
    fn name(&self) -> &str {
        "cargo"
    }

    // Every phase runs `--locked --frozen`, which refuses to create a
    // missing Cargo.lock and exits nonzero rather than resolving. A
    // plain GitHub source archive (as opposed to `cargo package`
    // output) routinely ships without one, so the lockfile is a
    // precondition for this probe, not a detail. Trees that lack it
    // fall through to the rustcrate probe, which drives rustc directly
    // against packaged rustlib deps and needs no lockfile.
    fn applies(&self, source_tree: &Path) -> bool {
        let manifest = source_tree.join("Cargo.toml");
        manifest.is_file()
            && source_tree.join("Cargo.lock").is_file()
            && has_package_block(&manifest)
            && produces_binary(source_tree, &manifest)
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![PathPattern::new("/usr/bin/**")]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("cargo", source_tree, env)
    }
}
