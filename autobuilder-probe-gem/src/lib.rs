#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use autobuilder_core::{BuildEnv, Probe, ProbePolicy};
use flate2::read::GzDecoder;
use pkg_build::BuildPlan;

const SPEC_HEAD: &[u8] = b"--- !ruby/object:Gem::Specification";

#[derive(Debug, Clone, Copy)]
pub struct GemProbe;

pub fn probe() -> GemProbe {
    GemProbe
}

impl Probe for GemProbe {
    fn name(&self) -> &str {
        "gem"
    }

    // The spec unpack keeps beside a released .gem's payload; a *.gemspec checkout is declined, its `git ls-files` builds an empty gem.
    fn applies(&self, source_tree: &Path) -> bool {
        let spec = source_tree.join("metadata.gz");
        if !spec.is_file() {
            return false;
        }
        let Ok(file) = File::open(&spec) else { return false };
        let mut head = [0u8; SPEC_HEAD.len()];
        GzDecoder::new(file).read_exact(&mut head).is_ok() && head == SPEC_HEAD
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("gem", source_tree, env)
    }
}
