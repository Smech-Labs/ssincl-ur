#![forbid(unsafe_code)]

//! Autotools (autoconf/automake) build-system probe.
//!
//! Detects source trees that build with the classic
//! `./configure && make && make install` sequence. The probe is
//! conservative: it requires a generated `configure` script at the
//! root, or a `configure.ac`/`configure.in` paired with `Makefile.am`
//! (the autoreconf-required shape).
//!
//! Detection lives here; every flag, FHS path, and environment
//! variable the build plan emits comes from the central probe policy
//! (`ProbePolicy`, keyed by this probe's name). The out-of-tree
//! `build/` shim, the `-j` parallelism, and the reproducibility
//! CFLAGS/LDFLAGS injection are all expressed in that policy.
//!
//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

/// Stateless autotools probe. Construct via [`probe`].
#[derive(Debug, Default, Clone, Copy)]
pub struct AutotoolsProbe;

/// Probe constructor. Returns a value, not a `Box<dyn Probe>` -- the
/// `dispatcher` boxes it at composition time.
pub fn probe() -> AutotoolsProbe {
    AutotoolsProbe
}

impl Probe for AutotoolsProbe {
    fn name(&self) -> &str {
        "autotools"
    }

    fn applies(&self, source_tree: &Path) -> bool {
        if source_tree.join("configure").is_file() {
            return true;
        }
        let has_autoconf_input =
            source_tree.join("configure.ac").is_file() || source_tree.join("configure.in").is_file();
        let has_automake_input = source_tree.join("Makefile.am").is_file();
        has_autoconf_input && has_automake_input
    }

    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/**"),
            PathPattern::new("/etc/**"),
            PathPattern::new("/var/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::builtin().build_plan_for("autotools", source_tree, env)
    }
}
