#![forbid(unsafe_code)]

//! Spec: [`docs/components/autobuilder-probes.md`](../../docs/components/autobuilder-probes.md).

use std::path::Path;

use autobuilder_core::{BuildEnv, PathPattern, Probe, ProbePolicy};
use pkg_build::BuildPlan;

#[derive(Debug, Clone, Copy)]
pub struct PerlProbe;

pub fn probe() -> PerlProbe {
    PerlProbe
}

impl Probe for PerlProbe {
    fn name(&self) -> &str {
        "perl"
    }

    /// A CPAN distribution's configure step is its own program: running
    /// `Makefile.PL` is what writes the Makefile the build phase then runs.
    /// The marker is that script, nothing else -- a dist ships no other
    /// stable top-level file (`META.json`, `MANIFEST` and `t/` are all
    /// optional in practice).
    ///
    /// Module::Build's `Build.PL` is deliberately NOT a marker. It is a
    /// different generator with a different phase set (`./Build`, not
    /// `make`), and the dists that ship both also ship a Makefile.PL that
    /// works, so accepting only the MakeMaker marker never loses one. A
    /// Build.PL-only dist gets no probe and the documented hard error,
    /// which is the signal to add the second probe rather than to guess.
    fn applies(&self, source_tree: &Path) -> bool {
        source_tree.join("Makefile.PL").is_file()
    }

    /// Both libdirs, mirroring the `perlapi` autodep's own `lib|lib64`
    /// match: `owned_files` gets no `BuildEnv`, so it cannot read
    /// `env.libdir` and claiming only one would go stale on a libdir flip.
    fn owned_files(&self, _source_tree: &Path) -> Vec<PathPattern> {
        vec![
            PathPattern::new("/usr/bin/**"),
            PathPattern::new("/usr/lib/perl5/**"),
            PathPattern::new("/usr/lib64/perl5/**"),
            PathPattern::new("/usr/share/man/**"),
        ]
    }

    fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
        ProbePolicy::active().build_plan_for("perl", source_tree, env)
    }
}
