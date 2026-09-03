//! The canonical build-system probe set for the Ur Project autobuilder.
//!
//! [`default_probes`] is the single source of truth for which probes run
//! and in what order. Both the producer (the dispatcher worker) and the
//! consumer (`pkg build`, the offline-repro verifier) must detect with the
//! *same* set, or a build could select a different winning probe on replay
//! than it did originally. Keeping the list here -- rather than duplicated
//! per caller -- is what guarantees that.
//!
//! This crate exists to break a dependency cycle: every
//! `autobuilder-probe-*` crate depends on `autobuilder-core` (for the
//! `Probe` trait), so the aggregator that instantiates them all cannot
//! live *in* `autobuilder-core`. It sits one layer above both.

use autobuilder_core::Probe;

/// The default build-system probe set, highest-precedence first by
/// convention. Actual precedence is resolved by the policy `order` key
/// (`ProbePolicy`), not by position; `make` is listed last because it
/// backs off whenever a more specific marker (configure / CMakeLists.txt /
/// meson.build / ...) is present, so listing it after the build-system-
/// specific probes is the right mental model.
pub fn default_probes() -> Vec<Box<dyn Probe>> {
    vec![
        Box::new(autobuilder_probe_autotools::probe()),
        Box::new(autobuilder_probe_cmake::probe()),
        Box::new(autobuilder_probe_meson::probe()),
        Box::new(autobuilder_probe_cargo::probe()),
        Box::new(autobuilder_probe_rustcrate::probe()),
        Box::new(autobuilder_probe_go::probe()),
        Box::new(autobuilder_probe_setuptools::probe()),
        Box::new(autobuilder_probe_pep517::probe()),
        Box::new(autobuilder_probe_perl::probe()),
        Box::new(autobuilder_probe_npm::probe()),
        Box::new(autobuilder_probe_yarn::probe()),
        Box::new(autobuilder_probe_maven::probe()),
        Box::new(autobuilder_probe_gradle::probe()),
        Box::new(autobuilder_probe_make::probe()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_is_the_build_system_probes_with_make_last() {
        let probes = default_probes();
        assert_eq!(probes.len(), 14);
        assert_eq!(probes.last().unwrap().name(), "make");
        assert!(probes.iter().any(|p| p.name() == "rustcrate"));
        // Names are unique -- no probe listed twice.
        let mut names: Vec<&str> = probes.iter().map(|p| p.name()).collect();
        names.sort();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count, "duplicate probe in default set");
    }
}
