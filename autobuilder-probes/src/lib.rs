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
    use autobuilder_core::ProbePolicy;

    const UNRANKED: &[&str] = &["rustcrate"];

    fn names() -> Vec<String> {
        default_probes().iter().map(|p| p.name().to_string()).collect()
    }

    #[test]
    fn set_is_exactly_the_build_system_probes() {
        let mut names = names();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "autotools", "cargo", "cmake", "go", "gradle", "make", "maven", "meson", "npm",
                "pep517", "perl", "rustcrate", "setuptools", "yarn",
            ]
        );
    }

    #[test]
    fn make_is_last() {
        assert_eq!(names().last().map(String::as_str), Some("make"));
    }

    #[test]
    fn every_probe_is_ranked_by_the_builtin_policy_or_deliberately_unranked() {
        let order = ProbePolicy::builtin().probe_order();
        let names = names();
        for name in &names {
            let ranked = order.contains(name);
            let unranked = UNRANKED.contains(&name.as_str());
            assert!(ranked != unranked, "{name}: ranked={ranked}, allowlisted unranked={unranked}");
        }
        for o in order {
            assert!(names.contains(o), "policy ranks {o}, not in default_probes");
        }
    }
}
