//! Canonical build-system probe set shared by dispatcher and pkg build.

use autobuilder_core::Probe;

/// Precedence comes from the policy `order` key, not list position; unranked probes tie-break by input order.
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
        Box::new(autobuilder_probe_gem::probe()),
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
                "autotools", "cargo", "cmake", "gem", "go", "gradle", "make", "maven", "meson", "npm",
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
