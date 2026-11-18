//! Test fixtures shared by the `autobuilder-probe-*` crates. Behind the
//! `fixtures` feature so it never compiles into production; probe crates
//! enable it as a dev-dependency feature.

use std::path::PathBuf;

use crate::BuildEnv;

/// A default [`BuildEnv`] for probe `build_plan` tests: x86_64, libdir
/// `lib`, a fixed `SOURCE_DATE_EPOCH`, hardening on, non-serial, no
/// sysroot. Callers mutate individual fields for the case under test.
pub fn build_env() -> BuildEnv {
    BuildEnv {
        extra_env: Vec::new(),
        env_ops: Vec::new(),
        source_date_epoch: 1_700_000_000,
        pkg_name: "demo".into(),
        pkg_version: "1.0".into(),
        pkg_release: "1".into(),
        arch: "x86_64".to_string(),
        staging: PathBuf::from("/staging"),
        sysroot: None,
        probe_args: Vec::new(),
        libdir: "lib".into(),
        serial: false,
        hardening: true,
        lto: false,
        host_source_tree: None,
        rust_features: Vec::new(),
        rust_no_default_features: false,
        rustc_version: String::new(),
        rust_crate_type: None,
        rust_cdylib: None,
        rust_dep_externs: std::collections::BTreeMap::new(),
        rust_declared_deps: std::collections::BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn build_env_carries_the_documented_defaults() {
        let env = super::build_env();
        assert_eq!(env.arch, "x86_64");
        assert_eq!(env.libdir, "lib");
        assert_eq!(env.source_date_epoch, 1_700_000_000);
        assert!(env.hardening);
        assert!(!env.serial);
        assert!(env.sysroot.is_none());
    }
}
