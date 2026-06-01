use std::path::PathBuf;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_probe_go::probe;
use pkg_build::Phase;
use pkg_sandbox::NetMode;

fn env() -> BuildEnv {
    BuildEnv {
        extra_env: Vec::new(),
        source_date_epoch: 1_700_000_000,
        arch: "x86_64".to_string(),
        staging: PathBuf::from("/staging"),
        sysroot: None,
        probe_args: Vec::new(),
        libdir: "lib64".into(),
        serial: false,
        hardening: true,
    }
}

#[test]
fn plan_is_single_install_phase() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 1);
    assert!(matches!(p.phases[0], Phase::Install(_)));
}

#[test]
fn plan_validates() {
    probe()
        .build_plan(&PathBuf::from("/src/foo"), &env())
        .validate()
        .unwrap();
}

#[test]
fn plan_net_is_none() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(matches!(p.net, NetMode::None));
}

#[test]
fn plan_env_pins_gobin_to_staging_usr_bin() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "GOBIN" && v == "/staging/usr/bin"));
}

#[test]
fn plan_env_disables_cgo_and_pins_vendor_mode() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p.env.iter().any(|(k, v)| k == "CGO_ENABLED" && v == "0"));
    assert!(p.env.iter().any(|(k, v)| k == "GOFLAGS" && v == "-mod=vendor"));
    assert!(p.env.iter().any(|(k, v)| k == "GO111MODULE" && v == "on"));
}

#[test]
fn plan_propagates_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1700000000"));
}

#[test]
fn install_phase_invokes_go_install_with_trimpath_and_vendor() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/go"));
    assert_eq!(cmd.args[0], "install");
    assert!(cmd.args.iter().any(|a| a == "-trimpath"));
    assert!(cmd.args.iter().any(|a| a == "-mod=vendor"));
    assert!(cmd.args.iter().any(|a| a == "-buildvcs=false"));
    assert!(cmd.args.iter().any(|a| a == "./..."));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
}

#[test]
fn owned_files_is_usr_bin_only() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert_eq!(claims, vec![PathPattern::new("/usr/bin/**")]);
}
