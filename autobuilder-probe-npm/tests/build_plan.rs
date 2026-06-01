use std::path::PathBuf;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_probe_npm::probe;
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
fn plan_shape_build_then_install() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(p.phases.len(), 2);
    assert!(matches!(p.phases[0], Phase::Build(_)));
    assert!(matches!(p.phases[1], Phase::Install(_)));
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
fn plan_propagates_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1700000000"));
}

#[test]
fn plan_env_silences_npm_noise() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "npm_config_audit" && v == "false"));
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "npm_config_fund" && v == "false"));
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "npm_config_update_notifier" && v == "false"));
}

#[test]
fn build_phase_runs_npm_ci_offline_no_scripts() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Build(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/npm"));
    assert_eq!(cmd.args[0], "ci");
    assert!(cmd.args.iter().any(|a| a == "--omit=dev"));
    assert!(cmd.args.iter().any(|a| a == "--offline"));
    assert!(cmd.args.iter().any(|a| a == "--ignore-scripts"));
}

#[test]
fn install_phase_runs_npm_install_global_prefix_staging() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/npm"));
    assert_eq!(cmd.args[0], "install");
    assert!(cmd.args.iter().any(|a| a == "-g"));
    assert!(cmd.args.iter().any(|a| a == "--prefix=/staging/usr"));
    assert!(cmd.args.iter().any(|a| a == "--offline"));
    assert!(cmd.args.iter().any(|a| a == "--ignore-scripts"));
    assert_eq!(cmd.args.last().map(|s| s.as_str()), Some("."));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
}

#[test]
fn owned_files_covers_usr_bin_and_node_modules() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/bin/**")));
    assert!(claims.contains(&PathPattern::new("/usr/lib/node_modules/**")));
}
