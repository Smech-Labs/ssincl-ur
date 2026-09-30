use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::Probe;
use autobuilder_probe_npm::probe;
use pkg_build::{NetMode, Phase};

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
    assert_eq!(
        cmd.args,
        ["ci", "--omit=dev", "--offline", "--no-audit", "--no-fund", "--ignore-scripts"]
    );
    assert_eq!(cmd.cwd, None);
}

#[test]
fn install_phase_runs_npm_install_global_prefix_staging() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[1] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/npm"));
    assert_eq!(
        cmd.args,
        [
            "install",
            "-g",
            "--prefix=/staging/usr",
            "--offline",
            "--no-audit",
            "--no-fund",
            "--ignore-scripts",
            ".",
        ]
    );
    assert_eq!(cmd.cwd, None);
}

#[test]
fn plan_source_tree_follows_the_argument() {
    for tree in ["/src/foo", "/elsewhere/bar"] {
        let p = probe().build_plan(&PathBuf::from(tree), &env());
        assert_eq!(p.source_tree, PathBuf::from(tree));
    }
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
    assert_eq!(a.phases.len(), b.phases.len());
    for (x, y) in a.phases.iter().zip(&b.phases) {
        match (x, y) {
            (Phase::Build(x), Phase::Build(y)) | (Phase::Install(x), Phase::Install(y)) => {
                assert_eq!(x, y)
            }
            _ => panic!("phase kinds differ: {x:?} vs {y:?}"),
        }
    }
}
