use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::Probe;
use autobuilder_probe_pep517::probe;
use pkg_build::{NetMode, Phase};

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
fn plan_propagates_source_date_epoch() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1700000000"));
}

#[test]
fn plan_env_pins_repro_python_knobs() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p
        .env
        .iter()
        .any(|(k, v)| k == "PYTHONDONTWRITEBYTECODE" && v == "1"));
    assert!(p.env.iter().any(|(k, v)| k == "PYTHONHASHSEED" && v == "0"));
    assert!(p.env.iter().any(|(k, v)| k == "PIP_NO_INPUT" && v == "1"));
}

#[test]
fn install_phase_invokes_pip_no_build_isolation_no_index_no_deps() {
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let cmd = match &p.phases[0] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/usr/bin/pip3"));
    assert_eq!(
        cmd.args,
        [
            "install",
            ".",
            "--prefix=/usr",
            "--root=/staging",
            "--no-deps",
            "--ignore-installed",
            "--no-build-isolation",
            "--no-index",
            "--no-warn-script-location",
            "--disable-pip-version-check",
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
fn plan_follows_build_env_staging_and_extra_env() {
    let mut e = env();
    e.staging = PathBuf::from("/other/stage");
    e.extra_env = vec![("DEMO_KNOB".into(), "on".into())];
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &e);
    let cmd = match &p.phases[0] {
        Phase::Install(c) => c,
        _ => unreachable!(),
    };
    assert!(cmd.args.iter().any(|a| a == "--root=/other/stage"));
    assert!(!cmd.args.iter().any(|a| a == "--root=/staging"));
    assert!(p.env.iter().any(|(k, v)| k == "DEMO_KNOB" && v == "on"));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
    assert_eq!(a.phases.len(), b.phases.len());
    for (x, y) in a.phases.iter().zip(&b.phases) {
        match (x, y) {
            (Phase::Install(x), Phase::Install(y)) => assert_eq!(x, y),
            _ => panic!("phase kinds differ: {x:?} vs {y:?}"),
        }
    }
}
