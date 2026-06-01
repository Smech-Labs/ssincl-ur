use std::path::PathBuf;

use autobuilder_core::{BuildEnv, PathPattern, Probe};
use autobuilder_probe_pep517::probe;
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
    assert_eq!(cmd.args[0], "install");
    assert_eq!(cmd.args[1], ".");
    assert!(cmd.args.iter().any(|a| a == "--prefix=/usr"));
    assert!(cmd.args.iter().any(|a| a == "--root=/staging"));
    assert!(cmd.args.iter().any(|a| a == "--no-deps"));
    assert!(cmd.args.iter().any(|a| a == "--no-build-isolation"));
    assert!(cmd.args.iter().any(|a| a == "--no-index"));
}

#[test]
fn plan_is_deterministic() {
    let a = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    let b = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert_eq!(a.env, b.env);
}

#[test]
fn owned_files_covers_usr_bin_and_python_site_packages() {
    let claims = probe().owned_files(&PathBuf::from("/src/foo"));
    assert!(claims.contains(&PathPattern::new("/usr/bin/**")));
    assert!(claims.contains(&PathPattern::new("/usr/lib/python*/**")));
}
